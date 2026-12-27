//! Lazy synchronous `rustls` wrapper (only touched for `https://` URLs).

use std::fs;
use std::io;
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
    StreamOwned,
};

use crate::base64;
use crate::cli::HttpVersionPref;
use crate::error::PostieError;

/// Completed TLS connection plus its negotiated ALPN protocol.
pub struct TlsSession {
    pub stream: Box<StreamOwned<ClientConnection, TcpStream>>,
    pub negotiated_h2: bool,
}

static DEFAULT_ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();

fn default_roots() -> Arc<RootCertStore> {
    DEFAULT_ROOTS
        .get_or_init(|| {
            let mut store = RootCertStore::empty();
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(store)
        })
        .clone()
}

/// Parses PEM `CERTIFICATE` blocks using the crate's built-in Base64 decoder.
///
/// # Errors
/// Returns [`PostieError::PeerFailedVerification`] if the file cannot be read or
/// contains no valid PEM certificate blocks.
pub fn load_pem_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, PostieError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        PostieError::PeerFailedVerification(format!("cannot read CA bundle {path}: {e}"))
    })?;
    let mut certs = Vec::new();
    let mut rest = raw.as_str();
    let begin_marker = "-----BEGIN CERTIFICATE-----";
    let end_marker = "-----END CERTIFICATE-----";

    while let Some(start) = rest.find(begin_marker) {
        let after_begin = &rest[start + begin_marker.len()..];
        let Some(end) = after_begin.find(end_marker) else {
            return Err(PostieError::PeerFailedVerification(format!(
                "unterminated PEM certificate block in {path}"
            )));
        };
        let b64 = &after_begin[..end];
        let der = base64::decode(b64.as_bytes()).map_err(|e| {
            PostieError::PeerFailedVerification(format!("invalid PEM base64 in {path}: {e}"))
        })?;
        certs.push(CertificateDer::from(der));
        rest = &after_begin[end + end_marker.len()..];
    }

    if certs.is_empty() {
        return Err(PostieError::PeerFailedVerification(format!(
            "no PEM certificates found in {path}"
        )));
    }
    Ok(certs)
}

#[derive(Debug)]
struct InsecureVerifier {
    supported: Vec<SignatureScheme>,
}

impl ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.clone()
    }
}

fn build_client_config(
    insecure: bool,
    cacert: Option<&str>,
    http_pref: HttpVersionPref,
) -> Result<Arc<ClientConfig>, PostieError> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = if insecure {
        let supported = provider
            .signature_verification_algorithms
            .supported_schemes();
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| PostieError::SslConnectError(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier { supported }))
            .with_no_client_auth()
    } else {
        let roots = if let Some(path) = cacert {
            let mut store = RootCertStore::empty();
            for cert in load_pem_certs(path)? {
                store
                    .add(cert)
                    .map_err(|e| PostieError::PeerFailedVerification(e.to_string()))?;
            }
            Arc::new(store)
        } else if let Some(env_path) = std::env::var_os("CURL_CA_BUNDLE")
            .or_else(|| std::env::var_os("SSL_CERT_FILE"))
            .and_then(|s| s.into_string().ok())
            .filter(|s| !s.is_empty())
        {
            let mut store = RootCertStore::empty();
            for cert in load_pem_certs(&env_path)? {
                store
                    .add(cert)
                    .map_err(|e| PostieError::PeerFailedVerification(e.to_string()))?;
            }
            Arc::new(store)
        } else {
            default_roots()
        };

        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| PostieError::SslConnectError(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };

    cfg.alpn_protocols = match http_pref {
        HttpVersionPref::Http10 | HttpVersionPref::Http11 => vec![b"http/1.1".to_vec()],
        HttpVersionPref::Default | HttpVersionPref::Http2 => {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        }
        HttpVersionPref::Http2PriorKnowledge => vec![b"h2".to_vec()],
    };

    Ok(Arc::new(cfg))
}

/// Completes a synchronous TLS handshake over `tcp`, respecting `deadline`.
///
/// # Errors
/// Maps certificate failures to [`PostieError::PeerFailedVerification`] (exit 60),
/// timeouts to [`PostieError::OperationTimedOut`] (exit 28), and other TLS errors
/// to [`PostieError::SslConnectError`] (exit 35).
pub fn connect_tls(
    mut tcp: TcpStream,
    host: &str,
    insecure: bool,
    cacert: Option<&str>,
    http_pref: HttpVersionPref,
    deadline: Option<Instant>,
) -> Result<TlsSession, PostieError> {
    let config = build_client_config(insecure, cacert, http_pref)?;
    let server_name = ServerName::try_from(host.to_string()).map_err(|e| {
        PostieError::SslConnectError(format!("invalid TLS server name {host}: {e}"))
    })?;
    let mut conn = ClientConnection::new(config, server_name)
        .map_err(|e| PostieError::SslConnectError(e.to_string()))?;

    // Explicit handshake loop gives accurate `time_appconnect` and deadline enforcement.
    while conn.is_handshaking() {
        let timeout = remaining_timeout(deadline)?;
        let _ = tcp.set_read_timeout(timeout);
        let _ = tcp.set_write_timeout(timeout);
        match conn.complete_io(&mut tcp) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(PostieError::OperationTimedOut(
                    "TLS handshake timed out".into(),
                ));
            }
            Err(e) => {
                if let Some(rustls_err) =
                    e.get_ref().and_then(|r| r.downcast_ref::<rustls::Error>())
                {
                    return Err(map_rustls_error(rustls_err));
                }
                return Err(PostieError::SslConnectError(e.to_string()));
            }
        }
    }

    let negotiated_h2 = conn.alpn_protocol() == Some(b"h2".as_slice());
    Ok(TlsSession {
        stream: Box::new(StreamOwned::new(conn, tcp)),
        negotiated_h2,
    })
}

fn map_rustls_error(err: &rustls::Error) -> PostieError {
    match err {
        rustls::Error::InvalidCertificate(cert_err) => {
            PostieError::PeerFailedVerification(format!("{cert_err:?}"))
        }
        rustls::Error::InvalidCertRevocationList(crl_err) => {
            PostieError::PeerFailedVerification(format!("{crl_err:?}"))
        }
        other => PostieError::SslConnectError(other.to_string()),
    }
}

fn remaining_timeout(deadline: Option<Instant>) -> Result<Option<Duration>, PostieError> {
    match deadline {
        Some(dl) => {
            let now = Instant::now();
            if now >= dl {
                Err(PostieError::OperationTimedOut("deadline reached".into()))
            } else {
                Ok(Some(dl - now))
            }
        }
        None => Ok(None),
    }
}
