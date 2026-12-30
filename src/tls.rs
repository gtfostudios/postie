//! Lazy synchronous `rustls` wrapper (only touched for `https://` URLs).
//!
//! Callers should construct [`ClientConfig`] once per transfer via [`build_client_config`]
//! and pass it to [`connect_tls_with_config`] / [`connect_tls_stream_with_config`] across
//! redirects and retries so TLS session tickets actually resume.

use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName, UnixTime,
};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
    StreamOwned,
};

use crate::base64;
use crate::cli::HttpVersionPref;
use crate::error::PostieError;

/// Completed TLS connection over a raw `TcpStream`, plus its negotiated ALPN protocol.
pub struct TlsSession {
    pub stream: Box<StreamOwned<ClientConnection, TcpStream>>,
    pub negotiated_h2: bool,
}

/// Completed TLS connection over an arbitrary bidirectional stream (e.g. a proxy tunnel).
pub struct GenericTlsSession<S: Read + Write> {
    pub stream: Box<StreamOwned<ClientConnection, S>>,
    pub negotiated_h2: bool,
}

#[cfg(not(any(feature = "ring", feature = "aws-lc-rs")))]
compile_error!(
    "postie requires either the `ring` (default) or `aws-lc-rs` Cargo feature for TLS"
);

/// Short label identifying the compiled-in `rustls` cryptographic provider.
#[cfg(feature = "aws-lc-rs")]
pub const CRYPTO_PROVIDER_NAME: &str = "rustls/aws-lc-rs+pq";
/// Short label identifying the compiled-in `rustls` cryptographic provider.
#[cfg(all(not(feature = "aws-lc-rs"), feature = "ring"))]
pub const CRYPTO_PROVIDER_NAME: &str = "rustls/ring";

static CRYPTO_PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();

/// Returns the cached `rustls` cryptographic provider for this build.
///
/// Prefers `aws-lc-rs` (with hybrid post-quantum `X25519MLKEM768` enabled via `rustls/prefer-post-quantum`)
/// when compiled with `--features aws-lc-rs`, and falls back to `ring` by default for minimum binary size.
pub fn default_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    CRYPTO_PROVIDER
        .get_or_init(|| {
            #[cfg(feature = "aws-lc-rs")]
            {
                Arc::new(rustls::crypto::aws_lc_rs::default_provider())
            }
            #[cfg(all(not(feature = "aws-lc-rs"), feature = "ring"))]
            {
                #[allow(deprecated)]
                Arc::new(rustls::crypto::ring::default_provider())
            }
        })
        .clone()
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
    parse_pem_certs_str(&raw, path)
}

fn parse_pem_certs_str(raw: &str, path: &str) -> Result<Vec<CertificateDer<'static>>, PostieError> {
    let mut certs = Vec::new();
    let mut rest = raw;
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

/// Parses a PEM private key (PKCS#8, PKCS#1 RSA, or SEC1 EC) from `path`.
///
/// # Errors
/// Returns [`PostieError::SslConnectError`] if the file cannot be read or contains no
/// recognized private key block.
pub fn load_pem_private_key(path: &str) -> Result<PrivateKeyDer<'static>, PostieError> {
    let raw = fs::read_to_string(path)
        .map_err(|e| PostieError::ReadFileError(format!("cannot read private key {path}: {e}")))?;
    parse_pem_private_key_str(&raw, path)
}

fn parse_pem_private_key_str(raw: &str, path: &str) -> Result<PrivateKeyDer<'static>, PostieError> {
    let candidates = [
        ("PRIVATE KEY", "pk8"),
        ("RSA PRIVATE KEY", "rsa"),
        ("EC PRIVATE KEY", "ec"),
    ];
    for (label, kind) in candidates {
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        if let Some(start) = raw.find(&begin) {
            let after = &raw[start + begin.len()..];
            let Some(end_idx) = after.find(&end) else {
                return Err(PostieError::SslConnectError(format!(
                    "unterminated PEM {label} block in {path}"
                )));
            };
            let der = base64::decode(&after.as_bytes()[..end_idx]).map_err(|e| {
                PostieError::SslConnectError(format!("invalid PEM key base64 in {path}: {e}"))
            })?;
            return Ok(match kind {
                "pk8" => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)),
                "rsa" => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)),
                _ => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)),
            });
        }
    }
    Err(PostieError::SslConnectError(format!(
        "no PEM private key found in {path}"
    )))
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

/// Builds a reusable `Arc<ClientConfig>` with in-memory TLS session ticket resumption enabled.
///
/// When `cert` is supplied without `key`, looks for a private key block inside the `cert` file.
///
/// # Errors
/// Returns [`PostieError::PeerFailedVerification`], [`PostieError::ReadFileError`], or
/// [`PostieError::SslConnectError`] on invalid CA bundles, client certificates, or keys.
pub fn build_client_config(
    insecure: bool,
    cacert: Option<&str>,
    cert: Option<&str>,
    key: Option<&str>,
    http_pref: HttpVersionPref,
) -> Result<Arc<ClientConfig>, PostieError> {
    let provider = default_crypto_provider();
    let base_builder = if insecure {
        let supported = provider
            .signature_verification_algorithms
            .supported_schemes();
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| PostieError::SslConnectError(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier { supported }))
    } else {
        let roots = if let Some(path) = cacert {
            let mut store = RootCertStore::empty();
            store.add_parsable_certificates(load_pem_certs(path)?);
            Arc::new(store)
        } else if let Some(env_path) = std::env::var_os("CURL_CA_BUNDLE")
            .or_else(|| std::env::var_os("SSL_CERT_FILE"))
            .and_then(|s| s.into_string().ok())
            .filter(|s| !s.is_empty())
        {
            let mut store = RootCertStore::empty();
            store.add_parsable_certificates(load_pem_certs(&env_path)?);
            Arc::new(store)
        } else {
            default_roots()
        };

        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| PostieError::SslConnectError(e.to_string()))?
            .with_root_certificates(roots)
    };

    let mut cfg = if let Some(cert_path) = cert {
        let certs = load_pem_certs(cert_path)?;
        let priv_key = if let Some(key_path) = key {
            load_pem_private_key(key_path)?
        } else {
            load_pem_private_key(cert_path)?
        };
        base_builder
            .with_client_auth_cert(certs, priv_key)
            .map_err(|e| PostieError::SslConnectError(format!("invalid client cert/key: {e}")))?
    } else if key.is_some() {
        return Err(PostieError::Cli(
            "--key requires --cert to specify the client certificate".into(),
        ));
    } else {
        base_builder.with_no_client_auth()
    };

    // Explicitly retain in-memory session resumption store across redirects and retries.
    cfg.resumption = rustls::client::Resumption::in_memory_sessions(256);

    cfg.alpn_protocols = match http_pref {
        HttpVersionPref::Http10 | HttpVersionPref::Http11 => vec![b"http/1.1".to_vec()],
        HttpVersionPref::Default | HttpVersionPref::Http2 => {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        }
        HttpVersionPref::Http2PriorKnowledge => vec![b"h2".to_vec()],
    };

    Ok(Arc::new(cfg))
}

/// Completes a synchronous TLS handshake over `tcp`, building a fresh `ClientConfig`.
/// Prefer [`connect_tls_with_config`] to reuse session tickets across hops and retries.
///
/// # Errors
/// Maps certificate failures to [`PostieError::PeerFailedVerification`] (exit 60),
/// timeouts to [`PostieError::OperationTimedOut`] (exit 28), and other TLS errors
/// to [`PostieError::SslConnectError`] (exit 35).
pub fn connect_tls(
    tcp: TcpStream,
    host: &str,
    insecure: bool,
    cacert: Option<&str>,
    http_pref: HttpVersionPref,
    deadline: Option<Instant>,
) -> Result<TlsSession, PostieError> {
    let config = build_client_config(insecure, cacert, None, None, http_pref)?;
    connect_tls_with_config(tcp, host, config, deadline)
}

/// Completes a synchronous TLS handshake over `tcp` reusing a shared `Arc<ClientConfig>`.
///
/// # Errors
/// Returns [`PostieError::PeerFailedVerification`], [`PostieError::OperationTimedOut`],
/// or [`PostieError::SslConnectError`].
pub fn connect_tls_with_config(
    mut tcp: TcpStream,
    host: &str,
    config: Arc<ClientConfig>,
    deadline: Option<Instant>,
) -> Result<TlsSession, PostieError> {
    let server_name = ServerName::try_from(host.to_string()).map_err(|e| {
        PostieError::SslConnectError(format!("invalid TLS server name {host}: {e}"))
    })?;
    let mut conn = ClientConnection::new(config, server_name)
        .map_err(|e| PostieError::SslConnectError(e.to_string()))?;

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

/// Completes a synchronous TLS handshake over any stream (e.g. HTTPS `CONNECT` tunnel),
/// updating socket deadlines through `set_timeout`.
///
/// # Errors
/// Returns [`PostieError::PeerFailedVerification`], [`PostieError::OperationTimedOut`],
/// or [`PostieError::SslConnectError`].
pub fn connect_tls_stream_with_config<S, T>(
    mut inner: S,
    host: &str,
    config: Arc<ClientConfig>,
    deadline: Option<Instant>,
    mut set_timeout: T,
) -> Result<GenericTlsSession<S>, PostieError>
where
    S: Read + Write,
    T: FnMut(&S, Option<Duration>),
{
    let server_name = ServerName::try_from(host.to_string()).map_err(|e| {
        PostieError::SslConnectError(format!("invalid TLS server name {host}: {e}"))
    })?;
    let mut conn = ClientConnection::new(config, server_name)
        .map_err(|e| PostieError::SslConnectError(e.to_string()))?;

    while conn.is_handshaking() {
        let timeout = remaining_timeout(deadline)?;
        set_timeout(&inner, timeout);
        match conn.complete_io(&mut inner) {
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
    Ok(GenericTlsSession {
        stream: Box::new(StreamOwned::new(conn, inner)),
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
