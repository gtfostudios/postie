use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use bytes::BytesMut;
use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;
use postie::h2::CLIENT_PREFACE;
use postie::hpack;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType};
use rustls::pki_types::PrivateKeyDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{HandshakeKind, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use sqwsh::http::{encode_dcb, encode_dcz, HttpCompressionPreset, HttpEncoder, HttpEncoding};

fn postie_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_postie"))
}

fn read_http_request(stream: &mut impl Read) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).unwrap();
        if n == 0 {
            return buf;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_length = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    buf
}

fn write_h2_frame(s: &mut impl Write, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
    let len = payload.len();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        ((sid >> 24) & 0x7f) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ];
    s.write_all(&hdr).unwrap();
    if !payload.is_empty() {
        s.write_all(payload).unwrap();
    }
    s.flush().unwrap();
}

fn read_h2_frame(s: &mut impl Read) -> (u8, u8, u32, Vec<u8>) {
    let mut hdr = [0u8; 9];
    s.read_exact(&mut hdr).unwrap();
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        s.read_exact(&mut payload).unwrap();
    }
    (hdr[3], hdr[4], sid, payload)
}

fn encode_h2_headers(headers: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(k, v) in headers {
        if k == ":status" && v == "200" {
            out.push(0x88);
        } else {
            out.push(0x00);
            hpack::encode_string_raw(&mut out, k.as_bytes());
            hpack::encode_string_raw(&mut out, v.as_bytes());
        }
    }
    out
}

struct TestCa {
    ca_cert_pem: String,
    ca_cert_der: rustls::pki_types::CertificateDer<'static>,
    issuer_key: KeyPair,
    ca_params: CertificateParams,
}

impl TestCa {
    fn new() -> Self {
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&issuer_key).unwrap();
        Self {
            ca_cert_pem: ca_cert.pem(),
            ca_cert_der: ca_cert.der().clone(),
            issuer_key,
            ca_params,
        }
    }

    fn sign_leaf(
        &self,
        san_dns: &str,
    ) -> (
        rustls::pki_types::CertificateDer<'static>,
        String,
        String,
        PrivateKeyDer<'static>,
    ) {
        let issuer = Issuer::new(self.ca_params.clone(), &self.issuer_key);
        let mut params = CertificateParams::new(vec![san_dns.to_string()]).unwrap();
        params.is_ca = IsCa::NoCa;
        params.subject_alt_names = vec![SanType::DnsName(san_dns.try_into().unwrap())];
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap();
        let key_der = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        (cert.der().clone(), cert.pem(), key.serialize_pem(), key_der)
    }
}

#[test]
fn tls_session_resumption_across_redirect() {
    let ca = TestCa::new();
    let (leaf_der, _, _, leaf_key) = ca.sign_leaf("resume.test");
    let provider = postie::tls::default_crypto_provider();
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der], leaf_key)
        .unwrap();
    cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(64);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_cfg = Arc::new(cfg);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let ca_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(ca_file.path(), &ca.ca_cert_pem).unwrap();

    let handle = thread::spawn(move || {
        let mut kinds = Vec::new();
        for idx in 0..2 {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let _ = read_http_request(&mut tls);
            kinds.push(tls.conn.handshake_kind());
            if idx == 0 {
                // Force a fresh TLS handshake on the redirect hop via Connection: close.
                tls.write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /done\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .unwrap();
            } else {
                tls.write_all(
                    b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 7\r\n\r\nresumed",
                )
                .unwrap();
            }
            let _ = tls.flush();
            conn_wait_drop(&mut tls);
        }
        kinds
    });

    fn conn_wait_drop(tls: &mut StreamOwned<ServerConnection, TcpStream>) {
        tls.conn.send_close_notify();
        let _ = tls.flush();
    }

    let out = postie_cmd()
        .args([
            "-sS",
            "-L",
            "--cacert",
            ca_file.path().to_str().unwrap(),
            "--resolve",
            &format!("resume.test:{port}:127.0.0.1"),
            &format!("https://resume.test:{port}/start"),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"resumed");

    let kinds = handle.join().unwrap();
    assert_eq!(kinds.len(), 2);
    assert_eq!(kinds[0], Some(HandshakeKind::Full));
    assert_eq!(
        kinds[1],
        Some(HandshakeKind::Resumed),
        "expected TLS session ticket resumption on redirect hop, got {kinds:?}"
    );
}

#[test]
fn tls_mtls_client_cert_and_key() {
    let ca = TestCa::new();
    let (server_der, _, _, server_key) = ca.sign_leaf("mtls.test");
    let (_client_der, client_pem, client_key_pem, _) = ca.sign_leaf("client.test");

    let mut roots = RootCertStore::empty();
    roots.add(ca.ca_cert_der.clone()).unwrap();
    let provider = postie::tls::default_crypto_provider();
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();

    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(vec![server_der], server_key)
            .unwrap(),
    );

    let ca_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(ca_file.path(), &ca.ca_cert_pem).unwrap();
    let cert_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(cert_file.path(), &client_pem).unwrap();
    let key_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(key_file.path(), &client_key_pem).unwrap();
    let combined_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(
        combined_file.path(),
        format!("{client_pem}\n{client_key_pem}"),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        for idx in 0..3 {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            if idx == 2 {
                // Expected handshake failure when client omits certificate.
                let mut buf = [0u8; 64];
                let _ = tls.read(&mut buf);
                continue;
            }
            if read_http_request(&mut tls).is_empty() {
                continue;
            }
            let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nmtls");
            let _ = tls.flush();
        }
    });

    // 1. Separate --cert and --key succeeds.
    let ok1 = postie_cmd()
        .args([
            "-sS",
            "--cacert",
            ca_file.path().to_str().unwrap(),
            "--cert",
            cert_file.path().to_str().unwrap(),
            "--key",
            key_file.path().to_str().unwrap(),
            "--resolve",
            &format!("mtls.test:{port}:127.0.0.1"),
            &format!("https://mtls.test:{port}/"),
        ])
        .output()
        .unwrap();
    assert_eq!(ok1.status.code(), Some(0));
    assert_eq!(ok1.stdout, b"mtls");

    // 2. Combined cert+key PEM file in --cert succeeds.
    let ok2 = postie_cmd()
        .args([
            "-sS",
            "--cacert",
            ca_file.path().to_str().unwrap(),
            "--cert",
            combined_file.path().to_str().unwrap(),
            "--resolve",
            &format!("mtls.test:{port}:127.0.0.1"),
            &format!("https://mtls.test:{port}/"),
        ])
        .output()
        .unwrap();
    assert_eq!(ok2.status.code(), Some(0));
    assert_eq!(ok2.stdout, b"mtls");

    // 3. Omitting client cert fails TLS handshake (exit 35 or 60).
    let fail = postie_cmd()
        .args([
            "-s",
            "--cacert",
            ca_file.path().to_str().unwrap(),
            "--resolve",
            &format!("mtls.test:{port}:127.0.0.1"),
            &format!("https://mtls.test:{port}/"),
        ])
        .output()
        .unwrap();
    assert_ne!(fail.status.code(), Some(0));
    handle.join().unwrap();
}

#[test]
fn h2_rfc9113_stream0_and_trailer_validation() {
    // 1. RST_STREAM on stream 0 -> exit 16.
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = l1.local_addr().unwrap();
    let h1 = thread::spawn(move || {
        let (mut s, _) = l1.accept().unwrap();
        let mut p = [0u8; 24];
        s.read_exact(&mut p).unwrap();
        write_h2_frame(&mut s, 0x4, 0, 0, &[]);
        write_h2_frame(&mut s, 0x3, 0, 0, &0u32.to_be_bytes());
    });
    let o1 = postie_cmd()
        .args(["-s", "--http2-prior-knowledge", &format!("http://{a1}/")])
        .output()
        .unwrap();
    assert_eq!(o1.status.code(), Some(16));
    h1.join().unwrap();

    // 2. HEADERS on stream 0 -> exit 16.
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a2 = l2.local_addr().unwrap();
    let h2 = thread::spawn(move || {
        let (mut s, _) = l2.accept().unwrap();
        let mut p = [0u8; 24];
        s.read_exact(&mut p).unwrap();
        write_h2_frame(&mut s, 0x4, 0, 0, &[]);
        let hdr = encode_h2_headers(&[(":status", "200")]);
        write_h2_frame(&mut s, 0x1, 0x5, 0, &hdr);
    });
    let o2 = postie_cmd()
        .args(["-s", "--http2-prior-knowledge", &format!("http://{a2}/")])
        .output()
        .unwrap();
    assert_eq!(o2.status.code(), Some(16));
    h2.join().unwrap();

    // 3. Pseudo-header inside trailing HEADERS -> exit 16.
    let l3 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a3 = l3.local_addr().unwrap();
    let h3 = thread::spawn(move || {
        let (mut s, _) = l3.accept().unwrap();
        let mut p = [0u8; 24];
        s.read_exact(&mut p).unwrap();
        write_h2_frame(&mut s, 0x4, 0, 0, &[]);
        let hdr = encode_h2_headers(&[(":status", "200")]);
        write_h2_frame(&mut s, 0x1, 0x4, 1, &hdr);
        write_h2_frame(&mut s, 0x0, 0x0, 1, b"ok");
        let bad_tr = encode_h2_headers(&[(":status", "200")]);
        write_h2_frame(&mut s, 0x1, 0x5, 1, &bad_tr);
    });
    let o3 = postie_cmd()
        .args(["-s", "--http2-prior-knowledge", &format!("http://{a3}/")])
        .output()
        .unwrap();
    assert_eq!(o3.status.code(), Some(16));
    h3.join().unwrap();
}

#[test]
fn trailers_captured_and_surfaced_on_http1_and_h2() {
    // HTTP/1.1 chunked trailer surfaced in -D and -i.
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = l1.local_addr().unwrap();
    let h1 = thread::spawn(move || {
        let (mut s, _) = l1.accept().unwrap();
        let _ = read_http_request(&mut s);
        s.write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\nX-Check: h1-ok\r\n\r\n",
        )
        .unwrap();
    });
    let dump1 = tempfile::NamedTempFile::new().unwrap();
    let o1 = postie_cmd()
        .args([
            "-sS",
            "-i",
            "-D",
            dump1.path().to_str().unwrap(),
            &format!("http://{a1}/"),
        ])
        .output()
        .unwrap();
    assert_eq!(o1.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o1.stdout).contains("X-Check: h1-ok"));
    assert!(fs::read_to_string(dump1.path())
        .unwrap()
        .contains("X-Check: h1-ok"));
    h1.join().unwrap();

    // HTTP/2 trailing HEADERS surfaced in -D and -i.
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a2 = l2.local_addr().unwrap();
    let h2 = thread::spawn(move || {
        let (mut s, _) = l2.accept().unwrap();
        let mut p = [0u8; 24];
        s.read_exact(&mut p).unwrap();
        write_h2_frame(&mut s, 0x4, 0, 0, &[]);
        loop {
            let (ft, _, sid, _) = read_h2_frame(&mut s);
            if ft == 0x1 && sid == 1 {
                break;
            }
        }
        let hdr = encode_h2_headers(&[(":status", "200")]);
        write_h2_frame(&mut s, 0x1, 0x4, 1, &hdr);
        write_h2_frame(&mut s, 0x0, 0x0, 1, b"h2body");
        let tr = encode_h2_headers(&[("x-digest", "abc123")]);
        write_h2_frame(&mut s, 0x1, 0x5, 1, &tr);
        // Drain client ACK so socket close doesn't emit a TCP RST before client reads trailers.
        let mut drain = [0u8; 64];
        let _ = s.read(&mut drain);
    });
    let dump2 = tempfile::NamedTempFile::new().unwrap();
    let o2 = postie_cmd()
        .args([
            "-sS",
            "-i",
            "--http2-prior-knowledge",
            "-D",
            dump2.path().to_str().unwrap(),
            &format!("http://{a2}/"),
        ])
        .output()
        .unwrap();
    assert_eq!(o2.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o2.stdout).contains("x-digest: abc123"));
    assert!(fs::read_to_string(dump2.path())
        .unwrap()
        .contains("x-digest: abc123"));
    h2.join().unwrap();
}

#[test]
fn h2_reuses_connection_across_same_origin_redirect_and_streams_upload() {
    // 1. Same-origin redirect reuses single TCP socket (stream 1 -> stream 3).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut p = [0u8; 24];
        s.read_exact(&mut p).unwrap();
        assert_eq!(&p, CLIENT_PREFACE);
        write_h2_frame(&mut s, 0x4, 0, 0, &[]);

        // Wait for stream 1 HEADERS.
        let sid1 = loop {
            let (ft, _, sid, _) = read_h2_frame(&mut s);
            if ft == 0x1 {
                break sid;
            }
        };
        assert_eq!(sid1, 1);
        let redir = encode_h2_headers(&[(":status", "302"), ("location", "/final")]);
        write_h2_frame(&mut s, 0x1, 0x4, 1, &redir);
        write_h2_frame(&mut s, 0x0, 0x1, 1, b"moved");

        // Wait for stream 3 HEADERS on the SAME socket!
        let sid2 = loop {
            let (ft, _, sid, _) = read_h2_frame(&mut s);
            if ft == 0x1 {
                break sid;
            }
        };
        assert_eq!(sid2, 3);
        let ok = encode_h2_headers(&[(":status", "200")]);
        write_h2_frame(&mut s, 0x1, 0x4, 3, &ok);
        write_h2_frame(&mut s, 0x0, 0x1, 3, b"reused!");
    });
    let out = postie_cmd()
        .args([
            "-sS",
            "-L",
            "--http2-prior-knowledge",
            &format!("http://{addr}/start"),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"reused!");
    handle.join().unwrap();

    // 2. Streaming -T <path> over HTTP/2 across flow-control WINDOW_UPDATE.
    let payload: Vec<u8> = (0..131_072u32).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let up_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(up_file.path(), &payload).unwrap();

    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a2 = l2.local_addr().unwrap();
    let h2 = thread::spawn(move || {
        let (mut s, _) = l2.accept().unwrap();
        let mut p = [0u8; 24];
        s.read_exact(&mut p).unwrap();
        write_h2_frame(&mut s, 0x4, 0, 0, &[]);
        let mut received = Vec::new();
        let mut granted = false;
        loop {
            let (ft, flags, sid, data) = read_h2_frame(&mut s);
            if ft == 0x0 && sid == 1 {
                received.extend_from_slice(&data);
                if !granted && received.len() >= 65_535 {
                    granted = true;
                    write_h2_frame(&mut s, 0x8, 0, 0, &131_072u32.to_be_bytes());
                    write_h2_frame(&mut s, 0x8, 0, 1, &131_072u32.to_be_bytes());
                }
                if flags & 0x1 != 0 {
                    break;
                }
            }
        }
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
        let ok = encode_h2_headers(&[(":status", "200")]);
        write_h2_frame(&mut s, 0x1, 0x4, 1, &ok);
        write_h2_frame(&mut s, 0x0, 0x1, 1, b"uploaded");
    });
    let o2 = postie_cmd()
        .args([
            "-sS",
            "--http2-prior-knowledge",
            "-T",
            up_file.path().to_str().unwrap(),
            &format!("http://{a2}/put"),
        ])
        .output()
        .unwrap();
    assert_eq!(o2.status.code(), Some(0));
    assert_eq!(o2.stdout, b"uploaded");
    h2.join().unwrap();
}

#[test]
fn compressed_sqwsh_br_zstd_stacked_raw_deflate_and_rfc9842() {
    let payload = b"postie + sqwsh codecs payload alpha beta gamma delta repeated repeated!";
    let dict = b"shared dictionary alpha beta gamma delta repeated";
    let dict_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(dict_file.path(), dict).unwrap();

    // Pre-encode payloads.
    let mut br_enc =
        HttpEncoder::new(HttpEncoding::Brotli, HttpCompressionPreset::WebDynamic).unwrap();
    let mut br_wire = BytesMut::new();
    br_enc.push_chunk(payload, &mut br_wire).unwrap();
    br_enc.finish(&mut br_wire).unwrap();

    let mut z_enc =
        HttpEncoder::new(HttpEncoding::Zstd, HttpCompressionPreset::WebDynamic).unwrap();
    let mut z_wire = BytesMut::new();
    z_enc.push_chunk(payload, &mut z_wire).unwrap();
    z_enc.finish(&mut z_wire).unwrap();

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(payload).unwrap();
    let gz_inner = gz.finish().unwrap();
    let mut br2 =
        HttpEncoder::new(HttpEncoding::Brotli, HttpCompressionPreset::WebDynamic).unwrap();
    let mut stacked_wire = BytesMut::new();
    br2.push_chunk(&gz_inner, &mut stacked_wire).unwrap();
    br2.finish(&mut stacked_wire).unwrap();

    let mut raw_def = DeflateEncoder::new(Vec::new(), Compression::default());
    raw_def.write_all(payload).unwrap();
    let raw_def_wire = raw_def.finish().unwrap();

    let dcz_wire = encode_dcz(payload, dict, 3).unwrap();
    let dcb_wire = encode_dcb(payload, dict, 5).unwrap();

    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("br", br_wire.to_vec(), false),
        ("zstd", z_wire.to_vec(), false),
        ("gzip, br", stacked_wire.to_vec(), false),
        ("deflate", raw_def_wire, false),
        ("dcz", dcz_wire, true),
        ("dcb", dcb_wire, true),
    ];

    for (enc, wire, use_dict) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let enc_s = enc.to_string();
        let h = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let req = String::from_utf8_lossy(&read_http_request(&mut s)).into_owned();
            let resp_head = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: {enc_s}\r\nContent-Length: {}\r\n\r\n",
                wire.len()
            );
            s.write_all(resp_head.as_bytes()).unwrap();
            s.write_all(&wire).unwrap();
            req
        });

        let mut cmd = postie_cmd();
        cmd.args(["-sS", "--compressed"]);
        if use_dict {
            cmd.args(["--dictionary", dict_file.path().to_str().unwrap()]);
        }
        cmd.arg(format!("http://{addr}/data"));
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "encoding {enc} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, payload, "encoding {enc} mismatch");
        let req = h.join().unwrap();
        if use_dict {
            assert!(
                req.contains("Available-Dictionary: :"),
                "missing Available-Dictionary header for {enc}: {req}"
            );
        }
    }
}

#[test]
fn proxies_http_forward_connect_tunnel_noproxy_and_socks5() {
    // 1. HTTP proxy forwarding with Proxy-Authorization.
    let p1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let p1_addr = p1.local_addr().unwrap();
    let h1 = thread::spawn(move || {
        let (mut s, _) = p1.accept().unwrap();
        let req = String::from_utf8_lossy(&read_http_request(&mut s)).into_owned();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nproxied")
            .unwrap();
        req
    });
    let o1 = postie_cmd()
        .args([
            "-sS",
            "-x",
            &format!("http://user:pw@{p1_addr}"),
            "http://example.test/hello",
        ])
        .output()
        .unwrap();
    assert_eq!(o1.status.code(), Some(0));
    assert_eq!(o1.stdout, b"proxied");
    let req1 = h1.join().unwrap();
    assert!(req1.starts_with("GET http://example.test/hello HTTP/1.1\r\n"));
    assert!(req1.contains("Proxy-Authorization: Basic dXNlcjpwdw==\r\n"));

    // 2. HTTP CONNECT tunnel to a local TLS server.
    let ca = TestCa::new();
    let (leaf_der, _, _, leaf_key) = ca.sign_leaf("tunnel.test");
    let provider = postie::tls::default_crypto_provider();
    let tls_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der], leaf_key)
            .unwrap(),
    );
    let ca_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(ca_file.path(), &ca.ca_cert_pem).unwrap();

    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let h_origin = thread::spawn(move || {
        let (tcp, _) = origin.accept().unwrap();
        let conn = ServerConnection::new(tls_cfg).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        let _ = read_http_request(&mut tls);
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\ntunneled")
            .unwrap();
        let _ = tls.flush();
    });

    let p2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let p2_addr = p2.local_addr().unwrap();
    let h_p2 = thread::spawn(move || {
        let (mut client, _) = p2.accept().unwrap();
        let req = String::from_utf8_lossy(&read_http_request(&mut client)).into_owned();
        assert!(req.starts_with("CONNECT tunnel.test:443 HTTP/1.1\r\n"));
        let mut upstream = TcpStream::connect(origin_addr).unwrap();
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .unwrap();
        client.flush().unwrap();
        let mut c2 = client.try_clone().unwrap();
        let mut u2 = upstream.try_clone().unwrap();
        let t1 = thread::spawn(move || {
            let _ = std::io::copy(&mut c2, &mut u2);
        });
        let _ = std::io::copy(&mut upstream, &mut client);
        let _ = t1.join();
    });
    let o2 = postie_cmd()
        .args([
            "-sS",
            "--cacert",
            ca_file.path().to_str().unwrap(),
            "-x",
            &format!("http://{p2_addr}"),
            "https://tunnel.test/secret",
        ])
        .output()
        .unwrap();
    assert_eq!(
        o2.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&o2.stderr)
    );
    assert_eq!(o2.stdout, b"tunneled");
    h_origin.join().unwrap();
    h_p2.join().unwrap();

    // 3. SOCKS5H (remote DNS ATYP=0x03) with RFC 1929 auth.
    let s5 = TcpListener::bind("127.0.0.1:0").unwrap();
    let s5_addr = s5.local_addr().unwrap();
    let h_s5 = thread::spawn(move || {
        let (mut c, _) = s5.accept().unwrap();
        let mut greet = [0u8; 4];
        c.read_exact(&mut greet).unwrap();
        assert_eq!(greet, [0x05, 0x02, 0x00, 0x02]);
        c.write_all(&[0x05, 0x02]).unwrap();

        // RFC 1929 user/pass
        let mut hdr = [0u8; 2];
        c.read_exact(&mut hdr).unwrap();
        assert_eq!(hdr[0], 0x01);
        let mut u = vec![0u8; hdr[1] as usize];
        c.read_exact(&mut u).unwrap();
        let mut plen = [0u8; 1];
        c.read_exact(&mut plen).unwrap();
        let mut p = vec![0u8; plen[0] as usize];
        c.read_exact(&mut p).unwrap();
        assert_eq!(u, b"bob");
        assert_eq!(p, b"s3cr3t");
        c.write_all(&[0x01, 0x00]).unwrap();

        // CONNECT with ATYP=0x03 (domain name)
        let mut req_hdr = [0u8; 4];
        c.read_exact(&mut req_hdr).unwrap();
        assert_eq!(req_hdr, [0x05, 0x01, 0x00, 0x03]);
        let mut dlen = [0u8; 1];
        c.read_exact(&mut dlen).unwrap();
        let mut dom = vec![0u8; dlen[0] as usize];
        c.read_exact(&mut dom).unwrap();
        let mut port_b = [0u8; 2];
        c.read_exact(&mut port_b).unwrap();
        assert_eq!(dom, b"remote.example");
        assert_eq!(u16::from_be_bytes(port_b), 80);
        c.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .unwrap();

        let _ = read_http_request(&mut c);
        c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsocks5")
            .unwrap();
    });
    let o3 = postie_cmd()
        .args([
            "-sS",
            "-x",
            &format!("socks5h://bob:s3cr3t@{s5_addr}"),
            "http://remote.example/ok",
        ])
        .output()
        .unwrap();
    assert_eq!(o3.status.code(), Some(0));
    assert_eq!(o3.stdout, b"socks5");
    h_s5.join().unwrap();

    // 4. --noproxy bypasses proxy cleanly.
    let direct = TcpListener::bind("127.0.0.1:0").unwrap();
    let d_addr = direct.local_addr().unwrap();
    let hd = thread::spawn(move || {
        let (mut c, _) = direct.accept().unwrap();
        let _ = read_http_request(&mut c);
        c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ndirect")
            .unwrap();
    });
    let o4 = postie_cmd()
        .args([
            "-sS",
            "-x",
            "http://127.0.0.1:1",
            "--noproxy",
            "127.0.0.0/8",
            &format!("http://{d_addr}/"),
        ])
        .output()
        .unwrap();
    assert_eq!(o4.status.code(), Some(0));
    assert_eq!(o4.stdout, b"direct");
    hd.join().unwrap();
}

#[test]
fn retry_after_and_safe_mid_body_retry_file_vs_stdout() {
    // 1. 503 with Retry-After: 0 retries immediately and succeeds.
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = l1.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let c_clone = Arc::clone(&count);
    let h1 = thread::spawn(move || {
        for i in 0..2 {
            let (mut s, _) = l1.accept().unwrap();
            let _ = read_http_request(&mut s);
            c_clone.fetch_add(1, Ordering::SeqCst);
            if i == 0 {
                s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 4\r\n\r\nbusy")
                    .unwrap();
            } else {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .unwrap();
            }
        }
    });
    let o1 = postie_cmd()
        .args(["-sS", "--retry", "2", &format!("http://{a1}/")])
        .output()
        .unwrap();
    assert_eq!(o1.status.code(), Some(0));
    assert_eq!(o1.stdout, b"ok");
    assert_eq!(count.load(Ordering::SeqCst), 2);
    h1.join().unwrap();

    // 2. Mid-body drop to -o <file> rewinds/truncates cleanly on retry.
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a2 = l2.local_addr().unwrap();
    let h2 = thread::spawn(move || {
        let (mut s1, _) = l2.accept().unwrap();
        let _ = read_http_request(&mut s1);
        s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\npart")
            .unwrap();
        drop(s1);

        let (mut s2, _) = l2.accept().unwrap();
        let _ = read_http_request(&mut s2);
        s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789")
            .unwrap();
    });
    let out_file = tempfile::NamedTempFile::new().unwrap();
    let o2 = postie_cmd()
        .args([
            "-sS",
            "--retry",
            "1",
            "--retry-delay",
            "0",
            "-o",
            out_file.path().to_str().unwrap(),
            &format!("http://{a2}/"),
        ])
        .output()
        .unwrap();
    assert_eq!(o2.status.code(), Some(0));
    assert_eq!(fs::read(out_file.path()).unwrap(), b"0123456789");
    h2.join().unwrap();

    // 3. Mid-body drop to stdout does NOT retry (avoids corrupting stdout).
    let l3 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a3 = l3.local_addr().unwrap();
    let h3 = thread::spawn(move || {
        let (mut s1, _) = l3.accept().unwrap();
        let _ = read_http_request(&mut s1);
        s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\npart")
            .unwrap();
        drop(s1);
    });
    let o3 = postie_cmd()
        .args([
            "-s",
            "--retry",
            "2",
            "--retry-delay",
            "0",
            &format!("http://{a3}/"),
        ])
        .output()
        .unwrap();
    assert_eq!(o3.status.code(), Some(56));
    assert_eq!(o3.stdout, b"part");
    h3.join().unwrap();
}

#[test]
fn continue_at_auto_resume_206_200_and_416() {
    // 1. 206 Partial Content appends cleanly.
    let f1 = tempfile::NamedTempFile::new().unwrap();
    fs::write(f1.path(), b"hello ").unwrap();
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = l1.local_addr().unwrap();
    let h1 = thread::spawn(move || {
        let (mut s, _) = l1.accept().unwrap();
        let req = String::from_utf8_lossy(&read_http_request(&mut s)).into_owned();
        assert!(req.contains("Range: bytes=6-\r\n"));
        s.write_all(
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 6-10/11\r\nContent-Length: 5\r\n\r\nworld",
        )
        .unwrap();
    });
    let o1 = postie_cmd()
        .args([
            "-sS",
            "-C",
            "-",
            "-o",
            f1.path().to_str().unwrap(),
            &format!("http://{a1}/f"),
        ])
        .output()
        .unwrap();
    assert_eq!(o1.status.code(), Some(0));
    assert_eq!(fs::read(f1.path()).unwrap(), b"hello world");
    h1.join().unwrap();

    // 2. 200 OK truncates and restarts cleanly.
    let f2 = tempfile::NamedTempFile::new().unwrap();
    fs::write(f2.path(), b"stale data").unwrap();
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a2 = l2.local_addr().unwrap();
    let h2 = thread::spawn(move || {
        let (mut s, _) = l2.accept().unwrap();
        let _ = read_http_request(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfresh")
            .unwrap();
    });
    let o2 = postie_cmd()
        .args([
            "-sS",
            "-C",
            "-",
            "-o",
            f2.path().to_str().unwrap(),
            &format!("http://{a2}/f"),
        ])
        .output()
        .unwrap();
    assert_eq!(o2.status.code(), Some(0));
    assert_eq!(fs::read(f2.path()).unwrap(), b"fresh");
    h2.join().unwrap();

    // 3. 416 matching total length reports already complete (exit 0).
    let f3 = tempfile::NamedTempFile::new().unwrap();
    fs::write(f3.path(), b"hello world").unwrap();
    let l3 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a3 = l3.local_addr().unwrap();
    let h3 = thread::spawn(move || {
        let (mut s, _) = l3.accept().unwrap();
        let _ = read_http_request(&mut s);
        s.write_all(b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */11\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });
    let o3 = postie_cmd()
        .args([
            "-sS",
            "-C",
            "-",
            "-o",
            f3.path().to_str().unwrap(),
            &format!("http://{a3}/f"),
        ])
        .output()
        .unwrap();
    assert_eq!(o3.status.code(), Some(0));
    assert_eq!(fs::read(f3.path()).unwrap(), b"hello world");
    h3.join().unwrap();
}

#[test]
fn digest_auth_http1_and_h2_plus_netrc() {
    // 1. HTTP/1.1 Digest SHA-256 + --netrc-file.
    let netrc_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(
        netrc_file.path(),
        "machine 127.0.0.1 login alice password secret\n",
    )
    .unwrap();
    let l1b = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1b = l1b.local_addr().unwrap();
    let h1b = thread::spawn(move || {
        let (mut s, _) = l1b.accept().unwrap();
        let r1 = String::from_utf8_lossy(&read_http_request(&mut s)).into_owned();
        assert!(!r1.contains("Authorization:"));
        s.write_all(
            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"api\", nonce=\"abc\", algorithm=SHA-256, qop=\"auth\"\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();

        let r2 = String::from_utf8_lossy(&read_http_request(&mut s)).into_owned();
        assert!(r2.contains("Authorization: Digest "));
        assert!(r2.contains("algorithm=SHA-256"));
        assert!(r2.contains("username=\"alice\""));
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\ndigested")
            .unwrap();
    });
    let o1 = postie_cmd()
        .args([
            "-sS",
            "--digest",
            "--netrc-file",
            netrc_file.path().to_str().unwrap(),
            &format!("http://{a1b}/priv"),
        ])
        .output()
        .unwrap();
    assert_eq!(o1.status.code(), Some(0));
    assert_eq!(o1.stdout, b"digested");
    h1b.join().unwrap();

    // 2. HTTP/2 Digest challenge reuses connection (stream 1 -> 401, stream 3 -> 200).
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a2 = l2.local_addr().unwrap();
    let h2 = thread::spawn(move || {
        let (mut s, _) = l2.accept().unwrap();
        let mut p = [0u8; 24];
        s.read_exact(&mut p).unwrap();
        write_h2_frame(&mut s, 0x4, 0, 0, &[]);
        loop {
            let (ft, _, sid, _) = read_h2_frame(&mut s);
            if ft == 0x1 && sid == 1 {
                break;
            }
        }
        let chal = encode_h2_headers(&[
            (":status", "401"),
            (
                "www-authenticate",
                "Digest realm=\"r\", nonce=\"n\", algorithm=MD5, qop=\"auth\"",
            ),
        ]);
        write_h2_frame(&mut s, 0x1, 0x5, 1, &chal);

        let mut hdec = hpack::Decoder::default();
        let auth_hdr = loop {
            let (ft, _, sid, data) = read_h2_frame(&mut s);
            if ft == 0x1 && sid == 3 {
                break hdec.decode_block(&data).unwrap();
            }
        };
        assert!(auth_hdr
            .iter()
            .any(|(k, v)| k == b"authorization" && v.starts_with(b"Digest ")));
        let ok = encode_h2_headers(&[(":status", "200")]);
        write_h2_frame(&mut s, 0x1, 0x4, 3, &ok);
        write_h2_frame(&mut s, 0x0, 0x1, 3, b"h2auth");
    });
    let o2 = postie_cmd()
        .args([
            "-sS",
            "--http2-prior-knowledge",
            "--digest",
            "-u",
            "alice:secret",
            &format!("http://{a2}/priv"),
        ])
        .output()
        .unwrap();
    assert_eq!(o2.status.code(), Some(0));
    assert_eq!(o2.stdout, b"h2auth");
    h2.join().unwrap();

    // Clean up unused dummy listener warning
    thread::sleep(Duration::from_millis(1));
}

#[test]
fn proxy_authenticate_digest_forwarding_and_connect_tunnel() {
    // 1. HTTP forwarding proxy with 407 Proxy-Authenticate: Digest (and --proxy-digest skips Basic probe).
    let px1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let px1_addr = px1.local_addr().unwrap();
    let h1 = thread::spawn(move || {
        let (mut s, _) = px1.accept().unwrap();
        let req1 = String::from_utf8_lossy(&read_http_request(&mut s)).into_owned();
        assert!(
            !req1.contains("Proxy-Authorization:"),
            "expected no proactive Basic auth with --proxy-digest: {req1}"
        );
        s.write_all(
            b"HTTP/1.1 407 Proxy Auth Required\r\n\
              Proxy-Authenticate: Digest realm=\"px\", nonce=\"n1\", algorithm=SHA-256, qop=\"auth\"\r\n\
              Content-Length: 0\r\n\r\n",
        )
        .unwrap();
        let req2 = String::from_utf8_lossy(&read_http_request(&mut s)).into_owned();
        assert!(
            req2.contains("Proxy-Authorization: Digest ")
                && req2.contains("username=\"pxuser\"")
                && req2.contains("algorithm=SHA-256"),
            "expected Digest Proxy-Authorization on retry: {req2}"
        );
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\npx-fwd-ok")
            .unwrap();
    });

    let o1 = postie_cmd()
        .args([
            "-sS",
            "-x",
            &format!("http://{px1_addr}"),
            "--proxy-user",
            "pxuser:pxpass",
            "--proxy-digest",
            "http://example.test/px-digest",
        ])
        .output()
        .unwrap();
    assert_eq!(
        o1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&o1.stderr)
    );
    assert_eq!(o1.stdout, b"px-fwd-ok");
    h1.join().unwrap();

    // 2. HTTP CONNECT tunnel with 407 Proxy-Authenticate: Digest + POSTIE_CA_BUNDLE verification.
    let ca = TestCa::new();
    let (leaf_der, _, _, leaf_key) = ca.sign_leaf("pxtun.test");
    let provider = postie::tls::default_crypto_provider();
    let tls_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der], leaf_key)
            .unwrap(),
    );
    let ca_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(ca_file.path(), &ca.ca_cert_pem).unwrap();

    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let origin_h = thread::spawn(move || {
        let (tcp, _) = origin.accept().unwrap();
        let conn = ServerConnection::new(tls_cfg).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        let _ = read_http_request(&mut tls);
        tls.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\npx-tun-ok",
        )
        .unwrap();
        let _ = tls.flush();
    });

    let px2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let px2_addr = px2.local_addr().unwrap();
    let px2_h = thread::spawn(move || {
        // First CONNECT rejected with 407 Digest challenge.
        let (mut c1, _) = px2.accept().unwrap();
        let r1 = String::from_utf8_lossy(&read_http_request(&mut c1)).into_owned();
        assert!(r1.starts_with("CONNECT pxtun.test:"));
        assert!(!r1.contains("Proxy-Authorization:"));
        c1.write_all(
            b"HTTP/1.1 407 Proxy Auth Required\r\n\
              Proxy-Authenticate: Digest realm=\"tun\", nonce=\"n2\", algorithm=SHA-256, qop=\"auth\"\r\n\
              Content-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        drop(c1);

        // Second CONNECT carries Digest Proxy-Authorization and establishes tunnel.
        let (mut c2, _) = px2.accept().unwrap();
        let r2 = String::from_utf8_lossy(&read_http_request(&mut c2)).into_owned();
        assert!(
            r2.contains("Proxy-Authorization: Digest ")
                && r2.contains("username=\"tunuser\"")
                && r2.contains("algorithm=SHA-256"),
            "expected CONNECT Digest auth: {r2}"
        );
        c2.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .unwrap();
        let mut up = TcpStream::connect(origin_addr).unwrap();
        let mut c2_r = c2.try_clone().unwrap();
        let mut up_w = up.try_clone().unwrap();
        let t1 = thread::spawn(move || {
            let _ = std::io::copy(&mut c2_r, &mut up_w);
            let _ = up_w.shutdown(std::net::Shutdown::Write);
        });
        let _ = std::io::copy(&mut up, &mut c2);
        let _ = c2.shutdown(std::net::Shutdown::Write);
        let _ = t1.join();
    });

    let o2 = postie_cmd()
        .env("POSTIE_CA_BUNDLE", ca_file.path())
        .args([
            "-sS",
            "-x",
            &format!("http://{px2_addr}"),
            "--proxy-user",
            "tunuser:tunpass",
            "--proxy-digest",
            &format!("https://pxtun.test:{}/hello", origin_addr.port()),
        ])
        .output()
        .unwrap();
    assert_eq!(
        o2.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&o2.stderr)
    );
    assert_eq!(o2.stdout, b"px-tun-ok");
    px2_h.join().unwrap();
    origin_h.join().unwrap();
}

#[test]
fn retry_connrefused_and_retry_all_errors() {
    // 1. Plain --retry does NOT retry ECONNREFUSED (exits 7 without sleeping/retrying).
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let o1 = postie_cmd()
        .args([
            "-v",
            "--retry",
            "2",
            "--retry-delay",
            "2",
            &format!("http://127.0.0.1:{closed_port}/"),
        ])
        .output()
        .unwrap();
    assert_eq!(o1.status.code(), Some(7));
    assert!(
        !String::from_utf8_lossy(&o1.stderr).contains("* Retry "),
        "plain --retry should not retry on ECONNREFUSED, stderr: {}",
        String::from_utf8_lossy(&o1.stderr)
    );

    // 2. --retry-connrefused retries ECONNREFUSED until listener comes up.
    let retry_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let delayed_srv = thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        let l = TcpListener::bind(("127.0.0.1", retry_port)).unwrap();
        let (mut s, _) = l.accept().unwrap();
        let _ = read_http_request(&mut s);
        s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nrefused-recovered",
        )
        .unwrap();
    });
    let o2 = postie_cmd()
        .args([
            "-sS",
            "--retry",
            "5",
            "--retry-delay",
            "0.05",
            "--retry-connrefused",
            &format!("http://127.0.0.1:{retry_port}/"),
        ])
        .output()
        .unwrap();
    assert_eq!(
        o2.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&o2.stderr)
    );
    assert_eq!(o2.stdout, b"refused-recovered");
    delayed_srv.join().unwrap();

    // 3. --retry-all-errors retries non-transient HTTP 404 -> 200 and suppresses the 404 body.
    let l3 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a3 = l3.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let h3 = thread::spawn(move || {
        for i in 0..2 {
            let (mut s, _) = l3.accept().unwrap();
            let _ = read_http_request(&mut s);
            hits_srv.fetch_add(1, Ordering::SeqCst);
            if i == 0 {
                s.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 7\r\nConnection: close\r\n\r\nmissing",
                )
                .unwrap();
            } else {
                s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nall-err-ok",
                )
                .unwrap();
            }
        }
    });
    let o3 = postie_cmd()
        .args([
            "-sS",
            "--retry",
            "2",
            "--retry-delay",
            "0.05",
            "--retry-all-errors",
            &format!("http://{a3}/"),
        ])
        .output()
        .unwrap();
    assert_eq!(
        o3.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&o3.stderr)
    );
    assert_eq!(o3.stdout, b"all-err-ok");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    h3.join().unwrap();
}
