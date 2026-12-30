//! Independent RFC 9110/9112/9113/7541, TLS, and CLI feature conformance suite (zero internet).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use flate2::write::{GzEncoder, ZlibEncoder};
use flate2::Compression;
use postie::h2::CLIENT_PREFACE;
use postie::hpack;
use rcgen::{CertificateParams, KeyPair, SanType};
use rustls::pki_types::PrivateKeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

fn postie_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_postie"))
}

fn read_http_request(stream: &mut impl Read) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).unwrap();
        if n == 0 {
            return String::from_utf8_lossy(&buf).into_owned();
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let cl = head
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
    while buf.len() < header_end + cl {
        let n = stream.read(&mut tmp).unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    String::from_utf8_lossy(&buf).into_owned()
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

fn encode_h2_resp_headers(headers: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(k, v) in headers {
        if k == ":status" && v == "200" {
            out.push(0x88); // static index 8
        } else {
            out.push(0x00);
            hpack::encode_string_raw(&mut out, k.as_bytes());
            hpack::encode_string_raw(&mut out, v.as_bytes());
        }
    }
    out
}

fn make_test_tls_server(san: &str, alpn: Vec<Vec<u8>>) -> (Arc<ServerConfig>, String) {
    let mut params = CertificateParams::new(vec![san.to_string()]).unwrap();
    params.subject_alt_names = vec![SanType::DnsName(san.try_into().unwrap())];
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_pem = cert.pem();
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::try_from(key.serialize_der()).unwrap();

    let provider = postie::tls::default_crypto_provider();
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    cfg.alpn_protocols = alpn;
    (Arc::new(cfg), cert_pem)
}

fn serve_h2_large_and_verify(stream: &mut (impl Read + Write)) {
    let mut preface = [0u8; 24];
    stream.read_exact(&mut preface).unwrap();
    assert_eq!(&preface, CLIENT_PREFACE);

    // Send server SETTINGS + PING before replying.
    write_h2_frame(stream, 0x4, 0, 0, &[]);
    write_h2_frame(stream, 0x6, 0, 0, b"12345678");

    let mut saw_settings_ack = false;
    let mut saw_ping_ack = false;
    let mut saw_headers = false;
    let mut peer_initial_win = 65_535usize;
    let mut req_dec = hpack::Decoder::default();
    let mut req_auth = String::new();

    while !(saw_settings_ack && saw_ping_ack && saw_headers) {
        let (ft, flags, sid, payload) = read_h2_frame(stream);
        match ft {
            0x4 if flags & 0x1 == 0 => {
                for entry in payload.as_chunks::<6>().0 {
                    let id = u16::from_be_bytes([entry[0], entry[1]]);
                    let val = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
                    if id == 0x4 {
                        peer_initial_win = val as usize;
                    }
                }
            }
            0x4 if flags & 0x1 != 0 => saw_settings_ack = true,
            0x6 if flags & 0x1 != 0 => {
                assert_eq!(payload, b"12345678");
                saw_ping_ack = true;
            }
            0x1 if sid == 1 => {
                let hdrs = req_dec.decode_block(&payload).unwrap();
                for (k, v) in hdrs {
                    if k == b":authority" {
                        req_auth = String::from_utf8(v).unwrap();
                    }
                }
                saw_headers = true;
            }
            _ => {}
        }
    }
    assert!(!req_auth.is_empty());

    // Split response headers across HEADERS + CONTINUATION frames.
    let hblock = encode_h2_resp_headers(&[(":status", "200"), ("content-type", "text/plain")]);
    let mid = hblock.len() / 2;
    write_h2_frame(stream, 0x1, 0x00, 1, &hblock[..mid]);
    write_h2_frame(stream, 0x9, 0x04, 1, &hblock[mid..]); // END_HEADERS

    // Stream >100 KiB across multiple DATA frames respecting client advertised window.
    let total = 110_000usize;
    let chunk = vec![b'X'; 16_384];
    let mut sent = 0usize;
    let mut recv_win = peer_initial_win;
    while sent < total {
        while recv_win < 16_384 {
            let (ft, _flags, sid, payload) = read_h2_frame(stream);
            if ft == 0x8 && sid == 1 {
                let inc =
                    u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]]);
                recv_win += inc as usize;
            }
        }
        let n = (total - sent).min(chunk.len());
        let flags = if sent + n == total { 0x1 } else { 0x0 };
        write_h2_frame(stream, 0x0, flags, 1, &chunk[..n]);
        sent += n;
        recv_win = recv_win.saturating_sub(n);
    }
    let _ = stream.flush();
    // Drain trailing client WINDOW_UPDATEs until client closes cleanly to prevent TCP RST.
    let mut drain = [0u8; 256];
    while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
}

#[test]
fn http1_informational_100_and_http10_eof() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let h = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let req = read_http_request(&mut s);
        s.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.0 200 OK\r\n\r\neof-body")
            .unwrap();
        req
    });

    let out = postie_cmd()
        .args(["--http1.0", &format!("http://{addr}/eof")])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"eof-body");
    let req = h.join().unwrap();
    assert!(req.starts_with("GET /eof HTTP/1.0\r\n"));
}

#[test]
fn h2c_prior_knowledge_continuation_ping_and_flow_control() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let h = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        serve_h2_large_and_verify(&mut s);
    });

    let out = postie_cmd()
        .args([
            "-s",
            "--http2-prior-knowledge",
            "-w",
            "%{http_version}:%{size_download}",
            &format!("http://{addr}/big"),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout.len(), 110_000 + "2:110000".len());
    assert!(out.stdout.ends_with(b"2:110000"));
    h.join().unwrap();
}

fn read_until_h2_headers(s: &mut impl Read) {
    loop {
        let (ft, _, _, _) = read_h2_frame(s);
        if ft == 0x1 {
            break;
        }
    }
}

fn close_gracefully(s: &mut std::net::TcpStream) {
    let _ = s.flush();
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut drain = [0u8; 64];
    while matches!(s.read(&mut drain), Ok(n) if n > 0) {}
}

#[test]
fn h2_rst_stream_exit_92_and_goaway_exit_16() {
    // RST_STREAM -> exit 92
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = l1.local_addr().unwrap();
    let h1 = thread::spawn(move || {
        let (mut s, _) = l1.accept().unwrap();
        let mut p = [0u8; 24];
        s.read_exact(&mut p).unwrap();
        read_until_h2_headers(&mut s);
        write_h2_frame(&mut s, 0x3, 0, 1, &2u32.to_be_bytes());
        close_gracefully(&mut s);
    });
    let out1 = postie_cmd()
        .args(["-s", "--http2-prior-knowledge", &format!("http://{a1}/rst")])
        .output()
        .unwrap();
    assert_eq!(out1.status.code(), Some(92));
    h1.join().unwrap();

    // GOAWAY -> exit 16
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a2 = l2.local_addr().unwrap();
    let h2 = thread::spawn(move || {
        let (mut s, _) = l2.accept().unwrap();
        let mut p = [0u8; 24];
        s.read_exact(&mut p).unwrap();
        read_until_h2_headers(&mut s);
        let mut goaway = [0u8; 8];
        goaway[0..4].copy_from_slice(&0u32.to_be_bytes());
        goaway[4..8].copy_from_slice(&1u32.to_be_bytes());
        write_h2_frame(&mut s, 0x7, 0, 0, &goaway);
        close_gracefully(&mut s);
    });
    let out2 = postie_cmd()
        .args([
            "-s",
            "--http2-prior-knowledge",
            &format!("http://{a2}/goaway"),
        ])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(16));
    h2.join().unwrap();
}

#[test]
fn tls_verify_resolve_cacert_insecure_and_h2_alpn() {
    let (srv_cfg, cert_pem) =
        make_test_tls_server("example.test", vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let ca_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(ca_file.path(), &cert_pem).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        // 1. Untrusted handshake fails client-side; tolerate EOF/error on server.
        if let Ok((tcp, _)) = listener.accept() {
            let mut conn = ServerConnection::new(srv_cfg.clone()).unwrap();
            let _ = conn.complete_io(&mut { tcp });
        }
        // 2. Trusted --cacert + --resolve + ALPN h2.
        let (tcp, _) = listener.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(srv_cfg.clone()).unwrap(), tcp);
        serve_h2_large_and_verify(&mut tls);
        // 3. -k insecure with --http1.1 ALPN.
        let (tcp, _) = listener.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(srv_cfg).unwrap(), tcp);
        let req = read_http_request(&mut tls);
        assert!(req.contains("Host: example.test:"));
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\ntls-ok!")
            .unwrap();
        tls.flush().unwrap();
    });

    let resolve_arg = format!("example.test:{port}:127.0.0.1");
    let url = format!("https://example.test:{port}/secure");

    // Untrusted -> exit 60
    let r1 = postie_cmd()
        .args(["-s", "--resolve", &resolve_arg, &url])
        .output()
        .unwrap();
    assert_eq!(r1.status.code(), Some(60));

    // Trusted via --cacert -> ALPN h2, exit 0
    let r2 = postie_cmd()
        .args([
            "-s",
            "--http2",
            "--cacert",
            ca_file.path().to_str().unwrap(),
            "--resolve",
            &resolve_arg,
            "-w",
            "%{http_version}",
            &url,
        ])
        .output()
        .unwrap();
    assert_eq!(r2.status.code(), Some(0));
    assert_eq!(r2.stdout.len(), 110_001);
    assert!(r2.stdout.ends_with(b"2"));

    // Bypass via -k with --http1.1 -> exit 0
    let r3 = postie_cmd()
        .args(["-s", "-k", "--http1.1", "--resolve", &resolve_arg, &url])
        .output()
        .unwrap();
    assert_eq!(r3.status.code(), Some(0));
    assert_eq!(r3.stdout, b"tls-ok!");

    h.join().unwrap();
}

#[test]
fn compressed_gzip_and_deflate() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let h = thread::spawn(move || {
        // gzip
        let (mut s1, _) = listener.accept().unwrap();
        let req1 = read_http_request(&mut s1);
        assert!(req1
            .to_ascii_lowercase()
            .contains("accept-encoding: gzip, deflate"));
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"compressed-gzip-payload").unwrap();
        let gzb = gz.finish().unwrap();
        let resp1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gzb.len()
        );
        s1.write_all(resp1.as_bytes()).unwrap();
        s1.write_all(&gzb).unwrap();

        // deflate (zlib-wrapped)
        let (mut s2, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut s2);
        let mut zl = ZlibEncoder::new(Vec::new(), Compression::default());
        zl.write_all(b"compressed-zlib-payload").unwrap();
        let zlb = zl.finish().unwrap();
        let resp2 = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\n\r\n",
            zlb.len()
        );
        s2.write_all(resp2.as_bytes()).unwrap();
        s2.write_all(&zlb).unwrap();
    });

    let o1 = postie_cmd()
        .args(["--compressed", &format!("http://{addr}/gz")])
        .output()
        .unwrap();
    assert_eq!(o1.status.code(), Some(0));
    assert_eq!(o1.stdout, b"compressed-gzip-payload");

    let o2 = postie_cmd()
        .args(["--compressed", &format!("http://{addr}/zl")])
        .output()
        .unwrap();
    assert_eq!(o2.status.code(), Some(0));
    assert_eq!(o2.stdout, b"compressed-zlib-payload");
    h.join().unwrap();
}

#[test]
fn cookies_dump_header_stat_json_get_form_upload_retry_and_fail_with_body() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let jar = tempfile::NamedTempFile::new().unwrap();
    let hdr_dump = tempfile::NamedTempFile::new().unwrap();
    let upload_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(upload_file.path(), b"file-body-123").unwrap();

    let retry_hits = Arc::new(AtomicUsize::new(0));
    let retry_hits_srv = retry_hits.clone();

    let h = thread::spawn(move || {
        // 1. Cookie set + redirect (same-origin keep-alive)
        let (mut s1, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut s1);
        s1.write_all(
            b"HTTP/1.1 302 Found\r\nSet-Cookie: sess=42; Path=/\r\nLocation: /after\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        drop(s1);

        let (mut s2, _) = listener.accept().unwrap();
        let req2 = read_http_request(&mut s2);
        assert!(req2.contains("Cookie: sess=42"));
        s2.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\ncookie",
        )
        .unwrap();

        // 2. --json
        let (mut s3, _) = listener.accept().unwrap();
        let req3 = read_http_request(&mut s3);
        assert!(req3.contains("Content-Type: application/json"));
        assert!(req3.contains("Accept: application/json"));
        assert!(req3.ends_with("{\"k\":1}"));
        s3.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();

        // 3. -G query
        let (mut s4, _) = listener.accept().unwrap();
        let req4 = read_http_request(&mut s4);
        assert!(req4.starts_with("GET /s?q=hi+there HTTP/1.1\r\n"));
        s4.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();

        // 4. -F multipart
        let (mut s5, _) = listener.accept().unwrap();
        let req5 = read_http_request(&mut s5);
        assert!(req5.contains("multipart/form-data; boundary="));
        assert!(req5.contains("name=\"note\""));
        assert!(req5.contains("file-body-123"));
        s5.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();

        // 5. -T PUT streaming file
        let (mut s6, _) = listener.accept().unwrap();
        let req6 = read_http_request(&mut s6);
        assert!(req6.starts_with("PUT /up HTTP/1.1\r\n"));
        assert!(req6.ends_with("file-body-123"));
        s6.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();

        // 6. --retry on transient 503 -> 200
        let (mut s7, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut s7);
        retry_hits_srv.fetch_add(1, Ordering::SeqCst);
        s7.write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 4\r\n\r\nbusy")
            .unwrap();
        drop(s7);

        let (mut s8, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut s8);
        retry_hits_srv.fetch_add(1, Ordering::SeqCst);
        s8.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nretried")
            .unwrap();

        // 7. --fail-with-body
        let (mut s9, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut s9);
        s9.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 8\r\n\r\nerr-body")
            .unwrap();
    });

    // 1. Cookie + -D + --stat + -w
    let o1 = postie_cmd()
        .args([
            "-L",
            "-v",
            "--stat",
            "-c",
            jar.path().to_str().unwrap(),
            "-D",
            hdr_dump.path().to_str().unwrap(),
            "-w",
            "%{http_code}:%{num_redirects}:%{content_type}",
            &format!("http://{addr}/start"),
        ])
        .output()
        .unwrap();
    assert_eq!(o1.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(o1.stdout).unwrap(),
        "cookie200:1:text/plain"
    );
    let stderr1 = String::from_utf8(o1.stderr).unwrap();
    assert!(stderr1.contains("postie timing"));
    assert!(stderr1.contains("DNS"));
    assert!(stderr1.contains("Total"));
    assert!(stderr1.contains("> GET /start"));
    assert!(fs::read_to_string(jar.path()).unwrap().contains("sess\t42"));
    assert!(fs::read_to_string(hdr_dump.path())
        .unwrap()
        .contains("200 OK"));

    // 2. --json
    let o2 = postie_cmd()
        .args(["--json", "{\"k\":1}", &format!("http://{addr}/j")])
        .output()
        .unwrap();
    assert_eq!(o2.status.code(), Some(0));

    // 3. -G --data-urlencode
    let o3 = postie_cmd()
        .args([
            "-G",
            "--data-urlencode",
            "q=hi there",
            &format!("http://{addr}/s"),
        ])
        .output()
        .unwrap();
    assert_eq!(o3.status.code(), Some(0));

    // 4. -F multipart
    let o4 = postie_cmd()
        .args([
            "-F",
            "note=hello",
            "-F",
            &format!("doc=@{};type=text/plain", upload_file.path().display()),
            &format!("http://{addr}/form"),
        ])
        .output()
        .unwrap();
    assert_eq!(o4.status.code(), Some(0));

    // 5. -T PUT
    let o5 = postie_cmd()
        .args([
            "-T",
            upload_file.path().to_str().unwrap(),
            &format!("http://{addr}/up"),
        ])
        .output()
        .unwrap();
    assert_eq!(o5.status.code(), Some(0));

    // 6. --retry
    let o6 = postie_cmd()
        .args([
            "--retry",
            "1",
            "--retry-delay",
            "0.05",
            &format!("http://{addr}/r"),
        ])
        .output()
        .unwrap();
    assert_eq!(o6.status.code(), Some(0));
    assert_eq!(retry_hits.load(Ordering::SeqCst), 2);
    assert_eq!(o6.stdout, b"retried");

    // 7. --fail-with-body
    let o7 = postie_cmd()
        .args(["--fail-with-body", "-s", &format!("http://{addr}/nf")])
        .output()
        .unwrap();
    assert_eq!(o7.status.code(), Some(22));
    assert_eq!(o7.stdout, b"err-body");

    // 8. -V, -h, and -o /dev/null
    let ov = postie_cmd().arg("-V").output().unwrap();
    assert_eq!(ov.status.code(), Some(0));
    assert!(String::from_utf8(ov.stdout)
        .unwrap()
        .contains(concat!("postie ", env!("CARGO_PKG_VERSION"))));
    let oh = postie_cmd().arg("-h").output().unwrap();
    assert_eq!(oh.status.code(), Some(0));
    assert!(String::from_utf8(oh.stdout).unwrap().contains("--stat"));

    h.join().unwrap();
}

#[test]
fn h2_trailers_early_hints_compressed_and_redirect() {
    // 1. Trailers + 103 Early Hints + gzip compressed response on h2c.
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = l1.local_addr().unwrap();
    let h1 = thread::spawn(move || {
        let (mut s, _) = l1.accept().unwrap();
        let mut p = [0u8; 24];
        s.read_exact(&mut p).unwrap();
        read_until_h2_headers(&mut s);

        let hints =
            encode_h2_resp_headers(&[(":status", "103"), ("link", "</style.css>; rel=preload")]);
        write_h2_frame(&mut s, 0x1, 0x04, 1, &hints);

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"h2-trailer-gzip-body").unwrap();
        let gzb = gz.finish().unwrap();

        let resp = encode_h2_resp_headers(&[(":status", "200"), ("content-encoding", "gzip")]);
        write_h2_frame(&mut s, 0x1, 0x04, 1, &resp);
        write_h2_frame(&mut s, 0x0, 0x00, 1, &gzb); // no END_STREAM yet
        let trailers = encode_h2_resp_headers(&[("grpc-status", "0"), ("x-trailer", "done")]);
        write_h2_frame(&mut s, 0x1, 0x05, 1, &trailers); // END_HEADERS | END_STREAM
        let _ = s.flush();
        let mut drain = [0u8; 64];
        while matches!(s.read(&mut drain), Ok(n) if n > 0) {}
    });

    let o1 = postie_cmd()
        .args([
            "-sS",
            "--http2-prior-knowledge",
            "--compressed",
            &format!("http://{a1}/trailers"),
        ])
        .output()
        .unwrap();
    assert_eq!(
        o1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&o1.stderr)
    );
    assert_eq!(o1.stdout, b"h2-trailer-gzip-body");
    h1.join().unwrap();

    // 2. HTTP/2 302 redirect (-L).
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a2 = l2.local_addr().unwrap();
    let h2 = thread::spawn(move || {
        // Hop 1
        let (mut s1, _) = l2.accept().unwrap();
        let mut p = [0u8; 24];
        s1.read_exact(&mut p).unwrap();
        read_until_h2_headers(&mut s1);
        let redir = encode_h2_resp_headers(&[(":status", "302"), ("location", "/done")]);
        write_h2_frame(&mut s1, 0x1, 0x05, 1, &redir);
        // Send GOAWAY or close gracefully so client reconnects cleanly on hop 2 (no Windows RST).
        let mut goaway = [0u8; 8];
        goaway[0..4].copy_from_slice(&1u32.to_be_bytes());
        write_h2_frame(&mut s1, 0x7, 0, 0, &goaway);
        close_gracefully(&mut s1);
        // Hop 2
        let (mut s2, _) = l2.accept().unwrap();
        s2.read_exact(&mut p).unwrap();
        read_until_h2_headers(&mut s2);
        let ok = encode_h2_resp_headers(&[(":status", "200")]);
        write_h2_frame(&mut s2, 0x1, 0x04, 1, &ok);
        write_h2_frame(&mut s2, 0x0, 0x01, 1, b"h2-redirected");
        close_gracefully(&mut s2);
    });

    let o2 = postie_cmd()
        .args([
            "-sS",
            "-L",
            "--http2-prior-knowledge",
            "-w",
            ":%{num_redirects}",
            &format!("http://{a2}/start"),
        ])
        .output()
        .unwrap();
    assert_eq!(
        o2.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&o2.stderr)
    );
    assert_eq!(o2.stdout, b"h2-redirected:1");
    h2.join().unwrap();
}

#[test]
fn h2_large_post_upload_waits_for_window_update() {
    let payload = vec![b'P'; 80_000];
    let tmp = tempfile::NamedTempFile::new().unwrap();
    fs::write(tmp.path(), &payload).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let h = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut p = [0u8; 24];
        s.read_exact(&mut p).unwrap();
        let _ = read_h2_frame(&mut s); // SETTINGS
        let mut received = Vec::new();
        let mut sent_wu = false;
        loop {
            let (ft, flags, sid, data) = read_h2_frame(&mut s);
            if ft == 0x0 && sid == 1 {
                received.extend_from_slice(&data);
                if received.len() >= 65_535 && !sent_wu {
                    assert!(
                        received.len() <= 65_535,
                        "client exceeded initial 65535 window"
                    );
                    let inc = 65_536u32.to_be_bytes();
                    write_h2_frame(&mut s, 0x8, 0, 0, &inc);
                    write_h2_frame(&mut s, 0x8, 0, 1, &inc);
                    sent_wu = true;
                }
                if flags & 0x1 != 0 {
                    break;
                }
            }
        }
        assert_eq!(received.len(), 80_000);
        assert!(received.iter().all(|&b| b == b'P'));
        let ok = encode_h2_resp_headers(&[(":status", "200")]);
        write_h2_frame(&mut s, 0x1, 0x04, 1, &ok);
        write_h2_frame(&mut s, 0x0, 0x01, 1, b"uploaded");
        let mut drain = [0u8; 64];
        while matches!(s.read(&mut drain), Ok(n) if n > 0) {}
    });

    let out = postie_cmd()
        .args([
            "-sS",
            "--http2-prior-knowledge",
            "--data-binary",
            &format!("@{}", tmp.path().display()),
            &format!("http://{addr}/upload"),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"uploaded");
    h.join().unwrap();
}

#[test]
fn adversarial_and_edge_cases() {
    // 1. Redirect loop hitting --max-redirs 3 -> exit 47.
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = l1.local_addr().unwrap();
    let h1 = thread::spawn(move || {
        for _ in 0..4 {
            if let Ok((mut s, _)) = l1.accept() {
                let _ = read_http_request(&mut s);
                let _ = s.write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
    });
    let o1 = postie_cmd()
        .args([
            "-s",
            "-L",
            "--max-redirs",
            "3",
            &format!("http://{a1}/loop"),
        ])
        .output()
        .unwrap();
    assert_eq!(o1.status.code(), Some(47));
    h1.join().unwrap();

    // 2. Oversized HTTP/1.1 header block (> 64 KiB) -> exit 56.
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a2 = l2.local_addr().unwrap();
    let h2 = thread::spawn(move || {
        let (mut s, _) = l2.accept().unwrap();
        let _ = read_http_request(&mut s);
        let big_val = "A".repeat(70_000);
        let resp = format!("HTTP/1.1 200 OK\r\nX-Big: {big_val}\r\n\r\nok");
        let _ = s.write_all(resp.as_bytes());
    });
    let o2 = postie_cmd()
        .args(["-s", &format!("http://{a2}/bighdr")])
        .output()
        .unwrap();
    assert_eq!(o2.status.code(), Some(56));
    h2.join().unwrap();

    // 3. Corrupted gzip stream with --compressed -> exit 61.
    let l3 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a3 = l3.local_addr().unwrap();
    let h3 = thread::spawn(move || {
        let (mut s, _) = l3.accept().unwrap();
        let _ = read_http_request(&mut s);
        let _ = s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 5\r\n\r\nbadgz",
        );
    });
    let o3 = postie_cmd()
        .args(["-s", "--compressed", &format!("http://{a3}/badgz")])
        .output()
        .unwrap();
    assert_eq!(o3.status.code(), Some(61));
    h3.join().unwrap();

    // 4. Binary non-UTF-8 body, chunked+gzip, -O remote-name, -b jar, --resolve * + -4 + /dev/null.
    let l4 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a4 = l4.local_addr().unwrap();
    let p4 = a4.port();
    let bin_body: &[u8] = &[0x00, 0xff, 0xfe, 0x80, 0x01];
    let h4 = thread::spawn(move || {
        // binary
        let (mut s1, _) = l4.accept().unwrap();
        let _ = read_http_request(&mut s1);
        let r1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            bin_body.len()
        );
        s1.write_all(r1.as_bytes()).unwrap();
        s1.write_all(bin_body).unwrap();

        // chunked + gzip
        let (mut s2, _) = l4.accept().unwrap();
        let _ = read_http_request(&mut s2);
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"chunked-and-gzipped-ok").unwrap();
        let gzb = gz.finish().unwrap();
        let mid = gzb.len() / 2;
        s2.write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n",
        )
        .unwrap();
        s2.write_all(format!("{:x}\r\n", mid).as_bytes()).unwrap();
        s2.write_all(&gzb[..mid]).unwrap();
        s2.write_all(b"\r\n").unwrap();
        s2.write_all(format!("{:x}\r\n", gzb.len() - mid).as_bytes())
            .unwrap();
        s2.write_all(&gzb[mid..]).unwrap();
        s2.write_all(b"\r\n0\r\n\r\n").unwrap();

        // -O remote name
        let (mut s3, _) = l4.accept().unwrap();
        let _ = read_http_request(&mut s3);
        s3.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nsaved-ok!")
            .unwrap();

        // -b Netscape cookie jar matching host
        let (mut s4, _) = l4.accept().unwrap();
        let req4 = read_http_request(&mut s4);
        assert!(req4.contains("Cookie: good=yes"));
        assert!(!req4.contains("bad=no"));
        s4.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();

        // --resolve * wildcard + -4 + -o /dev/null
        let (mut s5, _) = l4.accept().unwrap();
        let req5 = read_http_request(&mut s5);
        assert!(req5.contains("Host: wild.test:"));
        s5.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnull")
            .unwrap();
    });

    let o4a = postie_cmd()
        .args(["-s", &format!("http://{a4}/bin")])
        .output()
        .unwrap();
    assert_eq!(o4a.status.code(), Some(0));
    assert_eq!(o4a.stdout, bin_body);

    let o4b = postie_cmd()
        .args(["-s", "--compressed", &format!("http://{a4}/cgz")])
        .output()
        .unwrap();
    assert_eq!(o4b.status.code(), Some(0));
    assert_eq!(o4b.stdout, b"chunked-and-gzipped-ok");

    let cwd = tempfile::tempdir().unwrap();
    let o4c = postie_cmd()
        .current_dir(cwd.path())
        .args(["-s", "-O", &format!("http://{a4}/dl/artifact.txt")])
        .output()
        .unwrap();
    assert_eq!(o4c.status.code(), Some(0));
    assert_eq!(
        fs::read(cwd.path().join("artifact.txt")).unwrap(),
        b"saved-ok!"
    );

    let jar_file = tempfile::NamedTempFile::new().unwrap();
    fs::write(
        jar_file.path(),
        "# Netscape HTTP Cookie File\n127.0.0.1\tFALSE\t/\tFALSE\t0\tgood\tyes\nother.test\tFALSE\t/\tFALSE\t0\tbad\tno\n",
    )
    .unwrap();
    let o4d = postie_cmd()
        .args([
            "-s",
            "-b",
            jar_file.path().to_str().unwrap(),
            &format!("http://{a4}/jar"),
        ])
        .output()
        .unwrap();
    assert_eq!(o4d.status.code(), Some(0));
    assert_eq!(o4d.stdout, b"ok");

    let o4e = postie_cmd()
        .args([
            "-s",
            "-4",
            "--resolve",
            &format!("*:{p4}:127.0.0.1"),
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}:%{size_download}",
            &format!("http://wild.test:{p4}/null"),
        ])
        .output()
        .unwrap();
    assert_eq!(o4e.status.code(), Some(0));
    assert_eq!(o4e.stdout, b"200:4");

    h4.join().unwrap();
}

#[test]
fn regression_audit_p0_p1_fixes() {
    use postie::cookies::CookieJar;
    use postie::http::parse_response_head;
    use postie::url::Url;
    use postie::writeout::{format_write_out, TransferStats};

    // 1. UTF-8 write-out fallback must not panic
    let s = format_write_out("%é\\é", &TransferStats::default(), &mut None);
    assert_eq!(s, "%é\\é");

    // 2. Relative Location containing '://' in query string resolves cleanly
    let base = Url::parse("https://auth.example.com/start").unwrap();
    let redir = base
        .resolve_location("/login?next=https://app.example.com/")
        .unwrap();
    assert_eq!(
        redir.as_effective_string(),
        "https://auth.example.com/login?next=https://app.example.com/"
    );
    assert!(base.resolve_location("/bad\r\nX-Injected: 1").is_err());

    // 3. Conflicting duplicate Content-Length and signed CL rejected; final TE token checked
    let dup_cl =
        parse_response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n")
            .unwrap();
    assert!(dup_cl.content_length().is_err());
    let te_not_last =
        parse_response_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n")
            .unwrap();
    assert!(!te_not_last.is_chunked());
    let bad_hdr = parse_response_head(b"HTTP/1.1 200 OK\r\nContent-Length : 5\r\n\r\n");
    assert!(bad_hdr.is_err());

    // 4. Unmatched Set-Cookie Domain discarded; CRLF cookie rejected; Max-Age wins over Expires
    let mut jar = CookieJar::new();
    jar.store_set_cookie("a=1; Domain=evil.com", &base);
    jar.store_set_cookie("b=2; Domain=.com", &base);
    jar.store_set_cookie("c=3\r\nEvil: 1", &base);
    assert!(jar.cookie_header(&base).is_none());
    jar.store_set_cookie(
        "d=4; Expires=Wed, 01 Jan 1990 00:00:00 GMT; Max-Age=3600",
        &base,
    );
    assert_eq!(jar.cookie_header(&base).as_deref(), Some("d=4"));

    // 5. Huge --max-time must not panic
    let o_huge = postie_cmd().args(["-m", "1e20", "-V"]).output().unwrap();
    assert_eq!(o_huge.status.code(), Some(0));

    // 6. Malformed multi-colon host and signed port rejected
    assert!(Url::parse("http://example.com:+80/").is_err());
    assert!(Url::parse("http://a:b:80/").is_err());
}
