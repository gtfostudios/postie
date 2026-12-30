use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;
use std::time::Duration;

fn postie_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_postie"))
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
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

    String::from_utf8_lossy(&buf).into_owned()
}

fn spawn_single(response: &'static [u8]) -> (String, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let req = read_http_request(&mut stream);
        let _ = stream.write_all(response);
        let _ = stream.flush();
        req
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn get_plain_and_include_headers() {
    let (url, handle) = spawn_single(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nhello world",
    );
    let out = postie_cmd().arg("-i").arg(&url).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(stdout.ends_with("\r\n\r\nhello world"));
    let req = handle.join().unwrap();
    assert!(req.starts_with("GET / HTTP/1.1\r\n"));
}

#[test]
fn chunked_split_writes_with_extension_and_trailer() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut stream);
        let parts: &[&[u8]] = &[
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;foo=bar\r\n",
            b"hello",
            b"\r\n6\r\n world\r\n",
            b"0\r\nX-End: 1\r\n\r\n",
        ];
        for p in parts {
            stream.write_all(p).unwrap();
            stream.flush().unwrap();
            thread::sleep(Duration::from_millis(5));
        }
    });

    let out = postie_cmd()
        .arg(format!("http://{addr}/chunked"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"hello world");
    handle.join().unwrap();
}

#[test]
fn method_headers_data_and_basic_auth() {
    let (url, handle) = spawn_single(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok");
    let out = postie_cmd()
        .args([
            "-X",
            "PUT",
            "-H",
            "X-Test: 1",
            "-d",
            "a=1",
            "-d",
            "b=2",
            "-u",
            "alice:secret",
            &format!("{url}/items"),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"ok");

    let req = handle.join().unwrap();
    assert!(req.starts_with("PUT /items HTTP/1.1\r\n"));
    assert!(req.contains("X-Test: 1\r\n"));
    assert!(req.contains("Authorization: Basic YWxpY2U6c2VjcmV0\r\n"));
    assert!(req.contains("Content-Length: 7\r\n"));
    assert!(req.ends_with("\r\n\r\na=1&b=2"));
}

#[test]
fn head_request_ignores_content_length() {
    let (url, handle) =
        spawn_single(b"HTTP/1.1 200 OK\r\nContent-Length: 99999\r\nX-Head: yes\r\n\r\n");
    let out = postie_cmd().args(["-I", &url]).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("X-Head: yes\r\n"));
    assert!(stdout.ends_with("\r\n\r\n"));
    let req = handle.join().unwrap();
    assert!(req.starts_with("HEAD / HTTP/1.1\r\n"));
}

#[test]
fn fail_silent_and_show_error_flags() {
    let (url1, h1) = spawn_single(b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope");
    let out1 = postie_cmd().args(["-f", "-s", &url1]).output().unwrap();
    assert_eq!(out1.status.code(), Some(22));
    assert!(out1.stdout.is_empty());
    assert!(out1.stderr.is_empty());
    h1.join().unwrap();

    let (url2, h2) =
        spawn_single(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\n\r\nerr");
    let out2 = postie_cmd()
        .args(["-f", "-sS", "-w", "%{http_code}", &url2])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(22));
    assert_eq!(out2.stdout, b"500");
    assert!(!out2.stderr.is_empty());
    assert!(String::from_utf8_lossy(&out2.stderr).contains("500"));
    h2.join().unwrap();
}

#[test]
fn output_file_and_write_out() {
    let (url, handle) = spawn_single(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n12345");
    let out_path = std::env::temp_dir().join(format!("postie-test-{}.bin", std::process::id()));
    let out = postie_cmd()
        .args([
            "-o",
            out_path.to_str().unwrap(),
            "-w",
            "%{http_code} %{size_download} %{time_total}\n",
            &url,
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read(&out_path).unwrap(), b"12345");
    let _ = fs::remove_file(&out_path);

    let stdout = String::from_utf8(out.stdout).unwrap();
    let parts: Vec<&str> = stdout.trim().split(' ').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0], "200");
    assert_eq!(parts[1], "5");
    assert!(parts[2].contains('.'));
    handle.join().unwrap();
}

#[test]
fn fail_does_not_create_output_file() {
    let (url, handle) = spawn_single(b"HTTP/1.1 500 Err\r\nContent-Length: 3\r\n\r\nbad");
    let out_path = std::env::temp_dir().join(format!("postie-fail-{}.bin", std::process::id()));
    let _ = fs::remove_file(&out_path);
    let out = postie_cmd()
        .args(["-f", "-o", out_path.to_str().unwrap(), &url])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(22));
    assert!(!out_path.exists());
    handle.join().unwrap();
}

#[test]
fn redirect_302_switches_post_to_get_and_resolves_relative() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut s1, _) = listener.accept().unwrap();
        let req1 = read_http_request(&mut s1);
        s1.write_all(b"HTTP/1.1 302 Found\r\nLocation: final\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        drop(s1);

        let (mut s2, _) = listener.accept().unwrap();
        let req2 = read_http_request(&mut s2);
        s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
            .unwrap();
        (req1, req2)
    });

    let out = postie_cmd()
        .args(["-L", "-d", "k=v", &format!("http://{addr}/dir/start")])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"done");

    let (req1, req2) = handle.join().unwrap();
    assert!(req1.starts_with("POST /dir/start HTTP/1.1\r\n"));
    assert!(req2.starts_with("GET /dir/final HTTP/1.1\r\n"));
}

#[test]
fn redirect_307_preserves_post_and_cross_origin_strips_auth() {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let target_addr = target.local_addr().unwrap();

    let h_origin = thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        let req = read_http_request(&mut s);
        let resp = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{target_addr}/hook\r\nContent-Length: 0\r\n\r\n"
        );
        s.write_all(resp.as_bytes()).unwrap();
        req
    });

    let h_target = thread::spawn(move || {
        let (mut s, _) = target.accept().unwrap();
        let req = read_http_request(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
        req
    });

    let out = postie_cmd()
        .args([
            "-L",
            "-u",
            "alice:secret",
            "-d",
            "payload=1",
            &format!("http://{origin_addr}/start"),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"ok");

    let req1 = h_origin.join().unwrap();
    let req2 = h_target.join().unwrap();
    assert!(req1.contains("Authorization: Basic YWxpY2U6c2VjcmV0\r\n"));
    assert!(req2.starts_with("POST /hook HTTP/1.1\r\n"));
    assert!(req2.ends_with("\r\n\r\npayload=1"));
    assert!(!req2.contains("Authorization:"));
}

#[test]
fn exit_code_6_unresolvable_host() {
    let out = postie_cmd()
        .args(["-s", "http://nonexistent.invalid.postie.test/"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(6));
}

#[test]
fn exit_code_7_connection_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let out = postie_cmd()
        .args(["-s", &format!("http://{addr}/")])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(7));
}

#[test]
fn exit_code_28_max_time_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let _ = read_http_request(&mut s);
            thread::sleep(Duration::from_millis(500));
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    });

    let out = postie_cmd()
        .args(["-s", "-m", "0.15", &format!("http://{addr}/slow")])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(28));
    handle.join().unwrap();
}

#[test]
fn ai_mode_redacts_sensitive_headers_truncates_body_and_tracks_redirects() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        // Hop 1: 302 redirect
        let (mut s1, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut s1);
        let r1 = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = s1.write_all(r1.as_bytes());
        let _ = s1.flush();

        // Hop 2: 200 JSON with sensitive headers and long body
        let (mut s2, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut s2);
        let body =
            "BEGIN_JSON_{\"alpha\":\"0123456789_middle_content_clipped_here_0123456789\"}_END_JSON";
        let r2 = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: application/json; charset=utf-8\r\n\
             Set-Cookie: sid=top_secret_cookie; HttpOnly\r\n\
             Authorization: Bearer hidden_token\r\n\
             X-API-Key: key_secret_999\r\n\
             Proxy-Authenticate: Basic realm=\"gw\"\r\n\
             X-Note: hello\tworld\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = s2.write_all(r2.as_bytes());
        let _ = s2.flush();
    });

    let out = postie_cmd()
        .args([
            "-L",
            "--ai",
            "--top",
            "6",
            "--max-body",
            "32",
            &format!("http://{addr}/start"),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let first = stdout.lines().next().unwrap();
    assert!(first.starts_with("@postie method=GET status=200 proto=h1 ms="));
    assert!(first.contains("ct=application/json redirects=1"));
    assert!(first.contains(&format!("url=http://{addr}/final")));
    assert!(stdout.contains("#headers[6/8]\tname\tvalue\n"));
    assert!(stdout.contains("Set-Cookie\tREDACTED\n"));
    assert!(stdout.contains("Authorization\tREDACTED\n"));
    assert!(stdout.contains("X-API-Key\tREDACTED\n"));
    assert!(stdout.contains("Proxy-Authenticate\tREDACTED\n"));
    assert!(stdout.contains("X-Note\thello world\n"));
    assert!(!stdout.contains("top_secret_cookie"));
    assert!(!stdout.contains("hidden_token"));
    assert!(!stdout.contains("key_secret_999"));
    assert!(stdout.contains("> omitted=2 next=\"postie --ai --top 8 "));
    assert!(stdout.contains("#body[32/81]\ttext\n"));
    assert!(stdout.contains("BEGIN_JSON_"));
    assert!(stdout.contains("~"));
    assert!(stdout.contains("_END_JSON"));
    assert!(stdout.contains("> omitted=49 next=\"postie --ai --max-body 81 "));
    handle.join().unwrap();
}

#[test]
fn ai_mode_binary_max_body_zero_and_single_line_errors() {
    // 1. Binary response emits binary=true and skips #body
    let (bin_url, h_bin) = spawn_single(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 6\r\n\r\n\x00\x01\x02\x03\x04\x05",
    );
    let bin_out = postie_cmd().args(["--ai", &bin_url]).output().unwrap();
    assert_eq!(bin_out.status.code(), Some(0));
    let bin_stdout = String::from_utf8(bin_out.stdout).unwrap();
    assert!(bin_stdout.lines().next().unwrap().ends_with(" binary=true"));
    assert!(!bin_stdout.contains("#body["));
    h_bin.join().unwrap();

    // 2. --max-body 0 omits #body for text responses
    let (txt_url, h_txt) = spawn_single(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello",
    );
    let zero_out = postie_cmd()
        .args(["--ai", "--max-body", "0", &txt_url])
        .output()
        .unwrap();
    assert_eq!(zero_out.status.code(), Some(0));
    let zero_stdout = String::from_utf8(zero_out.stdout).unwrap();
    assert!(zero_stdout.contains("bytes=5 ct=text/plain"));
    assert!(!zero_stdout.contains("#body["));
    h_txt.join().unwrap();

    // 3. Connection refused under --ai emits !err postie: on stderr and preserves exit code 7
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = listener.local_addr().unwrap();
    drop(listener);

    let err_out = postie_cmd()
        .args(["--ai", &format!("http://{dead_addr}/")])
        .output()
        .unwrap();
    assert_eq!(err_out.status.code(), Some(7));
    assert!(err_out.stdout.is_empty());
    let stderr = String::from_utf8(err_out.stderr).unwrap();
    assert!(stderr.starts_with("!err postie: "));
    assert_eq!(stderr.lines().count(), 1);

    // 4. Unknown flag under --ai emits !err postie: on stderr with exit code 2
    let cli_err = postie_cmd()
        .args(["--ai", "--not-a-real-flag", "http://127.0.0.1/"])
        .output()
        .unwrap();
    assert_eq!(cli_err.status.code(), Some(2));
    let cli_stderr = String::from_utf8(cli_err.stderr).unwrap();
    assert!(cli_stderr.starts_with("!err postie: "));
    assert_eq!(cli_stderr.lines().count(), 1);
}
