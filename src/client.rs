//! Unified HTTP/1.x, HTTP/2 (`h2` and `h2c`), and TLS transfer engine with streaming I/O.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use flate2::write::{MultiGzDecoder, ZlibDecoder};

use crate::base64;
use crate::buf::{IoBuf, DEFAULT_IO_BUF_CAPACITY};
use crate::chunked::ChunkDecoder;
use crate::cli::{Config, FormValue, HttpVersionPref, IpVersion};
use crate::cookies::CookieJar;
use crate::error::PostieError;
use crate::h2;
use crate::http::{build_request_ex, find_header_end, parse_response_head, RequestExtras};
use crate::tls;
use crate::url::Url;
use crate::writeout::TransferStats;

enum Transport {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Transport {
    fn set_read_timeout(&self, t: Option<Duration>) {
        let sock = match self {
            Self::Plain(s) => s,
            Self::Tls(s) => &s.sock,
        };
        let _ = sock.set_read_timeout(t);
    }

    fn set_write_timeout(&self, t: Option<Duration>) {
        let sock = match self {
            Self::Plain(s) => s,
            Self::Tls(s) => &s.sock,
        };
        let _ = sock.set_write_timeout(t);
    }
}

impl Read for Transport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

enum BodyWriter<'a, W: Write> {
    Plain(&'a mut W),
    Gzip(MultiGzDecoder<&'a mut W>, bool),
    Zlib(ZlibDecoder<&'a mut W>, bool),
}

impl<'a, W: Write> BodyWriter<'a, W> {
    fn new(out: &'a mut W, content_encoding: Option<&str>, compressed: bool) -> Self {
        if !compressed {
            return Self::Plain(out);
        }
        match content_encoding
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("gzip" | "x-gzip") => Self::Gzip(MultiGzDecoder::new(out), false),
            Some("deflate") => Self::Zlib(ZlibDecoder::new(out), false),
            _ => Self::Plain(out),
        }
    }

    fn write_bytes(&mut self, data: &[u8]) -> Result<(), PostieError> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            Self::Plain(w) => w
                .write_all(data)
                .map_err(|e| PostieError::WriteError(e.to_string())),
            Self::Gzip(dec, saw) => {
                *saw = true;
                dec.write_all(data)
                    .map_err(|e| PostieError::ContentEncodingError(e.to_string()))
            }
            Self::Zlib(dec, saw) => {
                *saw = true;
                dec.write_all(data)
                    .map_err(|e| PostieError::ContentEncodingError(e.to_string()))
            }
        }
    }

    fn finish(self) -> Result<(), PostieError> {
        match self {
            Self::Plain(_) => Ok(()),
            Self::Gzip(dec, saw) => {
                if !saw {
                    return Ok(());
                }
                dec.finish()
                    .map(|_| ())
                    .map_err(|e| PostieError::ContentEncodingError(e.to_string()))
            }
            Self::Zlib(dec, saw) => {
                if !saw {
                    return Ok(());
                }
                dec.finish()
                    .map(|_| ())
                    .map_err(|e| PostieError::ContentEncodingError(e.to_string()))
            }
        }
    }
}

struct PreparedPayload {
    method: String,
    explicit_method: bool,
    body: Option<Vec<u8>>,
    upload_stream_path: Option<String>,
    upload_stream_len: Option<u64>,
    content_type_default: Option<String>,
    accept_default: &'static str,
}

/// Executes a transfer with optional `--retry` loop, streaming body bytes directly to `out`.
/// Always returns [`TransferStats`] so `-w` and `--stat` report telemetry even on errors.
pub fn execute<W: Write, E: Write>(
    config: &Config,
    out: &mut W,
    stderr: &mut E,
) -> (Result<TransferStats, PostieError>, TransferStats) {
    let mut attempt = 0u32;
    loop {
        let start = Instant::now();
        let mut stats = TransferStats::default();
        let can_retry = attempt < config.retry;
        let res = execute_once(config, out, stderr, start, &mut stats, can_retry);
        stats.time_total = start.elapsed();

        let should_retry = can_retry
            && match &res {
                Err(
                    PostieError::CouldntConnect(_)
                    | PostieError::OperationTimedOut(_)
                    | PostieError::GotNothing
                    | PostieError::RecvError(_),
                ) => true,
                Err(PostieError::HttpReturnedError(code)) => {
                    matches!(*code, 408 | 429 | 500 | 502 | 503 | 504)
                }
                Ok(()) => matches!(stats.http_code, 408 | 429 | 500 | 502 | 503 | 504),
                _ => false,
            };

        if !should_retry {
            return (res.map(|()| stats.clone()), stats);
        }

        attempt += 1;
        let delay = config
            .retry_delay
            .unwrap_or_else(|| Duration::from_secs(1u64 << (attempt - 1).min(4)));
        if config.verbose {
            let _ = writeln!(
                stderr,
                "* Retry {attempt}/{} in {:.1}s",
                config.retry,
                delay.as_secs_f64()
            );
        }
        std::thread::sleep(delay);
    }
}

fn execute_once<W: Write, E: Write>(
    config: &Config,
    out: &mut W,
    stderr: &mut E,
    start: Instant,
    stats: &mut TransferStats,
    suppress_retryable_body: bool,
) -> Result<(), PostieError> {
    let mut initial_url = Url::parse(&config.url)?;
    let deadline = config.max_time.and_then(|d| start.checked_add(d));

    // 1. Prepare method, payload (-d, --json, -F, -T, -G), and cookies.
    let prepared = prepare_payload(config, &mut initial_url)?;
    let mut method = prepared.method;
    let explicit_method = prepared.explicit_method;
    let mut body = prepared.body;
    let mut upload_stream_path = prepared.upload_stream_path;
    let mut upload_stream_len = prepared.upload_stream_len;
    let mut content_type_default = prepared.content_type_default;
    let mut body_stripped_on_redirect = false;

    if let Some(len) = upload_stream_len {
        stats.size_upload = len;
    } else if let Some(b) = &body {
        stats.size_upload = b.len() as u64;
    }

    let basic_auth = config
        .user
        .as_deref()
        .or(initial_url.userinfo.as_deref())
        .map(|creds| base64::encode(creds.as_bytes()));

    let mut cookie_jar = CookieJar::new();
    if let Some(c_arg) = &config.cookie {
        cookie_jar.load_arg(c_arg, &initial_url)?;
    }

    let mut dump_file = match config.dump_header.as_deref() {
        Some("-") | None => None,
        Some(path) => Some(
            File::create(path)
                .map_err(|e| PostieError::WriteError(format!("cannot create {path}: {e}")))?,
        ),
    };
    let dump_to_stdout = config.dump_header.as_deref() == Some("-");

    let mut current_url = initial_url.clone();
    let mut io_buf = IoBuf::with_capacity(DEFAULT_IO_BUF_CAPACITY);
    let mut req_buf = Vec::with_capacity(512);
    let mut redirects = 0usize;
    let mut reusable_conn: Option<(Url, Transport)> = None;

    loop {
        stats.scheme = if current_url.is_https() {
            "https"
        } else {
            "http"
        };
        stats.url_effective = current_url.as_effective_string();
        stats.num_redirects = redirects;
        let allow_auth = initial_url.same_origin(&current_url);
        let cookie_hdr = cookie_jar.cookie_header(&current_url);

        // 2. Reuse keep-alive HTTP/1.1 connection on same-origin redirect, or open fresh transport.
        let (mut transport, use_h2, reused_conn) = match reusable_conn.take() {
            Some((prev_url, prev_tx)) if prev_url.same_origin(&current_url) => {
                (prev_tx, false, true)
            }
            _ => {
                let (tx, h2) =
                    open_transport(config, &current_url, deadline, start, stats, stderr)?;
                (tx, h2, false)
            }
        };

        stats.time_pretransfer = start.elapsed();

        // 3. Dispatch HTTP/2 or HTTP/1.x transfer.
        if use_h2 {
            stats.http_version = "2";
            let upload_bytes = if body.is_some() {
                body.take()
            } else if let Some(path) = upload_stream_path.take() {
                Some(fs::read(&path).map_err(|e| {
                    PostieError::ReadFileError(format!("failed reading {path}: {e}"))
                })?)
            } else {
                None
            };
            let is_head = method == "HEAD" || config.head_only;
            let mut redirect_loc: Option<String> = None;
            let mut body_out_status: Option<u16> = None;
            let mut raw_hdrs = Vec::new();
            let mut sink_slot: Option<BodyWriter<'_, W>> = None;

            let h2_headers = build_h2_headers(
                config,
                &method,
                &current_url,
                allow_auth,
                basic_auth.as_deref(),
                cookie_hdr.as_deref(),
                upload_bytes.as_deref(),
                content_type_default.as_deref(),
                prepared.accept_default,
                body_stripped_on_redirect,
            );
            let h2_refs: Vec<(&str, &str)> = h2_headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();

            if config.verbose {
                for (k, v) in &h2_refs {
                    let _ = writeln!(stderr, "> {k}: {v}");
                }
                let _ = writeln!(stderr, ">");
            }

            // Use a single event closure with `sink_slot` owning the `&mut W` borrow cleanly.
            let mut raw_out: Option<&mut W> = Some(&mut *out);
            let h2_res = {
                let sock_opt = match &transport {
                    Transport::Plain(s) => s.try_clone().ok(),
                    Transport::Tls(s) => s.sock.try_clone().ok(),
                };
                h2::exchange_with_deadline(
                    &mut transport,
                    &h2_refs,
                    upload_bytes.as_deref(),
                    is_head,
                    deadline,
                    |t| {
                        if let Some(ref s) = sock_opt {
                            let _ = s.set_read_timeout(t);
                            let _ = s.set_write_timeout(t);
                        }
                    },
                    |event| match event {
                        h2::H2Event::Headers(head) => {
                            stats.time_starttransfer = start.elapsed();
                            stats.http_code = head.status_code;
                            stats.size_header = head.raw_header_bytes;
                            if let Some(ct) = head.header("content-type") {
                                stats.content_type = ct.to_string();
                            }
                            let content_encoding = head.header("content-encoding");
                            for (k, v) in &head.headers {
                                if k.eq_ignore_ascii_case("set-cookie") {
                                    cookie_jar.store_set_cookie(v, &current_url);
                                }
                            }

                            raw_hdrs.clear();
                            let status_line = format!("HTTP/2 {}\r\n", head.status_code);
                            raw_hdrs.extend_from_slice(status_line.as_bytes());
                            for (k, v) in &head.headers {
                                raw_hdrs.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
                            }
                            raw_hdrs.extend_from_slice(b"\r\n");

                            if config.verbose {
                                let _ = writeln!(stderr, "< HTTP/2 {}", head.status_code);
                                for (k, v) in &head.headers {
                                    let _ = writeln!(stderr, "< {k}: {v}");
                                }
                                let _ = writeln!(stderr, "<");
                            }

                            if let Some(loc) = head.header("location") {
                                stats.redirect_url = current_url
                                    .resolve_location(loc)
                                    .map_or_else(|_| loc.to_string(), |u| u.as_effective_string());
                                if config.follow_redirects
                                    && matches!(head.status_code, 301 | 302 | 303 | 307 | 308)
                                {
                                    redirect_loc = Some(loc.to_string());
                                    if let Some(w) = raw_out.as_deref_mut() {
                                        if config.include_headers {
                                            w.write_all(&raw_hdrs).map_err(|e| {
                                                PostieError::WriteError(e.to_string())
                                            })?;
                                        }
                                        dump_headers_opt(
                                            &raw_hdrs,
                                            &mut dump_file,
                                            dump_to_stdout,
                                            w,
                                        )?;
                                    }
                                    return Ok(false);
                                }
                            }

                            body_out_status = Some(head.status_code);
                            if suppress_retryable_body
                                && matches!(head.status_code, 408 | 429 | 500 | 502 | 503 | 504)
                            {
                                return Ok(false);
                            }
                            if config.fail_on_error && head.status_code >= 400 {
                                return Err(PostieError::HttpReturnedError(head.status_code));
                            }

                            if let Some(w) = raw_out.as_deref_mut() {
                                dump_headers_opt(&raw_hdrs, &mut dump_file, dump_to_stdout, w)?;
                                if config.include_headers || config.head_only {
                                    w.write_all(&raw_hdrs)
                                        .map_err(|e| PostieError::WriteError(e.to_string()))?;
                                }
                            }
                            if is_head || head.status_code == 204 || head.status_code == 304 {
                                return Ok(false);
                            }
                            if let Some(w) = raw_out.take() {
                                sink_slot =
                                    Some(BodyWriter::new(w, content_encoding, config.compressed));
                            }
                            Ok(true)
                        }
                        h2::H2Event::Body(chunk) => {
                            if let Some(sink) = sink_slot.as_mut() {
                                sink.write_bytes(chunk)?;
                            }
                            Ok(true)
                        }
                    },
                )
            };

            if let Some(sink) = sink_slot {
                let fin = sink.finish();
                if h2_res.is_ok() {
                    fin?;
                }
            }

            let (_, body_bytes) = h2_res?;
            stats.size_download = body_bytes;

            if let Some(loc) = redirect_loc {
                if redirects >= config.max_redirs {
                    return Err(PostieError::TooManyRedirects(config.max_redirs));
                }
                redirects += 1;
                body = upload_bytes;
                apply_redirect_method(
                    stats.http_code,
                    explicit_method,
                    &mut method,
                    &mut body,
                    &mut upload_stream_path,
                    &mut upload_stream_len,
                    &mut content_type_default,
                    &mut body_stripped_on_redirect,
                );
                current_url = current_url.resolve_location(&loc)?;
                continue;
            }

            if let Some(jar_path) = &config.cookie_jar {
                cookie_jar.save_netscape(jar_path)?;
            }
            if config.fail_with_body && body_out_status.is_some_and(|s| s >= 400) {
                return Err(PostieError::HttpReturnedError(stats.http_code));
            }
            return Ok(());
        }

        // 4. HTTP/1.x request build and send.
        let extras = RequestExtras {
            http10: config.http_version == HttpVersionPref::Http10,
            keep_alive: config.follow_redirects,
            user_agent: config.user_agent.as_deref(),
            referer: config.referer.as_deref(),
            accept_default: prepared.accept_default,
            content_type_default: content_type_default.as_deref(),
            accept_encoding: if config.compressed {
                Some("gzip, deflate")
            } else {
                None
            },
            cookie_header: cookie_hdr.as_deref(),
            range_header: config.range.as_deref(),
            strip_body_headers: body_stripped_on_redirect,
            content_length_override: upload_stream_len,
        };
        build_request_ex(
            &mut req_buf,
            &method,
            &current_url,
            &config.headers,
            body.as_deref(),
            basic_auth.as_deref(),
            allow_auth,
            &extras,
        );
        if config.verbose {
            if let Some(hdr_end) = find_header_end(&req_buf) {
                let text = String::from_utf8_lossy(&req_buf[..hdr_end]);
                for line in text.split("\r\n") {
                    let _ = writeln!(stderr, "> {line}");
                }
            }
        }
        let send_res = write_all_deadline(&mut transport, &req_buf, deadline).and_then(|()| {
            if let Some(path) = upload_stream_path.as_deref() {
                stream_file_upload(&mut transport, path, deadline)
            } else {
                Ok(())
            }
        });
        if send_res.is_err() && reused_conn {
            // Peer closed the idle keep-alive socket before receiving our next request (RFC 9112 §9.6).
            if config.verbose {
                let _ = writeln!(stderr, "* Reused connection closed; reconnecting");
            }
            continue;
        }
        send_res?;

        // 5. Read HTTP/1.x response headers, skipping 1xx informational responses.
        io_buf.clear();
        let read_res = loop {
            let end = match read_headers(&mut transport, &mut io_buf, deadline, start, stats) {
                Ok(n) => n,
                Err(e) => break Err(e),
            };
            let parsed = match parse_response_head(&io_buf.filled()[..end]) {
                Ok(p) => p,
                Err(e) => break Err(e),
            };
            if config.verbose {
                let text = String::from_utf8_lossy(&io_buf.filled()[..end]);
                for line in text.split("\r\n") {
                    let _ = writeln!(stderr, "< {line}");
                }
            }
            let status = parsed.status_code;
            if (100..=199).contains(&status) {
                io_buf.consume(end);
                continue;
            }
            for val in parsed.headers_named("Set-Cookie") {
                cookie_jar.store_set_cookie(val, &current_url);
            }
            if let Some(ct) = parsed.header("Content-Type") {
                stats.content_type = ct.to_string();
            }
            let http_ver = if parsed.version == "1.0" {
                "1.0"
            } else {
                "1.1"
            };
            let has_te = parsed.has_transfer_encoding();
            let is_chunked = parsed.is_chunked();
            let content_length = if has_te {
                None
            } else {
                match parsed.content_length() {
                    Ok(v) => v,
                    Err(e) => break Err(e),
                }
            };
            let should_close = parsed.should_close();
            let location = parsed.header("Location").map(str::to_string);
            let content_encoding = parsed.header("Content-Encoding").map(str::to_string);
            break Ok((
                status,
                end,
                http_ver,
                content_length,
                is_chunked,
                should_close,
                location,
                content_encoding,
            ));
        };
        let (
            status,
            header_end,
            http_ver,
            content_length,
            is_chunked,
            should_close,
            location,
            content_encoding,
        ) = match read_res {
            Ok(tuple) => tuple,
            Err(PostieError::GotNothing | PostieError::RecvError(_)) if reused_conn => {
                if config.verbose {
                    let _ = writeln!(
                        stderr,
                        "* Reused connection dropped before reply; reconnecting"
                    );
                }
                continue;
            }
            Err(e) => return Err(e),
        };

        stats.http_code = status;
        stats.http_version = http_ver;
        stats.size_header = header_end as u64;
        if let Some(ref loc) = location {
            stats.redirect_url = current_url
                .resolve_location(loc)
                .map_or_else(|_| loc.clone(), |u| u.as_effective_string());
        }

        // 6. Follow redirects (-L) with curl-compatible method switching and optional keep-alive reuse.
        if config.follow_redirects
            && matches!(status, 301 | 302 | 303 | 307 | 308)
            && location.is_some()
        {
            if redirects >= config.max_redirs {
                return Err(PostieError::TooManyRedirects(config.max_redirs));
            }
            redirects += 1;
            let loc = location.unwrap_or_default();
            let next_url = current_url.resolve_location(&loc)?;
            stats.redirect_url = next_url.as_effective_string();

            let raw_hdr = &io_buf.filled()[..header_end];
            if config.include_headers {
                out.write_all(raw_hdr)
                    .map_err(|e| PostieError::WriteError(e.to_string()))?;
            }
            dump_headers_opt(raw_hdr, &mut dump_file, dump_to_stdout, out)?;
            io_buf.consume(header_end);

            // Drain small redirect body so the socket can be reused cleanly on same-origin hops.
            if !should_close && current_url.same_origin(&next_url) && method != "HEAD" {
                let mut sink = io::sink();
                let drained = if is_chunked {
                    stream_chunked(&mut transport, &mut io_buf, &mut sink, deadline).is_ok()
                } else if let Some(expected) = content_length {
                    if expected <= 65_536 {
                        stream_fixed(&mut transport, &mut io_buf, &mut sink, expected, deadline)
                            .is_ok()
                    } else {
                        false
                    }
                } else {
                    false
                };
                if drained {
                    reusable_conn = Some((current_url.clone(), transport));
                }
            }

            apply_redirect_method(
                status,
                explicit_method,
                &mut method,
                &mut body,
                &mut upload_stream_path,
                &mut upload_stream_len,
                &mut content_type_default,
                &mut body_stripped_on_redirect,
            );
            current_url = next_url;
            continue;
        }

        // 7. Suppress retryable 5xx/429/408 output before emitting headers or body.
        if suppress_retryable_body && matches!(status, 408 | 429 | 500 | 502 | 503 | 504) {
            return Ok(());
        }
        // Enforce -f (--fail) before writing headers or body.
        if config.fail_on_error && status >= 400 {
            return Err(PostieError::HttpReturnedError(status));
        }

        let raw_hdr = &io_buf.filled()[..header_end];
        dump_headers_opt(raw_hdr, &mut dump_file, dump_to_stdout, out)?;
        if config.include_headers || config.head_only {
            out.write_all(raw_hdr)
                .map_err(|e| PostieError::WriteError(e.to_string()))?;
        }
        io_buf.consume(header_end);

        // 8. Skip body on HEAD, 204, or 304 regardless of Content-Length.
        if method == "HEAD" || config.head_only || status == 204 || status == 304 {
            if let Some(jar_path) = &config.cookie_jar {
                cookie_jar.save_netscape(jar_path)?;
            }
            if config.fail_with_body && status >= 400 {
                return Err(PostieError::HttpReturnedError(status));
            }
            return Ok(());
        }

        // 9. Stream response body (with optional streaming gzip/deflate decode).
        let mut bw = BodyWriter::new(out, content_encoding.as_deref(), config.compressed);
        let bytes = if is_chunked {
            stream_chunked_bw(&mut transport, &mut io_buf, &mut bw, deadline)?
        } else if let Some(expected) = content_length {
            stream_fixed_bw(&mut transport, &mut io_buf, &mut bw, expected, deadline)?
        } else {
            stream_to_eof_bw(&mut transport, &mut io_buf, &mut bw, deadline)?
        };
        bw.finish()?;
        stats.size_download = bytes;

        if let Some(jar_path) = &config.cookie_jar {
            cookie_jar.save_netscape(jar_path)?;
        }
        if config.fail_with_body && status >= 400 {
            return Err(PostieError::HttpReturnedError(status));
        }
        return Ok(());
    }
}

fn dump_headers_opt<W: Write>(
    raw: &[u8],
    dump_file: &mut Option<File>,
    dump_to_stdout: bool,
    out: &mut W,
) -> Result<(), PostieError> {
    if let Some(f) = dump_file.as_mut() {
        f.write_all(raw)
            .map_err(|e| PostieError::WriteError(e.to_string()))?;
    } else if dump_to_stdout {
        out.write_all(raw)
            .map_err(|e| PostieError::WriteError(e.to_string()))?;
    }
    Ok(())
}

fn prepare_payload(config: &Config, initial_url: &mut Url) -> Result<PreparedPayload, PostieError> {
    let mut accept_default = "*/*";
    let mut content_type_default = None;
    let mut body = None;
    let mut upload_stream_path = None;
    let mut upload_stream_len = None;

    if !config.form_fields.is_empty() {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        use std::hash::{BuildHasher, Hasher};
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
        );
        let boundary = format!("----PostieBoundary{:016x}", h.finish());
        let mut buf = Vec::new();
        for field in &config.form_fields {
            buf.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            let esc_name = field.name.replace('\\', "\\\\").replace('"', "\\\"");
            match &field.value {
                FormValue::Text(val) => {
                    buf.extend_from_slice(
                        format!(
                            "Content-Disposition: form-data; name=\"{esc_name}\"\r\n\r\n{val}\r\n"
                        )
                        .as_bytes(),
                    );
                }
                FormValue::File {
                    path,
                    filename,
                    content_type,
                } => {
                    let data = fs::read(path).map_err(|e| {
                        PostieError::ReadFileError(format!("cannot read {path}: {e}"))
                    })?;
                    let ct = content_type
                        .as_deref()
                        .unwrap_or("application/octet-stream")
                        .replace(['\r', '\n', '\0'], "");
                    let esc_file = filename.replace('\\', "\\\\").replace('"', "\\\"");
                    buf.extend_from_slice(
                        format!(
                            "Content-Disposition: form-data; name=\"{esc_name}\"; filename=\"{esc_file}\"\r\nContent-Type: {ct}\r\n\r\n"
                        )
                        .as_bytes(),
                    );
                    buf.extend_from_slice(&data);
                    buf.extend_from_slice(b"\r\n");
                }
            }
        }
        buf.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        body = Some(buf);
        content_type_default = Some(format!("multipart/form-data; boundary={boundary}"));
    } else if let Some(path) = &config.upload_file {
        if path == "-" {
            let mut buf = Vec::new();
            io::stdin()
                .read_to_end(&mut buf)
                .map_err(|e| PostieError::ReadFileError(format!("failed reading stdin: {e}")))?;
            body = Some(buf);
        } else {
            let meta = fs::metadata(path)
                .map_err(|e| PostieError::ReadFileError(format!("cannot stat {path}: {e}")))?;
            upload_stream_path = Some(path.clone());
            upload_stream_len = Some(meta.len());
        }
    } else if config.use_get {
        if let Some(d) = &config.data {
            let q = String::from_utf8_lossy(d);
            initial_url.append_query(&q);
        }
    } else if let Some(d) = &config.data {
        body = Some(d.clone());
        if config.data_is_json {
            content_type_default = Some("application/json".to_string());
            accept_default = "application/json";
        } else {
            content_type_default = Some("application/x-www-form-urlencoded".to_string());
        }
    }

    let (method, explicit_method) = if let Some(m) = &config.method {
        (m.clone(), true)
    } else if config.head_only {
        ("HEAD".to_string(), false)
    } else if config.upload_file.is_some() {
        ("PUT".to_string(), false)
    } else if config.use_get {
        ("GET".to_string(), false)
    } else if body.is_some() {
        ("POST".to_string(), false)
    } else {
        ("GET".to_string(), false)
    };

    Ok(PreparedPayload {
        method,
        explicit_method,
        body,
        upload_stream_path,
        upload_stream_len,
        content_type_default,
        accept_default,
    })
}

#[allow(clippy::too_many_arguments)]
fn apply_redirect_method(
    status: u16,
    explicit_method: bool,
    method: &mut String,
    body: &mut Option<Vec<u8>>,
    upload_path: &mut Option<String>,
    upload_len: &mut Option<u64>,
    content_type_default: &mut Option<String>,
    body_stripped: &mut bool,
) {
    match status {
        301 | 302 if *method == "POST" && !explicit_method => {
            *method = "GET".to_string();
            *body = None;
            *upload_path = None;
            *upload_len = None;
            *content_type_default = None;
            *body_stripped = true;
        }
        303 if *method != "HEAD" => {
            *method = "GET".to_string();
            *body = None;
            *upload_path = None;
            *upload_len = None;
            *content_type_default = None;
            *body_stripped = true;
        }
        _ => {} // 307/308 preserve method and body.
    }
}

#[allow(clippy::too_many_arguments)]
fn build_h2_headers(
    config: &Config,
    method: &str,
    url: &Url,
    allow_auth: bool,
    basic_auth: Option<&str>,
    cookie_hdr: Option<&str>,
    body: Option<&[u8]>,
    content_type_default: Option<&str>,
    accept_default: &str,
    strip_body_headers: bool,
) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(16);
    let custom_authority = config.headers.iter().find_map(|raw| {
        let (k, v) = raw.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("host")
            .then(|| v.trim())
            .filter(|v| !v.is_empty())
    });
    out.push((":method".to_string(), method.to_string()));
    out.push((":scheme".to_string(), url.scheme.clone()));
    out.push((
        ":authority".to_string(),
        custom_authority
            .map(str::to_string)
            .unwrap_or_else(|| url.host_header()),
    ));
    out.push((":path".to_string(), url.path_and_query.clone()));

    let mut has_ua = false;
    let mut has_accept = false;
    let mut has_auth = false;
    let mut has_ct = false;
    let mut has_cl = false;
    let mut has_ref = false;
    let mut has_ae = false;
    let mut has_cookie = false;
    let mut has_range = false;

    for raw in &config.headers {
        if let Some((k, _)) = raw.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            match kl.as_str() {
                "user-agent" => has_ua = true,
                "accept" => has_accept = true,
                "authorization" => has_auth = true,
                "content-type" => has_ct = true,
                "content-length" => has_cl = true,
                "referer" => has_ref = true,
                "accept-encoding" => has_ae = true,
                "cookie" => has_cookie = true,
                "range" => has_range = true,
                _ => {}
            }
        }
    }

    if !has_ua {
        let ua = config
            .user_agent
            .as_deref()
            .unwrap_or(concat!("postie/", env!("CARGO_PKG_VERSION")));
        if !ua.is_empty() {
            out.push(("user-agent".to_string(), ua.to_string()));
        }
    }
    if !has_accept {
        out.push(("accept".to_string(), accept_default.to_string()));
    }
    if !has_ref {
        if let Some(r) = &config.referer {
            out.push(("referer".to_string(), r.clone()));
        }
    }
    if !has_ae && config.compressed {
        out.push(("accept-encoding".to_string(), "gzip, deflate".to_string()));
    }
    if !has_range {
        if let Some(r) = &config.range {
            out.push(("range".to_string(), format!("bytes={r}")));
        }
    }
    // CookieJar cookies are already domain/path/Secure-scoped per RFC 6265.
    if !has_cookie {
        if let Some(c) = cookie_hdr {
            out.push(("cookie".to_string(), c.to_string()));
        }
    }
    if allow_auth && !has_auth {
        if let Some(enc) = basic_auth {
            out.push(("authorization".to_string(), format!("Basic {enc}")));
        }
    }
    if let Some(b) = body {
        if !has_ct {
            if let Some(ct) = content_type_default {
                out.push(("content-type".to_string(), ct.to_string()));
            }
        }
        if !has_cl {
            out.push(("content-length".to_string(), b.len().to_string()));
        }
    }

    for raw in &config.headers {
        if raw.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
            continue;
        }
        if let Some((k, v)) = raw.split_once(':') {
            let kt = k.trim().to_ascii_lowercase();
            if kt == "host" {
                continue;
            }
            if strip_body_headers
                && (kt == "content-length" || kt == "content-type" || kt == "transfer-encoding")
            {
                continue;
            }
            if !allow_auth && (kt == "authorization" || kt == "cookie") {
                continue;
            }
            if v.trim().is_empty() {
                continue;
            }
            out.push((kt, v.trim().to_string()));
        } else if let Some(k) = raw.strip_suffix(';') {
            let kt = k.trim().to_ascii_lowercase();
            if !kt.is_empty() && kt != "host" {
                out.push((kt, String::new()));
            }
        }
    }

    out
}

fn open_transport<E: Write>(
    config: &Config,
    url: &Url,
    deadline: Option<Instant>,
    start: Instant,
    stats: &mut TransferStats,
    stderr: &mut E,
) -> Result<(Transport, bool), PostieError> {
    // 1. Check --resolve overrides before system DNS, respecting -4/-6.
    let addrs = resolve_addrs(config, url)?;
    stats.time_namelookup = start.elapsed();

    if config.verbose {
        let _ = writeln!(
            stderr,
            "* Resolved {}:{} -> {:?}",
            url.host, url.port, addrs
        );
    }

    // 2. TCP connect with connect-timeout and deadline enforcement.
    let (tcp, peer) = connect_addrs(&addrs, config.connect_timeout, deadline)?;
    stats.time_connect = start.elapsed();
    stats.remote_ip = peer.ip().to_string();
    stats.remote_port = peer.port();

    if config.verbose {
        let _ = writeln!(stderr, "* Connected to {} ({})", url.host, peer);
    }

    // 3. Plain HTTP never touches rustls; HTTPS performs lazy synchronous TLS handshake.
    if !url.is_https() {
        let use_h2c = config.http_version == HttpVersionPref::Http2PriorKnowledge;
        return Ok((Transport::Plain(tcp), use_h2c));
    }

    let session = tls::connect_tls(
        tcp,
        url.socket_host(),
        config.insecure,
        config.cacert.as_deref(),
        config.http_version,
        deadline,
    )?;
    stats.time_appconnect = start.elapsed();
    let use_h2 =
        session.negotiated_h2 || config.http_version == HttpVersionPref::Http2PriorKnowledge;
    if config.verbose {
        let proto = if use_h2 { "h2" } else { "http/1.1" };
        let _ = writeln!(stderr, "* TLS handshake complete (ALPN: {proto})");
    }
    Ok((Transport::Tls(session.stream), use_h2))
}

fn resolve_addrs(config: &Config, url: &Url) -> Result<Vec<SocketAddr>, PostieError> {
    let host_low = url.socket_host().to_ascii_lowercase();
    let mut from_resolve: Vec<SocketAddr> = Vec::new();
    for entry in &config.resolves {
        if entry.port == url.port && (entry.host == host_low || entry.host == "*") {
            for &ip in &entry.addrs {
                if matches_ip_version(ip, config.ip_version) {
                    from_resolve.push(SocketAddr::new(ip, url.port));
                }
            }
            if !from_resolve.is_empty() {
                return Ok(from_resolve);
            }
        }
    }

    let addrs: Vec<SocketAddr> = (url.socket_host(), url.port)
        .to_socket_addrs()
        .map_err(|_| PostieError::CouldntResolveHost(url.host.clone()))?
        .filter(|sa| matches_ip_version(sa.ip(), config.ip_version))
        .collect();
    if addrs.is_empty() {
        return Err(PostieError::CouldntResolveHost(url.host.clone()));
    }
    Ok(addrs)
}

fn matches_ip_version(ip: IpAddr, pref: IpVersion) -> bool {
    match pref {
        IpVersion::Any => true,
        IpVersion::V4 => ip.is_ipv4(),
        IpVersion::V6 => ip.is_ipv6(),
    }
}

fn connect_addrs(
    addrs: &[SocketAddr],
    connect_timeout: Option<Duration>,
    deadline: Option<Instant>,
) -> Result<(TcpStream, SocketAddr), PostieError> {
    let mut last_err = None;
    let mut saw_timeout = false;

    for &addr in addrs {
        let dl_rem = remaining_timeout(deadline)?;
        let timeout = match (connect_timeout, dl_rem) {
            (Some(c), Some(d)) => Some(c.min(d)),
            (Some(c), None) => Some(c),
            (None, Some(d)) => Some(d),
            (None, None) => None,
        };
        let res = match timeout {
            Some(t) => TcpStream::connect_timeout(&addr, t),
            None => TcpStream::connect(addr),
        };
        match res {
            Ok(stream) => {
                // Disable Nagle so small HTTP/1.x requests and HTTP/2 control frames
                // do not stall behind Delayed ACK (fixes ~40-50 ms WAN TTFB spikes).
                let _ = stream.set_nodelay(true);
                return Ok((stream, addr));
            }
            Err(e) => {
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) {
                    saw_timeout = true;
                }
                last_err = Some(e);
            }
        }
    }

    if saw_timeout {
        Err(PostieError::OperationTimedOut(
            "connection timed out".into(),
        ))
    } else {
        let msg = last_err.map_or_else(|| "no reachable address".into(), |e| e.to_string());
        Err(PostieError::CouldntConnect(msg))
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

fn write_all_deadline(
    stream: &mut Transport,
    mut data: &[u8],
    deadline: Option<Instant>,
) -> Result<(), PostieError> {
    while !data.is_empty() {
        let timeout = remaining_timeout(deadline)?;
        stream.set_write_timeout(timeout);
        match stream.write(data) {
            Ok(0) => {
                return Err(PostieError::RecvError(
                    "connection closed during send".into(),
                ));
            }
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(PostieError::OperationTimedOut("send timed out".into()));
            }
            Err(e) => return Err(PostieError::RecvError(e.to_string())),
        }
    }
    Ok(())
}

fn stream_file_upload(
    stream: &mut Transport,
    path: &str,
    deadline: Option<Instant>,
) -> Result<(), PostieError> {
    let mut file = File::open(path)
        .map_err(|e| PostieError::ReadFileError(format!("cannot open {path}: {e}")))?;
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| PostieError::ReadFileError(format!("failed reading {path}: {e}")))?;
        if n == 0 {
            break;
        }
        write_all_deadline(stream, &buf[..n], deadline)?;
    }
    Ok(())
}

fn read_more_deadline(
    stream: &mut Transport,
    io_buf: &mut IoBuf,
    deadline: Option<Instant>,
    allow_grow: bool,
) -> Result<usize, PostieError> {
    loop {
        let timeout = remaining_timeout(deadline)?;
        stream.set_read_timeout(timeout);
        match io_buf.read_more(stream, allow_grow) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(PostieError::OperationTimedOut("receive timed out".into()));
            }
            Err(e) => return Err(PostieError::RecvError(e.to_string())),
        }
    }
}

fn read_headers(
    stream: &mut Transport,
    io_buf: &mut IoBuf,
    deadline: Option<Instant>,
    start: Instant,
    stats: &mut TransferStats,
) -> Result<usize, PostieError> {
    let mut recorded_ttfb = false;
    loop {
        if let Some(end) = find_header_end(io_buf.filled()) {
            if !recorded_ttfb {
                stats.time_starttransfer = start.elapsed();
            }
            return Ok(end);
        }
        let n = read_more_deadline(stream, io_buf, deadline, true)?;
        if n > 0 && !recorded_ttfb {
            stats.time_starttransfer = start.elapsed();
            recorded_ttfb = true;
        }
        if n == 0 {
            if io_buf.filled().is_empty() {
                return Err(PostieError::GotNothing);
            }
            return Err(PostieError::RecvError(
                "header block exceeds limit or connection closed early".into(),
            ));
        }
    }
}

fn stream_chunked<W: Write>(
    stream: &mut Transport,
    io_buf: &mut IoBuf,
    out: &mut W,
    deadline: Option<Instant>,
) -> Result<u64, PostieError> {
    let mut decoder = ChunkDecoder::new();
    loop {
        if !io_buf.filled().is_empty() {
            let consumed = decoder.decode(io_buf.filled(), out)?;
            io_buf.consume(consumed);
            if decoder.is_done() {
                return Ok(decoder.decoded_bytes());
            }
        }
        let n = read_more_deadline(stream, io_buf, deadline, false)?;
        if n == 0 {
            if decoder.is_done() {
                return Ok(decoder.decoded_bytes());
            }
            return Err(PostieError::RecvError(
                "premature EOF in chunked body".into(),
            ));
        }
    }
}

struct BodyWriterAdapter<'a, 'b, W: Write> {
    inner: &'a mut BodyWriter<'b, W>,
    err: Option<PostieError>,
}

impl<W: Write> Write for BodyWriterAdapter<'_, '_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.inner.write_bytes(buf) {
            Ok(()) => Ok(buf.len()),
            Err(e) => {
                let msg = e.to_string();
                self.err = Some(e);
                Err(io::Error::other(msg))
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn stream_chunked_bw<W: Write>(
    stream: &mut Transport,
    io_buf: &mut IoBuf,
    bw: &mut BodyWriter<'_, W>,
    deadline: Option<Instant>,
) -> Result<u64, PostieError> {
    let mut decoder = ChunkDecoder::new();
    loop {
        if !io_buf.filled().is_empty() {
            let mut adapter = BodyWriterAdapter {
                inner: bw,
                err: None,
            };
            let res = decoder.decode(io_buf.filled(), &mut adapter);
            let saved_err = adapter.err.take();
            match res {
                Ok(consumed) => {
                    io_buf.consume(consumed);
                    if decoder.is_done() {
                        return Ok(decoder.decoded_bytes());
                    }
                }
                Err(e) => return Err(saved_err.unwrap_or(e)),
            }
        }
        let n = read_more_deadline(stream, io_buf, deadline, false)?;
        if n == 0 {
            if decoder.is_done() {
                return Ok(decoder.decoded_bytes());
            }
            return Err(PostieError::RecvError(
                "premature EOF in chunked body".into(),
            ));
        }
    }
}

fn stream_fixed<W: Write>(
    stream: &mut Transport,
    io_buf: &mut IoBuf,
    out: &mut W,
    expected: u64,
    deadline: Option<Instant>,
) -> Result<u64, PostieError> {
    let mut bw = BodyWriter::Plain(out);
    stream_fixed_bw(stream, io_buf, &mut bw, expected, deadline)
}

fn stream_fixed_bw<W: Write>(
    stream: &mut Transport,
    io_buf: &mut IoBuf,
    bw: &mut BodyWriter<'_, W>,
    expected: u64,
    deadline: Option<Instant>,
) -> Result<u64, PostieError> {
    let mut remaining = expected;
    let mut written = 0u64;
    while remaining > 0 {
        if !io_buf.filled().is_empty() {
            let avail = io_buf.filled().len() as u64;
            let take = remaining.min(avail) as usize;
            bw.write_bytes(&io_buf.filled()[..take])?;
            io_buf.consume(take);
            remaining -= take as u64;
            written += take as u64;
            continue;
        }
        let n = read_more_deadline(stream, io_buf, deadline, false)?;
        if n == 0 {
            return Err(PostieError::RecvError(
                "premature EOF before Content-Length".into(),
            ));
        }
    }
    Ok(written)
}

fn stream_to_eof_bw<W: Write>(
    stream: &mut Transport,
    io_buf: &mut IoBuf,
    bw: &mut BodyWriter<'_, W>,
    deadline: Option<Instant>,
) -> Result<u64, PostieError> {
    let mut written = 0u64;
    loop {
        if !io_buf.filled().is_empty() {
            let len = io_buf.filled().len();
            bw.write_bytes(io_buf.filled())?;
            written += len as u64;
            io_buf.consume(len);
            continue;
        }
        let n = read_more_deadline(stream, io_buf, deadline, false)?;
        if n == 0 {
            return Ok(written);
        }
    }
}
