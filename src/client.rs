//! Unified HTTP/1.x, HTTP/2 (`h2` and `h2c`), proxy, and TLS transfer engine.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection, StreamOwned};

use crate::base64;
use crate::buf::{IoBuf, DEFAULT_IO_BUF_CAPACITY};
use crate::chunked::ChunkDecoder;
use crate::cli::{Config, FormValue, HttpVersionPref, IpVersion};
use crate::cookies::{self, CookieJar};
use crate::digest::{generate_cnonce, DigestChallenge};
use crate::encoding::{self, BodyDecoder};
use crate::error::PostieError;
use crate::eyeballs;
use crate::h2::{self, H2Body, H2ConnState};
use crate::http::{
    build_request_ex, find_header_end, parse_response_head, parse_retry_after, RequestExtras,
};
use crate::netrc;
use crate::proxy::ProxyConfig;
use crate::tls;
use crate::url::Url;
use crate::writeout::TransferStats;

const MAX_RETRY_AFTER_SECS: u64 = 120;

/// Output sink hook allowing safe mid-body retry truncation and `-C -` append/restart.
pub trait TransferSink: Write {
    fn bytes_written(&self) -> u64 {
        0
    }
    fn can_reset(&self) -> bool {
        false
    }
    fn reset_for_retry(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn prepare_resume_append(&mut self, _offset: u64) -> io::Result<()> {
        Ok(())
    }
    fn prepare_truncate_restart(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct PlainSink<'a, W: Write>(&'a mut W);

impl<W: Write> Write for PlainSink<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl<W: Write> TransferSink for PlainSink<'_, W> {}

type TlsTcp = StreamOwned<ClientConnection, TcpStream>;
type TlsNested = StreamOwned<ClientConnection, Box<TlsTcp>>;

enum Transport {
    Plain(TcpStream),
    Tls(Box<TlsTcp>),
    TlsOverTls(Box<TlsNested>),
}

impl Transport {
    fn sock(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::Tls(s) => &s.sock,
            Self::TlsOverTls(s) => &s.sock.sock,
        }
    }

    fn set_read_timeout(&self, t: Option<Duration>) {
        let _ = self.sock().set_read_timeout(t);
    }

    fn set_write_timeout(&self, t: Option<Duration>) {
        let _ = self.sock().set_write_timeout(t);
    }

    fn try_clone_sock(&self) -> Option<TcpStream> {
        self.sock().try_clone().ok()
    }
}

impl Read for Transport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
            Self::TlsOverTls(s) => s.read(buf),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
            Self::TlsOverTls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
            Self::TlsOverTls(s) => s.flush(),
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

/// Shared per-invocation TLS config and RFC 9842 dictionary cache reused across redirects & retries.
struct SessionCache {
    tls_config: Option<Arc<ClientConfig>>,
    dictionary: Option<Arc<[u8]>>,
    available_dict_header: Option<String>,
}

impl SessionCache {
    fn new(config: &Config) -> Result<Self, PostieError> {
        let (dictionary, available_dict_header) = if let Some(path) = &config.dictionary {
            let dict = encoding::load_dictionary(path)?;
            let hdr = encoding::format_available_dictionary(&dict);
            (Some(dict), Some(hdr))
        } else {
            (None, None)
        };
        Ok(Self {
            tls_config: None,
            dictionary,
            available_dict_header,
        })
    }

    fn get_or_build_tls(&mut self, config: &Config) -> Result<Arc<ClientConfig>, PostieError> {
        if let Some(cfg) = &self.tls_config {
            return Ok(Arc::clone(cfg));
        }
        let cfg = tls::build_client_config(
            config.insecure,
            config.cacert.as_deref(),
            config.cert.as_deref(),
            config.key.as_deref(),
            config.http_version,
        )?;
        self.tls_config = Some(Arc::clone(&cfg));
        Ok(cfg)
    }
}

struct ReusableConn {
    origin_url: Url,
    transport: Transport,
    h2_state: Option<H2ConnState>,
}

/// Executes a transfer with optional `--retry` loop, streaming body bytes directly to `out`.
/// Always returns [`TransferStats`] so `-w` and `--stat` report telemetry even on errors.
pub fn execute<W: Write, E: Write>(
    config: &Config,
    out: &mut W,
    stderr: &mut E,
) -> (Result<TransferStats, PostieError>, TransferStats) {
    let mut sink = PlainSink(out);
    execute_with_sink(config, &mut sink, stderr, None)
}

/// Executes a transfer against a [`TransferSink`] with resume and safe mid-body retry support.
pub fn execute_with_sink<W: TransferSink, E: Write>(
    config: &Config,
    out: &mut W,
    stderr: &mut E,
    resume_offset: Option<u64>,
) -> (Result<TransferStats, PostieError>, TransferStats) {
    let mut session_cache = match SessionCache::new(config) {
        Ok(c) => c,
        Err(e) => return (Err(e), TransferStats::default()),
    };

    let mut attempt = 0u32;
    loop {
        let start = Instant::now();
        let mut stats = TransferStats::default();
        let can_retry = attempt < config.retry;
        let res = execute_once(
            config,
            out,
            stderr,
            start,
            &mut stats,
            can_retry,
            resume_offset,
            &mut session_cache,
        );
        stats.total_time = start.elapsed();

        let retryable_err = if config.retry_all_errors {
            matches!(
                &res,
                Err(PostieError::DnsFailed(_)
                    | PostieError::ConnectFailed(_)
                    | PostieError::ConnectRefused(_)
                    | PostieError::Http2Protocol(_)
                    | PostieError::Http2Stream(_)
                    | PostieError::HttpStatus(_)
                    | PostieError::Timeout(_)
                    | PostieError::RangeUnsatisfiable(_)
                    | PostieError::TlsHandshake(_)
                    | PostieError::RedirectLimit(_)
                    | PostieError::EmptyResponse
                    | PostieError::TransportIo(_)
                    | PostieError::TlsVerify(_)
                    | PostieError::Decompression(_))
            )
        } else {
            matches!(
                &res,
                Err(PostieError::ConnectFailed(_)
                    | PostieError::Timeout(_)
                    | PostieError::EmptyResponse
                    | PostieError::TransportIo(_))
            ) || (config.retry_connrefused && matches!(&res, Err(PostieError::ConnectRefused(_))))
                || matches!(
                    &res,
                    Err(PostieError::HttpStatus(code))
                        if matches!(*code, 408 | 429 | 500 | 502 | 503 | 504)
                )
        };
        let retryable_status = res.is_ok()
            && if config.retry_all_errors {
                stats.status_code >= 400
            } else {
                matches!(stats.status_code, 408 | 429 | 500 | 502 | 503 | 504)
            };

        let should_retry = can_retry && (retryable_err || retryable_status);
        if !should_retry {
            return (res.map(|()| stats.clone()), stats);
        }

        // Guard against corrupting stdout or duplicating partial bodies on mid-body failures.
        if out.bytes_written() > 0 {
            if !out.can_reset() {
                if config.verbose {
                    let _ = writeln!(
                        stderr,
                        "* Skipping mid-body retry because output stream is not rewindable"
                    );
                }
                return (res.map(|()| stats.clone()), stats);
            }
            if let Err(e) = out.reset_for_retry() {
                let err =
                    PostieError::OutputWrite(format!("failed resetting output for retry: {e}"));
                return (Err(err), stats);
            }
        }

        attempt += 1;
        let mut delay = config
            .retry_delay
            .or(stats.retry_after)
            .unwrap_or_else(|| Duration::from_secs(1u64 << (attempt - 1).min(4)));
        if delay > Duration::from_secs(MAX_RETRY_AFTER_SECS) {
            delay = Duration::from_secs(MAX_RETRY_AFTER_SECS);
        }
        if let Some(max_t) = config.max_time {
            let elapsed = start.elapsed();
            if elapsed >= max_t {
                return (
                    Err(PostieError::Timeout("max-time reached before retry".into())),
                    stats,
                );
            }
            delay = delay.min(max_t - elapsed);
        }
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

#[allow(clippy::too_many_arguments)]
fn execute_once<W: TransferSink, E: Write>(
    config: &Config,
    out: &mut W,
    stderr: &mut E,
    start: Instant,
    stats: &mut TransferStats,
    suppress_retryable_body: bool,
    resume_offset: Option<u64>,
    session_cache: &mut SessionCache,
) -> Result<(), PostieError> {
    let mut initial_url = Url::parse(&config.url)?;
    let deadline = config.max_time.and_then(|d| start.checked_add(d));

    // 1. Prepare method, payload (-d, --json, -F, -T, -G), credentials, and cookies.
    let prepared = prepare_payload(config, &mut initial_url)?;
    let mut method = prepared.method;
    let explicit_method = prepared.explicit_method;
    let mut body = prepared.body;
    let mut upload_stream_path = prepared.upload_stream_path;
    let mut upload_stream_len = prepared.upload_stream_len;
    let mut content_type_default = prepared.content_type_default;
    let mut body_stripped_on_redirect = false;

    if let Some(len) = upload_stream_len {
        stats.bytes_sent = len;
    } else if let Some(b) = &body {
        stats.bytes_sent = b.len() as u64;
    }

    let resolved_creds = resolve_credentials(config, &initial_url)?;
    let basic_auth = if config.digest_auth {
        None
    } else {
        resolved_creds
            .as_ref()
            .map(|(u, p)| base64::encode(format!("{u}:{p}").as_bytes()))
    };

    let effective_range = match (config.range.as_deref(), resume_offset) {
        (Some(r), _) => Some(r.to_string()),
        (None, Some(offset)) if offset > 0 => Some(format!("{offset}-")),
        _ => None,
    };
    let resuming_auto = config.range.is_none() && resume_offset.is_some_and(|o| o > 0);

    let mut cookie_jar = CookieJar::new();
    if let Some(c_arg) = &config.cookie {
        cookie_jar.load_arg(c_arg, &initial_url)?;
    }

    let mut dump_file = match config.dump_header.as_deref() {
        Some("-") | None => None,
        Some(path) => Some(
            File::create(path)
                .map_err(|e| PostieError::OutputWrite(format!("cannot create {path}: {e}")))?,
        ),
    };
    let dump_to_stdout = config.dump_header.as_deref() == Some("-");

    let mut current_url = initial_url.clone();
    let mut io_buf = IoBuf::with_capacity(DEFAULT_IO_BUF_CAPACITY);
    let mut req_buf = Vec::with_capacity(512);
    let mut redirects = 0usize;
    let mut digest_retried = false;
    let mut digest_auth_header: Option<String> = None;
    let mut proxy_digest_retried = false;
    let mut proxy_digest_header: Option<String> = None;
    let mut reusable_conn: Option<ReusableConn> = None;
    let decode_limits = encoding::default_decode_limits();

    loop {
        stats.request_method = method.clone();
        stats.content_type.clear();
        if config.ai_mode {
            stats.response_headers.clear();
        }
        stats.scheme = if current_url.is_https() {
            "https"
        } else {
            "http"
        };
        stats.final_url = current_url.as_effective_string();
        stats.redirect_count = redirects;
        let allow_auth = initial_url.same_origin(&current_url);
        let cookie_hdr = cookie_jar.cookie_header(&current_url);

        let active_proxy = ProxyConfig::resolve_for_url(
            &current_url,
            config.proxy.as_deref(),
            config.proxy_user.as_deref(),
            config.noproxy.as_deref(),
        )?;
        let http_proxy_forward = active_proxy
            .as_ref()
            .is_some_and(|p| p.uses_http_forwarding(current_url.is_https()));
        let proxy_auth_header = if http_proxy_forward {
            if let Some(ref dig) = proxy_digest_header {
                Some(dig.clone())
            } else if config.proxy_digest {
                None
            } else {
                active_proxy
                    .as_ref()
                    .and_then(ProxyConfig::basic_auth_header)
            }
        } else {
            None
        };

        // 2. Reuse HTTP/1.1 keep-alive OR HTTP/2 connection on same-origin hops.
        let (mut transport, mut h2_state_opt, reused_conn) = match reusable_conn.take() {
            Some(rc) if rc.origin_url.same_origin(&current_url) => {
                (rc.transport, rc.h2_state, true)
            }
            _ => {
                let (tx, is_h2) = open_transport(
                    config,
                    &current_url,
                    active_proxy.as_ref(),
                    deadline,
                    start,
                    stats,
                    session_cache,
                    stderr,
                )?;
                let h2_st = if is_h2 && !http_proxy_forward {
                    Some(H2ConnState::new())
                } else {
                    None
                };
                (tx, h2_st, false)
            }
        };

        stats.pre_transfer_time = start.elapsed();
        let use_h2 = h2_state_opt.is_some();

        // 3. Dispatch HTTP/2 or HTTP/1.x transfer.
        if use_h2 {
            let mut h2_state = h2_state_opt.take().unwrap_or_default();
            stats.protocol_version = "2";
            let is_head = method == "HEAD" || config.head_only;
            let mut redirect_loc: Option<String> = None;
            let mut body_out_status: Option<u16> = None;
            let mut digest_challenge_hdrs: Vec<String> = Vec::new();
            let mut raw_hdrs = Vec::new();
            let mut sink_slot: Option<BodyDecoder<'_, W>> = None;
            let mut header_err: Option<PostieError> = None;
            let mut resume_416_done = false;

            let req_content_len =
                upload_stream_len.or_else(|| body.as_ref().map(|b| b.len() as u64));
            let h2_headers = build_h2_headers(
                config,
                &method,
                &current_url,
                allow_auth,
                basic_auth.as_deref(),
                digest_auth_header.as_deref(),
                cookie_hdr.as_deref(),
                effective_range.as_deref(),
                session_cache.available_dict_header.as_deref(),
                session_cache.dictionary.is_some(),
                req_content_len,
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

            // Stream `-T <path>` directly in 16 KiB chunks over HTTP/2 instead of `fs::read`.
            let mut upload_file = if let Some(ref path) = upload_stream_path {
                Some(
                    File::open(path)
                        .map_err(|e| PostieError::InputRead(format!("cannot open {path}: {e}")))?,
                )
            } else {
                None
            };
            let h2_body = if let Some(ref mut f) = upload_file {
                H2Body::Reader {
                    reader: f,
                    len: upload_stream_len,
                }
            } else if let Some(ref b) = body {
                H2Body::Bytes(b)
            } else {
                H2Body::Empty
            };

            let mut raw_out: Option<&mut W> = Some(&mut *out);
            let sock_opt = transport.try_clone_sock();
            let h2_res = h2::exchange_on_conn(
                &mut transport,
                &mut h2_state,
                &h2_refs,
                h2_body,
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
                        stats.ttfb = start.elapsed();
                        stats.status_code = head.status_code;
                        stats.header_bytes = head.raw_header_bytes;
                        if config.ai_mode {
                            stats.response_headers = head.headers.clone();
                        }
                        if let Some(ct) = head.header("content-type") {
                            stats.content_type = ct.to_string();
                        }
                        if let Some(ra) = head.header("retry-after") {
                            stats.retry_after = parse_retry_after(ra, cookies::now_unix());
                        }
                        for (k, v) in &head.headers {
                            if k.eq_ignore_ascii_case("set-cookie") {
                                cookie_jar.store_set_cookie(v, &current_url);
                            } else if k.eq_ignore_ascii_case("www-authenticate") {
                                digest_challenge_hdrs.push(v.clone());
                            }
                        }

                        let content_encodings: Vec<String> = head
                            .headers_named("content-encoding")
                            .map(str::to_string)
                            .collect();

                        raw_hdrs.clear();
                        if config.include_headers
                            || config.head_only
                            || config.dump_header.is_some()
                        {
                            let _ = write!(raw_hdrs, "HTTP/2 {}\r\n", head.status_code);
                            for (k, v) in &head.headers {
                                let _ = write!(raw_hdrs, "{k}: {v}\r\n");
                            }
                            raw_hdrs.extend_from_slice(b"\r\n");
                        }

                        if config.verbose {
                            let _ = writeln!(stderr, "< HTTP/2 {}", head.status_code);
                            for (k, v) in &head.headers {
                                let _ = writeln!(stderr, "< {k}: {v}");
                            }
                            let _ = writeln!(stderr, "<");
                        }

                        if config.digest_auth
                            && head.status_code == 401
                            && !digest_retried
                            && allow_auth
                            && resolved_creds.is_some()
                            && !digest_challenge_hdrs.is_empty()
                        {
                            return Ok(false);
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
                                    if !config.ai_mode && config.include_headers {
                                        w.write_all(&raw_hdrs)
                                            .map_err(|e| PostieError::OutputWrite(e.to_string()))?;
                                    }
                                    dump_headers_opt(&raw_hdrs, &mut dump_file, dump_to_stdout, w)?;
                                }
                                return Ok(false);
                            }
                        }

                        if resuming_auto {
                            if let Some(offset) = resume_offset {
                                match handle_resume_status(
                                    head.status_code,
                                    head.header("content-range"),
                                    offset,
                                    &mut raw_out,
                                ) {
                                    Ok(true) => {
                                        resume_416_done = true;
                                        return Ok(false);
                                    }
                                    Ok(false) => {}
                                    Err(e) => {
                                        header_err = Some(e);
                                        return Err(header_err.clone().unwrap());
                                    }
                                }
                            }
                        }

                        body_out_status = Some(head.status_code);
                        let is_retryable_h2_status = if config.retry_all_errors {
                            head.status_code >= 400
                        } else {
                            matches!(head.status_code, 408 | 429 | 500 | 502 | 503 | 504)
                        };
                        if suppress_retryable_body && is_retryable_h2_status {
                            return Ok(false);
                        }
                        if config.fail_on_error && head.status_code >= 400 {
                            return Err(PostieError::HttpStatus(head.status_code));
                        }

                        if let Some(w) = raw_out.as_deref_mut() {
                            dump_headers_opt(&raw_hdrs, &mut dump_file, dump_to_stdout, w)?;
                            if !config.ai_mode && (config.include_headers || config.head_only) {
                                w.write_all(&raw_hdrs)
                                    .map_err(|e| PostieError::OutputWrite(e.to_string()))?;
                            }
                        }
                        if is_head || head.status_code == 204 || head.status_code == 304 {
                            return Ok(false);
                        }
                        if let Some(w) = raw_out.take() {
                            sink_slot = Some(BodyDecoder::new(
                                w,
                                &content_encodings,
                                config.compressed,
                                session_cache.dictionary.as_ref(),
                                decode_limits,
                            )?);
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
            );

            let sink_started = sink_slot.is_some();
            if let Some(sink) = sink_slot {
                let fin = sink.finish();
                if h2_res.is_ok() {
                    fin?;
                }
            }

            let (head, body_bytes) = match h2_res {
                Ok(pair) => pair,
                Err(e) => {
                    if let Some(he) = header_err {
                        return Err(he);
                    }
                    // Peer closed the idle reused HTTP/2 connection before replying; reconnect once.
                    if reused_conn
                        && matches!(
                            e,
                            PostieError::EmptyResponse
                                | PostieError::Http2Protocol(_)
                                | PostieError::TransportIo(_)
                        )
                        && !sink_started
                    {
                        if config.verbose {
                            let _ =
                                writeln!(stderr, "* Reused HTTP/2 connection closed; reconnecting");
                        }
                        continue;
                    }
                    return Err(e);
                }
            };
            stats.bytes_received = body_bytes;

            if !head.trailers.is_empty() {
                emit_trailers(
                    &head.trailers,
                    config,
                    &mut dump_file,
                    dump_to_stdout,
                    out,
                    stderr,
                )?;
                stats.trailers = head.trailers;
            }

            if resume_416_done {
                return Ok(());
            }

            if config.digest_auth
                && stats.status_code == 401
                && !digest_retried
                && allow_auth
                && !digest_challenge_hdrs.is_empty()
            {
                if let Some((user, pass)) = resolved_creds.as_ref() {
                    let hdr_refs: Vec<&str> =
                        digest_challenge_hdrs.iter().map(String::as_str).collect();
                    if let Some(chal) = DigestChallenge::select_from_headers(hdr_refs) {
                        digest_auth_header = Some(chal.authorization_header(
                            user,
                            pass,
                            &method,
                            &current_url.path_and_query,
                            1,
                            &generate_cnonce(),
                        ));
                        digest_retried = true;
                        if h2_state.can_reuse() {
                            reusable_conn = Some(ReusableConn {
                                origin_url: current_url.clone(),
                                transport,
                                h2_state: Some(h2_state),
                            });
                        }
                        continue;
                    }
                }
            }

            if let Some(loc) = redirect_loc {
                if redirects >= config.max_redirs {
                    return Err(PostieError::RedirectLimit(config.max_redirs));
                }
                redirects += 1;
                apply_redirect_method(
                    stats.status_code,
                    explicit_method,
                    &mut method,
                    &mut body,
                    &mut upload_stream_path,
                    &mut upload_stream_len,
                    &mut content_type_default,
                    &mut body_stripped_on_redirect,
                );
                let next_url = current_url.resolve_location(&loc)?;
                // Reuse live HTTP/2 connection across same-origin redirects.
                if h2_state.can_reuse() && current_url.same_origin(&next_url) {
                    reusable_conn = Some(ReusableConn {
                        origin_url: current_url.clone(),
                        transport,
                        h2_state: Some(h2_state),
                    });
                }
                current_url = next_url;
                continue;
            }

            if let Some(jar_path) = &config.cookie_jar {
                cookie_jar.save_netscape(jar_path)?;
            }
            if config.fail_with_body && body_out_status.is_some_and(|s| s >= 400) {
                return Err(PostieError::HttpStatus(stats.status_code));
            }
            return Ok(());
        }

        // 4. HTTP/1.x request build and send.
        let req_target_owned = if http_proxy_forward {
            Some(current_url.as_effective_string())
        } else {
            None
        };
        let accept_enc = if config.compressed {
            Some(encoding::accept_encoding_header(
                session_cache.dictionary.is_some(),
            ))
        } else {
            None
        };
        let extras = RequestExtras {
            http10: config.http_version == HttpVersionPref::Http10,
            keep_alive: config.follow_redirects || config.digest_auth || http_proxy_forward,
            request_target: req_target_owned.as_deref(),
            proxy_auth: proxy_auth_header.as_deref(),
            user_agent: config.user_agent.as_deref(),
            referer: config.referer.as_deref(),
            accept_default: prepared.accept_default,
            content_type_default: content_type_default.as_deref(),
            accept_encoding: accept_enc,
            available_dictionary: session_cache.available_dict_header.as_deref(),
            cookie_header: cookie_hdr.as_deref(),
            range_header: effective_range.as_deref(),
            auth_header_override: digest_auth_header.as_deref(),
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
            let retry_after = parsed
                .header("Retry-After")
                .and_then(|v| parse_retry_after(v, cookies::now_unix()));
            let www_auth: Vec<String> = parsed
                .headers_named("WWW-Authenticate")
                .map(str::to_string)
                .collect();
            let proxy_auth: Vec<String> = parsed
                .headers_named("Proxy-Authenticate")
                .map(str::to_string)
                .collect();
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
            let content_range = parsed.header("Content-Range").map(str::to_string);
            let content_encodings: Vec<String> = parsed
                .headers_named("Content-Encoding")
                .map(str::to_string)
                .collect();
            let captured_headers: Vec<(String, String)> = if config.ai_mode {
                parsed
                    .headers
                    .iter()
                    .map(|h| (h.name.to_string(), h.value.to_string()))
                    .collect()
            } else {
                Vec::new()
            };
            break Ok((
                status,
                end,
                http_ver,
                content_length,
                is_chunked,
                should_close,
                location,
                content_range,
                content_encodings,
                retry_after,
                www_auth,
                proxy_auth,
                captured_headers,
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
            content_range,
            content_encodings,
            retry_after,
            www_auth,
            proxy_auth,
            captured_headers,
        ) = match read_res {
            Ok(tuple) => tuple,
            Err(PostieError::EmptyResponse | PostieError::TransportIo(_)) if reused_conn => {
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

        stats.status_code = status;
        stats.protocol_version = http_ver;
        stats.header_bytes = header_end as u64;
        stats.retry_after = retry_after;
        if config.ai_mode {
            stats.response_headers = captured_headers;
        }
        if let Some(ref loc) = location {
            stats.redirect_url = current_url
                .resolve_location(loc)
                .map_or_else(|_| loc.clone(), |u| u.as_effective_string());
        }

        // 5a. Handle RFC 7616 Proxy-Authenticate: Digest challenge on 407 (HTTP forwarding proxy).
        if http_proxy_forward && status == 407 && !proxy_digest_retried && !proxy_auth.is_empty() {
            if let Some((p_user, p_pass)) = active_proxy.as_ref().and_then(ProxyConfig::credentials)
            {
                let hdr_refs: Vec<&str> = proxy_auth.iter().map(String::as_str).collect();
                if let Some(chal) = DigestChallenge::select_from_headers(hdr_refs) {
                    let target_uri = current_url.as_effective_string();
                    proxy_digest_header = Some(chal.authorization_header(
                        p_user,
                        p_pass,
                        &method,
                        &target_uri,
                        1,
                        &generate_cnonce(),
                    ));
                    proxy_digest_retried = true;
                    io_buf.consume(header_end);
                    if !should_close && method != "HEAD" {
                        let mut sink = io::sink();
                        let drained = if is_chunked {
                            stream_chunked(&mut transport, &mut io_buf, &mut sink, deadline).is_ok()
                        } else if let Some(expected) = content_length {
                            expected <= 65_536
                                && stream_fixed(
                                    &mut transport,
                                    &mut io_buf,
                                    &mut sink,
                                    expected,
                                    deadline,
                                )
                                .is_ok()
                        } else {
                            false
                        };
                        if drained {
                            reusable_conn = Some(ReusableConn {
                                origin_url: current_url.clone(),
                                transport,
                                h2_state: None,
                            });
                        }
                    }
                    continue;
                }
            }
        }

        // 5b. Handle RFC 7616 HTTP Digest challenge on 401.
        if config.digest_auth
            && status == 401
            && !digest_retried
            && allow_auth
            && !www_auth.is_empty()
        {
            if let Some((user, pass)) = resolved_creds.as_ref() {
                let hdr_refs: Vec<&str> = www_auth.iter().map(String::as_str).collect();
                if let Some(chal) = DigestChallenge::select_from_headers(hdr_refs) {
                    digest_auth_header = Some(chal.authorization_header(
                        user,
                        pass,
                        &method,
                        &current_url.path_and_query,
                        1,
                        &generate_cnonce(),
                    ));
                    digest_retried = true;
                    io_buf.consume(header_end);
                    if !should_close && method != "HEAD" {
                        let mut sink = io::sink();
                        let drained = if is_chunked {
                            stream_chunked(&mut transport, &mut io_buf, &mut sink, deadline).is_ok()
                        } else if let Some(expected) = content_length {
                            expected <= 65_536
                                && stream_fixed(
                                    &mut transport,
                                    &mut io_buf,
                                    &mut sink,
                                    expected,
                                    deadline,
                                )
                                .is_ok()
                        } else {
                            false
                        };
                        if drained {
                            reusable_conn = Some(ReusableConn {
                                origin_url: current_url.clone(),
                                transport,
                                h2_state: None,
                            });
                        }
                    }
                    continue;
                }
            }
        }

        // 6. Follow redirects (-L) with RFC 9110 method switching and keep-alive reuse.
        if config.follow_redirects
            && matches!(status, 301 | 302 | 303 | 307 | 308)
            && location.is_some()
        {
            if redirects >= config.max_redirs {
                return Err(PostieError::RedirectLimit(config.max_redirs));
            }
            redirects += 1;
            let loc = location.unwrap_or_default();
            let next_url = current_url.resolve_location(&loc)?;
            stats.redirect_url = next_url.as_effective_string();

            let raw_hdr = &io_buf.filled()[..header_end];
            if !config.ai_mode && config.include_headers {
                out.write_all(raw_hdr)
                    .map_err(|e| PostieError::OutputWrite(e.to_string()))?;
            }
            dump_headers_opt(raw_hdr, &mut dump_file, dump_to_stdout, out)?;
            io_buf.consume(header_end);

            if !should_close && current_url.same_origin(&next_url) && method != "HEAD" {
                let mut sink = io::sink();
                let drained = if is_chunked {
                    stream_chunked(&mut transport, &mut io_buf, &mut sink, deadline).is_ok()
                } else if let Some(expected) = content_length {
                    expected <= 65_536
                        && stream_fixed(&mut transport, &mut io_buf, &mut sink, expected, deadline)
                            .is_ok()
                } else {
                    false
                };
                if drained {
                    reusable_conn = Some(ReusableConn {
                        origin_url: current_url.clone(),
                        transport,
                        h2_state: None,
                    });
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

        // 7. Handle -C - resume status codes (206 append, 200 truncate, 416 already done).
        if resuming_auto {
            if let Some(offset) = resume_offset {
                let mut out_opt = Some(&mut *out);
                if handle_resume_status(status, content_range.as_deref(), offset, &mut out_opt)? {
                    return Ok(());
                }
            }
        }

        // 8. Suppress retryable error output before emitting headers or body.
        let is_retryable_h1_status = if config.retry_all_errors {
            status >= 400
        } else {
            matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
        };
        if suppress_retryable_body && is_retryable_h1_status {
            return Ok(());
        }
        if config.fail_on_error && status >= 400 {
            return Err(PostieError::HttpStatus(status));
        }

        let raw_hdr = &io_buf.filled()[..header_end];
        dump_headers_opt(raw_hdr, &mut dump_file, dump_to_stdout, out)?;
        if !config.ai_mode && (config.include_headers || config.head_only) {
            out.write_all(raw_hdr)
                .map_err(|e| PostieError::OutputWrite(e.to_string()))?;
        }
        io_buf.consume(header_end);

        // 9. Skip body on HEAD, 204, or 304 regardless of Content-Length.
        if method == "HEAD" || config.head_only || status == 204 || status == 304 {
            if let Some(jar_path) = &config.cookie_jar {
                cookie_jar.save_netscape(jar_path)?;
            }
            if config.fail_with_body && status >= 400 {
                return Err(PostieError::HttpStatus(status));
            }
            return Ok(());
        }

        // 10. Stream response body through `sqwsh::http` decoder chain and emit trailers.
        let mut bw = BodyDecoder::new(
            out,
            &content_encodings,
            config.compressed,
            session_cache.dictionary.as_ref(),
            decode_limits,
        )?;
        let (bytes, trailers) = if is_chunked {
            stream_chunked_bw(&mut transport, &mut io_buf, &mut bw, deadline)?
        } else if let Some(expected) = content_length {
            (
                stream_fixed_bw(&mut transport, &mut io_buf, &mut bw, expected, deadline)?,
                Vec::new(),
            )
        } else {
            (
                stream_to_eof_bw(&mut transport, &mut io_buf, &mut bw, deadline)?,
                Vec::new(),
            )
        };
        bw.finish()?;
        stats.bytes_received = bytes;

        if !trailers.is_empty() {
            emit_trailers(
                &trailers,
                config,
                &mut dump_file,
                dump_to_stdout,
                out,
                stderr,
            )?;
            stats.trailers = trailers;
        }

        if let Some(jar_path) = &config.cookie_jar {
            cookie_jar.save_netscape(jar_path)?;
        }
        if config.fail_with_body && status >= 400 {
            return Err(PostieError::HttpStatus(status));
        }
        return Ok(());
    }
}

fn handle_resume_status<W: TransferSink>(
    status: u16,
    content_range: Option<&str>,
    offset: u64,
    out: &mut Option<&mut W>,
) -> Result<bool, PostieError> {
    match status {
        206 => {
            if let Some(cr) = content_range {
                let expected_prefix = format!("bytes {offset}-");
                if !cr.trim().to_ascii_lowercase().starts_with(&expected_prefix) {
                    return Err(PostieError::RangeUnsatisfiable(format!(
                        "unexpected Content-Range '{cr}' for resume offset {offset}"
                    )));
                }
            }
            if let Some(w) = out.as_deref_mut() {
                w.prepare_resume_append(offset)
                    .map_err(|e| PostieError::OutputWrite(e.to_string()))?;
            }
            Ok(false)
        }
        200 => {
            if let Some(w) = out.as_deref_mut() {
                w.prepare_truncate_restart()
                    .map_err(|e| PostieError::OutputWrite(e.to_string()))?;
            }
            Ok(false)
        }
        416 => {
            let expected_complete = format!("bytes */{offset}");
            if content_range.is_some_and(|cr| cr.trim().eq_ignore_ascii_case(&expected_complete)) {
                return Ok(true);
            }
            Err(PostieError::RangeUnsatisfiable(format!(
                "HTTP 416 Range Not Satisfiable at offset {offset}"
            )))
        }
        _ => Ok(false),
    }
}

fn emit_trailers<W: Write, E: Write>(
    trailers: &[(String, String)],
    config: &Config,
    dump_file: &mut Option<File>,
    dump_to_stdout: bool,
    out: &mut W,
    stderr: &mut E,
) -> Result<(), PostieError> {
    let mut raw = Vec::new();
    for (k, v) in trailers {
        raw.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        if config.verbose {
            let _ = writeln!(stderr, "< {k}: {v}");
        }
    }
    dump_headers_opt(&raw, dump_file, dump_to_stdout, out)?;
    if !config.ai_mode && config.include_headers {
        out.write_all(&raw)
            .map_err(|e| PostieError::OutputWrite(e.to_string()))?;
    }
    Ok(())
}

fn resolve_credentials(
    config: &Config,
    url: &Url,
) -> Result<Option<(String, String)>, PostieError> {
    if let Some(u) = config.user.as_deref().or(url.userinfo.as_deref()) {
        return Ok(Some(match u.split_once(':') {
            Some((user, pass)) => (user.to_string(), pass.to_string()),
            None => (u.to_string(), String::new()),
        }));
    }
    if config.netrc {
        return netrc::lookup_credentials(url.socket_host(), config.netrc_file.as_deref());
    }
    Ok(None)
}

fn dump_headers_opt<W: Write>(
    raw: &[u8],
    dump_file: &mut Option<File>,
    dump_to_stdout: bool,
    out: &mut W,
) -> Result<(), PostieError> {
    if let Some(f) = dump_file.as_mut() {
        f.write_all(raw)
            .map_err(|e| PostieError::OutputWrite(e.to_string()))?;
    } else if dump_to_stdout {
        out.write_all(raw)
            .map_err(|e| PostieError::OutputWrite(e.to_string()))?;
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
                    let data = fs::read(path)
                        .map_err(|e| PostieError::InputRead(format!("cannot read {path}: {e}")))?;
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
                .map_err(|e| PostieError::InputRead(format!("failed reading stdin: {e}")))?;
            body = Some(buf);
        } else {
            let meta = fs::metadata(path)
                .map_err(|e| PostieError::InputRead(format!("cannot stat {path}: {e}")))?;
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
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn build_h2_headers(
    config: &Config,
    method: &str,
    url: &Url,
    allow_auth: bool,
    basic_auth: Option<&str>,
    digest_auth: Option<&str>,
    cookie_hdr: Option<&str>,
    range_hdr: Option<&str>,
    available_dict: Option<&str>,
    has_dict: bool,
    content_len: Option<u64>,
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
        out.push((
            "accept-encoding".to_string(),
            encoding::accept_encoding_header(has_dict).to_string(),
        ));
    }
    if let Some(ad) = available_dict {
        out.push(("available-dictionary".to_string(), ad.to_string()));
    }
    if !has_range {
        if let Some(r) = range_hdr {
            out.push(("range".to_string(), format!("bytes={r}")));
        }
    }
    if !has_cookie {
        if let Some(c) = cookie_hdr {
            out.push(("cookie".to_string(), c.to_string()));
        }
    }
    if allow_auth && !has_auth {
        if let Some(d) = digest_auth {
            out.push(("authorization".to_string(), d.to_string()));
        } else if let Some(enc) = basic_auth {
            out.push(("authorization".to_string(), format!("Basic {enc}")));
        }
    }
    if let Some(len) = content_len {
        if !has_ct {
            if let Some(ct) = content_type_default {
                out.push(("content-type".to_string(), ct.to_string()));
            }
        }
        if !has_cl {
            out.push(("content-length".to_string(), len.to_string()));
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

#[allow(clippy::too_many_arguments)]
fn open_transport<E: Write>(
    config: &Config,
    url: &Url,
    proxy: Option<&ProxyConfig>,
    deadline: Option<Instant>,
    start: Instant,
    stats: &mut TransferStats,
    session_cache: &mut SessionCache,
    stderr: &mut E,
) -> Result<(Transport, bool), PostieError> {
    // 1. Proxy path (HTTP forwarding, HTTP/HTTPS CONNECT tunnel, or SOCKS5/SOCKS5H).
    if let Some(px) = proxy {
        let (mut tcp, peer) = px.connect_tcp(config.connect_timeout, deadline)?;
        stats.dns_time = start.elapsed();
        stats.connect_time = start.elapsed();
        stats.remote_ip = peer.ip().to_string();
        stats.remote_port = peer.port();
        if config.verbose {
            let _ = writeln!(
                stderr,
                "* Connected to proxy {} ({peer}) for {}:{}",
                px.host, url.host, url.port
            );
        }

        let timeout = remaining_timeout(deadline)?;
        let _ = tcp.set_read_timeout(timeout);
        let _ = tcp.set_write_timeout(timeout);

        match px.scheme {
            crate::proxy::ProxyScheme::Http => {
                if !url.is_https() {
                    let use_h2c = false;
                    return Ok((Transport::Plain(tcp), use_h2c));
                }
                let initial_auth = if config.proxy_digest {
                    None
                } else {
                    px.basic_auth_header()
                };
                match crate::proxy::http_connect_tunnel_tcp(
                    &mut tcp,
                    url.socket_host(),
                    url.port,
                    initial_auth.as_deref(),
                )? {
                    crate::proxy::ConnectOutcome::Established => {}
                    crate::proxy::ConnectOutcome::DigestChallenge(chal) => {
                        let Some((p_user, p_pass)) = px.credentials() else {
                            return Err(PostieError::ConnectFailed(
                                "proxy CONNECT requires Digest credentials".into(),
                            ));
                        };
                        let authority =
                            crate::proxy::format_connect_authority(url.socket_host(), url.port);
                        let digest_hdr = chal.authorization_header(
                            p_user,
                            p_pass,
                            "CONNECT",
                            &authority,
                            1,
                            &generate_cnonce(),
                        );
                        drop(tcp);
                        let (mut retry_tcp, _) =
                            px.connect_tcp(config.connect_timeout, deadline)?;
                        let timeout = remaining_timeout(deadline)?;
                        let _ = retry_tcp.set_read_timeout(timeout);
                        let _ = retry_tcp.set_write_timeout(timeout);
                        match crate::proxy::http_connect_tunnel_tcp(
                            &mut retry_tcp,
                            url.socket_host(),
                            url.port,
                            Some(&digest_hdr),
                        )? {
                            crate::proxy::ConnectOutcome::Established => tcp = retry_tcp,
                            crate::proxy::ConnectOutcome::DigestChallenge(_) => {
                                return Err(PostieError::ConnectFailed(
                                    "proxy CONNECT Digest authentication rejected (HTTP 407)"
                                        .into(),
                                ));
                            }
                        }
                    }
                }
                let tls_cfg = session_cache.get_or_build_tls(config)?;
                let session =
                    tls::connect_tls_with_config(tcp, url.socket_host(), tls_cfg, deadline)?;
                stats.tls_time = start.elapsed();
                let use_h2 = session.negotiated_h2
                    || config.http_version == HttpVersionPref::Http2PriorKnowledge;
                return Ok((Transport::Tls(session.stream), use_h2));
            }
            crate::proxy::ProxyScheme::Https => {
                let tls_cfg = session_cache.get_or_build_tls(config)?;
                let proxy_tls =
                    tls::connect_tls_with_config(tcp, &px.host, Arc::clone(&tls_cfg), deadline)?;
                let mut inner = proxy_tls.stream;
                if !url.is_https() {
                    stats.tls_time = start.elapsed();
                    return Ok((Transport::Tls(inner), false));
                }
                let initial_auth = if config.proxy_digest {
                    None
                } else {
                    px.basic_auth_header()
                };
                match crate::proxy::http_connect_tunnel(
                    inner.as_mut(),
                    url.socket_host(),
                    url.port,
                    initial_auth.as_deref(),
                )? {
                    crate::proxy::ConnectOutcome::Established => {}
                    crate::proxy::ConnectOutcome::DigestChallenge(chal) => {
                        let Some((p_user, p_pass)) = px.credentials() else {
                            return Err(PostieError::ConnectFailed(
                                "proxy CONNECT requires Digest credentials".into(),
                            ));
                        };
                        let authority =
                            crate::proxy::format_connect_authority(url.socket_host(), url.port);
                        let digest_hdr = chal.authorization_header(
                            p_user,
                            p_pass,
                            "CONNECT",
                            &authority,
                            1,
                            &generate_cnonce(),
                        );
                        drop(inner);
                        let (retry_tcp, _) = px.connect_tcp(config.connect_timeout, deadline)?;
                        let timeout = remaining_timeout(deadline)?;
                        let _ = retry_tcp.set_read_timeout(timeout);
                        let _ = retry_tcp.set_write_timeout(timeout);
                        let mut retry_inner = tls::connect_tls_with_config(
                            retry_tcp,
                            &px.host,
                            Arc::clone(&tls_cfg),
                            deadline,
                        )?
                        .stream;
                        match crate::proxy::http_connect_tunnel(
                            retry_inner.as_mut(),
                            url.socket_host(),
                            url.port,
                            Some(&digest_hdr),
                        )? {
                            crate::proxy::ConnectOutcome::Established => inner = retry_inner,
                            crate::proxy::ConnectOutcome::DigestChallenge(_) => {
                                return Err(PostieError::ConnectFailed(
                                    "proxy CONNECT Digest authentication rejected (HTTP 407)"
                                        .into(),
                                ));
                            }
                        }
                    }
                }
                let target_session = tls::connect_tls_stream_with_config(
                    inner,
                    url.socket_host(),
                    tls_cfg,
                    deadline,
                    |s, t| {
                        let _ = s.sock.set_read_timeout(t);
                        let _ = s.sock.set_write_timeout(t);
                    },
                )?;
                stats.tls_time = start.elapsed();
                let use_h2 = target_session.negotiated_h2
                    || config.http_version == HttpVersionPref::Http2PriorKnowledge;
                return Ok((Transport::TlsOverTls(target_session.stream), use_h2));
            }
            crate::proxy::ProxyScheme::Socks5 | crate::proxy::ProxyScheme::Socks5h => {
                let remote_dns = px.scheme == crate::proxy::ProxyScheme::Socks5h;
                crate::proxy::socks5_handshake(
                    &mut tcp,
                    url.socket_host(),
                    url.port,
                    remote_dns,
                    px.userinfo.as_deref(),
                )?;
                if !url.is_https() {
                    let use_h2c = config.http_version == HttpVersionPref::Http2PriorKnowledge;
                    return Ok((Transport::Plain(tcp), use_h2c));
                }
                let tls_cfg = session_cache.get_or_build_tls(config)?;
                let session =
                    tls::connect_tls_with_config(tcp, url.socket_host(), tls_cfg, deadline)?;
                stats.tls_time = start.elapsed();
                let use_h2 = session.negotiated_h2
                    || config.http_version == HttpVersionPref::Http2PriorKnowledge;
                return Ok((Transport::Tls(session.stream), use_h2));
            }
        }
    }

    // 2. Direct path: --resolve or system DNS, followed by Happy Eyeballs v2 (RFC 8305).
    let addrs = resolve_addrs(config, url)?;
    stats.dns_time = start.elapsed();

    if config.verbose {
        let _ = writeln!(
            stderr,
            "* Resolved {}:{} -> {:?}",
            url.host, url.port, addrs
        );
    }

    let (tcp, peer) = eyeballs::connect_happy_eyeballs(&addrs, config.connect_timeout, deadline)?;
    stats.connect_time = start.elapsed();
    stats.remote_ip = peer.ip().to_string();
    stats.remote_port = peer.port();

    if config.verbose {
        let _ = writeln!(stderr, "* Connected to {} ({})", url.host, peer);
    }

    // 3. Plain HTTP never touches rustls; HTTPS reuses the session-level `Arc<ClientConfig>`.
    if !url.is_https() {
        let use_h2c = config.http_version == HttpVersionPref::Http2PriorKnowledge;
        return Ok((Transport::Plain(tcp), use_h2c));
    }

    let tls_cfg = session_cache.get_or_build_tls(config)?;
    let session = tls::connect_tls_with_config(tcp, url.socket_host(), tls_cfg, deadline)?;
    stats.tls_time = start.elapsed();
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
        .map_err(|_| PostieError::DnsFailed(url.host.clone()))?
        .filter(|sa| matches_ip_version(sa.ip(), config.ip_version))
        .collect();
    if addrs.is_empty() {
        return Err(PostieError::DnsFailed(url.host.clone()));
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

fn remaining_timeout(deadline: Option<Instant>) -> Result<Option<Duration>, PostieError> {
    match deadline {
        Some(dl) => {
            let now = Instant::now();
            if now >= dl {
                Err(PostieError::Timeout("deadline reached".into()))
            } else {
                Ok(Some(dl - now))
            }
        }
        None => Ok(None),
    }
}

/// Returns `Some(rem)` only when socket timeout should be refreshed (throttled to <=4/sec
/// until the final second) while always enforcing exact deadline expiry.
fn throttled_timeout(
    deadline: Option<Instant>,
    last_applied: &mut Option<Instant>,
) -> Result<Option<Option<Duration>>, PostieError> {
    let Some(dl) = deadline else {
        return Ok(None);
    };
    let now = Instant::now();
    if now >= dl {
        return Err(PostieError::Timeout("deadline reached".into()));
    }
    let rem = dl - now;
    let should_update = match *last_applied {
        None => true,
        Some(prev) => {
            let interval = if rem <= Duration::from_secs(1) {
                Duration::from_millis(50)
            } else {
                Duration::from_millis(250)
            };
            now.saturating_duration_since(prev) >= interval
        }
    };
    if should_update {
        *last_applied = Some(now);
        Ok(Some(Some(rem)))
    } else {
        Ok(None)
    }
}

fn write_all_deadline(
    stream: &mut Transport,
    mut data: &[u8],
    deadline: Option<Instant>,
) -> Result<(), PostieError> {
    let mut last_applied = None;
    write_all_deadline_throttled(stream, &mut data, deadline, &mut last_applied)
}

fn write_all_deadline_throttled(
    stream: &mut Transport,
    data: &mut &[u8],
    deadline: Option<Instant>,
    last_applied: &mut Option<Instant>,
) -> Result<(), PostieError> {
    while !data.is_empty() {
        if let Some(timeout) = throttled_timeout(deadline, last_applied)? {
            stream.set_write_timeout(timeout);
        }
        match stream.write(data) {
            Ok(0) => {
                return Err(PostieError::TransportIo(
                    "connection closed during send".into(),
                ));
            }
            Ok(n) => *data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(PostieError::Timeout("send timed out".into()));
            }
            Err(e) => return Err(PostieError::TransportIo(e.to_string())),
        }
    }
    Ok(())
}

fn stream_file_upload(
    stream: &mut Transport,
    path: &str,
    deadline: Option<Instant>,
) -> Result<(), PostieError> {
    let mut file =
        File::open(path).map_err(|e| PostieError::InputRead(format!("cannot open {path}: {e}")))?;
    let mut buf = [0u8; 64 * 1024];
    let mut last_applied = None;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| PostieError::InputRead(format!("failed reading {path}: {e}")))?;
        if n == 0 {
            break;
        }
        let mut slice = &buf[..n];
        write_all_deadline_throttled(stream, &mut slice, deadline, &mut last_applied)?;
    }
    Ok(())
}

fn read_more_deadline(
    stream: &mut Transport,
    io_buf: &mut IoBuf,
    deadline: Option<Instant>,
    last_applied: &mut Option<Instant>,
    allow_grow: bool,
) -> Result<usize, PostieError> {
    loop {
        if let Some(timeout) = throttled_timeout(deadline, last_applied)? {
            stream.set_read_timeout(timeout);
        }
        match io_buf.read_more(stream, allow_grow) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(PostieError::Timeout("receive timed out".into()));
            }
            Err(e) => return Err(PostieError::TransportIo(e.to_string())),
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
    let mut last_applied = None;
    let mut scan_from = 0usize;
    loop {
        let filled = io_buf.filled();
        if let Some(rel_end) = find_header_end(&filled[scan_from..]) {
            if !recorded_ttfb {
                stats.ttfb = start.elapsed();
            }
            return Ok(scan_from + rel_end);
        }
        // Preserve up to 3 trailing bytes in case `\r\n\r\n` straddles two TCP reads.
        scan_from = filled.len().saturating_sub(3);
        let n = read_more_deadline(stream, io_buf, deadline, &mut last_applied, true)?;
        if n > 0 && !recorded_ttfb {
            stats.ttfb = start.elapsed();
            recorded_ttfb = true;
        }
        if n == 0 {
            if io_buf.filled().is_empty() {
                return Err(PostieError::EmptyResponse);
            }
            return Err(PostieError::TransportIo(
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
    let mut last_applied = None;
    loop {
        if !io_buf.filled().is_empty() {
            let consumed = decoder.decode(io_buf.filled(), out)?;
            io_buf.consume(consumed);
            if decoder.is_done() {
                return Ok(decoder.decoded_bytes());
            }
        }
        let n = read_more_deadline(stream, io_buf, deadline, &mut last_applied, false)?;
        if n == 0 {
            if decoder.is_done() {
                return Ok(decoder.decoded_bytes());
            }
            return Err(PostieError::TransportIo(
                "premature EOF in chunked body".into(),
            ));
        }
    }
}

struct BodyDecoderAdapter<'a, 'b, W: Write> {
    inner: &'a mut BodyDecoder<'b, W>,
    err: Option<PostieError>,
}

impl<W: Write> Write for BodyDecoderAdapter<'_, '_, W> {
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
    bw: &mut BodyDecoder<'_, W>,
    deadline: Option<Instant>,
) -> Result<(u64, Vec<(String, String)>), PostieError> {
    let mut decoder = ChunkDecoder::new();
    let mut last_applied = None;
    loop {
        if !io_buf.filled().is_empty() {
            let mut adapter = BodyDecoderAdapter {
                inner: bw,
                err: None,
            };
            let res = decoder.decode(io_buf.filled(), &mut adapter);
            let saved_err = adapter.err.take();
            match res {
                Ok(consumed) => {
                    io_buf.consume(consumed);
                    if decoder.is_done() {
                        return Ok((decoder.decoded_bytes(), decoder.take_trailers()));
                    }
                }
                Err(e) => return Err(saved_err.unwrap_or(e)),
            }
        }
        let n = read_more_deadline(stream, io_buf, deadline, &mut last_applied, false)?;
        if n == 0 {
            if decoder.is_done() {
                return Ok((decoder.decoded_bytes(), decoder.take_trailers()));
            }
            return Err(PostieError::TransportIo(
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
    let mut bw = BodyDecoder::new(out, &[], false, None, encoding::default_decode_limits())?;
    stream_fixed_bw(stream, io_buf, &mut bw, expected, deadline)
}

fn stream_fixed_bw<W: Write>(
    stream: &mut Transport,
    io_buf: &mut IoBuf,
    bw: &mut BodyDecoder<'_, W>,
    expected: u64,
    deadline: Option<Instant>,
) -> Result<u64, PostieError> {
    let mut remaining = expected;
    let mut written = 0u64;
    let mut last_applied = None;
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
        let n = read_more_deadline(stream, io_buf, deadline, &mut last_applied, false)?;
        if n == 0 {
            return Err(PostieError::TransportIo(
                "premature EOF before Content-Length".into(),
            ));
        }
    }
    Ok(written)
}

fn stream_to_eof_bw<W: Write>(
    stream: &mut Transport,
    io_buf: &mut IoBuf,
    bw: &mut BodyDecoder<'_, W>,
    deadline: Option<Instant>,
) -> Result<u64, PostieError> {
    let mut written = 0u64;
    let mut last_applied = None;
    loop {
        if !io_buf.filled().is_empty() {
            let len = io_buf.filled().len();
            bw.write_bytes(io_buf.filled())?;
            written += len as u64;
            io_buf.consume(len);
            continue;
        }
        let n = read_more_deadline(stream, io_buf, deadline, &mut last_applied, false)?;
        if n == 0 {
            return Ok(written);
        }
    }
}
