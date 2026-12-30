//! Compact agent-readable (`--ai`) HTTP probe formatter and bounded body capture for `postie`.

use std::collections::VecDeque;
use std::fmt::Write as _;

use crate::cli::Config;
use crate::writeout::TransferStats;

pub const DEFAULT_AI_TOP: usize = 25;
pub const DEFAULT_AI_MAX_BODY: usize = 512;

const HEADER_VALUE_CAP: usize = 256;
const URL_CAP: usize = 256;
const MIN_CAPTURE_SLICE: usize = 4096;
const MAX_CAPTURE_SLICE: usize = 128 * 1024;

/// Bounded head+tail body capture for `--ai` previews so large responses never bloat memory
/// while still supporting 60/40 middle-truncation (`head~tail`).
#[derive(Debug, Clone)]
pub struct AiBodyCapture {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    head_cap: usize,
    tail_cap: usize,
    total_bytes: u64,
    overflowed: bool,
    saw_nul: bool,
}

impl AiBodyCapture {
    #[must_use]
    pub fn new(max_body_chars: usize) -> Self {
        let slice_cap = max_body_chars
            .saturating_mul(4)
            .clamp(MIN_CAPTURE_SLICE, MAX_CAPTURE_SLICE);
        Self {
            head: Vec::new(),
            tail: VecDeque::new(),
            head_cap: slice_cap,
            tail_cap: slice_cap,
            total_bytes: 0,
            overflowed: false,
            saw_nul: false,
        }
    }

    pub fn push(&mut self, buf: &[u8]) {
        if buf.is_empty() {
            return;
        }
        if buf.contains(&0) {
            self.saw_nul = true;
        }
        self.total_bytes = self.total_bytes.saturating_add(buf.len() as u64);

        let mut rem = buf;
        if self.head.len() < self.head_cap {
            let take = (self.head_cap - self.head.len()).min(rem.len());
            self.head.extend_from_slice(&rem[..take]);
            rem = &rem[take..];
        }
        if rem.is_empty() {
            return;
        }
        if self.tail_cap == 0 {
            self.overflowed = true;
            return;
        }
        if rem.len() >= self.tail_cap {
            if !self.tail.is_empty() || rem.len() > self.tail_cap {
                self.overflowed = true;
            }
            self.tail.clear();
            self.tail.extend(&rem[rem.len() - self.tail_cap..]);
            return;
        }
        let excess = self
            .tail
            .len()
            .saturating_add(rem.len())
            .saturating_sub(self.tail_cap);
        if excess > 0 {
            self.overflowed = true;
            for _ in 0..excess {
                let _ = self.tail.pop_front();
            }
        }
        self.tail.extend(rem);
    }

    pub fn reset(&mut self) {
        self.head.clear();
        self.tail.clear();
        self.total_bytes = 0;
        self.overflowed = false;
        self.saw_nul = false;
    }

    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Classifies whether the captured response body is binary using `Content-Type` and byte heuristics.
    #[must_use]
    pub fn is_binary(&self, content_type: &str) -> bool {
        if self.total_bytes == 0 {
            return false;
        }
        let essence = content_type_essence(content_type);
        if is_explicitly_binary_ct(&essence) {
            return true;
        }
        if self.saw_nul {
            return true;
        }
        let sample_len = self.head.len().min(4096);
        let sample = &self.head[..sample_len];
        let ctrl_count = sample
            .iter()
            .filter(|&&b| {
                (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c | 0x1b)) || b == 0x7f
            })
            .count();

        if is_explicitly_text_ct(&essence) {
            return sample_len > 0 && ctrl_count.saturating_mul(10) > sample_len.saturating_mul(3);
        }

        // Unknown or missing Content-Type: require valid UTF-8 (allowing a split trailing sequence)
        // and low non-whitespace control byte density.
        let valid_utf8 = is_utf8_prefix(sample, self.total_bytes > sample_len as u64);
        !valid_utf8 || (sample_len > 0 && ctrl_count.saturating_mul(10) >= sample_len)
    }

    /// Builds a sanitized single-line 60/40 middle-truncated body preview.
    /// Returns `(preview, preview_chars, was_truncated, full_sanitized_chars_if_known)`.
    #[must_use]
    pub fn preview(&self, max_chars: usize) -> Option<(String, usize, bool, Option<usize>)> {
        if self.total_bytes == 0 || max_chars == 0 {
            return None;
        }

        if !self.overflowed {
            let mut full = Vec::with_capacity(self.head.len() + self.tail.len());
            full.extend_from_slice(&self.head);
            for &b in &self.tail {
                full.push(b);
            }
            let text = String::from_utf8_lossy(&full);
            let clean = sanitize_single_line(&text);
            let full_chars = clean.chars().count();
            let (preview, truncated) = middle_truncate_clean(&clean, max_chars);
            let preview_chars = preview.chars().count();
            return Some((preview, preview_chars, truncated, Some(full_chars)));
        }

        if max_chars == 1 {
            return Some(("~".to_string(), 1, true, None));
        }

        let head_str = decode_utf8_head(&self.head);
        let tail_bytes: Vec<u8> = self.tail.iter().copied().collect();
        let tail_str = decode_utf8_tail(&tail_bytes);
        let clean_head = sanitize_single_line(&head_str);
        let clean_tail = sanitize_single_line(&tail_str);

        let budget = max_chars - 1;
        let head_len = (budget * 6) / 10;
        let tail_len = budget - head_len;

        let mut out = String::with_capacity(max_chars + 16);
        for ch in clean_head.chars().take(head_len) {
            out.push(ch);
        }
        out.push('~');
        let tail_chars: Vec<char> = clean_tail.chars().collect();
        let start = tail_chars.len().saturating_sub(tail_len);
        for &ch in &tail_chars[start..] {
            out.push(ch);
        }
        let preview_chars = out.chars().count();
        Some((out, preview_chars, true, None))
    }
}

fn is_utf8_prefix(sample: &[u8], truncated: bool) -> bool {
    match std::str::from_utf8(sample) {
        Ok(_) => true,
        Err(e) => truncated && e.error_len().is_none(),
    }
}

fn decode_utf8_head(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(e) if e.error_len().is_none() => {
            String::from_utf8_lossy(&bytes[..e.valid_up_to()]).into_owned()
        }
        Err(_) => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn decode_utf8_tail(bytes: &[u8]) -> String {
    // Skip up to 3 leading UTF-8 continuation bytes (0b10xx_xxxx) after a ring-buffer cut.
    let mut start = 0;
    while start < bytes.len().min(3) && (bytes[start] & 0b1100_0000) == 0b1000_0000 {
        start += 1;
    }
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

fn content_type_essence(raw: &str) -> String {
    let media = raw.split(';').next().unwrap_or("").trim();
    let clean = sanitize_single_line(media);
    clean
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase()
}

fn is_explicitly_text_ct(essence: &str) -> bool {
    essence.starts_with("text/")
        || essence.ends_with("+json")
        || essence.ends_with("+xml")
        || matches!(
            essence,
            "application/json"
                | "application/xml"
                | "application/javascript"
                | "application/ecmascript"
                | "application/x-javascript"
                | "application/x-www-form-urlencoded"
                | "application/xhtml+xml"
                | "application/graphql"
                | "application/yaml"
                | "application/x-yaml"
                | "application/toml"
                | "application/csv"
                | "application/sql"
                | "image/svg+xml"
        )
}

fn is_explicitly_binary_ct(essence: &str) -> bool {
    if essence.is_empty() || essence == "image/svg+xml" {
        return false;
    }
    essence.starts_with("image/")
        || essence.starts_with("audio/")
        || essence.starts_with("video/")
        || essence.starts_with("font/")
        || matches!(
            essence,
            "application/octet-stream"
                | "application/pdf"
                | "application/zip"
                | "application/gzip"
                | "application/x-gzip"
                | "application/zstd"
                | "application/wasm"
                | "application/protobuf"
                | "application/grpc"
                | "application/x-tar"
                | "application/x-bzip2"
                | "application/x-xz"
                | "application/msword"
        )
        || essence.starts_with("application/vnd.ms-")
}

/// Returns true when an HTTP header carries sensitive credentials, cookies, or auth challenges
/// that must be redacted to `REDACTED` in `--ai` output.
#[must_use]
pub fn is_sensitive_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "set-cookie"
            | "set-cookie2"
            | "cookie"
            | "authorization"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "www-authenticate"
            | "authentication-info"
            | "proxy-authentication-info"
            | "x-api-key"
            | "api-key"
            | "apikey"
            | "x-auth-token"
            | "x-access-token"
            | "x-refresh-token"
            | "x-session-token"
            | "x-csrf-token"
            | "x-xsrf-token"
            | "x-amz-security-token"
            | "x-secret"
            | "x-client-secret"
            | "x-token"
    ) {
        return true;
    }
    lower.ends_with("-api-key")
        || lower.ends_with("-apikey")
        || lower.ends_with("-token")
        || lower.ends_with("-secret")
        || lower.ends_with("-password")
        || lower.ends_with("-passwd")
        || lower.ends_with("-credential")
        || lower.ends_with("-credentials")
        || lower.ends_with("-auth")
        || lower.ends_with("-cookie")
}

/// Strips ANSI CSI/OSC sequences and collapses `\t`, `\r`, `\n`, and control characters to single
/// ASCII spaces so untrusted headers or body payloads can never spoof TSV columns or inject lines.
#[must_use]
pub fn sanitize_single_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut prev_ctrl_space = false;

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }

        if ch == '\t' || ch == '\r' || ch == '\n' || ch.is_control() {
            if !prev_ctrl_space {
                out.push(' ');
                prev_ctrl_space = true;
            }
        } else {
            out.push(ch);
            prev_ctrl_space = false;
        }
    }
    out
}

/// Sanitizes `s` to a single line and applies 60/40 middle-truncation (`head~tail`) when its
/// character count exceeds `max_chars` (`0` disables truncation).
#[must_use]
pub fn middle_truncate(s: &str, max_chars: usize) -> (String, bool) {
    let clean = sanitize_single_line(s);
    middle_truncate_clean(&clean, max_chars)
}

fn middle_truncate_clean(clean: &str, max_chars: usize) -> (String, bool) {
    if max_chars == 0 {
        return (clean.to_string(), false);
    }
    let total = clean.chars().count();
    if total <= max_chars {
        return (clean.to_string(), false);
    }
    if max_chars == 1 {
        return ("~".to_string(), true);
    }

    let budget = max_chars - 1;
    let head_len = (budget * 6) / 10;
    let tail_len = budget - head_len;
    let skip_len = total - head_len - tail_len;

    let mut out = String::with_capacity(max_chars + 8);
    let mut iter = clean.chars();
    for _ in 0..head_len {
        if let Some(ch) = iter.next() {
            out.push(ch);
        }
    }
    out.push('~');
    for ch in iter.skip(skip_len) {
        out.push(ch);
    }
    (out, true)
}

fn sanitize_scalar(s: &str, max_chars: usize) -> String {
    let clean = sanitize_single_line(s);
    let compact: String = clean
        .trim()
        .chars()
        .map(|c| if c.is_whitespace() { '_' } else { c })
        .collect();
    let (res, _) = middle_truncate_clean(&compact, max_chars);
    if res.is_empty() {
        "none".to_string()
    } else {
        res
    }
}

/// Formats a single-line `--ai` error message for stderr.
#[must_use]
pub fn format_ai_error(cause: &str) -> String {
    format!("!err postie: {}", sanitize_single_line(cause).trim())
}

/// Formats the complete `--ai` probe summary (`@postie` + `#headers` + optional `#body`).
#[must_use]
pub fn format_ai_response(stats: &TransferStats, body: &AiBodyCapture, config: &Config) -> String {
    let mut out = String::with_capacity(1024);

    let method = if stats.request_method.is_empty() {
        if config.head_only {
            "HEAD"
        } else {
            config.method.as_deref().unwrap_or("GET")
        }
    } else {
        stats.request_method.as_str()
    };
    let method_clean = sanitize_scalar(method, 32);

    let proto = match stats.protocol_version {
        "2" => "h2",
        "1.0" | "1.1" => "h1",
        _ => "none",
    };

    let ms = stats.total_time.as_secs_f64() * 1000.0;
    let ms_clean = if ms.is_finite() { ms } else { 0.0 };

    let body_bytes = if body.total_bytes() > 0 {
        body.total_bytes()
    } else {
        stats.bytes_received
    };

    let ct_essence = content_type_essence(&stats.content_type);
    let ct_label = if ct_essence.is_empty() {
        "none".to_string()
    } else {
        sanitize_scalar(&ct_essence, 96)
    };

    let raw_url = if stats.final_url.is_empty() {
        config.url.as_str()
    } else {
        stats.final_url.as_str()
    };
    let url_clean = sanitize_scalar(raw_url, URL_CAP);
    let is_binary = body.is_binary(&stats.content_type);

    // 1. Summary scalar header
    let _ = write!(
        out,
        "@postie method={method_clean} status={} proto={proto} ms={ms_clean:.1} bytes={body_bytes} ct={ct_label} redirects={} url={url_clean}",
        stats.status_code, stats.redirect_count
    );
    if is_binary {
        out.push_str(" binary=true");
    }
    out.push('\n');

    // 2. Response headers section (auto-redacting sensitive headers)
    let total_hdrs = stats.response_headers.len();
    let shown_hdrs = if config.ai_top == 0 {
        total_hdrs
    } else {
        total_hdrs.min(config.ai_top)
    };
    let _ = writeln!(out, "#headers[{shown_hdrs}/{total_hdrs}]\tname\tvalue");
    for (name, value) in stats.response_headers.iter().take(shown_hdrs) {
        let name_clean = sanitize_single_line(name.trim());
        let val_cell = if is_sensitive_header(name) {
            "REDACTED".to_string()
        } else {
            middle_truncate(value.trim(), HEADER_VALUE_CAP).0
        };
        let _ = writeln!(out, "{name_clean}\t{val_cell}");
    }
    let omitted_hdrs = total_hdrs.saturating_sub(shown_hdrs);
    if omitted_hdrs > 0 {
        let _ = writeln!(
            out,
            "> omitted={omitted_hdrs} next=\"postie --ai --top {total_hdrs} {url_clean}\""
        );
    }

    // 3. Text body preview section (skipped for empty, binary, or --max-body 0)
    if body.total_bytes() > 0 && config.ai_max_body > 0 && !is_binary {
        if let Some((preview, preview_chars, truncated, full_chars)) =
            body.preview(config.ai_max_body)
        {
            let total_bytes = body.total_bytes();
            let _ = writeln!(out, "#body[{preview_chars}/{total_bytes}]\ttext");
            let _ = writeln!(out, "{preview}");
            if truncated {
                let omitted = match full_chars {
                    Some(fc) => fc.saturating_sub(preview_chars).max(1) as u64,
                    None => total_bytes.saturating_sub(preview.len() as u64).max(1),
                };
                let suggested = full_chars
                    .map(|fc| fc as u64)
                    .unwrap_or_else(|| total_bytes.min(65_536));
                let _ = writeln!(
                    out,
                    "> omitted={omitted} next=\"postie --ai --max-body {suggested} {url_clean}\""
                );
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn sample_stats() -> TransferStats {
        TransferStats {
            request_method: "GET".to_string(),
            status_code: 200,
            protocol_version: "2",
            bytes_received: 24,
            content_type: "application/json; charset=utf-8".to_string(),
            final_url: "https://example.com/api/v1".to_string(),
            redirect_count: 1,
            total_time: Duration::from_micros(12_340),
            response_headers: vec![
                (
                    "content-type".into(),
                    "application/json; charset=utf-8".into(),
                ),
                (
                    "set-cookie".into(),
                    "sid=secret_session_val; HttpOnly".into(),
                ),
                ("Authorization".into(), "Bearer supersecret".into()),
                ("X-API-Key".into(), "ak_live_12345".into()),
                ("Proxy-Authenticate".into(), "Digest realm=\"corp\"".into()),
                (
                    "x-custom".into(),
                    "line1\tcol2\r\n\x1b[31mred\x1b[0m".into(),
                ),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn redacts_sensitive_headers_and_sanitizes_values() {
        assert!(is_sensitive_header("set-cookie"));
        assert!(is_sensitive_header("Set-Cookie"));
        assert!(is_sensitive_header("authorization"));
        assert!(is_sensitive_header("X-API-Key"));
        assert!(is_sensitive_header("Proxy-Authenticate"));
        assert!(is_sensitive_header("X-Service-Token"));
        assert!(!is_sensitive_header("content-type"));
        assert!(!is_sensitive_header("strict-transport-security"));
        assert!(!is_sensitive_header("x-request-id"));

        let stats = sample_stats();
        let mut cap = AiBodyCapture::new(512);
        cap.push(b"{\"ok\":true,\"msg\":\"hello\"}");
        let cfg = Config {
            ai_mode: true,
            ..Default::default()
        };
        let out = format_ai_response(&stats, &cap, &cfg);
        assert!(out.starts_with(
            "@postie method=GET status=200 proto=h2 ms=12.3 bytes=25 ct=application/json redirects=1 url=https://example.com/api/v1\n"
        ));
        assert!(out.contains("#headers[6/6]\tname\tvalue\n"));
        assert!(out.contains("set-cookie\tREDACTED\n"));
        assert!(out.contains("Authorization\tREDACTED\n"));
        assert!(out.contains("X-API-Key\tREDACTED\n"));
        assert!(out.contains("Proxy-Authenticate\tREDACTED\n"));
        assert!(!out.contains("secret_session_val"));
        assert!(!out.contains("supersecret"));
        assert!(!out.contains("ak_live_12345"));
        assert!(out.contains("x-custom\tline1 col2 red\n"));
        assert!(out.contains("#body[25/25]\ttext\n{\"ok\":true,\"msg\":\"hello\"}\n"));
        assert!(!out.contains('\x1b'));
    }

    #[test]
    fn middle_truncation_60_40_and_omission_receipts() {
        let mut stats = sample_stats();
        stats.protocol_version = "1.1";
        let mut cap = AiBodyCapture::new(30);
        let body = "HEAD_0123456789_MIDDLE_CONTENT_THAT_IS_CLIPPED_0123456789_TAIL";
        cap.push(body.as_bytes());

        let cfg = Config {
            ai_mode: true,
            ai_top: 2,
            ai_max_body: 30,
            ..Default::default()
        };
        let out = format_ai_response(&stats, &cap, &cfg);
        assert!(out.contains("proto=h1"));
        assert!(out.contains("#headers[2/6]\tname\tvalue\n"));
        assert!(out.contains("> omitted=4 next=\"postie --ai --top 6 "));
        assert!(out.contains("#body[30/62]\ttext\n"));
        // budget=29 -> head=17, tail=12
        let body_line = out
            .lines()
            .skip_while(|l| !l.starts_with("#body["))
            .nth(1)
            .expect("body preview line");
        assert_eq!(body_line.chars().count(), 30);
        assert!(body_line.starts_with("HEAD_0123456789_M"));
        assert!(body_line.contains('~'));
        assert!(body_line.ends_with("3456789_TAIL"));
        assert!(out.contains("> omitted=32 next=\"postie --ai --max-body 62 "));
    }

    #[test]
    fn binary_body_marks_header_and_skips_body_section() {
        let mut stats = sample_stats();
        stats.content_type = "image/png".to_string();
        let mut cap = AiBodyCapture::new(512);
        cap.push(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]);
        let cfg = Config {
            ai_mode: true,
            ..Default::default()
        };
        let out = format_ai_response(&stats, &cap, &cfg);
        assert!(out.lines().next().unwrap().ends_with(" binary=true"));
        assert!(!out.contains("#body["));
    }

    #[test]
    fn max_body_zero_omits_body_preview() {
        let stats = sample_stats();
        let mut cap = AiBodyCapture::new(0);
        cap.push(b"plain text response");
        let cfg = Config {
            ai_mode: true,
            ai_max_body: 0,
            ..Default::default()
        };
        let out = format_ai_response(&stats, &cap, &cfg);
        assert!(!out.contains("#body["));
        assert!(out.contains("bytes=19"));
    }

    #[test]
    fn large_streaming_body_preserves_head_and_tail_bounded() {
        let mut cap = AiBodyCapture::new(40);
        cap.push(b"START_MARKER_");
        let chunk = vec![b'x'; 20_000];
        cap.push(&chunk);
        cap.push(b"_END_MARKER");

        assert!(cap.overflowed);
        let (preview, chars, truncated, full_chars) = cap.preview(40).expect("preview");
        assert!(truncated);
        assert_eq!(chars, 40);
        assert!(full_chars.is_none());
        assert!(preview.starts_with("START_MARKER_"));
        assert!(preview.contains('~'));
        assert!(preview.ends_with("_END_MARKER"));
    }

    #[test]
    fn error_formatting_is_single_line() {
        assert_eq!(
            format_ai_error("DNS lookup failed\nfor\tbad.example"),
            "!err postie: DNS lookup failed for bad.example"
        );
    }
}
