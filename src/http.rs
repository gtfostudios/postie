//! Zero-copy HTTP/1.1 response header parser and request serializer.

use std::fmt::Write as _;

use crate::error::PostieError;
use crate::url::Url;

/// Borrowed HTTP header name/value pair pointing directly into the I/O buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header<'a> {
    pub name: &'a str,
    pub value: &'a str,
}

/// Zero-copy parsed HTTP/1.x response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead<'a> {
    pub version: &'a str,
    pub status_code: u16,
    pub raw_headers: &'a [u8],
    pub headers: Vec<Header<'a>>,
}

impl<'a> ResponseHead<'a> {
    /// Returns the first header value matching `name` (case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&'a str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value)
    }

    /// Returns all header values matching `name` (case-insensitive).
    pub fn headers_named<'b>(&'b self, name: &'b str) -> impl Iterator<Item = &'a str> + 'b {
        self.headers
            .iter()
            .filter(move |h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value)
    }

    /// Parses the `Content-Length` header if present.
    ///
    /// # Errors
    /// Returns [`PostieError::RecvError`] if `Content-Length` is not a valid integer.
    pub fn content_length(&self) -> Result<Option<u64>, PostieError> {
        match self.header("Content-Length") {
            Some(v) => v
                .trim()
                .parse::<u64>()
                .map(Some)
                .map_err(|_| PostieError::RecvError(format!("invalid Content-Length: {v}"))),
            None => Ok(None),
        }
    }

    /// Returns true if any `Transfer-Encoding` header contains the `chunked` token.
    #[must_use]
    pub fn is_chunked(&self) -> bool {
        self.headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("Transfer-Encoding"))
            .any(|h| {
                h.value
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
            })
    }

    /// Returns true if the server requested connection closure (or HTTP/1.0 without keep-alive).
    #[must_use]
    pub fn should_close(&self) -> bool {
        if let Some(conn) = self.header("Connection") {
            let lower = conn.to_ascii_lowercase();
            if lower.split(',').any(|t| t.trim() == "close") {
                return true;
            }
            if lower.split(',').any(|t| t.trim() == "keep-alive") {
                return false;
            }
        }
        self.version == "1.0"
    }
}

/// Finds the end of the HTTP header block (`\r\n\r\n`), returning the offset right after it.
#[must_use]
pub fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

/// Parses an HTTP/1.x status line and header block without copying header strings.
///
/// # Errors
/// Returns [`PostieError::RecvError`] if the status line is malformed.
pub fn parse_response_head(raw: &[u8]) -> Result<ResponseHead<'_>, PostieError> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| PostieError::RecvError("non-UTF-8 response headers".into()))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| PostieError::RecvError("missing HTTP status line".into()))?;

    let mut parts = status_line.split_ascii_whitespace();
    let version_tok = parts
        .next()
        .ok_or_else(|| PostieError::RecvError("empty HTTP status line".into()))?;
    let version = version_tok
        .strip_prefix("HTTP/")
        .filter(|v| v.starts_with("1."))
        .ok_or_else(|| {
            PostieError::RecvError(format!("unsupported HTTP version: {version_tok}"))
        })?;
    let code_str = parts
        .next()
        .ok_or_else(|| PostieError::RecvError("missing HTTP status code".into()))?;
    let status_code: u16 = code_str
        .parse()
        .map_err(|_| PostieError::RecvError(format!("invalid HTTP status code: {code_str}")))?;
    if !(100..=599).contains(&status_code) {
        return Err(PostieError::RecvError(format!(
            "out-of-range HTTP status code: {status_code}"
        )));
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push(Header {
                name: name.trim_matches(|c| c == ' ' || c == '\t'),
                value: value.trim_matches(|c| c == ' ' || c == '\t'),
            });
        }
    }

    Ok(ResponseHead {
        version,
        status_code,
        raw_headers: raw,
        headers,
    })
}

/// Optional extra defaults synthesized from CLI flags (`-A`, `-e`, `--json`, `-r`, `-b`, `--compressed`).
#[derive(Debug, Default)]
pub struct RequestExtras<'a> {
    pub http10: bool,
    pub keep_alive: bool,
    pub user_agent: Option<&'a str>,
    pub referer: Option<&'a str>,
    pub accept_default: &'a str,
    pub content_type_default: Option<&'a str>,
    pub accept_encoding: Option<&'a str>,
    pub cookie_header: Option<&'a str>,
    pub range_header: Option<&'a str>,
    pub content_length_override: Option<u64>,
}

/// Serializes an HTTP/1.x request head (and optional in-memory body) into `buf`.
pub fn build_request(
    buf: &mut Vec<u8>,
    method: &str,
    url: &Url,
    custom_headers: &[String],
    body: Option<&[u8]>,
    basic_auth: Option<&str>,
    allow_auth: bool,
) {
    let extras = RequestExtras {
        accept_default: "*/*",
        content_type_default: Some("application/x-www-form-urlencoded"),
        ..RequestExtras::default()
    };
    build_request_ex(
        buf,
        method,
        url,
        custom_headers,
        body,
        basic_auth,
        allow_auth,
        &extras,
    );
}

/// Serializes an HTTP/1.x request with full default/override handling.
#[allow(clippy::too_many_arguments)]
pub fn build_request_ex(
    buf: &mut Vec<u8>,
    method: &str,
    url: &Url,
    custom_headers: &[String],
    body: Option<&[u8]>,
    basic_auth: Option<&str>,
    allow_auth: bool,
    extras: &RequestExtras<'_>,
) {
    buf.clear();
    let mut head = String::with_capacity(256);

    // 1. Request line.
    let proto = if extras.http10 {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    };
    let _ = write!(head, "{method} {} {proto}\r\n", url.path_and_query);

    // 2. Index custom header overrides/suppressions (case-insensitive).
    let mut has_host = false;
    let mut has_ua = false;
    let mut has_accept = false;
    let mut has_conn = false;
    let mut has_auth = false;
    let mut has_content_type = false;
    let mut has_content_length = false;
    let mut has_referer = false;
    let mut has_ae = false;
    let mut has_cookie = false;
    let mut has_range = false;

    for raw in custom_headers {
        if let Some((name, _)) = raw.split_once(':') {
            let k = name.trim();
            if k.eq_ignore_ascii_case("host") {
                has_host = true;
            } else if k.eq_ignore_ascii_case("user-agent") {
                has_ua = true;
            } else if k.eq_ignore_ascii_case("accept") {
                has_accept = true;
            } else if k.eq_ignore_ascii_case("connection") {
                has_conn = true;
            } else if k.eq_ignore_ascii_case("authorization") {
                has_auth = true;
            } else if k.eq_ignore_ascii_case("content-type") {
                has_content_type = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                has_content_length = true;
            } else if k.eq_ignore_ascii_case("referer") {
                has_referer = true;
            } else if k.eq_ignore_ascii_case("accept-encoding") {
                has_ae = true;
            } else if k.eq_ignore_ascii_case("cookie") {
                has_cookie = true;
            } else if k.eq_ignore_ascii_case("range") {
                has_range = true;
            }
        }
    }

    // 3. Emit default headers unless overridden or suppressed.
    if !has_host {
        let _ = write!(head, "Host: {}\r\n", url.host_header());
    }
    if !has_ua {
        let ua = extras
            .user_agent
            .unwrap_or(concat!("postie/", env!("CARGO_PKG_VERSION")));
        if !ua.is_empty() {
            let _ = write!(head, "User-Agent: {ua}\r\n");
        }
    }
    if !has_accept {
        let accept = if extras.accept_default.is_empty() {
            "*/*"
        } else {
            extras.accept_default
        };
        let _ = write!(head, "Accept: {accept}\r\n");
    }
    if !has_referer {
        if let Some(r) = extras.referer {
            let _ = write!(head, "Referer: {r}\r\n");
        }
    }
    if !has_ae {
        if let Some(ae) = extras.accept_encoding {
            let _ = write!(head, "Accept-Encoding: {ae}\r\n");
        }
    }
    if !has_range {
        if let Some(rng) = extras.range_header {
            let _ = write!(head, "Range: bytes={rng}\r\n");
        }
    }
    if allow_auth && !has_cookie {
        if let Some(cookie) = extras.cookie_header {
            let _ = write!(head, "Cookie: {cookie}\r\n");
        }
    }
    if allow_auth && !has_auth {
        if let Some(encoded) = basic_auth {
            let _ = write!(head, "Authorization: Basic {encoded}\r\n");
        }
    }
    let body_len = extras
        .content_length_override
        .or_else(|| body.map(|b| b.len() as u64));
    if let Some(len) = body_len {
        if !has_content_type {
            if let Some(ct) = extras.content_type_default {
                let _ = write!(head, "Content-Type: {ct}\r\n");
            }
        }
        if !has_content_length {
            let _ = write!(head, "Content-Length: {len}\r\n");
        }
    }
    if !has_conn {
        let conn = if extras.keep_alive && !extras.http10 {
            "keep-alive"
        } else {
            "close"
        };
        let _ = write!(head, "Connection: {conn}\r\n");
    }

    // 4. Emit custom headers, stripping sensitive headers on cross-origin redirects.
    for raw in custom_headers {
        if let Some((name, val)) = raw.split_once(':') {
            let name_trim = name.trim();
            if !allow_auth
                && (name_trim.eq_ignore_ascii_case("authorization")
                    || name_trim.eq_ignore_ascii_case("cookie"))
            {
                continue;
            }
            if val.trim().is_empty() {
                continue;
            }
            let _ = write!(head, "{name_trim}: {}\r\n", val.trim());
        } else if let Some(name) = raw.strip_suffix(';') {
            let name_trim = name.trim();
            if !name_trim.is_empty() {
                let _ = write!(head, "{name_trim}:\r\n");
            }
        }
    }

    head.push_str("\r\n");
    buf.extend_from_slice(head.as_bytes());
    if let Some(payload) = body {
        buf.extend_from_slice(payload);
    }
}

#[cfg(test)]
mod tests {
    use super::{build_request, find_header_end, parse_response_head};
    use crate::url::Url;

    #[test]
    fn parses_headers_zero_copy() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: gzip, chunked\r\n\r\nbody";
        let end = find_header_end(raw).unwrap();
        let head = parse_response_head(&raw[..end]).unwrap();
        assert_eq!(head.version, "1.1");
        assert_eq!(head.status_code, 200);
        assert_eq!(head.header("content-type"), Some("text/plain"));
        assert!(head.is_chunked());
        assert_eq!(&raw[end..], b"body");
    }

    #[test]
    fn custom_header_override_suppress_and_auth_strip() {
        let url = Url::parse("http://example.com:8080/p").unwrap();
        let mut buf = Vec::new();
        let custom = vec![
            "User-Agent: custom/1".to_string(),
            "Accept:".to_string(),
            "X-Empty;".to_string(),
            "Cookie: sid=1".to_string(),
        ];

        build_request(
            &mut buf,
            "POST",
            &url,
            &custom,
            Some(b"a=1"),
            Some("YWJj"),
            false,
        );
        let req = String::from_utf8(buf).unwrap();
        assert!(req.starts_with("POST /p HTTP/1.1\r\n"));
        assert!(req.contains("Host: example.com:8080\r\n"));
        assert!(req.contains("User-Agent: custom/1\r\n"));
        assert!(!req.contains("Accept:"));
        assert!(req.contains("X-Empty:\r\n"));
        assert!(!req.contains("Authorization:"));
        assert!(!req.contains("Cookie:"));
        assert!(req.contains("Content-Length: 3\r\n"));
        assert!(req.ends_with("\r\n\r\na=1"));
    }
}
