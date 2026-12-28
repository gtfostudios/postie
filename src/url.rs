//! HTTP/HTTPS URL parser, query appender, and redirect `Location` resolver.

use crate::error::PostieError;

/// Parsed HTTP or HTTPS URL components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    pub userinfo: Option<String>,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

fn find_scheme_delim(raw: &str) -> Option<usize> {
    let idx = raw.find("://")?;
    let before = &raw[..idx];
    if before.is_empty() || before.contains(['/', '?', '#']) {
        return None;
    }
    let bytes = before.as_bytes();
    if !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    if bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        Some(idx)
    } else {
        None
    }
}

impl Url {
    /// Parses an HTTP or HTTPS URL, defaulting to `http://` when no scheme is supplied.
    ///
    /// # Errors
    /// Returns [`PostieError::UnsupportedProtocol`] for non-HTTP(S) schemes and
    /// [`PostieError::UrlMalformat`] for malformed URLs.
    pub fn parse(raw: &str) -> Result<Self, PostieError> {
        if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(PostieError::UrlMalformat(
                "empty or control character".into(),
            ));
        }

        // 1. Extract or default scheme (http or https only).
        let (scheme, rest) = match find_scheme_delim(raw) {
            Some(idx) => {
                let s = raw[..idx].to_ascii_lowercase();
                if s != "http" && s != "https" {
                    return Err(PostieError::UnsupportedProtocol(s));
                }
                (s, &raw[idx + 3..])
            }
            None => {
                if let Some(colon) = raw.find(':') {
                    let prefix = &raw[..colon];
                    if !prefix.is_empty()
                        && !prefix.contains(['/', '?', '#'])
                        && prefix.bytes().all(|b| b.is_ascii_alphabetic())
                        && !prefix.eq_ignore_ascii_case("http")
                        && !prefix.eq_ignore_ascii_case("https")
                        && (colon + 1 == raw.len()
                            || !raw[colon + 1..].bytes().take(1).all(|b| b.is_ascii_digit()))
                    {
                        return Err(PostieError::UnsupportedProtocol(
                            prefix.to_ascii_lowercase(),
                        ));
                    }
                }
                ("http".to_string(), raw)
            }
        };

        // 2. Strip fragment before splitting authority and path/query.
        let rest = match rest.find('#') {
            Some(idx) => &rest[..idx],
            None => rest,
        };

        let split_at = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..split_at];
        let tail = &rest[split_at..];

        // 3. Split optional userinfo from host[:port].
        let (userinfo, hostport) = match authority.rfind('@') {
            Some(idx) => (Some(authority[..idx].to_string()), &authority[idx + 1..]),
            None => (None, authority),
        };

        let default_port = if scheme == "https" { 443 } else { 80 };
        let (host, port) = parse_host_port(hostport, default_port)?;

        let path_and_query = if tail.is_empty() {
            "/".to_string()
        } else if tail.starts_with('?') {
            format!("/{tail}")
        } else {
            tail.to_string()
        };

        Ok(Self {
            scheme,
            userinfo,
            host,
            port,
            path_and_query,
        })
    }

    /// Returns true if the URL uses HTTPS.
    #[must_use]
    pub fn is_https(&self) -> bool {
        self.scheme == "https"
    }

    /// Returns the default TCP port for the URL scheme (`443` for HTTPS, `80` for HTTP).
    #[must_use]
    pub fn default_port(&self) -> u16 {
        if self.is_https() {
            443
        } else {
            80
        }
    }

    /// Formats the HTTP `Host` / `:authority` value, bracketing IPv6 and omitting default port.
    #[must_use]
    pub fn host_header(&self) -> String {
        let formatted_host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.default_port() {
            formatted_host
        } else {
            format!("{formatted_host}:{}", self.port)
        }
    }

    /// Returns the unbracketed host string suitable for DNS lookup and TLS SNI.
    #[must_use]
    pub fn socket_host(&self) -> &str {
        &self.host
    }

    /// Returns the URL path component without query string.
    #[must_use]
    pub fn path(&self) -> &str {
        self.path_and_query.split('?').next().unwrap_or("/")
    }

    /// Appends raw query parameters (`-G` / `--get`) using `?` or `&` as appropriate.
    pub fn append_query(&mut self, query: &str) {
        if query.is_empty() || query.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return;
        }
        if let Some(qpos) = self.path_and_query.find('?') {
            if qpos + 1 < self.path_and_query.len() && !self.path_and_query.ends_with('&') {
                self.path_and_query.push('&');
            }
        } else {
            self.path_and_query.push('?');
        }
        self.path_and_query.push_str(query);
    }

    /// Renders the canonical URL string (without fragment or userinfo).
    #[must_use]
    pub fn as_effective_string(&self) -> String {
        format!(
            "{}://{}{}",
            self.scheme,
            self.host_header(),
            self.path_and_query
        )
    }

    /// Resolves a redirect `Location` header relative to this URL.
    ///
    /// # Errors
    /// Returns [`PostieError::UnsupportedProtocol`] or [`PostieError::UrlMalformat`]
    /// if the resolved target is invalid or not HTTP(S).
    pub fn resolve_location(&self, location: &str) -> Result<Self, PostieError> {
        let loc = location.trim();
        if loc.is_empty() || loc.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(PostieError::UrlMalformat(
                "empty or invalid control char in Location header".into(),
            ));
        }

        if find_scheme_delim(loc).is_some() {
            return Self::parse(loc);
        }

        if let Some(after_slashes) = loc.strip_prefix("//") {
            return Self::parse(&format!("{}://{after_slashes}", self.scheme));
        }

        let loc = match loc.find('#') {
            Some(idx) => &loc[..idx],
            None => loc,
        };

        let path_and_query = if loc.starts_with('/') {
            loc.to_string()
        } else if loc.starts_with('?') {
            format!("{}{loc}", self.path())
        } else {
            let base_path = self.path();
            let dir = match base_path.rfind('/') {
                Some(idx) => &base_path[..=idx],
                None => "/",
            };
            format!("{dir}{loc}")
        };

        Ok(Self {
            scheme: self.scheme.clone(),
            userinfo: None,
            host: self.host.clone(),
            port: self.port,
            path_and_query,
        })
    }

    /// Checks whether two URLs share scheme, host (case-insensitive), and port.
    #[must_use]
    pub fn same_origin(&self, other: &Self) -> bool {
        self.scheme.eq_ignore_ascii_case(&other.scheme)
            && self.host.eq_ignore_ascii_case(&other.host)
            && self.port == other.port
    }
}

fn parse_host_port(hostport: &str, default_port: u16) -> Result<(String, u16), PostieError> {
    if hostport.is_empty() {
        return Err(PostieError::UrlMalformat("missing host".into()));
    }

    if let Some(rest) = hostport.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| PostieError::UrlMalformat("unclosed IPv6 bracket".into()))?;
        let host = &rest[..close];
        if host.is_empty() {
            return Err(PostieError::UrlMalformat("empty IPv6 host".into()));
        }
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(port_str) = after.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(PostieError::UrlMalformat(
                "trailing characters after IPv6".into(),
            ));
        };
        return Ok((host.to_string(), port));
    }

    match hostport.rfind(':') {
        Some(idx) => {
            let host = &hostport[..idx];
            let port_str = &hostport[idx + 1..];
            if host.is_empty() || host.contains(':') {
                return Err(PostieError::UrlMalformat("invalid host/port syntax".into()));
            }
            let port = parse_port(port_str)?;
            Ok((host.to_string(), port))
        }
        None => Ok((hostport.to_string(), default_port)),
    }
}

fn parse_port(s: &str) -> Result<u16, PostieError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PostieError::UrlMalformat(format!("invalid port: {s}")));
    }
    let port: u16 = s
        .parse()
        .map_err(|_| PostieError::UrlMalformat(format!("invalid port: {s}")))?;
    if port == 0 {
        return Err(PostieError::UrlMalformat("port 0 is invalid".into()));
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::Url;
    use crate::error::PostieError;

    #[test]
    fn parse_default_scheme_and_path() {
        let u = Url::parse("example.com").unwrap();
        assert_eq!(u.scheme, "http");
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 80);
        assert_eq!(u.path_and_query, "/");
        assert_eq!(u.host_header(), "example.com");
    }

    #[test]
    fn parse_https_and_default_port_omission() {
        let u = Url::parse("https://example.com/api").unwrap();
        assert!(u.is_https());
        assert_eq!(u.port, 443);
        assert_eq!(u.host_header(), "example.com");
        assert_eq!(u.as_effective_string(), "https://example.com/api");

        let u_custom = Url::parse("https://[::1]:8443/v2").unwrap();
        assert_eq!(u_custom.host_header(), "[::1]:8443");
        assert_eq!(u_custom.socket_host(), "::1");

        let u_v6_default = Url::parse("https://[::1]/").unwrap();
        assert_eq!(u_v6_default.port, 443);
        assert_eq!(u_v6_default.host_header(), "[::1]");
    }

    #[test]
    fn parse_full_url_with_userinfo_port_query_fragment() {
        let u = Url::parse("http://user:pass@127.0.0.1:8080/api/v1?x=1#frag").unwrap();
        assert_eq!(u.userinfo.as_deref(), Some("user:pass"));
        assert_eq!(u.host, "127.0.0.1");
        assert_eq!(u.port, 8080);
        assert_eq!(u.path_and_query, "/api/v1?x=1");
        assert_eq!(u.host_header(), "127.0.0.1:8080");
    }

    #[test]
    fn append_query_handles_existing_and_empty() {
        let mut u = Url::parse("http://example.com/search").unwrap();
        u.append_query("q=rust");
        assert_eq!(u.path_and_query, "/search?q=rust");
        u.append_query("page=2");
        assert_eq!(u.path_and_query, "/search?q=rust&page=2");
        u.append_query("");
        assert_eq!(u.path_and_query, "/search?q=rust&page=2");
    }

    #[test]
    fn reject_unsupported_and_malformed() {
        assert!(matches!(
            Url::parse("ftp://example.com"),
            Err(PostieError::UnsupportedProtocol(_))
        ));
        assert!(matches!(
            Url::parse("http://example.com:abc/"),
            Err(PostieError::UrlMalformat(_))
        ));
        assert!(matches!(
            Url::parse("http:///nohost"),
            Err(PostieError::UrlMalformat(_))
        ));
    }

    #[test]
    fn resolve_redirects_and_scheme_transition() {
        let base = Url::parse("http://example.com:8080/a/b/page?q=1").unwrap();
        let root_rel = base.resolve_location("/new").unwrap();
        assert_eq!(root_rel.path_and_query, "/new");
        assert!(base.same_origin(&root_rel));

        let path_rel = base.resolve_location("next").unwrap();
        assert_eq!(path_rel.path_and_query, "/a/b/next");

        let query_rel = base.resolve_location("?foo=bar").unwrap();
        assert_eq!(query_rel.path_and_query, "/a/b/page?foo=bar");

        let proto_rel = base.resolve_location("//other.test/x").unwrap();
        assert_eq!(proto_rel.host, "other.test");
        assert_eq!(proto_rel.port, 80);
        assert!(!base.same_origin(&proto_rel));

        let to_https = base.resolve_location("https://example.com/secure").unwrap();
        assert!(to_https.is_https());
        assert_eq!(to_https.port, 443);
        assert!(!base.same_origin(&to_https));

        let abs = base.resolve_location("http://EXAMPLE.COM:8080/z").unwrap();
        assert!(base.same_origin(&abs));
    }
}
