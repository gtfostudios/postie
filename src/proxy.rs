//! Proxy resolution (`-x`, `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`),
//! HTTP `CONNECT` tunneling, and RFC 1928/1929 SOCKS5 (`socks5://` and `socks5h://`).

use std::env;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Instant;

use crate::base64;
use crate::error::PostieError;
use crate::eyeballs;
use crate::http::{find_header_end, parse_response_head};
use crate::url::Url;

/// Supported proxy protocol schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyScheme {
    Http,
    Https,
    Socks5,
    /// SOCKS5 with remote DNS resolution (`ATYP=0x03`).
    Socks5h,
}

/// Parsed proxy endpoint and optional credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    pub userinfo: Option<String>,
}

impl ProxyConfig {
    /// Parses a proxy URL (`http://`, `https://`, `socks5://`, `socks5h://`, or bare `host[:port]`).
    ///
    /// # Errors
    /// Returns [`PostieError::UnsupportedScheme`] for unsupported proxy schemes or
    /// [`PostieError::InvalidUrl`] for malformed addresses.
    pub fn parse(raw: &str) -> Result<Self, PostieError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(PostieError::InvalidUrl(
                "empty or control character in proxy URL".into(),
            ));
        }

        let (scheme, default_port, rest) = if let Some(idx) = trimmed.find("://") {
            let s = trimmed[..idx].to_ascii_lowercase();
            let (ps, dp) = match s.as_str() {
                "http" => (ProxyScheme::Http, 80),
                "https" => (ProxyScheme::Https, 443),
                "socks5" => (ProxyScheme::Socks5, 1080),
                "socks5h" => (ProxyScheme::Socks5h, 1080),
                _ => return Err(PostieError::UnsupportedScheme(s)),
            };
            (ps, dp, &trimmed[idx + 3..])
        } else {
            (ProxyScheme::Http, 1080, trimmed)
        };

        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let (userinfo, hostport) = match authority.rfind('@') {
            Some(idx) => (Some(authority[..idx].to_string()), &authority[idx + 1..]),
            None => (None, authority),
        };

        let (host, port) = parse_proxy_host_port(hostport, default_port)?;
        Ok(Self {
            scheme,
            host,
            port,
            userinfo,
        })
    }

    /// Resolves the active proxy for `target_url` from CLI flags and environment variables,
    /// honoring `NO_PROXY` / `no_proxy` and `--noproxy`.
    ///
    /// Passing `--proxy ""` explicitly disables all environment proxies.
    ///
    /// # Errors
    /// Returns [`PostieError::UnsupportedScheme`] or [`PostieError::InvalidUrl`] if a
    /// selected proxy URL is invalid.
    pub fn resolve_for_url(
        target_url: &Url,
        cli_proxy: Option<&str>,
        cli_proxy_user: Option<&str>,
        cli_noproxy: Option<&str>,
    ) -> Result<Option<Self>, PostieError> {
        let env_noproxy = env_var_first(&["NO_PROXY", "no_proxy"]);
        let noproxy_list = cli_noproxy.or(env_noproxy.as_deref());
        if let Some(list) = noproxy_list {
            if matches_no_proxy(target_url, list) {
                return Ok(None);
            }
        }

        let raw = if let Some(p) = cli_proxy {
            if p.is_empty() {
                return Ok(None);
            }
            Some(p.to_string())
        } else if target_url.is_https() {
            env_var_first(&["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"])
        } else {
            env_var_first(&["http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"])
        };

        let Some(raw_url) = raw.filter(|s| !s.trim().is_empty()) else {
            return Ok(None);
        };
        let mut cfg = Self::parse(&raw_url)?;
        if let Some(user) = cli_proxy_user {
            cfg.userinfo = Some(user.to_string());
        }
        Ok(Some(cfg))
    }

    /// Returns `Basic <base64>` Proxy-Authorization value if proxy credentials were supplied.
    #[must_use]
    pub fn basic_auth_header(&self) -> Option<String> {
        self.userinfo
            .as_deref()
            .map(|u| format!("Basic {}", base64::encode(u.as_bytes())))
    }

    /// Returns `(username, password)` parsed from proxy userinfo (`user:pass` or `user`).
    #[must_use]
    pub fn credentials(&self) -> Option<(&str, &str)> {
        self.userinfo
            .as_deref()
            .map(|u| u.split_once(':').unwrap_or((u, "")))
    }

    /// Returns `true` when this proxy uses HTTP absolute-form forwarding (plain `http://` target).
    #[must_use]
    pub const fn uses_http_forwarding(&self, target_is_https: bool) -> bool {
        !target_is_https && matches!(self.scheme, ProxyScheme::Http | ProxyScheme::Https)
    }

    /// Connects TCP to the proxy server using Happy Eyeballs v2.
    ///
    /// # Errors
    /// Returns [`PostieError::DnsFailed`], [`PostieError::Timeout`],
    /// or [`PostieError::ConnectFailed`].
    pub fn connect_tcp(
        &self,
        connect_timeout: Option<std::time::Duration>,
        deadline: Option<Instant>,
    ) -> Result<(TcpStream, SocketAddr), PostieError> {
        let addrs: Vec<SocketAddr> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|_| PostieError::DnsFailed(self.host.clone()))?
            .collect();
        if addrs.is_empty() {
            return Err(PostieError::DnsFailed(self.host.clone()));
        }
        eyeballs::connect_happy_eyeballs(&addrs, connect_timeout, deadline)
    }
}

/// Checks whether `target_url` matches a comma-separated `NO_PROXY` pattern list.
///
/// Supports `*`, exact hostnames, leading-dot/domain suffixes, `host:port`, and IPv4/IPv6 CIDR.
#[must_use]
pub fn matches_no_proxy(target_url: &Url, no_proxy: &str) -> bool {
    let host = target_url.socket_host().to_ascii_lowercase();
    let host_ip = host.parse::<IpAddr>().ok();
    let port = target_url.port;

    for raw in no_proxy.split(',') {
        let entry = raw.trim().to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }

        // CIDR match (e.g. `127.0.0.0/8`, `::1/128`, `10.0.0.0/8`).
        if let Some((net_str, prefix_str)) = entry.split_once('/') {
            if let (Some(ip), Ok(net_ip), Ok(prefix)) = (
                host_ip,
                net_str.trim_matches(['[', ']']).parse::<IpAddr>(),
                prefix_str.parse::<u8>(),
            ) {
                if ip_in_cidr(ip, net_ip, prefix) {
                    return true;
                }
            }
            continue;
        }

        // Optional `:port` suffix.
        let (pat_host, pat_port) = split_noproxy_host_port(&entry);
        if let Some(pp) = pat_port {
            if pp != port {
                continue;
            }
        }
        let pat_clean = pat_host.trim_start_matches('.');
        if pat_clean.is_empty() {
            continue;
        }
        if host == pat_clean {
            return true;
        }
        if host_ip.is_none()
            && host.ends_with(pat_clean)
            && host
                .as_bytes()
                .get(host.len().saturating_sub(pat_clean.len() + 1))
                == Some(&b'.')
        {
            return true;
        }
    }
    false
}

/// Outcome of an HTTP `CONNECT` tunnel attempt.
#[derive(Debug, Clone)]
pub enum ConnectOutcome {
    /// Proxy returned `2xx` and the tunnel is live.
    Established,
    /// Proxy returned `407 Proxy Authentication Required` with a selectable RFC 7616 Digest challenge.
    DigestChallenge(crate::digest::DigestChallenge),
}

/// Formats `host:port` authority (bracketing IPv6 literals) for HTTP `CONNECT`.
#[must_use]
pub fn format_connect_authority(target_host: &str, target_port: u16) -> String {
    if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    }
}

/// Sends an HTTP `CONNECT host:port HTTP/1.1` tunnel request over `stream` and verifies `2xx`,
/// or returns [`ConnectOutcome::DigestChallenge`] on `407` with `Proxy-Authenticate: Digest`.
///
/// # Errors
/// Returns [`PostieError::ConnectFailed`] on non-2xx tunnel rejection, or
/// [`PostieError::Timeout`] / [`PostieError::TransportIo`] on I/O errors.
pub fn http_connect_tunnel<S: Read + Write>(
    stream: &mut S,
    target_host: &str,
    target_port: u16,
    proxy_auth_header: Option<&str>,
) -> Result<ConnectOutcome, PostieError> {
    let authority = format_connect_authority(target_host, target_port);
    let mut req = String::with_capacity(128);
    let _ = write!(req, "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = proxy_auth_header {
        let _ = write!(req, "Proxy-Authorization: {auth}\r\n");
    }
    req.push_str("Proxy-Connection: keep-alive\r\n\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| map_tunnel_io_err("CONNECT write", e))?;
    let _ = stream.flush();

    let mut resp = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    // Generic fallback (e.g. HTTPS proxy over rustls internal buffer): read byte-by-byte so we
    // never over-read past `\r\n\r\n` into the target's TLS ServerHello; O(1) tail check.
    loop {
        match stream.read(&mut byte) {
            Ok(0) => {
                return Err(PostieError::ConnectFailed(
                    "proxy closed connection during CONNECT".into(),
                ));
            }
            Ok(_) => {
                resp.push(byte[0]);
                if resp.len() > 32 * 1024 {
                    return Err(PostieError::ConnectFailed(
                        "proxy CONNECT response header too large".into(),
                    ));
                }
                if resp.len() >= 4 && &resp[resp.len() - 4..] == b"\r\n\r\n" {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_tunnel_io_err("CONNECT read", e)),
        }
    }

    classify_connect_response(&resp)
}

/// Fast `TcpStream` HTTP `CONNECT` tunnel using `MSG_PEEK` to read headers in 1–2 syscalls
/// instead of 1 byte per `read()`, while guaranteeing zero over-read into TLS `ServerHello`.
///
/// # Errors
/// Returns [`PostieError::ConnectFailed`] or [`PostieError::Timeout`].
pub fn http_connect_tunnel_tcp(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    proxy_auth_header: Option<&str>,
) -> Result<ConnectOutcome, PostieError> {
    let authority = format_connect_authority(target_host, target_port);
    let mut req = String::with_capacity(128);
    let _ = write!(req, "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = proxy_auth_header {
        let _ = write!(req, "Proxy-Authorization: {auth}\r\n");
    }
    req.push_str("Proxy-Connection: keep-alive\r\n\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| map_tunnel_io_err("CONNECT write", e))?;
    let _ = stream.flush();

    let mut resp = Vec::with_capacity(512);
    let mut peek_buf = [0u8; 2048];
    loop {
        let peeked = match stream.peek(&mut peek_buf) {
            Ok(0) => {
                return Err(PostieError::ConnectFailed(
                    "proxy closed connection during CONNECT".into(),
                ));
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_tunnel_io_err("CONNECT read", e)),
        };

        let tail_keep = resp.len().min(3);
        let mut combined = [0u8; 2048 + 3];
        combined[..tail_keep].copy_from_slice(&resp[resp.len() - tail_keep..]);
        combined[tail_keep..tail_keep + peeked].copy_from_slice(&peek_buf[..peeked]);

        let (take, found) = match find_header_end(&combined[..tail_keep + peeked]) {
            Some(end_in_combined) => (end_in_combined - tail_keep, true),
            None => (peeked, false),
        };
        if resp.len() + take > 32 * 1024 {
            return Err(PostieError::ConnectFailed(
                "proxy CONNECT response header too large".into(),
            ));
        }

        let old_len = resp.len();
        resp.resize(old_len + take, 0);
        let mut filled = 0usize;
        while filled < take {
            match stream.read(&mut resp[old_len + filled..old_len + take]) {
                Ok(0) => {
                    return Err(PostieError::ConnectFailed(
                        "proxy closed connection during CONNECT".into(),
                    ));
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_tunnel_io_err("CONNECT read", e)),
            }
        }
        if found {
            break;
        }
    }

    classify_connect_response(&resp)
}

fn classify_connect_response(resp: &[u8]) -> Result<ConnectOutcome, PostieError> {
    let head = parse_response_head(resp)?;
    if (200..=299).contains(&head.status_code) {
        return Ok(ConnectOutcome::Established);
    }
    if head.status_code == 407 {
        if let Some(chal) = crate::digest::DigestChallenge::select_from_headers(
            head.headers_named("Proxy-Authenticate"),
        ) {
            return Ok(ConnectOutcome::DigestChallenge(chal));
        }
    }
    Err(PostieError::ConnectFailed(format!(
        "proxy CONNECT failed with HTTP {}",
        head.status_code
    )))
}

/// Performs an RFC 1928 SOCKS5 handshake (plus optional RFC 1929 username/password auth).
///
/// When `remote_dns` is `true` (`socks5h://`), sends `ATYP=0x03` with the domain name so the
/// proxy resolves DNS remotely. When `false` (`socks5://`), resolves locally first and sends
/// `ATYP=0x01` (IPv4) or `ATYP=0x04` (IPv6).
///
/// # Errors
/// Returns [`PostieError::DnsFailed`], [`PostieError::ConnectFailed`], or
/// [`PostieError::Timeout`].
pub fn socks5_handshake<S: Read + Write>(
    stream: &mut S,
    target_host: &str,
    target_port: u16,
    remote_dns: bool,
    userinfo: Option<&str>,
) -> Result<(), PostieError> {
    // 1. Greeting: offer no-auth (0x00), plus username/password (0x02) if credentials exist.
    let creds = userinfo.map(|u| match u.split_once(':') {
        Some((user, pass)) => (user, pass),
        None => (u, ""),
    });
    if creds.is_some() {
        stream
            .write_all(&[0x05, 0x02, 0x00, 0x02])
            .map_err(|e| map_tunnel_io_err("SOCKS5 greeting", e))?;
    } else {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .map_err(|e| map_tunnel_io_err("SOCKS5 greeting", e))?;
    }
    let _ = stream.flush();

    let mut method_sel = [0u8; 2];
    read_exact_tunnel(stream, &mut method_sel, "SOCKS5 method reply")?;
    if method_sel[0] != 0x05 {
        return Err(PostieError::ConnectFailed(
            "invalid SOCKS5 version in greeting reply".into(),
        ));
    }

    // 2. Optional RFC 1929 username/password subnegotiation.
    match method_sel[1] {
        0x00 => {}
        0x02 => {
            let Some((user, pass)) = creds else {
                return Err(PostieError::ConnectFailed(
                    "SOCKS5 proxy requires username/password".into(),
                ));
            };
            if user.len() > 255 || pass.len() > 255 {
                return Err(PostieError::Cli(
                    "SOCKS5 username/password exceeds 255 bytes".into(),
                ));
            }
            let mut auth_buf = Vec::with_capacity(3 + user.len() + pass.len());
            auth_buf.push(0x01);
            auth_buf.push(user.len() as u8);
            auth_buf.extend_from_slice(user.as_bytes());
            auth_buf.push(pass.len() as u8);
            auth_buf.extend_from_slice(pass.as_bytes());
            stream
                .write_all(&auth_buf)
                .map_err(|e| map_tunnel_io_err("SOCKS5 auth send", e))?;
            let _ = stream.flush();

            let mut auth_reply = [0u8; 2];
            read_exact_tunnel(stream, &mut auth_reply, "SOCKS5 auth reply")?;
            if auth_reply[1] != 0x00 {
                return Err(PostieError::ConnectFailed(
                    "SOCKS5 authentication rejected".into(),
                ));
            }
        }
        0xff => {
            return Err(PostieError::ConnectFailed(
                "SOCKS5 proxy rejected all auth methods".into(),
            ));
        }
        other => {
            return Err(PostieError::ConnectFailed(format!(
                "unsupported SOCKS5 auth method: 0x{other:02x}"
            )));
        }
    }

    // 3. Build CONNECT request (CMD=0x01).
    let mut req = Vec::with_capacity(262);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        append_socks5_ip(&mut req, ip);
    } else if remote_dns {
        if target_host.len() > 255 {
            return Err(PostieError::InvalidUrl(
                "target hostname exceeds SOCKS5 255-byte limit".into(),
            ));
        }
        req.push(0x03); // ATYP domain name (remote DNS)
        req.push(target_host.len() as u8);
        req.extend_from_slice(target_host.as_bytes());
    } else {
        let addr = (target_host, target_port)
            .to_socket_addrs()
            .map_err(|_| PostieError::DnsFailed(target_host.to_string()))?
            .next()
            .ok_or_else(|| PostieError::DnsFailed(target_host.to_string()))?;
        append_socks5_ip(&mut req, addr.ip());
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|e| map_tunnel_io_err("SOCKS5 CONNECT send", e))?;
    let _ = stream.flush();

    // 4. Read and validate CONNECT reply (REP=0x00 means succeeded).
    let mut hdr = [0u8; 4];
    read_exact_tunnel(stream, &mut hdr, "SOCKS5 CONNECT reply")?;
    if hdr[0] != 0x05 {
        return Err(PostieError::ConnectFailed(
            "invalid SOCKS5 version in CONNECT reply".into(),
        ));
    }
    if hdr[1] != 0x00 {
        return Err(PostieError::ConnectFailed(format!(
            "SOCKS5 CONNECT failed (reply code 0x{:02x})",
            hdr[1]
        )));
    }
    let tail_len = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len_b = [0u8; 1];
            read_exact_tunnel(stream, &mut len_b, "SOCKS5 domain length")?;
            usize::from(len_b[0]) + 2
        }
        other => {
            return Err(PostieError::ConnectFailed(format!(
                "invalid SOCKS5 ATYP in reply: 0x{other:02x}"
            )));
        }
    };
    let mut drain = vec![0u8; tail_len];
    read_exact_tunnel(stream, &mut drain, "SOCKS5 bound addr")?;
    Ok(())
}

fn append_socks5_ip(buf: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            buf.push(0x04);
            buf.extend_from_slice(&v6.octets());
        }
    }
}

fn read_exact_tunnel<S: Read>(
    stream: &mut S,
    mut buf: &mut [u8],
    stage: &str,
) -> Result<(), PostieError> {
    while !buf.is_empty() {
        match stream.read(buf) {
            Ok(0) => {
                return Err(PostieError::ConnectFailed(format!(
                    "proxy closed connection during {stage}"
                )));
            }
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_tunnel_io_err(stage, e)),
        }
    }
    Ok(())
}

fn map_tunnel_io_err(stage: &str, e: io::Error) -> PostieError {
    if matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        PostieError::Timeout(format!("{stage} timed out"))
    } else {
        PostieError::ConnectFailed(format!("{stage}: {e}"))
    }
}

fn env_var_first(names: &[&str]) -> Option<String> {
    for name in names {
        if let Some(val) = env::var_os(name).and_then(|s| s.into_string().ok()) {
            if !val.trim().is_empty() {
                return Some(val);
            }
        }
    }
    None
}

fn parse_proxy_host_port(hostport: &str, default_port: u16) -> Result<(String, u16), PostieError> {
    if hostport.is_empty() {
        return Err(PostieError::InvalidUrl("missing proxy host".into()));
    }
    if let Some(rest) = hostport.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| PostieError::InvalidUrl("unclosed IPv6 proxy host".into()))?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| PostieError::InvalidUrl(format!("invalid proxy port: {p}")))?
        } else {
            return Err(PostieError::InvalidUrl(
                "invalid proxy IPv6 syntax".into(),
            ));
        };
        Ok((host.to_string(), port))
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(PostieError::InvalidUrl("invalid proxy host:port".into()));
        }
        let port = p
            .parse::<u16>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| PostieError::InvalidUrl(format!("invalid proxy port: {p}")))?;
        Ok((h.to_string(), port))
    } else {
        Ok((hostport.to_string(), default_port))
    }
}

fn split_noproxy_host_port(entry: &str) -> (&str, Option<u16>) {
    if let Some(rest) = entry.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            let h = &rest[..close];
            let after = &rest[close + 1..];
            let p = after.strip_prefix(':').and_then(|s| s.parse::<u16>().ok());
            return (h, p);
        }
    }
    if entry.matches(':').count() == 1 {
        if let Some((h, p)) = entry.rsplit_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (h, Some(port));
            }
        }
    }
    (entry, None)
}

fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proxy_urls_and_defaults() {
        let p1 = ProxyConfig::parse("http://user:pass@127.0.0.1:8080").unwrap();
        assert_eq!(p1.scheme, ProxyScheme::Http);
        assert_eq!(p1.port, 8080);
        assert_eq!(p1.userinfo.as_deref(), Some("user:pass"));

        let p2 = ProxyConfig::parse("socks5h://[::1]").unwrap();
        assert_eq!(p2.scheme, ProxyScheme::Socks5h);
        assert_eq!(p2.host, "::1");
        assert_eq!(p2.port, 1080);

        let p3 = ProxyConfig::parse("proxy.local:3128").unwrap();
        assert_eq!(p3.scheme, ProxyScheme::Http);
        assert_eq!(p3.port, 3128);
    }

    #[test]
    fn no_proxy_handles_wildcard_suffix_port_and_cidr() {
        let u1 = Url::parse("https://api.example.com:8443/v1").unwrap();
        assert!(matches_no_proxy(&u1, "*"));
        assert!(matches_no_proxy(&u1, ".example.com"));
        assert!(matches_no_proxy(&u1, "example.com:8443"));
        assert!(!matches_no_proxy(&u1, "example.com:443"));

        let u2 = Url::parse("http://127.0.0.5:8080/").unwrap();
        assert!(matches_no_proxy(&u2, "localhost,127.0.0.0/8"));
        assert!(!matches_no_proxy(&u2, "10.0.0.0/8"));

        let u3 = Url::parse("http://[::1]:80/").unwrap();
        assert!(matches_no_proxy(&u3, "::1/128"));
    }
}
