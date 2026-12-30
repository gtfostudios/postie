//! Minimal Netscape cookie-jar parser/writer and RFC 6265 request matcher.

use std::fs;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::PostieError;
use crate::url::Url;

/// RFC 6265bis `SameSite` attribute policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SameSite {
    #[default]
    Lax,
    Strict,
    None,
}

/// Single stored HTTP cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookie {
    pub domain: String,
    pub include_subdomains: bool,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: SameSite,
    /// Unix timestamp in seconds (`0` indicates a session cookie).
    pub expires: u64,
    pub name: String,
    pub value: String,
}

/// In-memory cookie jar loaded from `-b` and persisted to `-c`.
#[derive(Debug, Clone, Default)]
pub struct CookieJar {
    cookies: Vec<Cookie>,
}

impl CookieJar {
    /// Creates an empty cookie jar.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads cookies from either a Netscape cookie-jar file or inline `k=v; k2=v2`.
    pub fn load_arg(&mut self, arg: &str, target_url: &Url) -> Result<(), PostieError> {
        if arg.contains('=') && !std::path::Path::new(arg).is_file() {
            for part in arg.split(';') {
                let p = part.trim();
                if let Some((name, value)) = p.split_once('=') {
                    self.upsert(Cookie {
                        domain: target_url.host.to_ascii_lowercase(),
                        include_subdomains: false,
                        path: "/".to_string(),
                        secure: false,
                        http_only: false,
                        same_site: SameSite::Lax,
                        expires: 0,
                        name: name.trim().to_string(),
                        value: value.trim().to_string(),
                    });
                }
            }
            return Ok(());
        }

        let content = fs::read_to_string(arg).map_err(|e| {
            PostieError::InputRead(format!("cannot read cookie file {arg}: {e}"))
        })?;
        self.load_netscape(&content);
        Ok(())
    }

    /// Parses Netscape HTTP Cookie File format (ignoring comments except `#HttpOnly_`).
    pub fn load_netscape(&mut self, content: &str) {
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let (http_only, body) = if let Some(rest) = line.strip_prefix("#HttpOnly_") {
                (true, rest)
            } else if line.starts_with('#') {
                continue;
            } else {
                (false, line)
            };
            let cols: Vec<&str> = body.split('\t').collect();
            if cols.len() < 7 {
                continue;
            }
            let domain = cols[0].trim().trim_start_matches('.').to_ascii_lowercase();
            let include_subdomains = cols[1].eq_ignore_ascii_case("TRUE");
            let path = cols[2].to_string();
            let secure = cols[3].eq_ignore_ascii_case("TRUE");
            let expires = cols[4].trim().parse::<u64>().unwrap_or(0);
            let name = cols[5].to_string();
            let value = cols[6].to_string();
            self.upsert(Cookie {
                domain,
                include_subdomains,
                path,
                secure,
                http_only,
                same_site: SameSite::Lax,
                expires,
                name,
                value,
            });
        }
    }

    /// Records a `Set-Cookie` response header scoped to `url`.
    pub fn store_set_cookie(&mut self, header_val: &str, url: &Url) {
        let mut parts = header_val.split(';');
        let Some(pair) = parts.next() else {
            return;
        };
        let Some((raw_name, raw_value)) = pair.split_once('=') else {
            return;
        };
        let name = raw_name.trim().to_string();
        let value = raw_value.trim().to_string();
        if name.is_empty()
            || name
                .bytes()
                .any(|b| matches!(b, b'\r' | b'\n' | b'\0' | b'\t'))
            || value
                .bytes()
                .any(|b| matches!(b, b'\r' | b'\n' | b'\0' | b'\t'))
        {
            return;
        }

        let req_host = url.host.to_ascii_lowercase();
        let mut domain = req_host.clone();
        let mut include_subdomains = false;
        let mut path = default_cookie_path(url.path());
        let mut secure = false;
        let mut http_only = false;
        let mut same_site = SameSite::Lax;
        let mut has_domain_attr = false;
        let mut expires = 0u64;
        let mut expired = false;
        let mut saw_max_age = false;

        for attr in parts {
            let a = attr.trim();
            if a.is_empty() {
                continue;
            }
            if let Some((k, v)) = a.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("domain") {
                    let cand = val.trim_start_matches('.').to_ascii_lowercase();
                    // RFC 6265 §5.3 step 6: discard cookies with unmatched Domain or single-label TLD
                    if cand.is_empty()
                        || !cand.contains('.')
                        || !domain_matches(&req_host, &cand, true)
                    {
                        return;
                    }
                    domain = cand;
                    include_subdomains = true;
                    has_domain_attr = true;
                } else if key.eq_ignore_ascii_case("path") {
                    if val.starts_with('/')
                        && !val
                            .bytes()
                            .any(|b| matches!(b, b'\r' | b'\n' | b'\0' | b'\t'))
                    {
                        path = val.to_string();
                    }
                } else if key.eq_ignore_ascii_case("samesite") {
                    if val.eq_ignore_ascii_case("strict") {
                        same_site = SameSite::Strict;
                    } else if val.eq_ignore_ascii_case("lax") {
                        same_site = SameSite::Lax;
                    } else if val.eq_ignore_ascii_case("none") {
                        same_site = SameSite::None;
                    }
                } else if key.eq_ignore_ascii_case("max-age") {
                    if let Ok(secs) = val.parse::<i64>() {
                        saw_max_age = true;
                        if secs <= 0 {
                            expired = true;
                        } else {
                            expired = false;
                            expires = now_unix().saturating_add(secs as u64);
                        }
                    }
                } else if key.eq_ignore_ascii_case("expires") && !saw_max_age {
                    if let Some(ts) = parse_http_date_unix(val) {
                        if ts <= now_unix() {
                            expired = true;
                        } else {
                            expires = ts;
                        }
                    }
                }
            } else if a.eq_ignore_ascii_case("secure") {
                secure = true;
            } else if a.eq_ignore_ascii_case("httponly") {
                http_only = true;
            }
        }

        // RFC 6265bis: SameSite=None requires Secure attribute.
        if same_site == SameSite::None && !secure {
            return;
        }
        // RFC 6265bis: Secure cookies may only be set from HTTPS origins.
        if secure && !url.is_https() {
            return;
        }
        // RFC 6265bis §5.7: __Secure- prefix requires Secure and HTTPS origin.
        if name.starts_with("__Secure-") && (!secure || !url.is_https()) {
            return;
        }
        // RFC 6265bis §5.7: __Host- prefix requires Secure, HTTPS, no Domain attr, and Path=/.
        if name.starts_with("__Host-")
            && (!secure || !url.is_https() || has_domain_attr || path != "/")
        {
            return;
        }

        if expired {
            self.cookies
                .retain(|c| !(c.name == name && c.domain == domain && c.path == path));
            return;
        }

        self.upsert(Cookie {
            domain,
            include_subdomains,
            path,
            secure,
            http_only,
            same_site,
            expires,
            name,
            value,
        });
    }

    /// Formats the `Cookie` request header for `url`, or `None` when no cookies match.
    #[must_use]
    pub fn cookie_header(&self, url: &Url) -> Option<String> {
        let now = now_unix();
        let req_host = url.host.to_ascii_lowercase();
        let req_path = url.path();
        let mut pairs = Vec::new();
        for c in &self.cookies {
            if c.expires != 0 && c.expires <= now {
                continue;
            }
            if c.secure && !url.is_https() {
                continue;
            }
            if !domain_matches(&req_host, &c.domain, c.include_subdomains) {
                continue;
            }
            if !path_matches(req_path, &c.path) {
                continue;
            }
            pairs.push(format!("{}={}", c.name, c.value));
        }
        if pairs.is_empty() {
            None
        } else {
            Some(pairs.join("; "))
        }
    }

    /// Writes stored cookies in Netscape HTTP Cookie File format.
    ///
    /// # Errors
    /// Returns [`PostieError::OutputWrite`] if the file cannot be created or written.
    pub fn save_netscape(&self, path: &str) -> Result<(), PostieError> {
        let mut out = String::from("# Netscape HTTP Cookie File\n# Written by postie\n\n");
        let now = now_unix();
        for c in &self.cookies {
            if c.expires != 0 && c.expires <= now {
                continue;
            }
            if [&c.domain, &c.path, &c.name, &c.value].iter().any(|f| {
                f.bytes()
                    .any(|b| matches!(b, b'\r' | b'\n' | b'\0' | b'\t'))
            }) {
                continue;
            }
            let prefix = if c.http_only { "#HttpOnly_" } else { "" };
            let dom = if c.include_subdomains && !c.domain.starts_with('.') {
                format!(".{}", c.domain)
            } else {
                c.domain.clone()
            };
            let flag = if c.include_subdomains {
                "TRUE"
            } else {
                "FALSE"
            };
            let sec = if c.secure { "TRUE" } else { "FALSE" };
            out.push_str(&format!(
                "{prefix}{dom}\t{flag}\t{}\t{sec}\t{}\t{}\t{}\n",
                c.path, c.expires, c.name, c.value
            ));
        }
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| {
                    PostieError::OutputWrite(format!("cannot create cookie jar {path}: {e}"))
                })?
        };
        #[cfg(not(unix))]
        let mut file = fs::File::create(path).map_err(|e| {
            PostieError::OutputWrite(format!("cannot create cookie jar {path}: {e}"))
        })?;
        file.write_all(out.as_bytes())
            .map_err(|e| PostieError::OutputWrite(format!("cannot write cookie jar {path}: {e}")))?;
        Ok(())
    }

    fn upsert(&mut self, cookie: Cookie) {
        if let Some(existing) = self
            .cookies
            .iter_mut()
            .find(|c| c.name == cookie.name && c.domain == cookie.domain && c.path == cookie.path)
        {
            *existing = cookie;
        } else {
            self.cookies.push(cookie);
        }
    }
}

fn default_cookie_path(req_path: &str) -> String {
    if !req_path.starts_with('/') {
        return "/".to_string();
    }
    match req_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => req_path[..idx].to_string(),
    }
}

fn domain_matches(host: &str, cookie_domain: &str, include_subdomains: bool) -> bool {
    if host == cookie_domain {
        return true;
    }
    if !include_subdomains {
        return false;
    }
    // Reject IP literals for subdomain suffix matching.
    if host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    host.ends_with(cookie_domain)
        && host
            .as_bytes()
            .get(host.len().saturating_sub(cookie_domain.len() + 1))
            == Some(&b'.')
}

fn path_matches(req_path: &str, cookie_path: &str) -> bool {
    if req_path == cookie_path {
        return true;
    }
    if req_path.starts_with(cookie_path) {
        if cookie_path.ends_with('/') {
            return true;
        }
        return req_path.as_bytes().get(cookie_path.len()) == Some(&b'/');
    }
    false
}

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Parses IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) into Unix seconds.
pub(crate) fn parse_http_date_unix(s: &str) -> Option<u64> {
    let cleaned = s.replace('-', " ");
    let parts: Vec<&str> = cleaned.split_ascii_whitespace().collect();
    if parts.len() < 5 {
        return None;
    }
    let idx = if parts[0].ends_with(',')
        || parts[0].len() == 3 && !parts[0].bytes().all(|b| b.is_ascii_digit())
    {
        1
    } else {
        0
    };
    if parts.len() < idx + 4 {
        return None;
    }
    let day: i64 = parts[idx].parse().ok()?;
    let mon: i64 = match parts[idx + 1].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[idx + 2].parse().ok()?;
    if !(1601..=9999).contains(&year) || !(1..=31).contains(&day) {
        return None;
    }
    let hms: Vec<&str> = parts[idx + 3].split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour: i64 = hms[0].parse().ok()?;
    let min: i64 = hms[1].parse().ok()?;
    let sec: i64 = hms[2].parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
        return None;
    }
    let days = days_from_civil(year, mon, day);
    let secs = days * 86_400 + hour * 3600 + min * 60 + sec;
    u64::try_from(secs).ok()
}

/// Howard Hinnant's civil-from-epoch algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::CookieJar;
    use crate::url::Url;

    #[test]
    fn store_match_and_expire_cookies() {
        let mut jar = CookieJar::new();
        let u = Url::parse("https://app.example.com/a/b/page").unwrap();
        jar.store_set_cookie("sid=abc; Path=/a; HttpOnly; Secure", &u);
        jar.store_set_cookie("dom=1; Domain=.example.com; Path=/", &u);

        assert_eq!(jar.cookie_header(&u).as_deref(), Some("sid=abc; dom=1"));
        let http_sub = Url::parse("http://other.example.com/").unwrap();
        assert_eq!(jar.cookie_header(&http_sub).as_deref(), Some("dom=1"));

        jar.store_set_cookie("sid=gone; Path=/a; Max-Age=0", &u);
        assert_eq!(jar.cookie_header(&u).as_deref(), Some("dom=1"));
    }

    #[test]
    fn netscape_round_trip() {
        let mut jar = CookieJar::new();
        let u = Url::parse("http://127.0.0.1:8080/login").unwrap();
        jar.store_set_cookie("tok=xyz; Path=/; HttpOnly", &u);
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap();
        jar.save_netscape(path).unwrap();

        let mut jar2 = CookieJar::new();
        jar2.load_arg(path, &u).unwrap();
        assert_eq!(jar2.cookie_header(&u).as_deref(), Some("tok=xyz"));
    }

    #[test]
    fn rfc6265bis_samesite_and_cookie_prefixes() {
        let mut jar = CookieJar::new();
        let https = Url::parse("https://app.example.com/login").unwrap();
        let http = Url::parse("http://app.example.com/login").unwrap();

        // SameSite=None without Secure is rejected; with Secure is accepted.
        jar.store_set_cookie("bad_none=1; SameSite=None", &https);
        jar.store_set_cookie("good_none=1; SameSite=None; Secure; Path=/", &https);
        assert_eq!(jar.cookie_header(&https).as_deref(), Some("good_none=1"));

        // __Secure- requires Secure + HTTPS.
        jar.store_set_cookie("__Secure-bad1=1; Path=/", &https);
        jar.store_set_cookie("__Secure-bad2=1; Secure; Path=/", &http);
        jar.store_set_cookie("__Secure-ok=1; Secure; Path=/", &https);

        // __Host- requires Secure + HTTPS + no Domain + Path=/.
        jar.store_set_cookie(
            "__Host-bad_dom=1; Secure; Domain=example.com; Path=/",
            &https,
        );
        jar.store_set_cookie("__Host-bad_path=1; Secure; Path=/login", &https);
        jar.store_set_cookie("__Host-ok=1; Secure; Path=/", &https);

        let hdr = jar.cookie_header(&https).unwrap();
        assert!(hdr.contains("__Secure-ok=1"));
        assert!(hdr.contains("__Host-ok=1"));
        assert!(!hdr.contains("__Secure-bad"));
        assert!(!hdr.contains("__Host-bad"));
    }
}
