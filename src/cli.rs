//! CLI argument parser plus built-in `--stat` timing waterfall options for `postie`.

use std::fs;
use std::io::{self, Read};
use std::net::IpAddr;
use std::time::Duration;

use crate::error::PostieError;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Preferred HTTP protocol version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HttpVersionPref {
    #[default]
    Default,
    Http10,
    Http11,
    Http2,
    Http2PriorKnowledge,
}

/// IP family filter (`-4` / `-6`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IpVersion {
    #[default]
    Any,
    V4,
    V6,
}

/// Entry parsed from `--resolve <[+]host:port:addr[,addr...]>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveEntry {
    pub host: String,
    pub port: u16,
    pub addrs: Vec<IpAddr>,
}

/// Form field parsed from `-F` / `--form`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormField {
    pub name: String,
    pub value: FormValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormValue {
    Text(String),
    File {
        path: String,
        filename: String,
        content_type: Option<String>,
    },
}

/// Resume specification parsed from `-C` / `--continue-at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContinueAt {
    Auto,
    Offset(u64),
}

/// Parsed CLI configuration for a transfer.
#[derive(Debug, Clone)]
pub struct Config {
    pub url: String,
    pub method: Option<String>,
    pub headers: Vec<String>,
    pub data: Option<Vec<u8>>,
    pub data_is_json: bool,
    pub use_get: bool,
    pub form_fields: Vec<FormField>,
    pub upload_file: Option<String>,
    pub user_agent: Option<String>,
    pub referer: Option<String>,
    pub include_headers: bool,
    pub head_only: bool,
    pub silent: bool,
    pub show_error: bool,
    pub verbose: bool,
    pub fail_on_error: bool,
    pub fail_with_body: bool,
    pub follow_redirects: bool,
    pub max_redirs: usize,
    pub output_file: Option<String>,
    pub remote_name: bool,
    pub dump_header: Option<String>,
    pub write_out: Option<String>,
    pub user: Option<String>,
    pub digest_auth: bool,
    pub netrc: bool,
    pub netrc_file: Option<String>,
    pub cookie: Option<String>,
    pub cookie_jar: Option<String>,
    pub range: Option<String>,
    pub continue_at: Option<ContinueAt>,
    pub compressed: bool,
    pub dictionary: Option<String>,
    pub proxy: Option<String>,
    pub proxy_user: Option<String>,
    pub proxy_digest: bool,
    pub noproxy: Option<String>,
    pub insecure: bool,
    pub cacert: Option<String>,
    pub cert: Option<String>,
    pub key: Option<String>,
    pub resolves: Vec<ResolveEntry>,
    pub http_version: HttpVersionPref,
    pub ip_version: IpVersion,
    pub connect_timeout: Option<Duration>,
    pub max_time: Option<Duration>,
    pub retry: u32,
    pub retry_delay: Option<Duration>,
    pub retry_connrefused: bool,
    pub retry_all_errors: bool,
    pub stat_mode: bool,
    pub ai_mode: bool,
    pub ai_max_body: usize,
    pub ai_top: usize,
    pub show_version: bool,
    pub show_help: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            url: String::new(),
            method: None,
            headers: Vec::new(),
            data: None,
            data_is_json: false,
            use_get: false,
            form_fields: Vec::new(),
            upload_file: None,
            user_agent: None,
            referer: None,
            include_headers: false,
            head_only: false,
            silent: false,
            show_error: false,
            verbose: false,
            fail_on_error: false,
            fail_with_body: false,
            follow_redirects: false,
            max_redirs: 50,
            output_file: None,
            remote_name: false,
            dump_header: None,
            write_out: None,
            user: None,
            digest_auth: false,
            netrc: false,
            netrc_file: None,
            cookie: None,
            cookie_jar: None,
            range: None,
            continue_at: None,
            compressed: false,
            dictionary: None,
            proxy: None,
            proxy_user: None,
            proxy_digest: false,
            noproxy: None,
            insecure: false,
            cacert: None,
            cert: None,
            key: None,
            resolves: Vec::new(),
            http_version: HttpVersionPref::Default,
            ip_version: IpVersion::Any,
            connect_timeout: None,
            max_time: None,
            retry: 0,
            retry_delay: None,
            retry_connrefused: false,
            retry_all_errors: false,
            stat_mode: false,
            ai_mode: false,
            ai_max_body: crate::ai::DEFAULT_AI_MAX_BODY,
            ai_top: crate::ai::DEFAULT_AI_TOP,
            show_version: false,
            show_help: false,
        }
    }
}

pub fn help_text() -> String {
    format!(
        "postie {VERSION} - zero-copy Rust HTTP/1.1, HTTP/2, and TLS CLI\n\
         \n\
         Usage: postie [options...] <url>\n\
         \n\
         Common options:\n\
           -s, --silent                  Silent mode\n\
           -S, --show-error              Show error even when -s is used\n\
           -v, --verbose                 Verbose protocol trace on stderr\n\
           -i, --include                 Include response headers in output\n\
           -I, --head                    Send HEAD and print response headers\n\
           -L, --location                Follow redirects (--max-redirs <n>)\n\
           -f, --fail                    Fail silently with exit 22 on HTTP >= 400\n\
               --fail-with-body          Fail with exit 22 while still emitting body\n\
           -X, --request <method>        Custom request method\n\
           -H, --header <header>         Pass header (`Name:` removes, `Name;` empties)\n\
           -A, --user-agent <name>       Set User-Agent header\n\
           -e, --referer <url>           Set Referer header\n\
           -u, --user <user:pass>        Basic authentication\n\
               --digest                  Use HTTP Digest authentication (SHA-256 / MD5)\n\
           -n, --netrc                   Read credentials from ~/.netrc\n\
               --netrc-file <file>       Specify alternate netrc file\n\
           -d, --data <data>             HTTP POST data (@file or @- for stdin)\n\
               --data-raw <data>         POST data without @file expansion\n\
               --data-binary <data>      POST binary data without stripping newlines\n\
               --data-urlencode <data>   URL-encoded POST data\n\
               --json <data>             POST JSON with Content-Type & Accept headers\n\
           -G, --get                     Put -d data into URL query string\n\
           -F, --form <name=content>     Multipart form data (use @file[;type=...])\n\
           -T, --upload-file <file>      PUT local file (streaming on HTTP/1.x & H2)\n\
           -o, --output <file>           Write body to file (/dev/null discards)\n\
           -O, --remote-name             Write body using URL basename\n\
           -C, --continue-at <offset|->  Resume download at byte offset or file size\n\
           -D, --dump-header <file>      Write response headers/trailers to file (or -)\n\
           -w, --write-out <fmt|@file>   Print transfer stats after transfer\n\
           -b, --cookie <str|file>       Send cookie string or Netscape jar\n\
           -c, --cookie-jar <file>       Save cookies in Netscape format\n\
           -r, --range <range>           Request byte range\n\
               --compressed              Request/decode gzip, deflate, br, zstd\n\
               --dictionary <file>       RFC 9842 shared dictionary for dcb/dcz\n\
           -x, --proxy <url>             Use HTTP/HTTPS/SOCKS5/SOCKS5H proxy\n\
               --proxy-user <user:pass>  Proxy Basic/Digest/SOCKS5 credentials\n\
               --proxy-digest            Use RFC 7616 Digest auth for proxy (no Basic probe)\n\
               --noproxy <list>          Comma-separated hosts/CIDRs bypassing proxy\n\
               --resolve <h:p:addr,...>  Pin DNS resolution (supports * and [::1])\n\
               --http1.0 / --http1.1     Force HTTP/1.0 or HTTP/1.1\n\
               --http2                   Prefer HTTP/2 (ALPN h2)\n\
               --http2-prior-knowledge   Use cleartext HTTP/2 (h2c) directly\n\
           -k, --insecure                Skip TLS certificate verification\n\
               --cacert <file>           PEM CA bundle for TLS verification\n\
               --cert <file>             Client TLS certificate (PEM)\n\
               --key <file>              Client TLS private key (PEM)\n\
           -4, --ipv4 / -6, --ipv6       Force IPv4 or IPv6\n\
               --connect-timeout <sec>   Connect timeout\n\
           -m, --max-time <sec>          Maximum total transfer time\n\
               --retry <n>               Retry on transient errors (5xx/429/408/timeout)\n\
               --retry-delay <sec>       Fixed delay between retries\n\
               --retry-connrefused       Also retry on connection refused errors\n\
               --retry-all-errors        Retry on any transfer or HTTP >= 400 error\n\
               --stat                    Print transfer timing timeline on stderr\n\
               --ai                      Emit compact agent-readable probe summary\n\
               --max-body <chars>        Max body preview chars in --ai mode (default: 512, 0 = omit)\n\
               --top <n>                 Max response headers in --ai mode (default: 25, 0 = all)\n\
           -V, --version                 Print version and exit\n\
           -h, --help                    Print this help and exit\n"
    )
}

impl Config {
    /// Parses CLI arguments (excluding `argv[0]`).
    ///
    /// # Errors
    /// Returns [`PostieError::Cli`] on unknown flags, missing values, invalid timeouts,
    /// unreadable `@file` payloads, or a missing URL.
    pub fn parse<I>(args: I) -> Result<Self, PostieError>
    where
        I: IntoIterator<Item = String>,
    {
        let mut cfg = Self::default();
        let mut iter = args.into_iter().peekable();
        let mut positional_only = false;

        // 1. Walk options and positional URL in any order.
        while let Some(arg) = iter.next() {
            if positional_only {
                set_url(&mut cfg, arg)?;
                continue;
            }
            if arg == "--" {
                positional_only = true;
                continue;
            }
            if arg == "-" {
                set_url(&mut cfg, arg)?;
                continue;
            }
            if let Some(long) = arg.strip_prefix("--") {
                parse_long_opt(&mut cfg, long, &mut iter)?;
            } else if let Some(short) = arg.strip_prefix('-') {
                parse_short_opts(&mut cfg, short, &mut iter)?;
            } else {
                set_url(&mut cfg, arg)?;
            }
        }

        // 2. Allow -V/--version and -h/--help without a URL.
        if cfg.show_version || cfg.show_help {
            return Ok(cfg);
        }

        // 3. Require a target URL.
        if cfg.url.is_empty() {
            return Err(PostieError::Cli("no URL specified".into()));
        }

        Ok(cfg)
    }
}

fn set_url(cfg: &mut Config, url: String) -> Result<(), PostieError> {
    if !cfg.url.is_empty() {
        return Err(PostieError::Cli(format!("unexpected extra URL: {url}")));
    }
    cfg.url = url;
    Ok(())
}

fn parse_long_opt<I>(
    cfg: &mut Config,
    raw: &str,
    iter: &mut std::iter::Peekable<I>,
) -> Result<(), PostieError>
where
    I: Iterator<Item = String>,
{
    let (name, inline_val) = match raw.split_once('=') {
        Some((k, v)) => (k, Some(v.to_string())),
        None => (raw, None),
    };

    let take_val = |flag: &str, iter: &mut std::iter::Peekable<I>| -> Result<String, PostieError> {
        if let Some(v) = inline_val.clone() {
            return Ok(v);
        }
        iter.next()
            .ok_or_else(|| PostieError::Cli(format!("option --{flag}: requires parameter")))
    };

    match name {
        "help" => cfg.show_help = true,
        "version" => cfg.show_version = true,
        "include" => cfg.include_headers = true,
        "head" => cfg.head_only = true,
        "silent" => cfg.silent = true,
        "show-error" => cfg.show_error = true,
        "verbose" => cfg.verbose = true,
        "fail" => cfg.fail_on_error = true,
        "fail-with-body" => cfg.fail_with_body = true,
        "location" => cfg.follow_redirects = true,
        "max-redirs" => {
            let v = take_val(name, iter)?;
            cfg.max_redirs = v
                .parse::<usize>()
                .map_err(|_| PostieError::Cli(format!("option --{name}: invalid integer {v}")))?;
        }
        "get" => cfg.use_get = true,
        "remote-name" => cfg.remote_name = true,
        "compressed" => cfg.compressed = true,
        "dictionary" => cfg.dictionary = Some(take_val(name, iter)?),
        "digest" => cfg.digest_auth = true,
        "netrc" => cfg.netrc = true,
        "netrc-file" => {
            cfg.netrc = true;
            cfg.netrc_file = Some(take_val(name, iter)?);
        }
        "proxy" => cfg.proxy = Some(take_val(name, iter)?),
        "proxy-user" => cfg.proxy_user = Some(take_val(name, iter)?),
        "proxy-digest" => cfg.proxy_digest = true,
        "noproxy" => cfg.noproxy = Some(take_val(name, iter)?),
        "continue-at" => {
            cfg.continue_at = Some(parse_continue_at(&take_val(name, iter)?)?);
        }
        "insecure" => cfg.insecure = true,
        "cert" => cfg.cert = Some(take_val(name, iter)?),
        "key" => cfg.key = Some(take_val(name, iter)?),
        "stat" => cfg.stat_mode = true,
        "ai" => cfg.ai_mode = true,
        "max-body" => {
            let v = take_val(name, iter)?;
            cfg.ai_max_body = v
                .parse::<usize>()
                .map_err(|_| PostieError::Cli(format!("option --{name}: invalid integer {v}")))?;
        }
        "top" => {
            let v = take_val(name, iter)?;
            cfg.ai_top = v
                .parse::<usize>()
                .map_err(|_| PostieError::Cli(format!("option --{name}: invalid integer {v}")))?;
        }
        "http1.0" => cfg.http_version = HttpVersionPref::Http10,
        "http1.1" => cfg.http_version = HttpVersionPref::Http11,
        "http2" => cfg.http_version = HttpVersionPref::Http2,
        "http2-prior-knowledge" => cfg.http_version = HttpVersionPref::Http2PriorKnowledge,
        "ipv4" => cfg.ip_version = IpVersion::V4,
        "ipv6" => cfg.ip_version = IpVersion::V6,
        "request" => cfg.method = Some(take_val(name, iter)?),
        "header" => cfg.headers.push(take_val(name, iter)?),
        "user-agent" => cfg.user_agent = Some(take_val(name, iter)?),
        "referer" => cfg.referer = Some(take_val(name, iter)?),
        "data" | "data-ascii" => append_data(cfg, &take_val(name, iter)?, true)?,
        "data-raw" => append_data_bytes(cfg, take_val(name, iter)?.as_bytes()),
        "data-binary" => append_data(cfg, &take_val(name, iter)?, false)?,
        "data-urlencode" => {
            let enc = encode_data_urlencode(&take_val(name, iter)?)?;
            append_data_bytes(cfg, enc.as_bytes());
        }
        "json" => {
            let v = take_val(name, iter)?;
            append_data(cfg, &v, false)?;
            cfg.data_is_json = true;
        }
        "form" => cfg
            .form_fields
            .push(parse_form_field(&take_val(name, iter)?)?),
        "upload-file" => cfg.upload_file = Some(take_val(name, iter)?),
        "output" => cfg.output_file = Some(take_val(name, iter)?),
        "dump-header" => cfg.dump_header = Some(take_val(name, iter)?),
        "write-out" => cfg.write_out = Some(load_write_out(&take_val(name, iter)?)?),
        "user" => cfg.user = Some(take_val(name, iter)?),
        "cookie" => cfg.cookie = Some(take_val(name, iter)?),
        "cookie-jar" => cfg.cookie_jar = Some(take_val(name, iter)?),
        "range" => cfg.range = Some(take_val(name, iter)?),
        "cacert" => cfg.cacert = Some(take_val(name, iter)?),
        "resolve" => cfg.resolves.push(parse_resolve(&take_val(name, iter)?)?),
        "connect-timeout" => {
            let v = take_val(name, iter)?;
            cfg.connect_timeout = Some(parse_timeout(name, &v)?);
        }
        "max-time" => {
            let v = take_val(name, iter)?;
            cfg.max_time = Some(parse_timeout(name, &v)?);
        }
        "retry" => {
            let v = take_val(name, iter)?;
            cfg.retry = v
                .parse::<u32>()
                .map_err(|_| PostieError::Cli(format!("option --{name}: invalid integer {v}")))?;
        }
        "retry-delay" => {
            let v = take_val(name, iter)?;
            cfg.retry_delay = Some(parse_timeout(name, &v)?);
        }
        "retry-connrefused" => cfg.retry_connrefused = true,
        "retry-all-errors" => cfg.retry_all_errors = true,
        _ => return Err(PostieError::Cli(format!("option --{name}: is unknown"))),
    }

    Ok(())
}

fn parse_short_opts<I>(
    cfg: &mut Config,
    cluster: &str,
    iter: &mut std::iter::Peekable<I>,
) -> Result<(), PostieError>
where
    I: Iterator<Item = String>,
{
    for (idx, ch) in cluster.char_indices() {
        let rest_start = idx + ch.len_utf8();
        let take_val = |flag: char,
                        iter: &mut std::iter::Peekable<I>|
         -> Result<(String, bool), PostieError> {
            if rest_start < cluster.len() {
                Ok((cluster[rest_start..].to_string(), true))
            } else {
                iter.next()
                    .map(|v| (v, false))
                    .ok_or_else(|| PostieError::Cli(format!("option -{flag}: requires parameter")))
            }
        };

        let consumed_rest = match ch {
            'h' => {
                cfg.show_help = true;
                false
            }
            'V' => {
                cfg.show_version = true;
                false
            }
            'i' => {
                cfg.include_headers = true;
                false
            }
            'I' => {
                cfg.head_only = true;
                false
            }
            's' => {
                cfg.silent = true;
                false
            }
            'S' => {
                cfg.show_error = true;
                false
            }
            'v' => {
                cfg.verbose = true;
                false
            }
            'f' => {
                cfg.fail_on_error = true;
                false
            }
            'L' => {
                cfg.follow_redirects = true;
                false
            }
            'G' => {
                cfg.use_get = true;
                false
            }
            'O' => {
                cfg.remote_name = true;
                false
            }
            'k' => {
                cfg.insecure = true;
                false
            }
            '4' => {
                cfg.ip_version = IpVersion::V4;
                false
            }
            '6' => {
                cfg.ip_version = IpVersion::V6;
                false
            }
            'X' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.method = Some(v);
                used
            }
            'H' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.headers.push(v);
                used
            }
            'A' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.user_agent = Some(v);
                used
            }
            'e' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.referer = Some(v);
                used
            }
            'd' => {
                let (v, used) = take_val(ch, iter)?;
                append_data(cfg, &v, true)?;
                used
            }
            'F' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.form_fields.push(parse_form_field(&v)?);
                used
            }
            'T' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.upload_file = Some(v);
                used
            }
            'o' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.output_file = Some(v);
                used
            }
            'D' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.dump_header = Some(v);
                used
            }
            'w' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.write_out = Some(load_write_out(&v)?);
                used
            }
            'u' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.user = Some(v);
                used
            }
            'n' => {
                cfg.netrc = true;
                false
            }
            'x' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.proxy = Some(v);
                used
            }
            'C' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.continue_at = Some(parse_continue_at(&v)?);
                used
            }
            'b' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.cookie = Some(v);
                used
            }
            'c' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.cookie_jar = Some(v);
                used
            }
            'r' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.range = Some(v);
                used
            }
            'm' => {
                let (v, used) = take_val(ch, iter)?;
                cfg.max_time = Some(parse_timeout("max-time", &v)?);
                used
            }
            _ => return Err(PostieError::Cli(format!("option -{ch}: is unknown"))),
        };

        if consumed_rest {
            break;
        }
    }

    Ok(())
}

fn load_write_out(raw: &str) -> Result<String, PostieError> {
    if let Some(path) = raw.strip_prefix('@') {
        if path == "-" {
            let mut s = String::new();
            io::stdin()
                .read_to_string(&mut s)
                .map_err(|e| PostieError::InputRead(format!("failed reading -w stdin: {e}")))?;
            Ok(s)
        } else {
            fs::read_to_string(path)
                .map_err(|e| PostieError::InputRead(format!("failed reading {path}: {e}")))
        }
    } else {
        Ok(raw.to_string())
    }
}

/// Appends `-d` / `--data-binary` payload, stripping `\r`/`\n` on ASCII `@file` reads.
fn append_data(cfg: &mut Config, raw: &str, strip_newlines: bool) -> Result<(), PostieError> {
    let mut payload = if let Some(path) = raw.strip_prefix('@') {
        let mut buf = if path == "-" {
            let mut b = Vec::new();
            io::stdin()
                .read_to_end(&mut b)
                .map_err(|e| PostieError::InputRead(format!("failed reading stdin: {e}")))?;
            b
        } else {
            fs::read(path)
                .map_err(|e| PostieError::InputRead(format!("failed to open {path}: {e}")))?
        };
        if strip_newlines {
            buf.retain(|&b| b != b'\r' && b != b'\n');
        }
        buf
    } else {
        raw.as_bytes().to_vec()
    };
    append_data_bytes(cfg, &payload);
    payload.clear();
    Ok(())
}

fn append_data_bytes(cfg: &mut Config, payload: &[u8]) {
    if let Some(existing) = cfg.data.as_mut() {
        if !existing.is_empty() && !cfg.data_is_json {
            existing.push(b'&');
        }
        existing.extend_from_slice(payload);
    } else {
        cfg.data = Some(payload.to_vec());
    }
}

fn encode_data_urlencode(raw: &str) -> Result<String, PostieError> {
    if let Some((name, val)) = raw.split_once('=') {
        if name.is_empty() {
            Ok(pct_encode(val.as_bytes()))
        } else {
            Ok(format!("{name}={}", pct_encode(val.as_bytes())))
        }
    } else if let Some((name, path)) = raw.split_once('@') {
        let bytes = fs::read(path)
            .map_err(|e| PostieError::InputRead(format!("failed to open {path}: {e}")))?;
        if name.is_empty() {
            Ok(pct_encode(&bytes))
        } else {
            Ok(format!("{name}={}", pct_encode(&bytes)))
        }
    } else {
        Ok(pct_encode(raw.as_bytes()))
    }
}

fn pct_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b == b' ' {
            // application/x-www-form-urlencoded encodes space as '+'.
            out.push('+');
        } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn parse_form_field(raw: &str) -> Result<FormField, PostieError> {
    let (name, rest) = raw
        .split_once('=')
        .ok_or_else(|| PostieError::Cli(format!("invalid --form field: {raw}")))?;
    if name.is_empty() {
        return Err(PostieError::Cli("empty --form field name".into()));
    }
    let value = if let Some(file_spec) = rest.strip_prefix('@') {
        let mut parts = file_spec.split(';');
        let path = parts.next().unwrap_or_default().to_string();
        if path.is_empty() {
            return Err(PostieError::Cli("empty --form file path".into()));
        }
        let mut content_type = None;
        let mut filename = std::path::Path::new(&path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("upload")
            .to_string();
        for attr in parts {
            if let Some(t) = attr.strip_prefix("type=") {
                content_type = Some(t.to_string());
            } else if let Some(f) = attr.strip_prefix("filename=") {
                filename = f.to_string();
            }
        }
        FormValue::File {
            path,
            filename,
            content_type,
        }
    } else {
        FormValue::Text(rest.to_string())
    };
    Ok(FormField {
        name: name.to_string(),
        value,
    })
}

fn parse_resolve(raw: &str) -> Result<ResolveEntry, PostieError> {
    let spec = raw.strip_prefix('+').unwrap_or(raw);
    let (host, rest) = spec
        .split_once(':')
        .ok_or_else(|| PostieError::Cli(format!("invalid --resolve syntax: {raw}")))?;
    let (port_str, addrs_str) = rest
        .split_once(':')
        .ok_or_else(|| PostieError::Cli(format!("invalid --resolve syntax: {raw}")))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| PostieError::Cli(format!("invalid --resolve port: {port_str}")))?;
    let mut addrs = Vec::new();
    for item in addrs_str.split(',') {
        let trimmed = item.trim().trim_start_matches('[').trim_end_matches(']');
        let ip: IpAddr = trimmed
            .parse()
            .map_err(|_| PostieError::Cli(format!("invalid --resolve address: {item}")))?;
        addrs.push(ip);
    }
    if addrs.is_empty() {
        return Err(PostieError::Cli(format!(
            "empty --resolve address list: {raw}"
        )));
    }
    Ok(ResolveEntry {
        host: host.to_ascii_lowercase(),
        port,
        addrs,
    })
}

fn parse_continue_at(raw: &str) -> Result<ContinueAt, PostieError> {
    if raw == "-" {
        Ok(ContinueAt::Auto)
    } else {
        let offset = raw
            .parse::<u64>()
            .map_err(|_| PostieError::Cli(format!("option --continue-at: invalid offset {raw}")))?;
        Ok(ContinueAt::Offset(offset))
    }
}

fn parse_timeout(flag: &str, raw: &str) -> Result<Duration, PostieError> {
    const MAX_TIMEOUT_SECS: f64 = 86_400.0 * 365.0;
    let secs: f64 = raw
        .parse()
        .map_err(|_| PostieError::Cli(format!("option --{flag}: expected non-negative number")))?;
    if !secs.is_finite() || secs < 0.0 {
        return Err(PostieError::Cli(format!(
            "option --{flag}: expected non-negative finite number"
        )));
    }
    let clamped = secs.min(MAX_TIMEOUT_SECS);
    Duration::try_from_secs_f64(clamped)
        .map_err(|_| PostieError::Cli(format!("option --{flag}: timeout out of range")))
}

#[cfg(test)]
mod tests {
    use super::{Config, FormValue, HttpVersionPref, IpVersion};
    use crate::error::PostieError;
    use std::time::Duration;

    fn parse(args: &[&str]) -> Result<Config, PostieError> {
        Config::parse(args.iter().map(|s| (*s).to_string()))
    }

    #[test]
    fn parses_combined_short_and_long_flags() {
        let cfg = parse(&[
            "-sSLfikv4",
            "--http2",
            "--compressed",
            "--stat",
            "--resolve",
            "+example.test:443:127.0.0.1,[::1]",
            "-XPUT",
            "-H",
            "X-One: 1",
            "-A",
            "agent/1",
            "-e",
            "https://ref.test/",
            "-d",
            "a=1",
            "-d",
            "b=2",
            "-u",
            "alice:secret",
            "--connect-timeout=1.5",
            "-m",
            "5",
            "-o",
            "out.bin",
            "-w",
            "%{http_code}",
            "https://example.test/items",
        ])
        .unwrap();

        assert!(cfg.silent && cfg.show_error && cfg.follow_redirects);
        assert!(cfg.fail_on_error && cfg.include_headers && cfg.insecure && cfg.verbose);
        assert!(cfg.compressed && cfg.stat_mode);
        assert_eq!(cfg.http_version, HttpVersionPref::Http2);
        assert_eq!(cfg.ip_version, IpVersion::V4);
        assert_eq!(cfg.resolves.len(), 1);
        assert_eq!(cfg.resolves[0].addrs.len(), 2);
        assert_eq!(cfg.method.as_deref(), Some("PUT"));
        assert_eq!(cfg.user_agent.as_deref(), Some("agent/1"));
        assert_eq!(cfg.referer.as_deref(), Some("https://ref.test/"));
        assert_eq!(cfg.data.as_deref(), Some(b"a=1&b=2".as_slice()));
        assert_eq!(cfg.connect_timeout, Some(Duration::from_secs_f64(1.5)));
        assert_eq!(cfg.max_time, Some(Duration::from_secs(5)));
    }

    #[test]
    fn parses_version_help_json_form_and_urlencode() {
        let v = parse(&["-V"]).unwrap();
        assert!(v.show_version);
        let h = parse(&["--help"]).unwrap();
        assert!(h.show_help);

        let j = parse(&["--json", "{\"a\":1}", "http://127.0.0.1/api"]).unwrap();
        assert!(j.data_is_json);
        assert_eq!(j.data.as_deref(), Some(b"{\"a\":1}".as_slice()));

        let f = parse(&[
            "-F",
            "k=val",
            "-F",
            "file=@a.txt;type=text/plain",
            "http://127.0.0.1/u",
        ])
        .unwrap();
        assert_eq!(f.form_fields.len(), 2);
        assert!(matches!(f.form_fields[1].value, FormValue::File { .. }));

        let g = parse(&[
            "-G",
            "--data-urlencode",
            "q=hello world",
            "http://127.0.0.1/s",
        ])
        .unwrap();
        assert!(g.use_get);
        assert_eq!(g.data.as_deref(), Some(b"q=hello+world".as_slice()));
    }

    #[test]
    fn parses_url_before_options_and_double_dash() {
        let cfg = parse(&["http://example.com", "-I", "--"]).unwrap();
        assert!(cfg.head_only);
        assert_eq!(cfg.url, "http://example.com");
    }

    #[test]
    fn rejects_invalid_flags_and_timeouts() {
        assert!(matches!(parse(&[]), Err(PostieError::Cli(_))));
        assert!(matches!(
            parse(&["-Z", "http://example.com"]),
            Err(PostieError::Cli(_))
        ));
        assert!(matches!(
            parse(&["-m", "-1", "http://example.com"]),
            Err(PostieError::Cli(_))
        ));
        assert!(matches!(parse(&["-X"]), Err(PostieError::Cli(_))));
        assert!(matches!(
            parse(&["--resolve", "bad", "http://example.com"]),
            Err(PostieError::Cli(_))
        ));
        assert!(matches!(
            parse(&["--top", "abc", "http://example.com"]),
            Err(PostieError::Cli(_))
        ));
        assert!(matches!(
            parse(&["--max-body", "-5", "http://example.com"]),
            Err(PostieError::Cli(_))
        ));
    }

    #[test]
    fn parses_ai_flags_and_defaults() {
        let def = parse(&["http://example.com"]).unwrap();
        assert!(!def.ai_mode);
        assert_eq!(def.ai_max_body, 512);
        assert_eq!(def.ai_top, 25);

        let custom = parse(&[
            "--ai",
            "--max-body=0",
            "--top",
            "10",
            "http://example.com/health",
        ])
        .unwrap();
        assert!(custom.ai_mode);
        assert_eq!(custom.ai_max_body, 0);
        assert_eq!(custom.ai_top, 10);
    }
}
