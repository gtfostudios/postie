//! `-w` / `--write-out` formatter supporting curl's transfer variables and timing telemetry.

use std::fmt::Write as _;
use std::io::Write;
use std::time::Duration;

/// Transfer telemetry captured for `-w` and `--stat`.
#[derive(Debug, Clone, Default)]
pub struct TransferStats {
    pub http_code: u16,
    pub http_version: &'static str,
    pub scheme: &'static str,
    pub size_download: u64,
    pub size_header: u64,
    pub size_upload: u64,
    pub content_type: String,
    pub url_effective: String,
    pub redirect_url: String,
    pub num_redirects: usize,
    pub remote_ip: String,
    pub remote_port: u16,
    pub time_namelookup: Duration,
    pub time_connect: Duration,
    pub time_appconnect: Duration,
    pub time_pretransfer: Duration,
    pub time_starttransfer: Duration,
    pub time_total: Duration,
    pub trailers: Vec<(String, String)>,
    pub retry_after: Option<Duration>,
}

impl TransferStats {
    #[must_use]
    pub fn speed_download(&self) -> f64 {
        let secs = self.time_total.as_secs_f64();
        if secs <= 0.0 {
            0.0
        } else {
            self.size_download as f64 / secs
        }
    }
}

/// Output segments emitted by `format_write_out_streams` (supporting `%{stderr}` / `%{stdout}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteOutResult {
    pub stdout: String,
    pub stderr: String,
}

/// Formats a `-w` template into stdout-only string (convenience wrapper).
pub fn format_write_out(
    fmt: &str,
    stats: &TransferStats,
    warn_stderr: &mut Option<&mut dyn Write>,
) -> String {
    let res = format_write_out_streams(fmt, stats, warn_stderr);
    res.stdout
}

/// Formats a `-w` template supporting `%{stderr}` / `%{stdout}` routing and core curl variables.
pub fn format_write_out_streams(
    fmt: &str,
    stats: &TransferStats,
    warn_stderr: &mut Option<&mut dyn Write>,
) -> WriteOutResult {
    let bytes = fmt.as_bytes();
    let mut out_stdout = String::with_capacity(fmt.len());
    let mut out_stderr = String::new();
    let mut to_stderr = false;
    let mut i = 0;

    while i < bytes.len() {
        let dst = if to_stderr {
            &mut out_stderr
        } else {
            &mut out_stdout
        };

        if bytes[i] == b'%' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'%' {
                dst.push('%');
                i += 2;
            } else if bytes[i + 1] == b'{' {
                if let Some(rel_end) = fmt[i + 2..].find('}') {
                    let var = &fmt[i + 2..i + 2 + rel_end];
                    match var {
                        "stderr" => to_stderr = true,
                        "stdout" => to_stderr = false,
                        "http_code" | "response_code" => {
                            let _ = write!(dst, "{:03}", stats.http_code);
                        }
                        "http_version" => {
                            dst.push_str(if stats.http_version.is_empty() {
                                "0"
                            } else {
                                stats.http_version
                            });
                        }
                        "scheme" => dst.push_str(stats.scheme),
                        "size_download" => {
                            let _ = write!(dst, "{}", stats.size_download);
                        }
                        "size_header" => {
                            let _ = write!(dst, "{}", stats.size_header);
                        }
                        "size_upload" => {
                            let _ = write!(dst, "{}", stats.size_upload);
                        }
                        "speed_download" => {
                            let _ = write!(dst, "{:.0}", stats.speed_download());
                        }
                        "content_type" => dst.push_str(&stats.content_type),
                        "url_effective" => dst.push_str(&stats.url_effective),
                        "redirect_url" => dst.push_str(&stats.redirect_url),
                        "num_redirects" => {
                            let _ = write!(dst, "{}", stats.num_redirects);
                        }
                        "remote_ip" => dst.push_str(&stats.remote_ip),
                        "remote_port" => {
                            let _ = write!(dst, "{}", stats.remote_port);
                        }
                        "time_namelookup" => fmt_dur(dst, stats.time_namelookup),
                        "time_connect" => fmt_dur(dst, stats.time_connect),
                        "time_appconnect" => fmt_dur(dst, stats.time_appconnect),
                        "time_pretransfer" => fmt_dur(dst, stats.time_pretransfer),
                        "time_starttransfer" => fmt_dur(dst, stats.time_starttransfer),
                        "time_total" => fmt_dur(dst, stats.time_total),
                        unknown => {
                            if let Some(err) = warn_stderr.as_deref_mut() {
                                let _ = writeln!(
                                    err,
                                    "postie: unknown --write-out variable: '{unknown}'"
                                );
                            }
                        }
                    }
                    i += 2 + rel_end + 1;
                } else {
                    dst.push_str("%{");
                    i += 2;
                }
            } else {
                let ch = fmt[i + 1..].chars().next().unwrap_or('\0');
                dst.push('%');
                dst.push(ch);
                i += 1 + ch.len_utf8();
            }
        } else if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'n' => {
                    dst.push('\n');
                    i += 2;
                }
                b'r' => {
                    dst.push('\r');
                    i += 2;
                }
                b't' => {
                    dst.push('\t');
                    i += 2;
                }
                _ => {
                    let ch = fmt[i + 1..].chars().next().unwrap_or('\0');
                    dst.push('\\');
                    dst.push(ch);
                    i += 1 + ch.len_utf8();
                }
            }
        } else {
            let next = postie_hw::scan_any2(bytes, b'%', b'\\', i);
            let span_end = if next == i { i + 1 } else { next };
            dst.push_str(&fmt[i..span_end]);
            i = span_end;
        }
    }

    WriteOutResult {
        stdout: out_stdout,
        stderr: out_stderr,
    }
}

fn fmt_dur(out: &mut String, d: Duration) {
    let _ = write!(out, "{}.{:06}", d.as_secs(), d.subsec_micros());
}

#[cfg(test)]
mod tests {
    use super::{format_write_out, format_write_out_streams, TransferStats};
    use std::time::Duration;

    #[test]
    fn formats_known_vars_and_escapes() {
        let stats = TransferStats {
            http_code: 200,
            http_version: "2",
            scheme: "https",
            size_download: 42,
            size_header: 120,
            size_upload: 10,
            content_type: "text/plain".into(),
            url_effective: "https://example.test/ok".into(),
            remote_ip: "127.0.0.1".into(),
            remote_port: 443,
            num_redirects: 1,
            time_namelookup: Duration::from_micros(100),
            time_connect: Duration::from_micros(200),
            time_appconnect: Duration::from_micros(500),
            time_pretransfer: Duration::from_micros(520),
            time_starttransfer: Duration::from_micros(900),
            time_total: Duration::new(1, 23_456_000),
            ..TransferStats::default()
        };
        let mut warn = None;
        let out = format_write_out(
            "%{http_code} %{response_code} v%{http_version} %{size_download} %{content_type} %{num_redirects} %{time_total} %%\\n",
            &stats,
            &mut warn,
        );
        assert_eq!(out, "200 200 v2 42 text/plain 1 1.023456 %\n");

        let routed = format_write_out_streams(
            "%{http_code}%{stderr}err:%{remote_port}%{stdout}ok",
            &stats,
            &mut warn,
        );
        assert_eq!(routed.stdout, "200ok");
        assert_eq!(routed.stderr, "err:443");
    }

    #[test]
    fn zero_pads_http_code_and_warns_unknown() {
        let stats = TransferStats::default();
        let mut buf = Vec::new();
        let mut warn: Option<&mut dyn std::io::Write> = Some(&mut buf);
        let out = format_write_out("%{http_code}:%{nope}", &stats, &mut warn);
        assert_eq!(out, "000:");
        assert!(String::from_utf8_lossy(&buf).contains("nope"));
    }
}
