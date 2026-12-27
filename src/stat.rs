//! Built-in `--stat` HTTP timing waterfall formatter (replaces external `httpstat`).

use std::fmt::Write as _;
use std::io::IsTerminal;
use std::time::Duration;

use crate::writeout::TransferStats;

/// Formats an `httpstat`-style ASCII timing waterfall for plain HTTP or HTTPS transfers.
#[must_use]
pub fn format_waterfall(stats: &TransferStats, use_color: bool) -> String {
    let ms = |d: Duration| -> f64 { d.as_secs_f64() * 1000.0 };
    let fmt_ms = |v: f64| -> String { format!("{v:>6.1}ms") };

    let dns = ms(stats.time_namelookup);
    let tcp_cum = ms(stats.time_connect).max(dns);
    let tcp = (tcp_cum - dns).max(0.0);
    let tls_cum = ms(stats.time_appconnect).max(tcp_cum);
    let tls = if stats.scheme == "https" {
        (tls_cum - tcp_cum).max(0.0)
    } else {
        0.0
    };
    let pre = if stats.scheme == "https" {
        tls_cum
    } else {
        tcp_cum
    };
    let ttfb_cum = ms(stats.time_starttransfer).max(pre);
    let server = (ttfb_cum - pre).max(0.0);
    let total_cum = ms(stats.time_total).max(ttfb_cum);
    let transfer = (total_cum - ttfb_cum).max(0.0);

    let (cyan, green, bold, reset) = if use_color {
        ("\x1b[36m", "\x1b[32m", "\x1b[1m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };

    let mut out = String::with_capacity(512);
    let _ = writeln!(
        out,
        "\n{bold}HTTP/{} {}{reset}  ({} bytes, {}:{})",
        stats.http_version,
        stats.http_code,
        stats.size_download,
        stats.remote_ip,
        stats.remote_port
    );

    if stats.scheme == "https" {
        let _ = writeln!(
            out,
            "  DNS Lookup   TCP Connection   TLS Handshake   Server Processing   Content Transfer"
        );
        let _ = writeln!(
            out,
            "[{cyan}{}{reset} | {cyan}{}{reset} | {cyan}{}{reset} | {cyan}{}{reset} | {cyan}{}{reset}]",
            fmt_ms(dns),
            fmt_ms(tcp),
            fmt_ms(tls),
            fmt_ms(server),
            fmt_ms(transfer),
        );
        let _ = writeln!(
            out,
            "             |                |               |                   |                  |"
        );
        let _ = writeln!(
            out,
            "    namelookup:{green}{}{reset}        |               |                   |                  |",
            fmt_ms(dns)
        );
        let _ = writeln!(
            out,
            "                        connect:{green}{}{reset}       |                   |                  |",
            fmt_ms(tcp_cum)
        );
        let _ = writeln!(
            out,
            "                                    pretransfer:{green}{}{reset}           |                  |",
            fmt_ms(pre)
        );
        let _ = writeln!(
            out,
            "                                                        starttransfer:{green}{}{reset}         |",
            fmt_ms(ttfb_cum)
        );
        let _ = writeln!(
            out,
            "                                                                                total:{bold}{}{reset}",
            fmt_ms(total_cum)
        );
    } else {
        let _ = writeln!(
            out,
            "  DNS Lookup   TCP Connection   Server Processing   Content Transfer"
        );
        let _ = writeln!(
            out,
            "[{cyan}{}{reset} | {cyan}{}{reset} | {cyan}{}{reset} | {cyan}{}{reset}]",
            fmt_ms(dns),
            fmt_ms(tcp),
            fmt_ms(server),
            fmt_ms(transfer),
        );
        let _ = writeln!(
            out,
            "             |                |                   |                  |"
        );
        let _ = writeln!(
            out,
            "    namelookup:{green}{}{reset}        |                   |                  |",
            fmt_ms(dns)
        );
        let _ = writeln!(
            out,
            "                        connect:{green}{}{reset}           |                  |",
            fmt_ms(tcp_cum)
        );
        let _ = writeln!(
            out,
            "                                      starttransfer:{green}{}{reset}         |",
            fmt_ms(ttfb_cum)
        );
        let _ = writeln!(
            out,
            "                                                              total:{bold}{}{reset}",
            fmt_ms(total_cum)
        );
    }

    out
}

/// Detects whether ANSI colors should be emitted on stderr.
#[must_use]
pub fn should_use_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::io::stderr().is_terminal()
}

#[cfg(test)]
mod tests {
    use super::format_waterfall;
    use crate::writeout::TransferStats;
    use std::time::Duration;

    #[test]
    fn renders_http_and_https_waterfalls() {
        let mut stats = TransferStats {
            http_code: 200,
            http_version: "1.1",
            scheme: "http",
            remote_ip: "127.0.0.1".into(),
            remote_port: 8080,
            size_download: 42,
            time_namelookup: Duration::from_millis(1),
            time_connect: Duration::from_millis(2),
            time_starttransfer: Duration::from_millis(5),
            time_total: Duration::from_millis(7),
            ..TransferStats::default()
        };
        let plain = format_waterfall(&stats, false);
        assert!(plain.contains("DNS Lookup"));
        assert!(!plain.contains("TLS Handshake"));
        assert!(plain.contains("starttransfer:"));
        assert!(plain.contains("total:"));

        stats.scheme = "https";
        stats.http_version = "2";
        stats.time_appconnect = Duration::from_millis(4);
        let tls = format_waterfall(&stats, false);
        assert!(tls.contains("TLS Handshake"));
        assert!(tls.contains("pretransfer:"));
        assert!(tls.contains("HTTP/2 200"));
    }
}
