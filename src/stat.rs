//! Built-in `--stat` proportional transfer timeline formatter for `postie`.

use std::fmt::Write as _;
use std::io::IsTerminal;
use std::time::Duration;

use crate::writeout::TransferStats;

const BAR_WIDTH: usize = 24;

/// Formats a compact proportional Gantt-style transfer timeline for HTTP or HTTPS transfers.
#[must_use]
pub fn format_waterfall(stats: &TransferStats, use_color: bool) -> String {
    let ms = |d: Duration| -> f64 { d.as_secs_f64() * 1000.0 };

    let dns_end = ms(stats.dns_time);
    let tcp_end = ms(stats.connect_time).max(dns_end);
    let tls_end = if stats.scheme == "https" {
        ms(stats.tls_time).max(tcp_end)
    } else {
        tcp_end
    };
    let ttfb_end = ms(stats.ttfb).max(tls_end);
    let total_ms = ms(stats.total_time).max(ttfb_end);

    let (cyan, green, dim, bold, reset) = if use_color {
        ("\x1b[36m", "\x1b[32m", "\x1b[2m", "\x1b[1m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };

    let mut out = String::with_capacity(512);
    let _ = writeln!(
        out,
        "\n{bold}postie timing{reset}  HTTP/{} {}  ({} B, {}:{})",
        stats.protocol_version,
        stats.status_code,
        stats.bytes_received,
        stats.remote_ip,
        stats.remote_port
    );
    let _ = writeln!(
        out,
        "{dim}  Phase         Delta      Cumul   Timeline ({total_ms:.1} ms){reset}"
    );

    let mut rows: [(&str, f64, f64); 5] = [
        ("DNS", 0.0, dns_end),
        ("TCP", dns_end, tcp_end),
        ("TLS", tcp_end, tls_end),
        ("Server", tls_end, ttfb_end),
        ("Transfer", ttfb_end, total_ms),
    ];
    let row_count = if stats.scheme == "https" {
        5
    } else {
        rows[2] = rows[3];
        rows[3] = rows[4];
        4
    };

    for &(label, start_ms, end_ms) in &rows[..row_count] {
        let delta = (end_ms - start_ms).max(0.0);
        let pct = if total_ms > 0.0 {
            ((delta / total_ms) * 100.0).round() as u32
        } else {
            0
        };
        let bar = render_bar(start_ms, end_ms, total_ms);
        let _ = writeln!(
            out,
            "  {label:<10} {cyan}{delta:>6.1}ms{reset}   {green}{end_ms:>6.1}ms{reset}   |{cyan}{bar}{reset}| {pct:>3}%"
        );
    }
    let _ = writeln!(
        out,
        "  {bold}{:<10} {:>8}   {total_ms:>6.1}ms{reset}",
        "Total", ""
    );

    out
}

fn render_bar(start_ms: f64, end_ms: f64, total_ms: f64) -> String {
    let mut cells = [b' '; BAR_WIDTH];
    if total_ms > 0.0 {
        let s = ((start_ms / total_ms) * BAR_WIDTH as f64).floor() as usize;
        let e = ((end_ms / total_ms) * BAR_WIDTH as f64).ceil() as usize;
        let lo = s.min(BAR_WIDTH.saturating_sub(1));
        let hi = e.max(lo + usize::from(end_ms > start_ms)).min(BAR_WIDTH);
        for cell in &mut cells[lo..hi] {
            *cell = b'=';
        }
    }
    String::from_utf8(cells.to_vec()).unwrap_or_default()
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
            status_code: 200,
            protocol_version: "1.1",
            scheme: "http",
            remote_ip: "127.0.0.1".into(),
            remote_port: 8080,
            bytes_received: 42,
            dns_time: Duration::from_millis(1),
            connect_time: Duration::from_millis(2),
            ttfb: Duration::from_millis(5),
            total_time: Duration::from_millis(7),
            ..TransferStats::default()
        };
        let plain = format_waterfall(&stats, false);
        assert!(plain.contains("postie timing"));
        assert!(plain.contains("HTTP/1.1 200"));
        assert!(plain.contains("DNS"));
        assert!(!plain.contains("TLS"));
        assert!(plain.contains("Server"));
        assert!(plain.contains("Total"));

        stats.scheme = "https";
        stats.protocol_version = "2";
        stats.tls_time = Duration::from_millis(4);
        let tls = format_waterfall(&stats, false);
        assert!(tls.contains("TLS"));
        assert!(tls.contains("HTTP/2 200"));
    }
}
