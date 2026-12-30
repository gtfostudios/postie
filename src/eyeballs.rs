//! RFC 8305 Happy Eyeballs v2 dual-stack address interleaving and staggered TCP racing.

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::error::PostieError;

/// Default RFC 8305 §5 Connection Attempt Delay between staggered address launches.
pub const CONNECTION_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Interleaves IPv6 and IPv4 addresses starting with IPv6 (RFC 8305 §4, first-family count = 1).
#[must_use]
pub fn interleave_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for &addr in addrs {
        if addr.is_ipv6() {
            v6.push(addr);
        } else {
            v4.push(addr);
        }
    }

    let mut out = Vec::with_capacity(addrs.len());
    let mut i6 = v6.into_iter();
    let mut i4 = v4.into_iter();
    loop {
        match (i6.next(), i4.next()) {
            (Some(a6), Some(a4)) => {
                out.push(a6);
                out.push(a4);
            }
            (Some(a6), None) => {
                out.push(a6);
                out.extend(i6);
                break;
            }
            (None, Some(a4)) => {
                out.push(a4);
                out.extend(i4);
                break;
            }
            (None, None) => break,
        }
    }
    out
}

/// Connects to `addrs` using RFC 8305 staggered dual-stack racing (250 ms attempt delay).
///
/// Respects both `connect_timeout` and overall transfer `deadline`. Single-address
/// lists connect directly without spawning a thread.
///
/// # Errors
/// Returns [`PostieError::Timeout`] if the connect deadline expires, or
/// [`PostieError::ConnectFailed`] if all candidate addresses fail.
pub fn connect_happy_eyeballs(
    addrs: &[SocketAddr],
    connect_timeout: Option<Duration>,
    deadline: Option<Instant>,
) -> Result<(TcpStream, SocketAddr), PostieError> {
    connect_happy_eyeballs_with_delay(addrs, connect_timeout, deadline, CONNECTION_ATTEMPT_DELAY)
}

/// Same as [`connect_happy_eyeballs`] with a configurable stagger delay (useful for tests).
///
/// # Errors
/// Returns [`PostieError::Timeout`] or [`PostieError::ConnectFailed`].
pub fn connect_happy_eyeballs_with_delay(
    addrs: &[SocketAddr],
    connect_timeout: Option<Duration>,
    deadline: Option<Instant>,
    attempt_delay: Duration,
) -> Result<(TcpStream, SocketAddr), PostieError> {
    if addrs.is_empty() {
        return Err(PostieError::ConnectFailed("no reachable address".into()));
    }

    let now = Instant::now();
    let overall_deadline = match (connect_timeout.and_then(|d| now.checked_add(d)), deadline) {
        (Some(c), Some(d)) => Some(c.min(d)),
        (Some(c), None) => Some(c),
        (None, Some(d)) => Some(d),
        (None, None) => None,
    };

    if let Some(dl) = overall_deadline {
        if now >= dl {
            return Err(PostieError::Timeout(
                "connection timed out".into(),
            ));
        }
    }

    let ordered = interleave_addrs(addrs);

    // Fast path: avoid thread spawn overhead for single-address targets.
    if ordered.len() == 1 {
        let addr = ordered[0];
        let res = match overall_deadline.map(|dl| dl.saturating_duration_since(Instant::now())) {
            Some(t) => TcpStream::connect_timeout(&addr, t),
            None => TcpStream::connect(addr),
        };
        return match res {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                Ok((stream, addr))
            }
            Err(e) if is_timeout_err(&e) => Err(PostieError::Timeout(
                "connection timed out".into(),
            )),
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                Err(PostieError::ConnectRefused(e.to_string()))
            }
            Err(e) => Err(PostieError::ConnectFailed(e.to_string())),
        };
    }

    // Cap per-attempt blocking timeout so detached loser threads always self-terminate.
    let fallback_attempt_cap = Duration::from_secs(30);
    let (tx, rx) = mpsc::channel::<Result<(TcpStream, SocketAddr), io::Error>>();
    let mut next_idx = 0usize;
    let mut in_flight = 0usize;
    let mut next_launch = Instant::now();
    let mut saw_timeout = false;
    let mut last_err: Option<io::Error> = None;

    loop {
        let now = Instant::now();
        if let Some(dl) = overall_deadline {
            if now >= dl {
                return Err(PostieError::Timeout(
                    "connection timed out".into(),
                ));
            }
        }

        // 1. Launch next candidate when stagger timer fires or no attempts are in flight.
        if next_idx < ordered.len() && (in_flight == 0 || now >= next_launch) {
            let addr = ordered[next_idx];
            next_idx += 1;
            in_flight += 1;
            next_launch = Instant::now() + attempt_delay;

            let attempt_timeout = overall_deadline
                .map(|dl| dl.saturating_duration_since(Instant::now()))
                .unwrap_or(fallback_attempt_cap);
            let tx_c = tx.clone();
            thread::spawn(move || {
                let res = TcpStream::connect_timeout(&addr, attempt_timeout).map(|s| (s, addr));
                let _ = tx_c.send(res);
            });
        }

        if in_flight == 0 && next_idx >= ordered.len() {
            break;
        }

        // 2. Compute wait bounded by both overall deadline and next stagger launch.
        let mut wait = overall_deadline.map(|dl| dl.saturating_duration_since(Instant::now()));
        if next_idx < ordered.len() {
            let to_launch = next_launch.saturating_duration_since(Instant::now());
            wait = Some(match wait {
                Some(w) => w.min(to_launch),
                None => to_launch,
            });
        }

        let msg = match wait {
            Some(w) => rx.recv_timeout(w),
            None => rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected),
        };

        match msg {
            Ok(Ok((stream, addr))) => {
                let _ = stream.set_nodelay(true);
                return Ok((stream, addr));
            }
            Ok(Err(e)) => {
                in_flight -= 1;
                if is_timeout_err(&e) {
                    saw_timeout = true;
                }
                last_err = Some(e);
                // On immediate failure (e.g. ECONNREFUSED), accelerate the next candidate.
                if in_flight == 0 && next_idx < ordered.len() {
                    next_launch = Instant::now();
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some(dl) = overall_deadline {
                    if Instant::now() >= dl {
                        return Err(PostieError::Timeout(
                            "connection timed out".into(),
                        ));
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    if saw_timeout {
        Err(PostieError::Timeout(
            "connection timed out".into(),
        ))
    } else {
        let is_refused = last_err
            .as_ref()
            .is_some_and(|e| e.kind() == io::ErrorKind::ConnectionRefused);
        let msg = last_err.map_or_else(|| "no reachable address".into(), |e| e.to_string());
        if is_refused {
            Err(PostieError::ConnectRefused(msg))
        } else {
            Err(PostieError::ConnectFailed(msg))
        }
    }
}

fn is_timeout_err(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};

    #[test]
    fn interleaves_v6_first_preserving_order() {
        let a = |ip: IpAddr, port| SocketAddr::new(ip, port);
        let v4_1 = a(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443);
        let v4_2 = a(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 443);
        let v6_1 = a(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
        let v6_2 = a(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            443,
        );
        let v4_3 = a(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)), 443);

        let ordered = interleave_addrs(&[v4_1, v4_2, v6_1, v4_3, v6_2]);
        assert_eq!(ordered, vec![v6_1, v4_1, v6_2, v4_2, v4_3]);
    }

    #[test]
    fn races_fallback_to_live_listener() {
        let dead = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

        let live = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_addr = live.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let _ = live.accept();
        });

        let (_stream, peer) = connect_happy_eyeballs_with_delay(
            &[dead_addr, live_addr],
            Some(Duration::from_secs(2)),
            None,
            Duration::from_millis(50),
        )
        .unwrap();
        assert_eq!(peer, live_addr);
        handle.join().unwrap();
    }
}
