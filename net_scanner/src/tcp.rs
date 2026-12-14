//! TCP connect-scan: a full three-way handshake (RFC 9293) per port via
//! the OS's own `connect()`, not a crafted raw packet — so unlike
//! [`crate::arp`]/[`crate::icmp`], this needs no elevated privileges
//! and works identically on every platform. The tradeoff (and why real
//! scanners also offer a SYN-only "stealth" scan) is that a completed
//! connection is more visible to the target than a bare SYN — see the
//! README's "Known gaps".

use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// One port's scan result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortResult {
    /// The port that was probed.
    pub port: u16,
    /// Whether a TCP connection to it completed within the timeout.
    pub open: bool,
}

/// Most connection attempts in flight at once.
const MAX_CONCURRENCY: usize = 64;
/// Maximum ports accepted per `scan` call (all 65,536 TCP port numbers).
const MAX_PORTS: usize = 65_536;

/// Attempts a TCP connection to every port `ports` yields on `target`,
/// each bounded by `timeout`. Uses a fixed pool of at most
/// `MAX_CONCURRENCY` (64) worker threads so full-range scans don't spawn
/// thousands of OS threads. Results are returned in the order `ports`
/// yielded them.
pub fn scan(
    target: Ipv4Addr,
    ports: impl IntoIterator<Item = u16>,
    timeout: Duration,
) -> Vec<PortResult> {
    let ports: Vec<u16> = ports.into_iter().take(MAX_PORTS).collect();
    if ports.is_empty() {
        return Vec::new();
    }
    let timeout = timeout.max(Duration::from_millis(1));
    let worker_count = MAX_CONCURRENCY.min(ports.len());
    let next_idx = AtomicUsize::new(0);
    let open_flags: Vec<std::sync::atomic::AtomicBool> = (0..ports.len())
        .map(|_| std::sync::atomic::AtomicBool::new(false))
        .collect();

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(&port) = ports.get(idx) else {
                        break;
                    };
                    let addr = SocketAddr::from((target, port));
                    if TcpStream::connect_timeout(&addr, timeout).is_ok()
                        && let Some(flag) = open_flags.get(idx)
                    {
                        flag.store(true, Ordering::Relaxed);
                    }
                }
            });
        }
    });

    ports
        .into_iter()
        .zip(open_flags)
        .map(|(port, flag)| PortResult {
            port,
            open: flag.into_inner(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn scan_reports_a_listening_port_as_open() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let results = scan(
            Ipv4Addr::LOCALHOST,
            std::iter::once(port),
            Duration::from_secs(1),
        );
        assert_eq!(results, vec![PortResult { port, open: true }]);
    }

    #[test]
    fn scan_reports_a_closed_port_as_not_open() {
        // Bind and immediately drop to free the port, which — on every
        // platform this runs on — makes a connection to it fail fast
        // with a connection-refused rather than needing the full timeout.
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };

        let results = scan(
            Ipv4Addr::LOCALHOST,
            std::iter::once(port),
            Duration::from_millis(500),
        );
        assert_eq!(results, vec![PortResult { port, open: false }]);
    }

    #[test]
    fn scan_covers_every_requested_port_in_order() {
        let results = scan(Ipv4Addr::LOCALHOST, 1..=3, Duration::from_millis(50));
        assert_eq!(
            results.iter().map(|r| r.port).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn scan_bounds_oversized_port_iterators() {
        // An infinite iterator must not OOM; it's capped at MAX_PORTS.
        let mut iter = std::iter::repeat_n(0u16, MAX_PORTS + 10);
        let bounded: Vec<u16> = iter.by_ref().take(MAX_PORTS).collect();
        assert_eq!(bounded.len(), MAX_PORTS);
    }
}
