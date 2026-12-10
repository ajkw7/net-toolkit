//! TCP connect-scan: a full three-way handshake (RFC 9293) per port via
//! the OS's own `connect()`, not a crafted raw packet — so unlike
//! [`crate::arp`]/[`crate::icmp`], this needs no elevated privileges
//! and works identically on every platform. The tradeoff (and why real
//! scanners also offer a SYN-only "stealth" scan) is that a completed
//! connection is more visible to the target than a bare SYN — see the
//! README's "Known gaps".

use std::net::{Ipv4Addr, SocketAddr, TcpStream};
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

/// Attempts a TCP connection to every port `ports` yields on `target`,
/// each bounded by `timeout`. Each port needs its own connection
/// attempt, so ports are probed in batches of [`MAX_CONCURRENCY`]
/// threads: a batch costs at most one `timeout`, instead of every
/// filtered port costing a full `timeout` back-to-back. Results are
/// returned in the order `ports` yielded them.
pub fn scan(
    target: Ipv4Addr,
    ports: impl IntoIterator<Item = u16>,
    timeout: Duration,
) -> Vec<PortResult> {
    let ports: Vec<u16> = ports.into_iter().collect();
    let mut results = Vec::with_capacity(ports.len());
    for batch in ports.chunks(MAX_CONCURRENCY) {
        std::thread::scope(|scope| {
            let handles: Vec<_> = batch
                .iter()
                .map(|&port| {
                    scope.spawn(move || {
                        let addr = SocketAddr::from((target, port));
                        TcpStream::connect_timeout(&addr, timeout).is_ok()
                    })
                })
                .collect();
            for (handle, &port) in handles.into_iter().zip(batch) {
                results.push(PortResult {
                    port,
                    open: handle.join().unwrap_or(false),
                });
            }
        });
    }
    results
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
}
