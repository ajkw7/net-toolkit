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

/// Attempts a TCP connection to every port `ports` yields on `target`,
/// each bounded by `timeout`. `ports`' own length is the loop bound —
/// same as every other scan in this crate — so pick a range you're
/// prepared to wait on; each closed/filtered port costs up to `timeout`
/// itself; unlike [`crate::arp::scan`]/[`crate::icmp::scan`], there's no
/// way to fan probes out concurrently on one socket, since each port
/// needs its own TCP connection attempt.
pub fn scan(
    target: Ipv4Addr,
    ports: impl IntoIterator<Item = u16>,
    timeout: Duration,
) -> Vec<PortResult> {
    ports
        .into_iter()
        .map(|port| {
            let addr = SocketAddr::from((target, port));
            let open = TcpStream::connect_timeout(&addr, timeout).is_ok();
            PortResult { port, open }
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
}
