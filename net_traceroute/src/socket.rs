//! The raw ICMP socket traceroute sends probes on and reads replies
//! from. One socket handles every probe in a [`crate::trace`] run —
//! ICMP has no notion of a "connection," so there's nothing per-target
//! to set up beyond the destination address on each send.

use crate::error::TracerouteError;
use crate::packet::{self, Reply};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

/// How long a single blocking read waits before re-checking the overall
/// deadline — bounds each individual `recv` call so a platform quirk in
/// `set_read_timeout` (e.g. not honored, or honored imprecisely) can't
/// turn a bounded wait into an effectively unbounded one. Mirrors
/// `net_mdns::socket`'s identical `RECV_SLICE` chunking.
const RECV_SLICE: Duration = Duration::from_millis(200);

/// Largest single read: an IPv4 header (up to 60 bytes with options)
/// plus an ICMP Time Exceeded message, which itself embeds another IP
/// header and the first 8 bytes of our own Echo Request — comfortably
/// under 200 bytes in practice. 1500 covers that with room to spare
/// without inviting a larger allocation than any real reply needs.
const RECV_BUF_LEN: usize = 1500;

/// A raw ICMPv4 socket, open for the lifetime of a trace.
pub struct IcmpSocket(Socket);

impl IcmpSocket {
    /// Opens a raw ICMPv4 socket. Requires root (Unix) or an
    /// elevated/Administrator process (Windows) — see
    /// [`TracerouteError::SocketSetup`].
    pub fn open() -> Result<Self, TracerouteError> {
        let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))
            .map_err(TracerouteError::SocketSetup)?;
        Ok(Self(socket))
    }

    /// Sends an Echo Request to `target` with the given TTL, `id`, and
    /// `seq` (`id`/`seq` are how [`packet::parse_reply`] matches a later
    /// reply back to this exact probe).
    pub fn send_probe(
        &self,
        target: Ipv4Addr,
        ttl: u8,
        id: u16,
        seq: u16,
    ) -> Result<(), TracerouteError> {
        self.0
            .set_ttl_v4(u32::from(ttl))
            .map_err(TracerouteError::SocketIo)?;
        let bytes = packet::build_echo_request(id, seq);
        let dest = SockAddr::from(SocketAddr::from((target, 0)));
        self.0
            .send_to(&bytes, &dest)
            .map_err(TracerouteError::SocketIo)?;
        Ok(())
    }

    /// Waits up to `timeout` for a reply matching `id`/`seq`, ignoring
    /// (not erroring on) any unrelated ICMP traffic seen in the
    /// meantime. `Ok(None)` means the deadline passed with nothing
    /// matching — an ordinary "no reply from this hop," not a failure.
    pub fn recv_reply(
        &self,
        target: Ipv4Addr,
        started: Instant,
        timeout: Duration,
        id: u16,
        seq: u16,
    ) -> Result<Option<(Reply, Duration)>, TracerouteError> {
        let deadline = started.checked_add(timeout);
        let mut buf = [0u8; RECV_BUF_LEN];

        loop {
            let slice = match deadline {
                Some(dl) => {
                    let Some(remaining) = dl
                        .checked_duration_since(Instant::now())
                        .filter(|d| !d.is_zero())
                    else {
                        return Ok(None);
                    };
                    // Clamp to >= 1ms so Windows/Unix SO_RCVTIMEO truncation never yields 0 (infinite block).
                    remaining.min(RECV_SLICE).max(Duration::from_millis(1))
                }
                None => RECV_SLICE,
            };
            self.0
                .set_read_timeout(Some(slice))
                .map_err(TracerouteError::SocketIo)?;

            match (&self.0).read(&mut buf) {
                Ok(n) => {
                    let received = buf.get(..n).unwrap_or(&buf);
                    if let Some(reply) = packet::parse_reply(received, target, id, seq) {
                        return Ok(Some((reply, started.elapsed())));
                    }
                    // Not our probe's reply (someone else's ICMP traffic
                    // on the same raw socket) — keep waiting.
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::Interrupted => {}
                #[cfg(windows)]
                Err(e) if e.raw_os_error() == Some(10040) => {}
                Err(e) => return Err(TracerouteError::SocketIo(e)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::{IcmpEchoHeader, Icmpv4Header, Icmpv4Type, IpNumber, Ipv4Header};

    #[test]
    fn an_echo_reply_from_a_host_other_than_the_target_is_rejected() {
        let target = Ipv4Addr::new(8, 8, 8, 8);
        let other = Ipv4Addr::new(1, 2, 3, 4);
        let icmp = Icmpv4Header::with_checksum(
            Icmpv4Type::EchoReply(IcmpEchoHeader { id: 1, seq: 2 }),
            &[],
        )
        .to_bytes();

        let mut ip_ok = Ipv4Header::new(
            icmp.len() as u16,
            64,
            IpNumber::ICMP,
            target.octets(),
            [127, 0, 0, 1],
        )
        .unwrap()
        .to_bytes()
        .to_vec();
        ip_ok.extend_from_slice(&icmp);
        assert_eq!(
            packet::parse_reply(&ip_ok, target, 1, 2),
            Some(Reply::DestinationReached { from: target })
        );

        let mut ip_bad = Ipv4Header::new(
            icmp.len() as u16,
            64,
            IpNumber::ICMP,
            other.octets(),
            [127, 0, 0, 1],
        )
        .unwrap()
        .to_bytes()
        .to_vec();
        ip_bad.extend_from_slice(&icmp);
        assert_eq!(packet::parse_reply(&ip_bad, target, 1, 2), None);
    }
}
