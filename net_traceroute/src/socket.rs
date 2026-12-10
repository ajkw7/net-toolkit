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

/// An Echo Reply only counts as reaching the destination if it came from
/// the destination itself; one from any other host (spoofed, or a stray
/// reply sharing our id/seq) would end the trace early with a false
/// "reached". Time Exceeded/Unreachable legitimately come from routers.
fn reply_source_is_plausible(reply: Reply, target: Ipv4Addr) -> bool {
    match reply {
        Reply::DestinationReached { from } => from == target,
        Reply::HopExpired { .. } | Reply::DestinationUnreachable { .. } => true,
    }
}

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
        timeout: Duration,
        id: u16,
        seq: u16,
    ) -> Result<Option<(Reply, Duration)>, TracerouteError> {
        let started = Instant::now();
        let deadline = started + timeout;
        let mut buf = [0u8; RECV_BUF_LEN];

        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(None);
            };
            self.0
                .set_read_timeout(Some(remaining.min(RECV_SLICE)))
                .map_err(TracerouteError::SocketIo)?;

            match (&self.0).read(&mut buf) {
                Ok(n) => {
                    let received = buf.get(..n).unwrap_or(&buf);
                    if let Some(reply) = packet::parse_reply(received, id, seq)
                        && reply_source_is_plausible(reply, target)
                    {
                        return Ok(Some((reply, started.elapsed())));
                    }
                    // Not our probe's reply (someone else's ICMP traffic
                    // on the same raw socket) — keep waiting.
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) => return Err(TracerouteError::SocketIo(e)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_echo_reply_from_a_host_other_than_the_target_is_rejected() {
        let target = Ipv4Addr::new(8, 8, 8, 8);
        let other = Ipv4Addr::new(1, 2, 3, 4);
        assert!(reply_source_is_plausible(
            Reply::DestinationReached { from: target },
            target
        ));
        assert!(!reply_source_is_plausible(
            Reply::DestinationReached { from: other },
            target
        ));
        assert!(reply_source_is_plausible(
            Reply::HopExpired { from: other },
            target
        ));
    }
}
