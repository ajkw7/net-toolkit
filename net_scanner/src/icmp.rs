//! ICMP (RFC 792) ping sweep: sends an Echo Request to every target and
//! reports who answers within a timeout. One raw socket fans probes out
//! to many hosts concurrently — unlike `net_traceroute`'s single-target,
//! sequential-by-TTL use of the same primitive, so this crate keeps its
//! own small ICMP builder/parser rather than sharing one.

use crate::error::ScanError;
use etherparse::{IcmpEchoHeader, Icmpv4Header, Icmpv4Type, Ipv4HeaderSlice};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

/// Per-read timeout, chunking the overall wait so it can be bounded by
/// wall-clock time rather than by socket-timeout precision alone —
/// mirrors `net_traceroute::socket`'s identical `RECV_SLICE`.
const RECV_SLICE: Duration = Duration::from_millis(200);
const RECV_BUF_LEN: usize = 1500;
/// Most targets one sweep can address: the probe's 16-bit ICMP sequence
/// number is the index into the target list.
pub const MAX_TARGETS: usize = 1 << 16;

/// One target's ping result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingResult {
    /// The host that was probed.
    pub target: Ipv4Addr,
    /// Round-trip time, if it replied within the timeout.
    pub rtt: Option<Duration>,
}

/// Sends an Echo Request to every address `targets` yields, then
/// listens for replies until `timeout` elapses since the *last* probe
/// was sent. Bounded the same way as [`crate::arp::scan`]: `targets`'
/// own length is the loop bound, so pick a target list you're prepared
/// to wait on.
///
/// # Errors
/// Returns [`ScanError::SocketSetup`] if opening the raw socket fails
/// (needs root/CAP_NET_RAW on Unix, an elevated process on Windows —
/// see the README), or [`ScanError::SocketIo`] if sending/reading fails
/// for a reason other than an ordinary timeout.
pub fn scan(
    targets: impl IntoIterator<Item = Ipv4Addr>,
    timeout: Duration,
) -> Result<Vec<PingResult>, ScanError> {
    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))
        .map_err(|e| ScanError::SocketSetup(e.to_string()))?;
    let id = (std::process::id() & 0xffff) as u16;

    // Bounded read so an unbounded iterator can't exhaust memory.
    let targets: Vec<Ipv4Addr> = targets.into_iter().take(MAX_TARGETS + 1).collect();
    if targets.len() > MAX_TARGETS {
        return Err(ScanError::TooManyTargets(targets.len()));
    }

    // Parallel to each other: `pending[seq]` is who probe `seq` went to,
    // `sent_at[seq]` is when — both indexed by the probe's own sequence
    // number, so a later-arriving reply's RTT is measured against the
    // right send time even though probes go out back-to-back, not
    // simultaneously.
    let mut pending: Vec<Ipv4Addr> = Vec::new();
    let mut sent_at: Vec<Instant> = Vec::new();
    for (seq, target) in targets.into_iter().enumerate() {
        // `seq` identifies which target a reply matches; `u16` truncation
        // just means seq numbers cycle on a target list over 65536 long,
        // which only risks misattributing a very late reply, not a panic
        // or an out-of-bounds access — `pending`'s own length is what's
        // actually indexed, via `pending.get`.
        #[allow(clippy::cast_possible_truncation)]
        let seq_u16 = seq as u16;
        send_echo_request(&socket, target, id, seq_u16)?;
        sent_at.push(Instant::now());
        pending.push(target);
    }

    let mut replied = vec![None; pending.len()];
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; RECV_BUF_LEN];

    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        socket
            .set_read_timeout(Some(remaining.min(RECV_SLICE)))
            .map_err(ScanError::SocketIo)?;

        match (&socket).read(&mut buf) {
            Ok(n) => {
                let received = buf.get(..n).unwrap_or(&buf);
                if let Some((seq, from)) = parse_reply(received, id) {
                    let index = usize::from(seq);
                    // First reply wins: a duplicate must not overwrite the
                    // RTT already measured.
                    if pending.get(index) == Some(&from)
                        && let Some(slot) = replied.get_mut(index)
                        && slot.is_none()
                        && let Some(started) = sent_at.get(index)
                    {
                        *slot = Some(started.elapsed());
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => return Err(ScanError::SocketIo(e)),
        }
    }

    Ok(pending
        .into_iter()
        .zip(replied)
        .map(|(target, rtt)| PingResult { target, rtt })
        .collect())
}

fn send_echo_request(
    socket: &Socket,
    target: Ipv4Addr,
    id: u16,
    seq: u16,
) -> Result<(), ScanError> {
    let header =
        Icmpv4Header::with_checksum(Icmpv4Type::EchoRequest(IcmpEchoHeader { id, seq }), &[]);
    let dest = SockAddr::from(SocketAddr::from((target, 0)));
    socket
        .send_to(&header.to_bytes(), &dest)
        .map_err(ScanError::SocketIo)?;
    Ok(())
}

/// Parses a raw-socket read (IP header + ICMP message) as an Echo Reply
/// for `expected_id`, returning the probe's sequence number and who
/// replied.
fn parse_reply(raw: &[u8], expected_id: u16) -> Option<(u16, Ipv4Addr)> {
    let ip = Ipv4HeaderSlice::from_slice(raw).ok()?;
    let from = ip.source_addr();
    let icmp = raw.get(ip.slice().len()..)?;
    let (header, _) = Icmpv4Header::from_slice(icmp).ok()?;
    match header.icmp_type {
        Icmpv4Type::EchoReply(echo) if echo.id == expected_id => Some((echo.seq, from)),
        _ => None,
    }
}

/// Fuzz-only entry point for `parse_reply`, which `fuzz/`'s external
/// `cargo fuzz` build can't otherwise reach (plain `fn`, not `pub`) —
/// this crate's real public API is `scan()`, not raw reply parsing.
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_parse_reply(raw: &[u8], expected_id: u16) -> Option<(u16, Ipv4Addr)> {
    parse_reply(raw, expected_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::IpNumber;

    fn wrap_in_ipv4(source: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let payload_len = u16::try_from(payload.len()).unwrap();
        let mut header = etherparse::Ipv4Header::new(
            payload_len,
            64,
            IpNumber::ICMP,
            source.octets(),
            [10, 0, 0, 1],
        )
        .unwrap();
        header.header_checksum = header.calc_header_checksum();
        let mut out = header.to_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn parse_reply_extracts_seq_and_source() {
        let icmp = Icmpv4Header::with_checksum(
            Icmpv4Type::EchoReply(IcmpEchoHeader { id: 7, seq: 3 }),
            &[],
        )
        .to_bytes();
        let raw = wrap_in_ipv4(Ipv4Addr::new(10, 0, 0, 5), &icmp);

        let (seq, from) = parse_reply(&raw, 7).unwrap();
        assert_eq!(seq, 3);
        assert_eq!(from, Ipv4Addr::new(10, 0, 0, 5));
    }

    #[test]
    fn parse_reply_ignores_a_different_identifier() {
        let icmp = Icmpv4Header::with_checksum(
            Icmpv4Type::EchoReply(IcmpEchoHeader { id: 7, seq: 3 }),
            &[],
        )
        .to_bytes();
        let raw = wrap_in_ipv4(Ipv4Addr::new(10, 0, 0, 5), &icmp);

        assert_eq!(parse_reply(&raw, 8), None);
    }

    #[test]
    fn parse_reply_never_panics_on_truncated_input() {
        for len in 0..30 {
            let short = vec![0u8; len];
            let _ = parse_reply(&short, 1);
        }
    }
}
