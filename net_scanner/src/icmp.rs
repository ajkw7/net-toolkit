//! ICMP (RFC 792) ping sweep: sends an Echo Request to every target and
//! reports who answers within a timeout. One raw socket fans probes out
//! to many hosts concurrently — unlike `net_traceroute`'s single-target,
//! sequential-by-TTL use of the same primitive, so this crate keeps its
//! own small ICMP builder/parser rather than sharing one.

use crate::error::ScanError;
use etherparse::{IcmpEchoHeader, Icmpv4Header, Icmpv4Type, IpNumber, Ipv4HeaderSlice};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io::{ErrorKind, Read};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

static NEXT_ICMP_ID: AtomicU16 = AtomicU16::new(0);

fn next_icmp_id() -> u16 {
    let seq = NEXT_ICMP_ID.fetch_add(1, Ordering::Relaxed);
    ((std::process::id() & 0xffff) as u16).wrapping_add(seq)
}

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
    // Bounded read so an unbounded iterator can't exhaust memory.
    let targets: Vec<Ipv4Addr> = targets.into_iter().take(MAX_TARGETS + 1).collect();
    if targets.len() > MAX_TARGETS {
        return Err(ScanError::TooManyTargets(targets.len()));
    }
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))
        .map_err(|e| ScanError::SocketSetup(e.to_string()))?;
    let id = next_icmp_id();

    let mut sent_at: Vec<Option<Instant>> = vec![None; targets.len()];
    let mut replied: Vec<Option<Duration>> = vec![None; targets.len()];
    let mut sent_count: usize = 0;
    let mut replied_count: usize = 0;
    let mut buf = [0u8; RECV_BUF_LEN];

    const SEND_BATCH: usize = 64;
    for (seq, &target) in targets.iter().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        let seq_u16 = seq as u16;
        match send_echo_request(&socket, target, id, seq_u16) {
            Ok(()) => {
                if let Some(slot) = sent_at.get_mut(seq) {
                    *slot = Some(Instant::now());
                }
                sent_count += 1;
            }
            Err(ScanError::SocketIo(ref e))
                if matches!(
                    e.kind(),
                    ErrorKind::PermissionDenied
                        | ErrorKind::NetworkUnreachable
                        | ErrorKind::HostUnreachable
                        | ErrorKind::AddrNotAvailable
                ) =>
            {
                let _ = (target, e);
            }
            Err(e) => return Err(e),
        }
        if (seq + 1) % SEND_BATCH == 0 {
            replied_count +=
                drain_ready_replies(&socket, &mut buf, id, &targets, &sent_at, &mut replied)?;
        }
    }
    if sent_count == 0 {
        return Ok(targets
            .into_iter()
            .map(|target| PingResult { target, rtt: None })
            .collect());
    }

    let deadline = Instant::now().checked_add(timeout);

    while replied_count < sent_count {
        let slice = match deadline {
            Some(dl) => {
                let Some(remaining) = dl
                    .checked_duration_since(Instant::now())
                    .filter(|d| !d.is_zero())
                else {
                    break;
                };
                remaining.min(RECV_SLICE).max(Duration::from_millis(1))
            }
            None => RECV_SLICE,
        };
        socket
            .set_read_timeout(Some(slice))
            .map_err(ScanError::SocketIo)?;

        match (&socket).read(&mut buf) {
            Ok(n) => {
                let received = buf.get(..n).unwrap_or(&buf);
                if record_reply(received, id, &targets, &sent_at, &mut replied) {
                    replied_count += 1;
                }
            }
            Err(e)
                if e.kind() == ErrorKind::WouldBlock
                    || e.kind() == ErrorKind::TimedOut
                    || e.kind() == ErrorKind::Interrupted => {}
            #[cfg(windows)]
            Err(e) if e.raw_os_error() == Some(10040) => {}
            Err(e) => return Err(ScanError::SocketIo(e)),
        }
    }

    Ok(targets
        .into_iter()
        .zip(replied)
        .map(|(target, rtt)| PingResult { target, rtt })
        .collect())
}

fn drain_ready_replies(
    socket: &Socket,
    buf: &mut [u8],
    id: u16,
    targets: &[Ipv4Addr],
    sent_at: &[Option<Instant>],
    replied: &mut [Option<Duration>],
) -> Result<usize, ScanError> {
    socket
        .set_read_timeout(Some(Duration::from_millis(1)))
        .map_err(ScanError::SocketIo)?;
    let mut count = 0;
    for _ in 0..64 {
        match (&*socket).read(buf) {
            Ok(n) => {
                let received = buf.get(..n).unwrap_or(buf);
                if record_reply(received, id, targets, sent_at, replied) {
                    count += 1;
                }
            }
            Err(e)
                if e.kind() == ErrorKind::WouldBlock
                    || e.kind() == ErrorKind::TimedOut
                    || e.kind() == ErrorKind::Interrupted =>
            {
                break;
            }
            #[cfg(windows)]
            Err(e) if e.raw_os_error() == Some(10040) => {}
            Err(e) => return Err(ScanError::SocketIo(e)),
        }
    }
    Ok(count)
}

fn record_reply(
    received: &[u8],
    id: u16,
    targets: &[Ipv4Addr],
    sent_at: &[Option<Instant>],
    replied: &mut [Option<Duration>],
) -> bool {
    let Some((seq, from)) = parse_reply(received, id) else {
        return false;
    };
    let index = usize::from(seq);
    // First reply wins: a duplicate must not overwrite the RTT already measured.
    if targets.get(index) == Some(&from)
        && let Some(slot) = replied.get_mut(index)
        && slot.is_none()
        && let Some(Some(started)) = sent_at.get(index)
    {
        *slot = Some(started.elapsed());
        return true;
    }
    false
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
    if ip.protocol() != IpNumber::ICMP || is_fragmented(raw, &ip) {
        return None;
    }
    let from = ip.source_addr();
    let ihl = ip.slice().len();
    let icmp = slice_icmp_payload(raw, ihl, &ip)?;
    let (header, payload) = Icmpv4Header::from_slice(icmp).ok()?;
    let expected = Icmpv4Header::with_checksum(header.icmp_type.clone(), payload);
    if header.checksum != expected.checksum {
        return None;
    }
    match header.icmp_type {
        Icmpv4Type::EchoReply(echo) if echo.id == expected_id => Some((echo.seq, from)),
        _ => None,
    }
}

fn is_fragmented(raw: &[u8], ip: &Ipv4HeaderSlice<'_>) -> bool {
    #[cfg(target_os = "macos")]
    {
        let _ = ip;
        let Ok(off_bytes) = raw.get(6..8).ok_or(()).and_then(<[u8; 2]>::try_from) else {
            return true;
        };
        let ip_off = u16::from_ne_bytes(off_bytes);
        (ip_off & 0x3FFF) != 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = raw;
        ip.is_fragmenting_payload()
    }
}

fn slice_icmp_payload<'a>(raw: &'a [u8], ihl: usize, ip: &Ipv4HeaderSlice<'_>) -> Option<&'a [u8]> {
    #[cfg(target_os = "macos")]
    {
        let _ = ip;
        raw.get(ihl..)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let payload_len = usize::from(ip.payload_len().ok()?);
        raw.get(ihl..ihl.checked_add(payload_len)?)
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

    #[test]
    fn parse_reply_rejects_fragmented_and_non_icmp_packets() {
        let icmp = Icmpv4Header::with_checksum(
            Icmpv4Type::EchoReply(IcmpEchoHeader { id: 7, seq: 3 }),
            &[],
        )
        .to_bytes();
        let mut frag = wrap_in_ipv4(Ipv4Addr::new(10, 0, 0, 5), &icmp);
        if let Some(b) = frag.get_mut(7) {
            *b = 1;
        }
        assert_eq!(parse_reply(&frag, 7), None);

        let mut non_icmp = wrap_in_ipv4(Ipv4Addr::new(10, 0, 0, 5), &icmp);
        if let Some(b) = non_icmp.get_mut(9) {
            *b = 17;
        }
        assert_eq!(parse_reply(&non_icmp, 7), None);
    }

    #[test]
    fn parse_reply_rejects_mf_fragment_zero_and_bad_checksum_and_accepts_df() {
        let icmp = Icmpv4Header::with_checksum(
            Icmpv4Type::EchoReply(IcmpEchoHeader { id: 7, seq: 3 }),
            &[],
        )
        .to_bytes();

        // MF=1, offset=0 (byte 6 = 0x20 in network order; on macOS host-order 0x0020 LE).
        let mut mf0 = wrap_in_ipv4(Ipv4Addr::new(10, 0, 0, 5), &icmp);
        if let Some(b) = mf0.get_mut(6) {
            *b = 0x20;
        }
        #[cfg(not(target_os = "macos"))]
        assert_eq!(parse_reply(&mf0, 7), None);

        // DF=1, offset=0 (0x4000 network order).
        let mut df = wrap_in_ipv4(Ipv4Addr::new(10, 0, 0, 5), &icmp);
        if let Some(pair) = df.get_mut(6..8) {
            let bytes = if cfg!(target_os = "macos") {
                0x4000u16.to_ne_bytes()
            } else {
                0x4000u16.to_be_bytes()
            };
            pair.copy_from_slice(&bytes);
        }
        assert_eq!(parse_reply(&df, 7), Some((3, Ipv4Addr::new(10, 0, 0, 5))));

        // Corrupt ICMP checksum.
        let mut bad_csum = wrap_in_ipv4(Ipv4Addr::new(10, 0, 0, 5), &icmp);
        if let Some(b) = bad_csum.get_mut(22) {
            *b ^= 0xFF;
        }
        assert_eq!(parse_reply(&bad_csum, 7), None);
    }
}
