//! ICMP (RFC 792) and ICMPv6 (RFC 4443) ping sweep: sends an Echo
//! Request to every target and reports who answers within a timeout.
//! One raw socket per address family fans probes out to many hosts
//! concurrently.

use crate::error::ScanError;
use etherparse::{
    IcmpEchoHeader, Icmpv4Header, Icmpv4Type, Icmpv6Header, Icmpv6Type, IpNumber, Ipv4HeaderSlice,
};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::HashMap;
use std::io::{ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

static NEXT_ICMP_ID: AtomicU16 = AtomicU16::new(0);

fn next_icmp_id() -> u16 {
    let seq = NEXT_ICMP_ID.fetch_add(1, Ordering::Relaxed);
    ((std::process::id() & 0xffff) as u16).wrapping_add(seq)
}

/// Per-read timeout, chunking the overall wait so it can be bounded by
/// wall-clock time rather than by socket-timeout precision alone.
const RECV_SLICE: Duration = Duration::from_millis(200);
const RECV_BUF_LEN: usize = 1500;
const SEND_BATCH: usize = 64;
/// Most targets one sweep can address: the probe's 16-bit ICMP sequence
/// number is the index into the target list.
pub const MAX_TARGETS: usize = 1 << 16;

/// One target's ping result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingResult {
    /// The host that was probed.
    pub target: IpAddr,
    /// Round-trip time, if it replied within the timeout.
    pub rtt: Option<Duration>,
}

/// Sends an Echo Request to every address `targets` yields (IPv4 and/or
/// IPv6), then listens for replies until `timeout` elapses since the
/// *last* probe was sent. Preserves input order.
///
/// # Errors
/// Returns [`ScanError::TooManyTargets`] if `targets` yields more than
/// [`MAX_TARGETS`] addresses (checked before opening any sockets),
/// [`ScanError::SocketSetup`] if opening a raw socket fails (needs
/// root/`CAP_NET_RAW` on Unix, an elevated process on Windows), or
/// [`ScanError::SocketIo`] if sending/reading fails for a reason other
/// than an ordinary timeout.
pub fn scan(
    targets: impl IntoIterator<Item = IpAddr>,
    timeout: Duration,
) -> Result<Vec<PingResult>, ScanError> {
    // Bounded read so an unbounded iterator can't exhaust memory.
    let targets: Vec<IpAddr> = targets.into_iter().take(MAX_TARGETS + 1).collect();
    if targets.len() > MAX_TARGETS {
        return Err(ScanError::TooManyTargets(targets.len()));
    }
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let mut v4_indices = Vec::new();
    let mut v4_targets = Vec::new();
    let mut v6_indices = Vec::new();
    let mut v6_targets = Vec::new();
    for (idx, &addr) in targets.iter().enumerate() {
        match addr {
            IpAddr::V4(v4) => {
                v4_indices.push(idx);
                v4_targets.push(v4);
            }
            IpAddr::V6(v6) => {
                v6_indices.push(idx);
                v6_targets.push(v6);
            }
        }
    }

    let mut results: Vec<PingResult> = targets
        .into_iter()
        .map(|target| PingResult { target, rtt: None })
        .collect();

    if !v4_targets.is_empty() {
        let v4_rtts = scan_v4(&v4_targets, timeout)?;
        for (idx, rtt) in v4_indices.into_iter().zip(v4_rtts) {
            if let Some(slot) = results.get_mut(idx) {
                slot.rtt = rtt;
            }
        }
    }
    if !v6_targets.is_empty() {
        let v6_rtts = scan_v6(&v6_targets, timeout)?;
        for (idx, rtt) in v6_indices.into_iter().zip(v6_rtts) {
            if let Some(slot) = results.get_mut(idx) {
                slot.rtt = rtt;
            }
        }
    }

    Ok(results)
}

/// Sends an ICMPv6 Echo Request to the all-nodes link-local multicast
/// address `ff02::1` on interface `scope_id` and collects unique
/// responders until `timeout` elapses.
///
/// # Errors
/// Returns [`ScanError::SocketSetup`] if opening the raw `ICMPV6`
/// socket fails, or [`ScanError::SocketIo`] on unexpected I/O errors.
pub fn discover_v6_link_local(
    scope_id: u32,
    timeout: Duration,
) -> Result<Vec<PingResult>, ScanError> {
    let raw = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))
        .map_err(|e| ScanError::SocketSetup(e.to_string()))?;
    let socket: UdpSocket = raw.into();
    let id = next_icmp_id();
    let all_nodes = SocketAddrV6::new(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), 0, 0, scope_id);
    let header = Icmpv6Header::new(Icmpv6Type::EchoRequest(IcmpEchoHeader { id, seq: 0 }));
    let started = Instant::now();
    socket
        .send_to(&header.to_bytes(), all_nodes)
        .map_err(ScanError::SocketIo)?;

    let deadline = Instant::now().checked_add(timeout);
    let mut found: HashMap<Ipv6Addr, Duration> = HashMap::new();
    let mut buf = [0u8; RECV_BUF_LEN];

    while found.len() < MAX_TARGETS {
        let Some(slice) = next_recv_slice(deadline) else {
            break;
        };
        socket
            .set_read_timeout(Some(slice))
            .map_err(ScanError::SocketIo)?;
        match socket.recv_from(&mut buf) {
            Ok((n, SocketAddr::V6(from))) => {
                let received = buf.get(..n).unwrap_or(&buf);
                if let Some((_seq, ip)) = parse_reply_v6(received, *from.ip(), id) {
                    found.entry(ip).or_insert_with(|| started.elapsed());
                }
            }
            Ok(_) => {}
            Err(e) if is_benign_recv_err(&e) => {}
            Err(e) => return Err(ScanError::SocketIo(e)),
        }
    }

    let mut results: Vec<PingResult> = found
        .into_iter()
        .map(|(ip, rtt)| PingResult {
            target: IpAddr::V6(ip),
            rtt: Some(rtt),
        })
        .collect();
    results.sort_by_key(|r| r.target);
    Ok(results)
}

fn scan_v4(targets: &[Ipv4Addr], timeout: Duration) -> Result<Vec<Option<Duration>>, ScanError> {
    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))
        .map_err(|e| ScanError::SocketSetup(e.to_string()))?;
    let id = next_icmp_id();
    let mut sent_at: Vec<Option<Instant>> = vec![None; targets.len()];
    let mut replied: Vec<Option<Duration>> = vec![None; targets.len()];
    let mut sent_count: usize = 0;
    let mut replied_count: usize = 0;
    let mut buf = [0u8; RECV_BUF_LEN];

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
            Err(ScanError::SocketIo(ref e)) if is_unreachable_send_err(e) => {}
            Err(e) => return Err(e),
        }
        if (seq + 1) % SEND_BATCH == 0 {
            replied_count +=
                drain_ready_replies(&socket, &mut buf, id, targets, &sent_at, &mut replied)?;
        }
    }
    if sent_count == 0 {
        return Ok(replied);
    }

    let deadline = Instant::now().checked_add(timeout);
    while replied_count < sent_count {
        let Some(slice) = next_recv_slice(deadline) else {
            break;
        };
        socket
            .set_read_timeout(Some(slice))
            .map_err(ScanError::SocketIo)?;
        match (&socket).read(&mut buf) {
            Ok(n) => {
                let received = buf.get(..n).unwrap_or(&buf);
                if record_reply(received, id, targets, &sent_at, &mut replied) {
                    replied_count += 1;
                }
            }
            Err(e) if is_benign_recv_err(&e) => {}
            Err(e) => return Err(ScanError::SocketIo(e)),
        }
    }
    Ok(replied)
}

fn scan_v6(targets: &[Ipv6Addr], timeout: Duration) -> Result<Vec<Option<Duration>>, ScanError> {
    let raw = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))
        .map_err(|e| ScanError::SocketSetup(e.to_string()))?;
    // Convert raw socket to std UdpSocket for safe recv_from/send_to without MaybeUninit.
    let socket: UdpSocket = raw.into();
    let id = next_icmp_id();
    let mut sent_at: Vec<Option<Instant>> = vec![None; targets.len()];
    let mut replied: Vec<Option<Duration>> = vec![None; targets.len()];
    let mut sent_count: usize = 0;
    let mut replied_count: usize = 0;
    let mut buf = [0u8; RECV_BUF_LEN];

    for (seq, &target) in targets.iter().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        let seq_u16 = seq as u16;
        match send_v6_echo_request(&socket, target, id, seq_u16) {
            Ok(()) => {
                if let Some(slot) = sent_at.get_mut(seq) {
                    *slot = Some(Instant::now());
                }
                sent_count += 1;
            }
            Err(ScanError::SocketIo(ref e)) if is_unreachable_send_err(e) => {}
            Err(e) => return Err(e),
        }
        if (seq + 1) % SEND_BATCH == 0 {
            replied_count +=
                drain_ready_replies_v6(&socket, &mut buf, id, targets, &sent_at, &mut replied)?;
        }
    }
    if sent_count == 0 {
        return Ok(replied);
    }

    let deadline = Instant::now().checked_add(timeout);
    while replied_count < sent_count {
        let Some(slice) = next_recv_slice(deadline) else {
            break;
        };
        socket
            .set_read_timeout(Some(slice))
            .map_err(ScanError::SocketIo)?;
        match socket.recv_from(&mut buf) {
            Ok((n, SocketAddr::V6(from))) => {
                let received = buf.get(..n).unwrap_or(&buf);
                if record_reply_v6(received, *from.ip(), id, targets, &sent_at, &mut replied) {
                    replied_count += 1;
                }
            }
            Ok(_) => {}
            Err(e) if is_benign_recv_err(&e) => {}
            Err(e) => return Err(ScanError::SocketIo(e)),
        }
    }
    Ok(replied)
}

fn next_recv_slice(deadline: Option<Instant>) -> Option<Duration> {
    match deadline {
        Some(dl) => {
            let remaining = dl
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())?;
            Some(remaining.min(RECV_SLICE).max(Duration::from_millis(1)))
        }
        None => Some(RECV_SLICE),
    }
}

/// `EHOSTDOWN`, for which `ErrorKind` has no name. macOS returns it for a while
/// after an address on the local network didn't answer ARP.
const HOST_DOWN: i32 = if cfg!(windows) {
    10064
} else if cfg!(any(target_os = "linux", target_os = "android")) {
    112
} else {
    64 // macOS and the BSDs
};

fn is_unreachable_send_err(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(HOST_DOWN)
        || matches!(
            e.kind(),
            ErrorKind::PermissionDenied
                | ErrorKind::NetworkUnreachable
                | ErrorKind::HostUnreachable
                | ErrorKind::AddrNotAvailable
        )
}

fn is_benign_recv_err(e: &std::io::Error) -> bool {
    // Windows: the datagram was larger than the buffer (WSAEMSGSIZE).
    let truncated = cfg!(windows) && e.raw_os_error() == Some(10040);
    truncated
        || matches!(
            e.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
        )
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
    for _ in 0..SEND_BATCH {
        match (&*socket).read(buf) {
            Ok(n) => {
                let received = buf.get(..n).unwrap_or(buf);
                if record_reply(received, id, targets, sent_at, replied) {
                    count += 1;
                }
            }
            Err(e) if is_benign_recv_err(&e) => break,
            Err(e) => return Err(ScanError::SocketIo(e)),
        }
    }
    Ok(count)
}

fn drain_ready_replies_v6(
    socket: &UdpSocket,
    buf: &mut [u8],
    id: u16,
    targets: &[Ipv6Addr],
    sent_at: &[Option<Instant>],
    replied: &mut [Option<Duration>],
) -> Result<usize, ScanError> {
    socket
        .set_read_timeout(Some(Duration::from_millis(1)))
        .map_err(ScanError::SocketIo)?;
    let mut count = 0;
    for _ in 0..SEND_BATCH {
        match socket.recv_from(buf) {
            Ok((n, SocketAddr::V6(from))) => {
                let received = buf.get(..n).unwrap_or(buf);
                if record_reply_v6(received, *from.ip(), id, targets, sent_at, replied) {
                    count += 1;
                }
            }
            Ok(_) => {}
            Err(e) if is_benign_recv_err(&e) => break,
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

fn record_reply_v6(
    received: &[u8],
    from: Ipv6Addr,
    id: u16,
    targets: &[Ipv6Addr],
    sent_at: &[Option<Instant>],
    replied: &mut [Option<Duration>],
) -> bool {
    let Some((seq, addr)) = parse_reply_v6(received, from, id) else {
        return false;
    };
    let index = usize::from(seq);
    if targets.get(index) == Some(&addr)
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

fn send_v6_echo_request(
    socket: &UdpSocket,
    target: Ipv6Addr,
    id: u16,
    seq: u16,
) -> Result<(), ScanError> {
    // Kernel computes the ICMPv6 pseudo-header checksum per RFC 3542 §3.1.
    let header = Icmpv6Header::new(Icmpv6Type::EchoRequest(IcmpEchoHeader { id, seq }));
    let dest = SocketAddrV6::new(target, 0, 0, 0);
    socket
        .send_to(&header.to_bytes(), dest)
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

/// Parses an ICMPv6 raw-socket payload (kernel strips the outer IPv6
/// header) as an Echo Reply for `expected_id`.
fn parse_reply_v6(icmp_bytes: &[u8], from: Ipv6Addr, expected_id: u16) -> Option<(u16, Ipv6Addr)> {
    let (header, _payload) = Icmpv6Header::from_slice(icmp_bytes).ok()?;
    match header.icmp_type {
        Icmpv6Type::EchoReply(echo) if echo.id == expected_id => Some((echo.seq, from)),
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

/// Fuzz-only entry point for `parse_reply`.
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_parse_reply(raw: &[u8], expected_id: u16) -> Option<(u16, Ipv4Addr)> {
    parse_reply(raw, expected_id)
}

/// Fuzz-only entry point for `parse_reply_v6`.
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_parse_reply_v6(raw: &[u8], expected_id: u16) -> Option<u16> {
    parse_reply_v6(raw, Ipv6Addr::UNSPECIFIED, expected_id).map(|(seq, _)| seq)
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::IpNumber;

    #[test]
    fn a_host_that_is_down_does_not_end_the_scan() {
        let host_down = std::io::Error::from_raw_os_error(HOST_DOWN);
        assert!(is_unreachable_send_err(&host_down), "{host_down}");
        assert!(!is_unreachable_send_err(&ErrorKind::BrokenPipe.into()));
    }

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

        let mut mf0 = wrap_in_ipv4(Ipv4Addr::new(10, 0, 0, 5), &icmp);
        if let Some(b) = mf0.get_mut(6) {
            *b = 0x20;
        }
        #[cfg(not(target_os = "macos"))]
        assert_eq!(parse_reply(&mf0, 7), None);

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

        let mut bad_csum = wrap_in_ipv4(Ipv4Addr::new(10, 0, 0, 5), &icmp);
        if let Some(b) = bad_csum.get_mut(22) {
            *b ^= 0xFF;
        }
        assert_eq!(parse_reply(&bad_csum, 7), None);
    }

    #[test]
    fn parse_reply_v6_accepts_valid_echo_reply() {
        let from = Ipv6Addr::LOCALHOST;
        let icmp = Icmpv6Header::new(Icmpv6Type::EchoReply(IcmpEchoHeader { id: 42, seq: 9 }));
        let (seq, addr) = parse_reply_v6(&icmp.to_bytes(), from, 42).unwrap();
        assert_eq!(seq, 9);
        assert_eq!(addr, from);
    }

    #[test]
    fn parse_reply_v6_rejects_wrong_id_and_non_echo_reply() {
        let from = Ipv6Addr::LOCALHOST;
        let reply = Icmpv6Header::new(Icmpv6Type::EchoReply(IcmpEchoHeader { id: 42, seq: 9 }));
        assert_eq!(parse_reply_v6(&reply.to_bytes(), from, 43), None);

        let req = Icmpv6Header::new(Icmpv6Type::EchoRequest(IcmpEchoHeader { id: 42, seq: 9 }));
        assert_eq!(parse_reply_v6(&req.to_bytes(), from, 42), None);
    }

    #[test]
    fn parse_reply_v6_never_panics_on_truncated_input() {
        let from = Ipv6Addr::LOCALHOST;
        for len in 0..16 {
            let short = vec![0u8; len];
            assert_eq!(parse_reply_v6(&short, from, 1), None);
        }
    }
}
