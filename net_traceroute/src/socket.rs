//! Safe-Rust socket backends for IPv4/IPv6 ICMP Echo, Paris UDP, and Paris
//! TCP SYN traceroute probes.
//!
//! Raw ICMP/ICMPv6 (and raw TCP on Unix) sockets are converted into
//! `std::net::UdpSocket` so reads use safe `recv_from(&mut buf)` instead of
//! `socket2::Socket::recv_from` (`MaybeUninit`). Socket options are applied
//! through `socket2::SockRef`.

use crate::error::TracerouteError;
use crate::packet::{self, ProbeKey, Reply};
use crate::{DEFAULT_TCP_PORT, DEFAULT_UDP_PORT, ProbeProtocol, TraceConfig, next_trace_id};
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// Upper bound on any single blocking `recv_from` wait so the caller's
/// overall deadline is re-checked promptly even if a platform truncates or
/// stretches `SO_RCVTIMEO`.
const RECV_SLICE: Duration = Duration::from_millis(200);
/// Bounds of the pause between polls when a TCP probe has to watch two
/// non-blocking sockets at once.
const POLL_PAUSE_MIN: Duration = Duration::from_micros(100);
const POLL_PAUSE_MAX: Duration = Duration::from_millis(1);
/// Most packets read from one socket before the other is looked at again.
const DRAIN_LIMIT: usize = 256;
/// Windows answers a refused connection by retrying it, and only reports the
/// refusal after about two seconds. Waiting less than this would show every
/// destination with a closed port as unreachable.
const WINDOWS_REFUSAL_WAIT: Duration = Duration::from_millis(2500);
/// Largest single raw-socket read buffer.
const RECV_BUF_LEN: usize = 1500;
/// How long the raw socket's copy of a Port Unreachable may trail behind the
/// report on the UDP socket.
const RAW_COPY_GRACE: Duration = Duration::from_millis(5);
/// Base ephemeral source port chosen when `--src-port` is not specified.
const DEFAULT_SRC_PORT_BASE: u16 = 33435;
const DEFAULT_SRC_PORT_SPAN: u16 = 16000;

fn domain_for(ip: IpAddr) -> Domain {
    match ip {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    }
}

fn unspecified_for(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }
}

fn next_slice(deadline: Option<Instant>, max_slice: Duration) -> Option<Duration> {
    match deadline {
        Some(dl) => {
            let remaining = dl
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())?;
            // Clamp >= 1ms so SO_RCVTIMEO rounding never becomes 0 (infinite block).
            Some(remaining.min(max_slice).max(Duration::from_millis(1)))
        }
        None => Some(max_slice),
    }
}

fn is_transient_recv_err(err: &std::io::Error) -> bool {
    // Windows: datagram too large for the buffer (10040), and the network
    // (10052) or port (10054) errors it reports for an earlier send.
    let windows_transient =
        cfg!(windows) && matches!(err.raw_os_error(), Some(10040 | 10052 | 10054));
    windows_transient
        || matches!(
            err.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
        )
}

fn set_hop_limit(sock: &UdpSocket, is_v6: bool, ttl: u8) -> Result<(), TracerouteError> {
    let sock_ref = SockRef::from(sock);
    if is_v6 {
        sock_ref
            .set_unicast_hops_v6(u32::from(ttl))
            .map_err(TracerouteError::SocketIo)
    } else {
        sock_ref
            .set_ttl_v4(u32::from(ttl))
            .map_err(TracerouteError::SocketIo)
    }
}

fn choose_src_port(config_port: Option<u16>, id: u16) -> u16 {
    config_port.unwrap_or_else(|| DEFAULT_SRC_PORT_BASE + (id % DEFAULT_SRC_PORT_SPAN))
}

fn discover_local_ip(target: IpAddr) -> Result<IpAddr, TracerouteError> {
    let bind_addr = SocketAddr::new(unspecified_for(target), 0);
    let sock = UdpSocket::bind(bind_addr).map_err(TracerouteError::SocketSetup)?;
    sock.connect(SocketAddr::new(target, 9))
        .map_err(TracerouteError::SocketIo)?;
    sock.local_addr()
        .map(|a| a.ip())
        .map_err(TracerouteError::SocketIo)
}

/// Wrapper around a raw ICMPv4/ICMPv6 socket converted to `UdpSocket` for safe
/// `recv_from` / `send_to`.
pub(crate) struct RawIcmpSocket {
    sock: UdpSocket,
    is_v6: bool,
}

impl RawIcmpSocket {
    fn open(target: IpAddr) -> Result<Self, TracerouteError> {
        let is_v6 = target.is_ipv6();
        let proto = if is_v6 {
            Protocol::ICMPV6
        } else {
            Protocol::ICMPV4
        };
        let raw = Socket::new(domain_for(target), Type::RAW, Some(proto))
            .map_err(TracerouteError::SocketSetup)?;
        // Windows refuses to receive on a socket that is neither bound nor
        // has sent anything, and UDP/TCP traces only ever listen on this one.
        raw.bind(&SockAddr::from(SocketAddr::new(unspecified_for(target), 0)))
            .map_err(TracerouteError::SocketSetup)?;
        Ok(Self {
            sock: raw.into(),
            is_v6,
        })
    }

    fn send_probe(&self, target: IpAddr, ttl: u8, bytes: &[u8]) -> Result<(), TracerouteError> {
        set_hop_limit(&self.sock, self.is_v6, ttl)?;
        self.sock
            .send_to(bytes, SocketAddr::new(target, 0))
            .map_err(TracerouteError::SocketIo)?;
        Ok(())
    }

    fn recv_once(
        &self,
        slice: Duration,
        buf: &mut [u8],
    ) -> Result<Option<(usize, SocketAddr)>, TracerouteError> {
        SockRef::from(&self.sock)
            .set_read_timeout(Some(slice))
            .map_err(TracerouteError::SocketIo)?;
        match self.sock.recv_from(buf) {
            Ok(res) => Ok(Some(res)),
            Err(e) if is_transient_recv_err(&e) => Ok(None),
            Err(e) => Err(TracerouteError::SocketIo(e)),
        }
    }

    /// Reads what has already arrived, without waiting, until one packet
    /// matches `key`. The socket must be non-blocking.
    fn drain_for(
        &self,
        buf: &mut [u8],
        target: IpAddr,
        key: &ProbeKey,
    ) -> Result<Option<Reply>, TracerouteError> {
        for _ in 0..DRAIN_LIMIT {
            match self.sock.recv_from(buf) {
                Ok((n, from)) => {
                    let received = buf.get(..n).unwrap_or(buf);
                    if let Some(reply) = self.parse_reply(received, from, target, key) {
                        return Ok(Some(reply));
                    }
                }
                Err(e) if is_transient_recv_err(&e) => break,
                Err(e) => return Err(TracerouteError::SocketIo(e)),
            }
        }
        Ok(None)
    }

    fn parse_reply(
        &self,
        buf: &[u8],
        from: SocketAddr,
        target: IpAddr,
        key: &ProbeKey,
    ) -> Option<Reply> {
        match (target, from.ip()) {
            (IpAddr::V4(t), _) => packet::parse_reply_v4(buf, t, key),
            (IpAddr::V6(t), IpAddr::V6(src)) => packet::parse_reply_v6(buf, src, t, key),
            _ => None,
        }
    }
}

/// Raw TCP sockets for crafted SYN probes and the answers to them.
#[cfg(unix)]
pub(crate) struct RawTcpState {
    send_sock: UdpSocket,
    recv_sock: UdpSocket,
}

#[cfg(unix)]
impl RawTcpState {
    fn try_open(target: IpAddr) -> Option<Self> {
        let domain = domain_for(target);
        let send_raw = Socket::new(domain, Type::RAW, Some(Protocol::TCP)).ok()?;
        if target.is_ipv4() {
            send_raw.set_header_included_v4(true).ok()?;
        }
        // Never read, so it should not hoard copies of the host's traffic.
        let _ = send_raw.set_recv_buffer_size(1);
        let recv_raw = Socket::new(domain, Type::RAW, Some(Protocol::TCP)).ok()?;
        // Makes the kernel drop every TCP packet that is not from the target.
        let _ = recv_raw.connect(&SockAddr::from(SocketAddr::new(target, 0)));
        recv_raw.set_nonblocking(true).ok()?;
        Some(Self {
            send_sock: send_raw.into(),
            recv_sock: recv_raw.into(),
        })
    }

    fn send_syn(
        &self,
        local_ip: IpAddr,
        target: IpAddr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ttl: u8,
    ) -> Result<(), TracerouteError> {
        let bytes = match (local_ip, target) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                packet::build_tcp_syn_v4(s, d, src_port, dst_port, seq, ttl)
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                set_hop_limit(&self.send_sock, true, ttl)?;
                packet::build_tcp_syn_segment_v6(s, d, src_port, dst_port, seq)
            }
            _ => return Ok(()),
        };
        self.send_sock
            .send_to(&bytes, SocketAddr::new(target, 0))
            .map_err(TracerouteError::SocketIo)?;
        Ok(())
    }

    /// Reads what has already arrived, without waiting, until one packet
    /// answers the SYN described by the arguments.
    fn drain_for(
        &self,
        buf: &mut [u8],
        target: IpAddr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
    ) -> Option<Reply> {
        for _ in 0..DRAIN_LIMIT {
            let (n, from) = match self.recv_sock.recv_from(buf) {
                Ok(received) => received,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                // The socket is connected, so ICMP errors about our own SYNs
                // surface here too; the ICMP socket is what interprets them.
                Err(_) => continue,
            };
            let received = buf.get(..n).unwrap_or(buf);
            let parsed = match (target, from.ip()) {
                (IpAddr::V4(t), _) => {
                    packet::parse_tcp_reply_v4(received, t, src_port, dst_port, seq)
                }
                (IpAddr::V6(t), IpAddr::V6(s)) => {
                    packet::parse_tcp_reply_v6(received, s, t, src_port, dst_port, seq)
                }
                _ => None,
            };
            if parsed.is_some() {
                return parsed;
            }
        }
        None
    }
}

/// Source port used by `connect()` probes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConnectPort {
    /// Port to bind next; `0` lets the OS pick one.
    port: u16,
    /// `true` if the caller asked for this port, so it must not change.
    pinned: bool,
    /// `true` to use a new port for every probe.
    per_probe: bool,
}

impl ConnectPort {
    /// Chooses the next probe's port after one that was sent from `used`.
    fn advance(&mut self, used: u16, answered: bool) {
        if !self.pinned {
            let keep = answered && !self.per_probe;
            self.port = if keep { used } else { 0 };
        }
    }
}

/// Active traceroute session encapsulating protocol-specific sockets.
pub(crate) enum TraceSession {
    /// ICMPv4 / ICMPv6 Echo probes.
    Icmp {
        /// Raw ICMP/ICMPv6 socket.
        socket: RawIcmpSocket,
        /// Target IP address.
        target: IpAddr,
        /// Trace identifier embedded in Echo headers.
        id: u16,
        /// Whether Paris checksum compensation is enabled.
        paris: bool,
    },
    /// UDP probes with fixed ports and raw ICMP listener.
    Udp {
        /// UDP socket used to send probes. Deliberately not connected: a
        /// connected one makes the next send fail with the Port Unreachable
        /// that an earlier probe got from the destination.
        probe_sock: UdpSocket,
        /// Raw ICMP/ICMPv6 listener for Time Exceeded / Port Unreachable.
        icmp: RawIcmpSocket,
        /// Local IP used for exact checksum computation.
        local_ip: IpAddr,
        /// Target IP address.
        target: IpAddr,
        /// Fixed source port.
        src_port: u16,
        /// Destination port.
        dst_port: u16,
        /// Trace identifier the per-probe checksums start from.
        id: u16,
        /// Whether Paris checksum steering is enabled.
        paris: bool,
    },
    /// TCP SYN probes (raw SYN on Unix with connect fallback; non-blocking
    /// TCP connect on Windows) plus raw ICMP listener.
    Tcp {
        /// Raw ICMP/ICMPv6 listener.
        icmp: RawIcmpSocket,
        /// Local IP address.
        #[cfg(unix)]
        local_ip: IpAddr,
        /// Target IP address.
        target: IpAddr,
        /// Fixed source port of raw SYN probes.
        #[cfg(unix)]
        src_port: u16,
        /// Source port of `connect()` probes.
        connect_port: ConnectPort,
        /// Destination port.
        dst_port: u16,
        /// Base initial TCP sequence number for raw SYN probes.
        #[cfg(unix)]
        base_seq: u32,
        /// Unix raw TCP send/receive pair if available.
        #[cfg(unix)]
        raw_tcp: Option<RawTcpState>,
    },
}

impl TraceSession {
    /// Opens the socket(s) required for `config.protocol` and `target`.
    pub fn open(target: IpAddr, config: &TraceConfig) -> Result<Self, TracerouteError> {
        let id = next_trace_id();
        match config.protocol {
            ProbeProtocol::Icmp => Ok(Self::Icmp {
                socket: RawIcmpSocket::open(target)?,
                target,
                id,
                paris: config.paris,
            }),
            ProbeProtocol::Udp => Self::open_udp(target, config, id),
            ProbeProtocol::Tcp => Self::open_tcp(target, config, id),
        }
    }

    fn open_udp(target: IpAddr, config: &TraceConfig, id: u16) -> Result<Self, TracerouteError> {
        let icmp = RawIcmpSocket::open(target)?;
        let dst_port = config.dst_port.unwrap_or(DEFAULT_UDP_PORT);
        let preferred_src = choose_src_port(config.src_port, id);
        let local_ip = discover_local_ip(target)?;
        let probe_sock = UdpSocket::bind(SocketAddr::new(local_ip, preferred_src))
            .or_else(|_| UdpSocket::bind(SocketAddr::new(local_ip, 0)))
            .map_err(TracerouteError::SocketSetup)?;
        let src_port = probe_sock
            .local_addr()
            .map_err(TracerouteError::SocketIo)?
            .port();
        if cfg!(windows) {
            // `wait_udp_windows` watches both sockets.
            for sock in [&probe_sock, &icmp.sock] {
                sock.set_nonblocking(true)
                    .map_err(TracerouteError::SocketSetup)?;
            }
        }

        Ok(Self::Udp {
            probe_sock,
            icmp,
            local_ip,
            target,
            src_port,
            dst_port,
            id,
            paris: config.paris,
        })
    }

    fn open_tcp(target: IpAddr, config: &TraceConfig, id: u16) -> Result<Self, TracerouteError> {
        let icmp = RawIcmpSocket::open(target)?;
        icmp.sock
            .set_nonblocking(true)
            .map_err(TracerouteError::SocketSetup)?;
        let src_port = choose_src_port(config.src_port, id);

        Ok(Self::Tcp {
            icmp,
            #[cfg(unix)]
            local_ip: discover_local_ip(target)?,
            target,
            #[cfg(unix)]
            src_port,
            connect_port: ConnectPort {
                port: src_port,
                pinned: config.src_port.is_some(),
                per_probe: !config.paris,
            },
            dst_port: config.dst_port.unwrap_or(DEFAULT_TCP_PORT),
            #[cfg(unix)]
            base_seq: (u32::from(id) << 16) | 0x0001,
            #[cfg(unix)]
            raw_tcp: RawTcpState::try_open(target),
        })
    }

    /// Sends one probe at `ttl` and waits up to `timeout` for a matching reply.
    pub fn probe(
        &mut self,
        ttl: u8,
        probe_index: u8,
        started: Instant,
        timeout: Duration,
    ) -> Result<Option<(Reply, Duration)>, TracerouteError> {
        match self {
            Self::Icmp {
                socket,
                target,
                id,
                paris,
            } => probe_icmp(
                socket,
                *target,
                ttl,
                probe_index,
                *id,
                *paris,
                started,
                timeout,
            ),
            Self::Udp {
                probe_sock,
                icmp,
                local_ip,
                target,
                src_port,
                dst_port,
                id,
                paris,
            } => {
                let seq = probe_seq(ttl, probe_index);
                let (payload, checksum) =
                    packet::udp_probe(*local_ip, *target, *src_port, *dst_port, *id, seq, *paris);
                set_hop_limit(probe_sock, target.is_ipv6(), ttl)?;
                if cfg!(windows) {
                    // Discard what an earlier probe left behind.
                    let _ = port_unreachable_reported(probe_sock);
                }
                probe_sock
                    .send_to(&payload, SocketAddr::new(*target, *dst_port))
                    .map_err(TracerouteError::SocketIo)?;
                let key = ProbeKey::Udp {
                    src_port: *src_port,
                    dst_port: *dst_port,
                    checksum,
                    payload,
                };
                if cfg!(windows) {
                    wait_udp_windows(probe_sock, icmp, *target, &key, started, timeout)
                } else {
                    wait_icmp(icmp, *target, &key, started, timeout)
                }
            }
            Self::Tcp {
                icmp,
                #[cfg(unix)]
                local_ip,
                target,
                #[cfg(unix)]
                src_port,
                connect_port,
                dst_port,
                #[cfg(unix)]
                base_seq,
                #[cfg(unix)]
                raw_tcp,
            } => {
                #[cfg(unix)]
                if let Some(raw) = raw_tcp.as_ref() {
                    let seq = base_seq.wrapping_add(u32::from(probe_seq(ttl, probe_index)));
                    if raw
                        .send_syn(*local_ip, *target, *src_port, *dst_port, seq, ttl)
                        .is_ok()
                    {
                        return wait_tcp_raw(
                            icmp, raw, *target, *src_port, *dst_port, seq, started, timeout,
                        );
                    }
                }
                probe_tcp_connect(
                    icmp,
                    *target,
                    connect_port,
                    *dst_port,
                    ttl,
                    started,
                    timeout,
                )
            }
        }
    }
}

/// Number identifying one probe within a trace: TTL in the high byte, probe
/// index in the low byte.
fn probe_seq(ttl: u8, probe_index: u8) -> u16 {
    u16::from_be_bytes([ttl, probe_index])
}

#[allow(clippy::too_many_arguments)]
fn probe_icmp(
    socket: &RawIcmpSocket,
    target: IpAddr,
    ttl: u8,
    probe_index: u8,
    id: u16,
    paris: bool,
    started: Instant,
    timeout: Duration,
) -> Result<Option<(Reply, Duration)>, TracerouteError> {
    let seq = probe_seq(ttl, probe_index);
    let bytes = if socket.is_v6 {
        packet::build_icmpv6_echo(id, seq, paris)
    } else {
        packet::build_icmpv4_echo(id, seq, paris)
    };
    socket.send_probe(target, ttl, &bytes)?;

    let key = ProbeKey::Icmp { id, seq };
    wait_icmp(socket, target, &key, started, timeout)
}

fn wait_icmp(
    icmp: &RawIcmpSocket,
    target: IpAddr,
    key: &ProbeKey,
    started: Instant,
    timeout: Duration,
) -> Result<Option<(Reply, Duration)>, TracerouteError> {
    let deadline = started.checked_add(timeout);
    let mut buf = [0u8; RECV_BUF_LEN];
    loop {
        let Some(slice) = next_slice(deadline, RECV_SLICE) else {
            return Ok(None);
        };
        if let Some((n, from)) = icmp.recv_once(slice, &mut buf)? {
            let received = buf.get(..n).unwrap_or(&buf);
            if let Some(reply) = icmp.parse_reply(received, from, target, key) {
                return Ok(Some((reply, started.elapsed())));
            }
        }
    }
}

/// Whether Windows has reported a Port Unreachable on the UDP socket that
/// sent the probe (WSAECONNRESET). The socket must be non-blocking.
fn port_unreachable_reported(probe_sock: &UdpSocket) -> bool {
    let mut buf = [0u8; RECV_BUF_LEN];
    for _ in 0..DRAIN_LIMIT {
        match probe_sock.recv_from(&mut buf) {
            Err(e) if e.raw_os_error() == Some(10054) => return true,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return false,
            _ => {}
        }
    }
    false
}

/// Like [`wait_icmp`], but also accepts a Port Unreachable that Windows
/// reports on the UDP socket: it does not pass every such message on to raw
/// ICMP sockets (never for loopback). That report does not say which probe it
/// is about, so the raw socket's answer is preferred when there is one.
fn wait_udp_windows(
    probe_sock: &UdpSocket,
    icmp: &RawIcmpSocket,
    target: IpAddr,
    key: &ProbeKey,
    started: Instant,
    timeout: Duration,
) -> Result<Option<(Reply, Duration)>, TracerouteError> {
    let deadline = started.checked_add(timeout);
    let mut buf = [0u8; RECV_BUF_LEN];
    loop {
        if let Some(reply) = icmp.drain_for(&mut buf, target, key)? {
            return Ok(Some((reply, started.elapsed())));
        }
        if port_unreachable_reported(probe_sock) {
            let rtt = started.elapsed();
            std::thread::sleep(RAW_COPY_GRACE);
            let reply = icmp
                .drain_for(&mut buf, target, key)?
                .unwrap_or(Reply::DestinationReached { from: target });
            return Ok(Some((reply, rtt)));
        }
        if !poll_pause(started, deadline) {
            return Ok(None);
        }
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn wait_tcp_raw(
    icmp: &RawIcmpSocket,
    raw_tcp: &RawTcpState,
    target: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    started: Instant,
    timeout: Duration,
) -> Result<Option<(Reply, Duration)>, TracerouteError> {
    let deadline = started.checked_add(timeout);
    let key = ProbeKey::Tcp {
        src_port,
        dst_port,
        seq: Some(seq),
    };
    let mut buf = [0u8; RECV_BUF_LEN];

    loop {
        if let Some(reply) = raw_tcp.drain_for(&mut buf, target, src_port, dst_port, seq) {
            return Ok(Some((reply, started.elapsed())));
        }
        if let Some(reply) = icmp.drain_for(&mut buf, target, &key)? {
            return Ok(Some((reply, started.elapsed())));
        }
        if !poll_pause(started, deadline) {
            return Ok(None);
        }
    }
}

/// Sleeps briefly before the next poll, a little longer the longer the probe
/// has been out so the measured RTT stays within about 2%. Returns `false`
/// once `deadline` has passed.
fn poll_pause(started: Instant, deadline: Option<Instant>) -> bool {
    let pause = (started.elapsed() / 50).clamp(POLL_PAUSE_MIN, POLL_PAUSE_MAX);
    let remaining = match deadline {
        Some(deadline) => deadline.saturating_duration_since(Instant::now()),
        None => pause,
    };
    if remaining.is_zero() {
        return false;
    }
    std::thread::sleep(pause.min(remaining));
    true
}

fn is_connect_pending(err: &std::io::Error) -> bool {
    if err.kind() == ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(target_os = "linux")]
    if matches!(err.raw_os_error(), Some(114 | 115)) {
        return true;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    if matches!(err.raw_os_error(), Some(36 | 37)) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(10035..=10037)) {
        return true;
    }
    false
}

/// Whether a non-blocking `connect()` has completed.
fn is_connected(sock: &Socket) -> bool {
    if cfg!(windows) {
        // `getpeername` already succeeds here while the handshake is still
        // running. An empty send puts nothing on the wire and fails with
        // WSAENOTCONN until the connection exists.
        sock.send(&[]).is_ok()
    } else {
        sock.peer_addr().is_ok()
    }
}

fn is_port_conflict(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::AddrInUse | ErrorKind::AddrNotAvailable
    )
}

/// How long to wait for a `connect()` probe.
fn connect_wait(timeout: Duration) -> Duration {
    if cfg!(windows) {
        timeout.max(WINDOWS_REFUSAL_WAIT)
    } else {
        timeout
    }
}

/// Starts a non-blocking `connect()` from `src_port` (`0` for any).
fn start_connect(
    target: IpAddr,
    src_port: u16,
    dst_port: u16,
    ttl: u8,
) -> Result<(Socket, std::io::Result<()>), TracerouteError> {
    let sock = Socket::new(domain_for(target), Type::STREAM, Some(Protocol::TCP))
        .map_err(TracerouteError::SocketSetup)?;
    // Close with RST: a connection left in TIME_WAIT would block the next
    // probe, which uses the same addresses and ports.
    sock.set_linger(Some(Duration::ZERO))
        .map_err(TracerouteError::SocketIo)?;
    if target.is_ipv6() {
        sock.set_unicast_hops_v6(u32::from(ttl))
            .map_err(TracerouteError::SocketIo)?;
    } else {
        sock.set_ttl_v4(u32::from(ttl))
            .map_err(TracerouteError::SocketIo)?;
    }
    sock.set_nonblocking(true)
        .map_err(TracerouteError::SocketIo)?;
    let bind_to = |port| {
        sock.bind(&SockAddr::from(SocketAddr::new(
            unspecified_for(target),
            port,
        )))
    };
    bind_to(src_port)
        .or_else(|_| bind_to(0))
        .map_err(TracerouteError::SocketSetup)?;
    let connected = sock.connect(&SockAddr::from(SocketAddr::new(target, dst_port)));
    Ok((sock, connected))
}

/// Sends one probe through the OS's own `connect()`.
///
/// The OS picks the TCP sequence number, so a late answer to one probe can
/// only be told from the answer to the next by the source port. The port
/// therefore stays fixed (one flow, as Paris traceroute wants) while probes
/// are being answered, and changes after one that was not.
fn probe_tcp_connect(
    icmp: &RawIcmpSocket,
    target: IpAddr,
    src: &mut ConnectPort,
    dst_port: u16,
    ttl: u8,
    started: Instant,
    timeout: Duration,
) -> Result<Option<(Reply, Duration)>, TracerouteError> {
    let (mut sock, mut connected) = start_connect(target, src.port, dst_port, ttl)?;
    if src.port != 0 && connected.as_ref().is_err_and(is_port_conflict) {
        (sock, connected) = start_connect(target, 0, dst_port, ttl)?;
    }
    let src_port = sock
        .local_addr()
        .ok()
        .and_then(|a| a.as_socket())
        .map_or(src.port, |s| s.port());

    let reply = match connected {
        Err(err) if is_connect_pending(&err) => poll_tcp_connect(
            icmp,
            &sock,
            target,
            src_port,
            dst_port,
            started,
            connect_wait(timeout),
        )?,
        Err(err) if err.kind() != ErrorKind::ConnectionRefused => {
            return Err(TracerouteError::SocketIo(err));
        }
        _ => Some((
            Reply::DestinationReached { from: target },
            started.elapsed(),
        )),
    };
    src.advance(src_port, reply.is_some());
    Ok(reply)
}

fn poll_tcp_connect(
    icmp: &RawIcmpSocket,
    sock: &Socket,
    target: IpAddr,
    src_port: u16,
    dst_port: u16,
    started: Instant,
    timeout: Duration,
) -> Result<Option<(Reply, Duration)>, TracerouteError> {
    let deadline = started.checked_add(timeout);
    let key = ProbeKey::Tcp {
        src_port,
        dst_port,
        seq: None,
    };
    let mut buf = [0u8; RECV_BUF_LEN];

    loop {
        let refused = matches!(
            sock.take_error(),
            Ok(Some(err)) if err.kind() == ErrorKind::ConnectionRefused
        );
        if refused || is_connected(sock) {
            return Ok(Some((
                Reply::DestinationReached { from: target },
                started.elapsed(),
            )));
        }
        if let Some(reply) = icmp.drain_for(&mut buf, target, &key)? {
            return Ok(Some((reply, started.elapsed())));
        }
        if !poll_pause(started, deadline) {
            return Ok(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::icmpv4::TimeExceededCode;
    use etherparse::{Icmpv4Header, Icmpv4Type, IpNumber, Ipv4Header};
    use std::net::TcpListener;

    const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    /// A stand-in for the raw ICMP socket that needs no privileges, and the
    /// address to send it packets on.
    fn fake_icmp() -> (RawIcmpSocket, SocketAddr) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        (RawIcmpSocket { sock, is_v6: false }, addr)
    }

    fn fake_nonblocking_icmp() -> (RawIcmpSocket, SocketAddr) {
        let (icmp, addr) = fake_icmp();
        icmp.sock.set_nonblocking(true).unwrap();
        (icmp, addr)
    }

    fn port(port: u16) -> ConnectPort {
        ConnectPort {
            port,
            pinned: false,
            per_probe: false,
        }
    }

    fn free_tcp_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    fn accept_forever() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || listener.incoming().for_each(drop));
        port
    }

    fn ipv4(src: Ipv4Addr, protocol: IpNumber, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(payload.len()).unwrap();
        let dst = Ipv4Addr::LOCALHOST.octets();
        let mut header = Ipv4Header::new(len, 1, protocol, src.octets(), dst).unwrap();
        header.header_checksum = header.calc_header_checksum();
        let mut out = header.to_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    /// The Time Exceeded `ROUTER` would send for a loopback probe, quoting
    /// only the 8 transport bytes RFC 792 asks for.
    fn time_exceeded(protocol: IpNumber, transport: &[u8]) -> Vec<u8> {
        let quoted = ipv4(Ipv4Addr::LOCALHOST, protocol, transport.get(..8).unwrap());
        let kind = Icmpv4Type::TimeExceeded(TimeExceededCode::TtlExceededInTransit);
        let mut icmp = Icmpv4Header::with_checksum(kind, &quoted)
            .to_bytes()
            .to_vec();
        icmp.extend_from_slice(&quoted);
        ipv4(ROUTER, IpNumber::ICMP, &icmp)
    }

    fn send(packet: &[u8], to: SocketAddr) {
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(packet, to).unwrap();
    }

    fn reached<T>(result: &Result<Option<(Reply, Duration)>, T>) -> bool {
        matches!(
            result,
            Ok(Some((Reply::DestinationReached { from: LOCALHOST }, _)))
        )
    }

    /// UDP session on a stand-in ICMP socket, probing a local receiver.
    fn udp_session(paris: bool) -> (TraceSession, SocketAddr, UdpSocket) {
        let (icmp, icmp_addr) = fake_icmp();
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let probe_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        for sock in [&probe_sock, &icmp.sock] {
            sock.set_nonblocking(cfg!(windows)).unwrap();
        }
        let session = TraceSession::Udp {
            src_port: probe_sock.local_addr().unwrap().port(),
            dst_port: receiver.local_addr().unwrap().port(),
            probe_sock,
            icmp,
            local_ip: LOCALHOST,
            target: LOCALHOST,
            id: 0x4321,
            paris,
        };
        (session, icmp_addr, receiver)
    }

    #[test]
    fn a_late_udp_reply_is_not_credited_to_the_next_hop() {
        let wait = Duration::from_millis(100);
        for paris in [true, false] {
            let (mut session, icmp_addr, receiver) = udp_session(paris);
            let TraceSession::Udp {
                src_port, dst_port, ..
            } = session
            else {
                unreachable!()
            };
            let quote_probe = || {
                let mut payload = [0u8; 16];
                let len = receiver.recv(&mut payload).unwrap();
                let payload = payload.get(..len).unwrap();
                let checksum =
                    packet::compute_udp_checksum(LOCALHOST, LOCALHOST, src_port, dst_port, payload);
                let words = [src_port, dst_port, 12, checksum];
                let header: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
                time_exceeded(IpNumber::UDP, &header)
            };

            let first = session.probe(1, 0, Instant::now(), wait).unwrap();
            assert!(first.is_none());
            send(&quote_probe(), icmp_addr);
            let second = session.probe(2, 0, Instant::now(), wait).unwrap();
            assert!(second.is_none(), "paris={paris}: {second:?}");

            // The same kind of reply is accepted for the probe it quotes.
            let reply = quote_probe();
            let TraceSession::Udp { icmp, .. } = &session else {
                unreachable!()
            };
            let (payload, checksum) = packet::udp_probe(
                LOCALHOST,
                LOCALHOST,
                src_port,
                dst_port,
                0x4321,
                probe_seq(2, 0),
                paris,
            );
            let key = ProbeKey::Udp {
                src_port,
                dst_port,
                checksum,
                payload,
            };
            assert_eq!(
                icmp.parse_reply(&reply, icmp_addr, LOCALHOST, &key),
                Some(Reply::HopExpired {
                    from: IpAddr::V4(ROUTER)
                })
            );
        }
    }

    #[test]
    fn connect_probes_reach_an_open_port_every_time() {
        let dst_port = accept_forever();
        let (icmp, _) = fake_nonblocking_icmp();
        let mut src = port(free_tcp_port());
        let mut used = Vec::new();
        for attempt in 0..10 {
            let started = Instant::now();
            let timeout = Duration::from_secs(1);
            let result =
                probe_tcp_connect(&icmp, LOCALHOST, &mut src, dst_port, 1, started, timeout);
            assert!(reached(&result), "attempt {attempt}: {result:?}");
            used.push(src.port);
        }
        used.dedup();
        assert_eq!(used.len(), 1, "the flow must keep its source port");
    }

    #[test]
    fn a_pending_connect_is_not_mistaken_for_a_reply() {
        let (icmp, _) = fake_icmp();
        let dst_port = free_tcp_port();
        let started = Instant::now();
        let (sock, connected) = start_connect(LOCALHOST, 0, dst_port, 1).unwrap();
        assert!(connected.is_err());
        assert!(!is_connected(&sock));
        drop((sock, icmp));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn connect_probes_report_a_closed_port_within_the_default_timeout() {
        let (icmp, _) = fake_nonblocking_icmp();
        let dst_port = free_tcp_port();
        let result = probe_tcp_connect(
            &icmp,
            LOCALHOST,
            &mut port(0),
            dst_port,
            1,
            Instant::now(),
            crate::DEFAULT_TIMEOUT,
        );
        assert!(reached(&result), "{result:?}");
        if cfg!(windows) {
            // Proof that this is the real refusal and not the pending state.
            assert!(result.unwrap().unwrap().1 > Duration::from_secs(1));
        }
    }

    #[test]
    fn connect_probes_change_their_source_port_only_after_silence() {
        let mut src = port(40_000);
        src.advance(40_000, true);
        assert_eq!(src.port, 40_000);
        src.advance(40_000, false);
        assert_eq!(src.port, 0);
        src.advance(50_000, true);
        assert_eq!(src.port, 50_000);

        src.pinned = true;
        src.advance(50_000, false);
        assert_eq!(src.port, 50_000);
    }

    #[test]
    fn draining_finds_a_reply_behind_unrelated_packets() {
        let (icmp, icmp_addr) = fake_nonblocking_icmp();
        let tcp = |src: u16| {
            let mut tcp = [src, 80].map(u16::to_be_bytes).concat();
            tcp.extend_from_slice(&7u32.to_be_bytes());
            time_exceeded(IpNumber::TCP, &tcp)
        };
        for _ in 0..50 {
            send(&tcp(1), icmp_addr);
        }
        send(&tcp(40_000), icmp_addr);
        std::thread::sleep(Duration::from_millis(20));
        let key = ProbeKey::Tcp {
            src_port: 40_000,
            dst_port: 80,
            seq: Some(7),
        };
        let mut buf = [0u8; RECV_BUF_LEN];
        let reply = icmp.drain_for(&mut buf, LOCALHOST, &key).unwrap();
        assert!(reply.is_some());
    }

    /// Full traces over real raw sockets. Does nothing without the privilege
    /// to open them.
    #[test]
    fn loopback_traces_reach_the_destination_with_every_protocol() {
        if RawIcmpSocket::open(LOCALHOST).is_err() {
            return;
        }
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let mut cases = vec![
            (LOCALHOST, ProbeProtocol::Icmp, None),
            (LOCALHOST, ProbeProtocol::Udp, Some(free_tcp_port())),
            (LOCALHOST, ProbeProtocol::Tcp, Some(accept_forever())),
        ];
        // Windows firewalls often block even `ping ::1`.
        if cfg!(unix) && UdpSocket::bind((v6, 0)).is_ok() {
            cases.extend([
                (v6, ProbeProtocol::Icmp, None),
                (v6, ProbeProtocol::Udp, Some(free_tcp_port())),
                (v6, ProbeProtocol::Tcp, Some(free_tcp_port())),
            ]);
        }
        for (target, protocol, dst_port) in cases {
            for paris in [true, false] {
                let config = TraceConfig {
                    protocol,
                    dst_port,
                    paris,
                    max_hops: 1,
                    ..Default::default()
                };
                let hops = crate::trace(target, &config, |_| {}).unwrap();
                let probes = &hops.first().unwrap().probes;
                assert_eq!(probes.len(), 3);
                for probe in probes {
                    assert!(
                        matches!(
                            probe,
                            crate::ProbeOutcome::Reply {
                                reached_destination: true,
                                ..
                            }
                        ),
                        "{target} {protocol:?} paris={paris}: {probes:?}"
                    );
                }
            }
        }
    }

    /// The raw TCP socket sees all TCP traffic from the target, which must
    /// neither hide the answer nor delay it.
    #[cfg(unix)]
    #[test]
    fn raw_tcp_probes_find_their_answer_among_other_traffic() {
        use std::io::{Read, Write};

        if RawIcmpSocket::open(LOCALHOST).is_err() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            while conn.read(&mut buf).is_ok_and(|n| n > 0) {}
        });
        std::thread::spawn(move || {
            let mut conn = std::net::TcpStream::connect(addr).unwrap();
            conn.set_nodelay(true).unwrap();
            while conn.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        std::thread::sleep(Duration::from_millis(200));

        let config = TraceConfig {
            protocol: ProbeProtocol::Tcp,
            dst_port: Some(accept_forever()),
            probes_per_hop: 10,
            max_hops: 1,
            ..Default::default()
        };
        let hops = crate::trace(LOCALHOST, &config, |_| {}).unwrap();
        for probe in &hops.first().unwrap().probes {
            let crate::ProbeOutcome::Reply { rtt, .. } = probe else {
                unreachable!("{hops:?}")
            };
            assert!(*rtt < Duration::from_millis(20), "{hops:?}");
        }
    }
}
