//! Multicast UDP socket setup for mDNS: bind `5353` with `SO_REUSEADDR`
//! set before binding (`std::net::UdpSocket` alone can't do this —
//! there's no way to set a socket option before `bind` through its API
//! — so this crate's one real dependency beyond `dns-parser` is
//! `socket2`, purely for that pre-bind option), join the well-known
//! multicast group(s), and provide send/recv against them.
//!
//! `SO_REUSEADDR` matters because port 5353 is almost always already
//! occupied on a real machine — Windows' own mDNS support, Bonjour,
//! Avahi, browsers, and any other mDNS-aware process all bind it too.
//! Without setting this first, `bind` would fail with "address already
//! in use" on the overwhelmingly common case, not an edge case.
//!
//! Dual-stack: [`MdnsSocket::bind`] always joins IPv4's `224.0.0.251`,
//! and best-effort also joins IPv6's `ff02::fb` — best-effort because a
//! host with IPv6 disabled or unconfigured is a normal, unremarkable
//! case (unlike the IPv4 group, which this crate treats as a hard
//! requirement), so that failure is logged and [`MdnsSocket`] silently
//! carries on IPv4-only rather than failing every mDNS operation over
//! it. [`MdnsSocket::send`]/[`MdnsSocket::recv`] hide the two-socket
//! reality from callers: `send` writes to both groups when both are
//! joined, and `recv` transparently polls both.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::error::MdnsError;

/// mDNS's well-known IPv4 multicast group (RFC 6762 §3).
pub const MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// mDNS's well-known IPv6 multicast group (RFC 6762 §3): the
/// link-local all-mDNS-hosts address.
pub const MULTICAST_ADDR_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x00fb);
/// mDNS's well-known port (RFC 6762 §3).
pub const PORT: u16 = 5353;

/// How long one internal poll of a single address family blocks before
/// [`MdnsSocket::recv`] (when dual-stack) switches to the other and
/// tries again — bounds how stale the alternation can make either
/// family's turn without needing a real multiplexer (`select`/`poll`)
/// or a second thread for what's a low-traffic, latency-insensitive
/// protocol.
const RECV_SLICE: Duration = Duration::from_millis(50);

/// A UDP socket bound and joined for mDNS traffic: always IPv4, and
/// IPv6 too when the IPv6 join succeeds.
pub struct MdnsSocket {
    v4: UdpSocket,
    v6: Option<UdpSocket>,
}

impl MdnsSocket {
    /// Binds `5353` and joins the mDNS multicast group(s) on
    /// `interface` (`Ipv4Addr::UNSPECIFIED` lets the OS pick the IPv4
    /// interface; the IPv6 join always lets the OS pick, since there's
    /// no IPv6 equivalent of `interface` to thread through here yet).
    pub fn bind(interface: Ipv4Addr) -> Result<Self, MdnsError> {
        let v4 = bind_v4(interface)?;
        let v6 = match bind_v6() {
            Ok(socket) => Some(socket),
            Err(err) => {
                log::warn!("IPv6 mDNS socket unavailable, continuing IPv4-only: {err}");
                None
            }
        };
        Ok(Self { v4, v6 })
    }

    /// Sends `message` to the mDNS multicast group(s) — both IPv4 and
    /// IPv6 when this socket joined both. A send failure on the IPv6
    /// side is logged, not propagated: the IPv4 send already carries
    /// the message to every IPv4-reachable listener, so one transport
    /// having trouble shouldn't fail the whole call.
    pub fn send(&self, message: &[u8]) -> Result<(), MdnsError> {
        let dest = SocketAddrV4::new(MULTICAST_ADDR, PORT);
        self.v4
            .send_to(message, dest)
            .map_err(MdnsError::SocketIo)?;

        if let Some(v6) = &self.v6 {
            let dest_v6 = SocketAddrV6::new(MULTICAST_ADDR_V6, PORT, 0, 0);
            if let Err(err) = v6.send_to(message, dest_v6) {
                log::warn!("IPv6 mDNS send failed: {err}");
            }
        }
        Ok(())
    }

    /// Sends `message` directly to `dest` instead of the multicast group —
    /// for answering a query whose QU (unicast-response-requested) bit
    /// asked for this (RFC 6762 §5.4), so only that one querier gets the
    /// reply instead of the whole segment. `dest`'s address family picks
    /// which underlying socket sends it; an IPv6 `dest` when this socket
    /// never joined IPv6 is an internal-logic error, since `dest` only
    /// ever comes from the peer address of a datagram this same socket
    /// already received.
    pub fn send_to(&self, message: &[u8], dest: SocketAddr) -> Result<(), MdnsError> {
        match dest {
            SocketAddr::V4(_) => self.v4.send_to(message, dest),
            SocketAddr::V6(_) => self
                .v6
                .as_ref()
                .expect("dest is IPv6, so it came from a datagram received on self.v6")
                .send_to(message, dest),
        }
        .map_err(MdnsError::SocketIo)?;
        Ok(())
    }

    /// Receives one datagram into `buf`, waiting at most `timeout`
    /// across both address families combined. Returns `None` once
    /// `timeout` elapses with nothing received on either, rather than
    /// blocking forever.
    pub fn recv(
        &self,
        buf: &mut [u8],
        timeout: Duration,
    ) -> Result<Option<(usize, SocketAddr)>, MdnsError> {
        let Some(v6) = &self.v6 else {
            return recv_one(&self.v4, buf, timeout);
        };

        let deadline = Instant::now() + timeout;
        loop {
            let Some(slice) = deadline
                .checked_duration_since(Instant::now())
                .map(|remaining| remaining.min(RECV_SLICE))
                .filter(|slice| !slice.is_zero())
            else {
                return Ok(None);
            };
            if let Some(result) = recv_one(&self.v4, buf, slice)? {
                return Ok(Some(result));
            }

            let Some(slice) = deadline
                .checked_duration_since(Instant::now())
                .map(|remaining| remaining.min(RECV_SLICE))
                .filter(|slice| !slice.is_zero())
            else {
                return Ok(None);
            };
            if let Some(result) = recv_one(v6, buf, slice)? {
                return Ok(Some(result));
            }
        }
    }
}

/// One socket's half of [`MdnsSocket::recv`]: waits at most `timeout`
/// on `socket` alone, returning `None` on a timeout rather than an error.
fn recv_one(
    socket: &UdpSocket,
    buf: &mut [u8],
    timeout: Duration,
) -> Result<Option<(usize, SocketAddr)>, MdnsError> {
    socket
        .set_read_timeout(Some(timeout))
        .map_err(MdnsError::SocketIo)?;
    match socket.recv_from(buf) {
        Ok((n, addr)) => Ok(Some((n, addr))),
        Err(e)
            if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut =>
        {
            Ok(None)
        }
        Err(e) => Err(MdnsError::SocketIo(e)),
    }
}

fn bind_v4(interface: Ipv4Addr) -> Result<UdpSocket, MdnsError> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(MdnsError::SocketSetup)?;
    socket
        .set_reuse_address(true)
        .map_err(MdnsError::SocketSetup)?;

    let bind_addr: SocketAddr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT).into();
    socket
        .bind(&SockAddr::from(bind_addr))
        .map_err(MdnsError::SocketSetup)?;

    socket
        .join_multicast_v4(&MULTICAST_ADDR, &interface)
        .map_err(MdnsError::SocketSetup)?;
    // So traffic this process sends also loops back to any other
    // socket on this host that joined the group (e.g. in tests).
    socket
        .set_multicast_loop_v4(true)
        .map_err(MdnsError::SocketSetup)?;
    // RFC 6762 §11: always 255; guards against off-link spoofing.
    socket
        .set_multicast_ttl_v4(255)
        .map_err(MdnsError::SocketSetup)?;

    Ok(socket.into())
}

/// Mirrors [`bind_v4`] for IPv6. Interface selection has no
/// [`bind_v4`]-style parameter — `join_multicast_v6`'s interface is an
/// index, not an address, and every caller in this crate already only
/// ever passes `Ipv4Addr::UNSPECIFIED` (let the OS pick) on the IPv4
/// side, so index `0` (the OS's own "let it pick" value) is the direct
/// IPv6 equivalent of what's actually used today, not a cut corner.
fn bind_v6() -> Result<UdpSocket, MdnsError> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
        .map_err(MdnsError::SocketSetup)?;
    socket
        .set_reuse_address(true)
        .map_err(MdnsError::SocketSetup)?;
    // Platforms disagree on the default (Windows: on since Vista;
    // Linux: off) — pin it explicitly so this socket only ever competes
    // with other IPv6 sockets for the port, never with bind_v4's IPv4
    // one bound to the same 5353.
    socket.set_only_v6(true).map_err(MdnsError::SocketSetup)?;

    let bind_addr: SocketAddr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, PORT, 0, 0).into();
    socket
        .bind(&SockAddr::from(bind_addr))
        .map_err(MdnsError::SocketSetup)?;

    socket
        .join_multicast_v6(&MULTICAST_ADDR_V6, 0)
        .map_err(MdnsError::SocketSetup)?;
    socket
        .set_multicast_loop_v6(true)
        .map_err(MdnsError::SocketSetup)?;
    // RFC 6762 §11: always 255 (IPv6's hop limit is IPv4 TTL's
    // equivalent); guards against off-link spoofing.
    socket
        .set_multicast_hops_v6(255)
        .map_err(MdnsError::SocketSetup)?;

    Ok(socket.into())
}
