//! Ties everything together: a UDP socket, a [`crate::tun::Tun`]
//! device, and a peer table, forwarding real IP traffic through real
//! WireGuard-protocol-encrypted UDP datagrams.
//!
//! **Scope simplifications** (see the crate README's "Known gaps"):
//! `mac1` is always verified, but `mac2`/cookie enforcement under load
//! isn't — every valid handshake is processed directly, there's no
//! rate-limiter deciding to send a Cookie Reply instead (this device
//! still *sends* correctly-cookie'd messages once a peer's Cookie
//! Reply teaches it one, and *stores* an inbound Cookie Reply — it
//! just never triggers sending one itself). IPv4 only.

use crate::error::WireGuardError;
use crate::keys::{self, KeyPair};
use crate::peer::Peer;
use crate::tun::Tun;
use crate::{constants, handshake, mac, message};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

/// Largest single packet this device moves in either direction — an
/// IPv4 packet's own maximum size (RFC 791), which comfortably bounds
/// both the TUN MTU this crate configures and the largest Transport
/// Data message it will ever build or accept.
const MAX_PACKET_LEN: usize = 65535;

/// How long a UDP read blocks before the event loop rechecks `running`
/// and drains any queued TUN packets. This also bounds the added latency
/// of an outbound TUN packet that arrives while the loop is blocked in
/// `recv_from`, so it is kept short (a 200 ms value delayed every idle-
/// start outbound packet by up to 200 ms).
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_TUN_PACKETS_PER_TICK: usize = 64;
const TUN_CHANNEL_CAPACITY: usize = 256;

/// A running WireGuard tunnel: one local identity, a UDP socket, a TUN
/// device, and a table of peers.
pub struct Device {
    local_static: KeyPair,
    local_mac1_key: [u8; 32],
    udp: UdpSocket,
    tun: Arc<Tun>,
    peers: Vec<Peer>,
    index_by_public_key: HashMap<[u8; 32], usize>,
    peer_by_local_index: HashMap<u32, usize>,
}

impl Device {
    /// Creates a device: binds `listen`, creates a TUN interface named
    /// `tun_name` addressed `tun_address/tun_prefix_len`.
    ///
    /// # Errors
    /// Returns [`WireGuardError::Io`] if binding the UDP socket fails,
    /// or [`WireGuardError::TunSetup`] if creating the TUN device fails
    /// (see `Tun::create`'s own docs for the common causes).
    pub fn new(
        local_static: KeyPair,
        listen: SocketAddr,
        tun_name: &str,
        tun_address: Ipv4Addr,
        tun_prefix_len: u8,
    ) -> Result<Self, WireGuardError> {
        let udp = UdpSocket::bind(listen).map_err(WireGuardError::Io)?;
        udp.set_read_timeout(Some(POLL_INTERVAL))
            .map_err(WireGuardError::Io)?;
        let tun = Arc::new(Tun::create(tun_name, tun_address, tun_prefix_len, 1420)?);
        let local_mac1_key = mac::mac1_key(&local_static.public());

        Ok(Self {
            local_static,
            local_mac1_key,
            udp,
            tun,
            peers: Vec::new(),
            index_by_public_key: HashMap::new(),
            peer_by_local_index: HashMap::new(),
        })
    }

    /// Registers a peer (replacing any existing peer with the same static public key).
    pub fn add_peer(&mut self, peer: Peer) {
        if let Some(&existing_index) = self.index_by_public_key.get(&peer.static_public) {
            if let Some(old) = self.peers.get(existing_index) {
                if let Some(idx) = old.local_index() {
                    self.peer_by_local_index.remove(&idx);
                }
                if let Some(idx) = old.pending_index() {
                    self.peer_by_local_index.remove(&idx);
                }
            }
            if let Some(slot) = self.peers.get_mut(existing_index) {
                *slot = peer;
            }
            return;
        }
        let index = self.peers.len();
        self.index_by_public_key.insert(peer.static_public, index);
        self.peers.push(peer);
    }

    /// A fresh, currently-unused random local session index.
    fn allocate_index(&self) -> u32 {
        loop {
            let candidate = keys::random_u32();
            if !self.peer_by_local_index.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    /// Runs the tunnel until `running` is cleared — reads TUN packets
    /// (encrypting and sending them to the right peer) and UDP
    /// datagrams (decrypting transport data, or advancing a handshake)
    /// on two threads, joined at exit.
    ///
    /// # Errors
    /// Returns [`WireGuardError::Io`] if the TUN reader thread's device
    /// read fails outright (not a timeout — TUN reads here are blocking,
    /// unlike the UDP socket's polled ones, so a dedicated thread is
    /// what lets this loop still notice `running` being cleared).
    pub fn run(mut self, running: &Arc<AtomicBool>) -> Result<(), WireGuardError> {
        // `self.tun.interrupt()` below wakes the reader thread's blocked
        // `recv` once this loop exits — without it, an idle TUN device
        // (no packets arriving right at shutdown) would leave the
        // reader thread, its `Arc<Tun>` clone, and the device's file
        // descriptor blocked in `join()` below indefinitely.
        let (tun_tx, tun_rx) =
            mpsc::sync_channel::<Result<Vec<u8>, WireGuardError>>(TUN_CHANNEL_CAPACITY);
        let tun_reader = Arc::clone(&self.tun);
        let reader_running = Arc::clone(running);
        let reader = std::thread::spawn(move || {
            let mut buf = vec![0u8; MAX_PACKET_LEN];
            while reader_running.load(Ordering::SeqCst) {
                match tun_reader.recv(&mut buf) {
                    Ok(n) => {
                        if tun_tx
                            .send(Ok(buf.get(..n).unwrap_or(&[]).to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(err) => {
                        if reader_running.load(Ordering::SeqCst) {
                            let _ = tun_tx.send(Err(err));
                        }
                        break;
                    }
                }
            }
        });

        let mut udp_buf = vec![0u8; MAX_PACKET_LEN];
        let mut loop_result = Ok(());
        while running.load(Ordering::SeqCst) {
            let mut drained = 0usize;
            while drained < MAX_TUN_PACKETS_PER_TICK {
                match tun_rx.try_recv() {
                    Ok(Ok(packet)) => {
                        drained += 1;
                        if let Err(err) = self.handle_tun_packet(&packet) {
                            log::warn!("dropping outbound packet: {err}");
                        }
                    }
                    Ok(Err(err)) => {
                        loop_result = Err(err);
                        break;
                    }
                    Err(_) => break,
                }
            }
            if loop_result.is_err() {
                break;
            }

            if drained == MAX_TUN_PACKETS_PER_TICK {
                let _ = self.udp.set_read_timeout(Some(Duration::from_millis(1)));
            } else {
                let _ = self.udp.set_read_timeout(Some(POLL_INTERVAL));
            }

            match self.udp.recv_from(&mut udp_buf) {
                Ok((n, from)) => {
                    if let Some(raw) = udp_buf.get(..n)
                        && let Err(err) = self.handle_udp_packet(raw, from)
                    {
                        log::warn!("dropping inbound datagram from {from}: {err}");
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::ConnectionReset
                    ) => {}
                Err(e) => {
                    loop_result = Err(WireGuardError::Io(e));
                    break;
                }
            }

            self.initiate_due_handshakes();
        }

        drop(tun_rx);
        if let Err(err) = self.tun.interrupt() {
            log::warn!("failed to interrupt the TUN reader thread at shutdown: {err}");
        }
        let _ = reader.join();
        loop_result
    }

    /// Starts a handshake for every peer [`Peer::should_initiate`] says
    /// is due, in two passes (which peers, then act on each by index)
    /// so mutating one peer and this device's own index table never
    /// overlaps with the borrow that found it.
    fn initiate_due_handshakes(&mut self) {
        let due: Vec<usize> = self
            .peers
            .iter()
            .enumerate()
            .filter(|(_, peer)| peer.should_initiate() && peer.endpoint.is_some())
            .map(|(index, _)| index)
            .collect();

        for peer_index in due {
            let local_index = self.allocate_index();
            let Some(peer) = self.peers.get_mut(peer_index) else {
                continue;
            };
            let Some(endpoint) = peer.endpoint else {
                continue;
            };
            let stale_pending = peer.pending_index();
            let cookie = peer.current_cookie();
            let bytes = match peer.initiate(&self.local_static, local_index, cookie.as_ref()) {
                Ok(bytes) => bytes,
                Err(err) => {
                    log::warn!("skipping handshake initiation: {err}");
                    continue;
                }
            };
            if let Some(stale) = stale_pending {
                self.peer_by_local_index.remove(&stale);
            }
            self.peer_by_local_index.insert(local_index, peer_index);
            if let Err(err) = self.udp.send_to(&bytes, endpoint) {
                log::warn!("failed to send handshake initiation to {endpoint}: {err}");
            }
        }
    }

    fn handle_tun_packet(&mut self, packet: &[u8]) -> Result<(), WireGuardError> {
        let Some(dest) = ipv4_destination(packet) else {
            return Ok(()); // not IPv4 (or too short to tell) — silently ignored, not an error
        };
        let Some(peer_index) = select_peer_by_longest_prefix(&self.peers, IpAddr::V4(dest)) else {
            return Ok(()); // no configured peer routes this destination
        };
        let Some(peer) = self.peers.get_mut(peer_index) else {
            return Ok(());
        };
        let Some(endpoint) = peer.endpoint else {
            return Ok(()); // don't know how to reach this peer yet
        };
        let wire = peer.encrypt(packet)?;
        self.udp
            .send_to(&wire, endpoint)
            .map_err(WireGuardError::Io)?;
        Ok(())
    }

    fn handle_udp_packet(&mut self, raw: &[u8], from: SocketAddr) -> Result<(), WireGuardError> {
        match raw.first().copied() {
            Some(constants::MSG_HANDSHAKE_INIT) => self.handle_handshake_init(raw, from),
            Some(constants::MSG_HANDSHAKE_RESPONSE) => self.handle_handshake_response(raw, from),
            Some(constants::MSG_COOKIE_REPLY) => self.handle_cookie_reply(raw),
            Some(constants::MSG_TRANSPORT_DATA) => self.handle_transport_data(raw, from),
            _ => Err(WireGuardError::MalformedMessage("unknown message type")),
        }
    }

    fn handle_handshake_init(
        &mut self,
        raw: &[u8],
        from: SocketAddr,
    ) -> Result<(), WireGuardError> {
        let init = message::parse_handshake_init(raw)?;
        let prefix = raw.get(..constants::HANDSHAKE_INIT_LEN - 32).ok_or(
            WireGuardError::MalformedMessage("truncated handshake initiation"),
        )?;
        mac::verify_mac1(&self.local_mac1_key, prefix, &init.mac1)?;

        let decrypted = handshake::decrypt_initiation(&self.local_static, &init)?;
        let Some(&peer_index) = self.index_by_public_key.get(&decrypted.peer_static_public) else {
            return Err(WireGuardError::UnexpectedMessage(
                "handshake from an unconfigured peer",
            ));
        };

        // Anti-replay for the handshake itself (whitepaper §5.4.2): drop
        // a captured Initiation replayed later, before spending a fresh
        // session index or touching any session state on it — see
        // `Peer::accepts_timestamp`'s docs for the DoS this prevents.
        let Some(peer) = self.peers.get(peer_index) else {
            return Ok(());
        };
        if !peer.accepts_timestamp(&decrypted.timestamp) {
            return Err(WireGuardError::ReplayedHandshake);
        }

        let local_index = self.allocate_index();
        let Some(peer) = self.peers.get_mut(peer_index) else {
            return Ok(());
        };
        peer.record_handshake_timestamp(decrypted.timestamp);
        let cookie = peer.current_cookie();
        let (response, retired_index, discarded_pending) =
            peer.accept_handshake(&decrypted, local_index, cookie.as_ref())?;
        peer.endpoint = Some(from);
        self.peer_by_local_index.insert(local_index, peer_index);
        if let Some(retired) = retired_index {
            self.peer_by_local_index.remove(&retired);
        }
        if let Some(discarded) = discarded_pending {
            self.peer_by_local_index.remove(&discarded);
        }

        self.udp
            .send_to(&response, from)
            .map_err(WireGuardError::Io)?;
        Ok(())
    }

    fn handle_handshake_response(
        &mut self,
        raw: &[u8],
        from: SocketAddr,
    ) -> Result<(), WireGuardError> {
        let response = message::parse_handshake_response(raw)?;
        let prefix = raw.get(..constants::HANDSHAKE_RESPONSE_LEN - 32).ok_or(
            WireGuardError::MalformedMessage("truncated handshake response"),
        )?;
        mac::verify_mac1(&self.local_mac1_key, prefix, &response.mac1)?;

        let Some(&peer_index) = self.peer_by_local_index.get(&response.receiver_index) else {
            return Err(WireGuardError::UnexpectedMessage(
                "response for an unknown session",
            ));
        };
        let Some(peer) = self.peers.get_mut(peer_index) else {
            return Ok(());
        };
        if peer.pending_index() != Some(response.receiver_index) {
            return Err(WireGuardError::UnexpectedMessage(
                "response index does not match pending handshake",
            ));
        }
        let (retired_index, discarded_pending) =
            peer.complete_handshake(&self.local_static, &response)?;
        peer.endpoint = Some(from);
        if let Some(local_index) = peer.local_index() {
            self.peer_by_local_index.insert(local_index, peer_index);
        }
        if let Some(retired) = retired_index {
            self.peer_by_local_index.remove(&retired);
        }
        if let Some(discarded) = discarded_pending {
            self.peer_by_local_index.remove(&discarded);
        }
        // WireGuard §6.1: send an empty authenticated transport keepalive so
        // the responder promotes the newly derived session immediately.
        if let Ok(keepalive) = peer.encrypt(&[])
            && let Err(err) = self.udp.send_to(&keepalive, from)
        {
            log::warn!("failed to send post-handshake keepalive to {from}: {err}");
        }
        Ok(())
    }

    fn handle_cookie_reply(&mut self, raw: &[u8]) -> Result<(), WireGuardError> {
        let reply = message::parse_cookie_reply(raw)?;
        let Some(&peer_index) = self.peer_by_local_index.get(&reply.receiver_index) else {
            return Err(WireGuardError::UnexpectedMessage(
                "cookie reply for an unknown session",
            ));
        };
        let Some(peer) = self.peers.get_mut(peer_index) else {
            return Ok(());
        };
        if peer.pending_index() != Some(reply.receiver_index) {
            return Err(WireGuardError::UnexpectedMessage(
                "cookie reply index does not match pending handshake",
            ));
        }
        let key = mac::cookie_key(&peer.static_public);
        // The cookie is AEAD-bound to the mac1 of the Initiation it
        // answers (whitepaper §5.4.7); look it up first without clearing
        // so an unauthenticated forged Cookie Reply cannot wipe it, then
        // consume it in store_cookie once decrypt_cookie verifies the tag.
        let Some(provoking_mac1) = peer.init_mac1_for(reply.receiver_index) else {
            return Err(WireGuardError::UnexpectedMessage(
                "cookie reply without a prior initiation",
            ));
        };
        let cookie =
            mac::decrypt_cookie(&key, &reply.nonce, &reply.encrypted_cookie, &provoking_mac1)?;
        peer.store_cookie(cookie);
        Ok(())
    }

    fn handle_transport_data(
        &mut self,
        raw: &[u8],
        from: SocketAddr,
    ) -> Result<(), WireGuardError> {
        let (header, ciphertext) = message::parse_transport_header(raw)?;
        let Some(&peer_index) = self.peer_by_local_index.get(&header.receiver_index) else {
            return Err(WireGuardError::UnexpectedMessage(
                "transport data for an unknown session",
            ));
        };
        let Some(peer) = self.peers.get_mut(peer_index) else {
            return Ok(());
        };
        if peer.local_index() != Some(header.receiver_index) {
            return Err(WireGuardError::UnexpectedMessage(
                "transport data addressed to non-active session index",
            ));
        }
        let plaintext = peer.decrypt(header.counter, ciphertext)?;
        peer.endpoint = Some(from);

        if plaintext.is_empty() {
            return Ok(()); // a keepalive: authenticated, nothing to deliver
        }
        let Some((source, trimmed_len)) =
            validate_and_trim_ipv4(&plaintext).map(|(src, t)| (src, t.len()))
        else {
            return Err(WireGuardError::MalformedMessage(
                "decrypted payload wasn't a valid IPv4 packet",
            ));
        };
        verify_source_allowed(&self.peers, peer_index, source)?;
        if let Some(trimmed) = plaintext.get(..trimmed_len) {
            self.tun.send(trimmed)?;
        }
        Ok(())
    }
}

fn verify_source_allowed(
    peers: &[Peer],
    peer_index: usize,
    source: Ipv4Addr,
) -> Result<(), WireGuardError> {
    if select_peer_by_longest_prefix(peers, IpAddr::V4(source)) != Some(peer_index) {
        return Err(WireGuardError::UnexpectedMessage(
            "decrypted packet's source does not route to this peer",
        ));
    }
    Ok(())
}

fn select_peer_by_longest_prefix(peers: &[Peer], dest: IpAddr) -> Option<usize> {
    peers
        .iter()
        .enumerate()
        .filter_map(|(idx, peer)| peer.longest_match_prefix(dest).map(|prefix| (prefix, idx)))
        .max_by_key(|(prefix, _)| *prefix)
        .map(|(_, idx)| idx)
}

fn validate_and_trim_ipv4(packet: &[u8]) -> Option<(Ipv4Addr, &[u8])> {
    if packet.len() < 20 {
        return None;
    }
    let first = *packet.first()?;
    let version = (first >> 4) & 0x0f;
    if version != 4 {
        return None;
    }
    let ihl = usize::from(first & 0x0f) * 4;
    if ihl < 20 {
        return None;
    }
    let len_bytes: [u8; 2] = packet.get(2..4)?.try_into().ok()?;
    let total_len = usize::from(u16::from_be_bytes(len_bytes));
    if total_len < ihl || total_len > packet.len() {
        return None;
    }
    let src_bytes: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
    let trimmed = packet.get(..total_len)?;
    Some((Ipv4Addr::from(src_bytes), trimmed))
}

fn ipv4_destination(packet: &[u8]) -> Option<Ipv4Addr> {
    ipv4_addr_at(packet, 16)
}

fn ipv4_addr_at(packet: &[u8], offset: usize) -> Option<Ipv4Addr> {
    let version = (packet.first()? >> 4) & 0x0f;
    if version != 4 {
        return None;
    }
    let bytes: [u8; 4] = packet.get(offset..offset + 4)?.try_into().ok()?;
    Some(Ipv4Addr::from(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_destination_reads_the_header_field() {
        let mut packet = vec![0x45u8; 20]; // version=4, IHL=5
        if let Some(dst) = packet.get_mut(16..20) {
            dst.copy_from_slice(&[10, 0, 0, 7]);
        }
        assert_eq!(ipv4_destination(&packet), Some(Ipv4Addr::new(10, 0, 0, 7)));
    }

    #[test]
    fn ipv4_destination_rejects_non_ipv4_and_short_input() {
        assert_eq!(ipv4_destination(&[0x60, 0, 0, 0]), None); // version 6
        assert_eq!(ipv4_destination(&[]), None);
        assert_eq!(ipv4_destination(&[0x45, 0, 0]), None); // too short
    }

    #[test]
    fn select_peer_prefers_longest_prefix_match() {
        let default_peer = Peer::new(
            KeyPair::generate().public(),
            [0u8; 32],
            vec!["0.0.0.0/0".parse().unwrap()],
        );
        let specific_peer = Peer::new(
            KeyPair::generate().public(),
            [0u8; 32],
            vec!["10.0.0.2/32".parse().unwrap()],
        );
        let peers = [default_peer, specific_peer];
        assert_eq!(
            select_peer_by_longest_prefix(&peers, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            Some(1)
        );
        assert_eq!(
            select_peer_by_longest_prefix(&peers, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Some(0)
        );
    }

    #[test]
    fn validate_and_trim_ipv4_trims_padding_and_rejects_truncated_headers() {
        // 16-byte truncated IPv4 packet must be rejected.
        assert!(validate_and_trim_ipv4(&[0x45; 16]).is_none());

        // 20-byte IPv4 packet padded to 32 bytes (WireGuard 16-byte padding).
        let mut padded = vec![0u8; 32];
        if let Some(b) = padded.get_mut(0) {
            *b = 0x45;
        }
        if let Some(dst) = padded.get_mut(2..4) {
            dst.copy_from_slice(&20u16.to_be_bytes());
        }
        if let Some(dst) = padded.get_mut(12..16) {
            dst.copy_from_slice(&[10, 0, 0, 5]);
        }
        let (src, trimmed) = validate_and_trim_ipv4(&padded).unwrap();
        assert_eq!(src, Ipv4Addr::new(10, 0, 0, 5));
        assert_eq!(trimmed.len(), 20);
    }

    #[test]
    fn verify_source_allowed_rejects_spoofed_source_from_broader_prefix_peer() {
        let default_peer = Peer::new(
            KeyPair::generate().public(),
            [0u8; 32],
            vec!["0.0.0.0/0".parse().unwrap()],
        );
        let specific_peer = Peer::new(
            KeyPair::generate().public(),
            [0u8; 32],
            vec!["10.0.0.2/32".parse().unwrap()],
        );
        let peers = [default_peer, specific_peer];
        assert!(verify_source_allowed(&peers, 0, Ipv4Addr::new(10, 0, 0, 2)).is_err());
        assert!(verify_source_allowed(&peers, 1, Ipv4Addr::new(10, 0, 0, 2)).is_ok());
        assert!(verify_source_allowed(&peers, 0, Ipv4Addr::new(1, 1, 1, 1)).is_ok());
    }
}
