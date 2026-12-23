//! Ties everything together: a UDP socket, a [`crate::tun::Tun`]
//! device, and a peer table, forwarding IPv4/IPv6 traffic through
//! WireGuard-encrypted UDP datagrams with load-triggered `mac2` cookie
//! enforcement, previous/next session retention, and §6 timer ticks.

use crate::error::WireGuardError;
use crate::keys::{self, KeyPair};
use crate::mac::{CookieDecision, CookieGuard};
use crate::peer::Peer;
use crate::tun::Tun;
use crate::{constants, handshake, mac, message};
use ipnetwork::{IpNetwork, Ipv4Network};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const MAX_PACKET_LEN: usize = 65535;
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_TUN_PACKETS_PER_TICK: usize = 64;
const TUN_CHANNEL_CAPACITY: usize = 256;
const DEFAULT_COOKIE_LOAD_THRESHOLD: usize = 50;

/// A running WireGuard tunnel: one local identity, a UDP socket, a TUN
/// device, and a table of peers.
pub struct Device {
    local_static: KeyPair,
    local_mac1_key: [u8; 32],
    local_cookie_key: [u8; 32],
    cookie_guard: CookieGuard,
    udp: UdpSocket,
    tun: Arc<Tun>,
    peers: Vec<Peer>,
    index_by_public_key: HashMap<[u8; 32], usize>,
    peer_by_local_index: HashMap<u32, usize>,
}

impl Device {
    /// Creates a device with a single IPv4 TUN address.
    ///
    /// # Errors
    /// Returns [`WireGuardError::Io`] or [`WireGuardError::TunSetup`].
    pub fn new(
        local_static: KeyPair,
        listen: SocketAddr,
        tun_name: &str,
        tun_address: Ipv4Addr,
        tun_prefix_len: u8,
    ) -> Result<Self, WireGuardError> {
        let net = IpNetwork::V4(
            Ipv4Network::new(tun_address, tun_prefix_len)
                .map_err(|e| WireGuardError::TunSetup(e.to_string()))?,
        );
        Self::new_with_addresses(local_static, listen, tun_name, &[net], 1420)
    }

    /// Creates a dual-stack device configured with one or more IPv4/IPv6 TUN addresses.
    ///
    /// # Errors
    /// Returns [`WireGuardError::Io`] or [`WireGuardError::TunSetup`].
    pub fn new_with_addresses(
        local_static: KeyPair,
        listen: SocketAddr,
        tun_name: &str,
        tun_addresses: &[IpNetwork],
        mtu: u16,
    ) -> Result<Self, WireGuardError> {
        let udp = UdpSocket::bind(listen).map_err(WireGuardError::Io)?;
        udp.set_read_timeout(Some(POLL_INTERVAL))
            .map_err(WireGuardError::Io)?;
        let tun = Arc::new(Tun::create_with_addresses(tun_name, tun_addresses, mtu)?);
        let pub_key = local_static.public();
        let local_mac1_key = mac::mac1_key(&pub_key);
        let local_cookie_key = mac::cookie_key(&pub_key);

        Ok(Self {
            local_static,
            local_mac1_key,
            local_cookie_key,
            cookie_guard: CookieGuard::new(DEFAULT_COOKIE_LOAD_THRESHOLD),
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
                for idx in old.local_indices() {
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

    fn allocate_index(&self) -> u32 {
        loop {
            let candidate = keys::random_u32();
            if !self.peer_by_local_index.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    /// Runs the tunnel event loop until `running` is cleared.
    ///
    /// # Errors
    /// Returns [`WireGuardError::Io`] on a fatal TUN or UDP read failure.
    pub fn run(mut self, running: &Arc<AtomicBool>) -> Result<(), WireGuardError> {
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

            let timeout = if drained == MAX_TUN_PACKETS_PER_TICK {
                Duration::from_millis(1)
            } else {
                POLL_INTERVAL
            };
            let _ = self.udp.set_read_timeout(Some(timeout));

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

            self.tick_peers(Instant::now());
        }

        drop(tun_rx);
        if let Err(err) = self.tun.interrupt() {
            log::warn!("failed to interrupt the TUN reader thread at shutdown: {err}");
        }
        let _ = reader.join();
        loop_result
    }

    fn tick_peers(&mut self, now: Instant) {
        let mut to_initiate = Vec::new();
        let mut to_keepalive = Vec::new();
        let mut retired = Vec::new();

        for (peer_index, peer) in self.peers.iter_mut().enumerate() {
            let actions = peer.tick(now);
            retired.extend(actions.retired_indices);
            if actions.initiate_handshake && peer.endpoint.is_some() {
                to_initiate.push(peer_index);
            }
            if actions.send_keepalive && peer.endpoint.is_some() {
                to_keepalive.push(peer_index);
            }
        }

        for idx in retired {
            self.peer_by_local_index.remove(&idx);
        }

        for peer_index in to_initiate {
            self.initiate_peer(peer_index, now);
        }

        for peer_index in to_keepalive {
            let Some(peer) = self.peers.get_mut(peer_index) else {
                continue;
            };
            let Some(endpoint) = peer.endpoint else {
                continue;
            };
            if let Ok(keepalive) = peer.encrypt_at(&[], now)
                && let Err(err) = self.udp.send_to(&keepalive, endpoint)
            {
                log::warn!("failed to send keepalive to {endpoint}: {err}");
            }
        }
    }

    fn initiate_peer(&mut self, peer_index: usize, now: Instant) {
        let local_index = self.allocate_index();
        let Some(peer) = self.peers.get_mut(peer_index) else {
            return;
        };
        let Some(endpoint) = peer.endpoint else {
            return;
        };
        let stale_pending = peer.pending_index();
        let cookie = peer.current_cookie();
        let bytes = match peer.initiate_at(&self.local_static, local_index, cookie.as_ref(), now) {
            Ok(bytes) => bytes,
            Err(err) => {
                log::warn!("skipping handshake initiation: {err}");
                return;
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

    fn handle_tun_packet(&mut self, packet: &[u8]) -> Result<(), WireGuardError> {
        let Some(dest) = ip_destination(packet) else {
            return Ok(());
        };
        let Some(peer_index) = select_peer_by_longest_prefix(&self.peers, dest) else {
            return Ok(());
        };
        let Some(peer) = self.peers.get_mut(peer_index) else {
            return Ok(());
        };
        let Some(endpoint) = peer.endpoint else {
            return Ok(());
        };
        let wire = match peer.encrypt(packet) {
            Ok(wire) => wire,
            Err(WireGuardError::NoSession | WireGuardError::SessionExpired) => {
                peer.stage(packet);
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        self.udp
            .send_to(&wire, endpoint)
            .map_err(WireGuardError::Io)?;
        Ok(())
    }

    /// Sends the packets that were waiting for a session. Returns whether
    /// there were any.
    fn send_staged(&mut self, peer_index: usize, endpoint: SocketAddr) -> bool {
        let Some(peer) = self.peers.get_mut(peer_index) else {
            return false;
        };
        let staged = peer.take_staged();
        let mut sent = false;
        for packet in staged {
            let result = peer.encrypt(&packet).and_then(|wire| {
                self.udp
                    .send_to(&wire, endpoint)
                    .map_err(WireGuardError::Io)
            });
            match result {
                Ok(_) => sent = true,
                Err(err) => log::warn!("dropping queued packet to {endpoint}: {err}"),
            }
        }
        sent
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

        let prefix_mac2 = raw.get(..constants::HANDSHAKE_INIT_LEN - 16).ok_or(
            WireGuardError::MalformedMessage("truncated handshake initiation"),
        )?;
        if let CookieDecision::SendCookieReply(reply) = self.cookie_guard.check_or_reply(
            Instant::now(),
            &self.local_cookie_key,
            from,
            init.sender_index,
            &init.mac1,
            &init.mac2,
            prefix_mac2,
        ) {
            self.udp.send_to(&reply, from).map_err(WireGuardError::Io)?;
            return Ok(());
        }

        let decrypted = handshake::decrypt_initiation(&self.local_static, &init)?;
        let Some(&peer_index) = self.index_by_public_key.get(&decrypted.peer_static_public) else {
            return Err(WireGuardError::UnexpectedMessage(
                "handshake from an unconfigured peer",
            ));
        };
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
        let (response, evicted_index, discarded_pending) =
            peer.accept_handshake(&decrypted, local_index, cookie.as_ref())?;
        peer.endpoint = Some(from);
        self.peer_by_local_index.insert(local_index, peer_index);
        if let Some(evicted) = evicted_index {
            self.peer_by_local_index.remove(&evicted);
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

        let prefix_mac2 = raw.get(..constants::HANDSHAKE_RESPONSE_LEN - 16).ok_or(
            WireGuardError::MalformedMessage("truncated handshake response"),
        )?;
        if let CookieDecision::SendCookieReply(reply) = self.cookie_guard.check_or_reply(
            Instant::now(),
            &self.local_cookie_key,
            from,
            response.sender_index,
            &response.mac1,
            &response.mac2,
            prefix_mac2,
        ) {
            self.udp.send_to(&reply, from).map_err(WireGuardError::Io)?;
            return Ok(());
        }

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
        let (evicted_index, discarded_pending) =
            peer.complete_handshake(&self.local_static, &response)?;
        peer.endpoint = Some(from);
        if let Some(local_index) = peer.local_index() {
            self.peer_by_local_index.insert(local_index, peer_index);
        }
        if let Some(evicted) = evicted_index {
            self.peer_by_local_index.remove(&evicted);
        }
        if let Some(discarded) = discarded_pending {
            self.peer_by_local_index.remove(&discarded);
        }
        // The first packet confirms the session to the responder.
        if !self.send_staged(peer_index, from)
            && let Some(peer) = self.peers.get_mut(peer_index)
            && let Ok(keepalive) = peer.encrypt(&[])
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
        let (plaintext, evicted) = peer.decrypt_for_index_at(
            header.receiver_index,
            header.counter,
            ciphertext,
            Instant::now(),
        )?;
        if let Some(old_idx) = evicted {
            self.peer_by_local_index.remove(&old_idx);
        }
        peer.endpoint = Some(from);
        self.send_staged(peer_index, from);

        if plaintext.is_empty() {
            return Ok(());
        }
        let Some((source, trimmed_len)) =
            validate_and_trim_ip(&plaintext).map(|(src, t)| (src, t.len()))
        else {
            return Err(WireGuardError::MalformedMessage(
                "decrypted payload wasn't a valid IPv4/IPv6 packet",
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
    source: IpAddr,
) -> Result<(), WireGuardError> {
    if select_peer_by_longest_prefix(peers, source) != Some(peer_index) {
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

fn validate_and_trim_ip(packet: &[u8]) -> Option<(IpAddr, &[u8])> {
    let version = (packet.first()? >> 4) & 0x0f;
    match version {
        4 => validate_and_trim_ipv4(packet).map(|(src, t)| (IpAddr::V4(src), t)),
        6 => validate_and_trim_ipv6(packet).map(|(src, t)| (IpAddr::V6(src), t)),
        _ => None,
    }
}

fn validate_and_trim_ipv4(packet: &[u8]) -> Option<(Ipv4Addr, &[u8])> {
    if packet.len() < 20 {
        return None;
    }
    let first = *packet.first()?;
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

fn validate_and_trim_ipv6(packet: &[u8]) -> Option<(Ipv6Addr, &[u8])> {
    if packet.len() < 40 {
        return None;
    }
    let payload_bytes: [u8; 2] = packet.get(4..6)?.try_into().ok()?;
    let total_len = 40usize.checked_add(usize::from(u16::from_be_bytes(payload_bytes)))?;
    if total_len > packet.len() {
        return None;
    }
    let src_bytes: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
    let trimmed = packet.get(..total_len)?;
    Some((Ipv6Addr::from(src_bytes), trimmed))
}

fn ip_destination(packet: &[u8]) -> Option<IpAddr> {
    let version = (packet.first()? >> 4) & 0x0f;
    match version {
        4 => {
            let bytes: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(bytes)))
        }
        6 => {
            let bytes: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_destination_supports_ipv4_and_ipv6() {
        let mut v4 = vec![0x45u8; 20];
        if let Some(dst) = v4.get_mut(16..20) {
            dst.copy_from_slice(&[10, 0, 0, 7]);
        }
        assert_eq!(
            ip_destination(&v4),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)))
        );

        let mut v6 = vec![0u8; 40];
        if let Some(b) = v6.get_mut(0) {
            *b = 0x60;
        }
        let target: Ipv6Addr = "fd00::42".parse().unwrap();
        if let Some(dst) = v6.get_mut(24..40) {
            dst.copy_from_slice(&target.octets());
        }
        assert_eq!(ip_destination(&v6), Some(IpAddr::V6(target)));
    }

    #[test]
    fn ip_destination_rejects_short_and_unknown_versions() {
        assert_eq!(ip_destination(&[]), None);
        assert_eq!(ip_destination(&[0x45, 0, 0]), None);
        assert_eq!(ip_destination(&[0x60; 20]), None);
        assert_eq!(ip_destination(&[0x50; 40]), None);
    }

    #[test]
    fn select_peer_prefers_longest_prefix_match() {
        let default_peer = Peer::new(
            KeyPair::generate().public(),
            [0u8; 32],
            vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
        );
        let specific_peer = Peer::new(
            KeyPair::generate().public(),
            [0u8; 32],
            vec![
                "10.0.0.2/32".parse().unwrap(),
                "fd00::2/128".parse().unwrap(),
            ],
        );
        let peers = [default_peer, specific_peer];
        assert_eq!(
            select_peer_by_longest_prefix(&peers, "10.0.0.2".parse().unwrap()),
            Some(1)
        );
        assert_eq!(
            select_peer_by_longest_prefix(&peers, "fd00::2".parse().unwrap()),
            Some(1)
        );
        assert_eq!(
            select_peer_by_longest_prefix(&peers, "fd00::99".parse().unwrap()),
            Some(0)
        );
    }

    #[test]
    fn validate_and_trim_ip_handles_ipv4_and_ipv6_padding() {
        assert!(validate_and_trim_ip(&[0x45; 16]).is_none());

        let mut padded_v4 = vec![0u8; 32];
        if let Some(b) = padded_v4.get_mut(0) {
            *b = 0x45;
        }
        if let Some(dst) = padded_v4.get_mut(2..4) {
            dst.copy_from_slice(&20u16.to_be_bytes());
        }
        if let Some(dst) = padded_v4.get_mut(12..16) {
            dst.copy_from_slice(&[10, 0, 0, 5]);
        }
        let (src4, trim4) = validate_and_trim_ip(&padded_v4).unwrap();
        assert_eq!(src4, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));
        assert_eq!(trim4.len(), 20);

        let mut padded_v6 = vec![0u8; 64];
        if let Some(b) = padded_v6.get_mut(0) {
            *b = 0x60;
        }
        if let Some(dst) = padded_v6.get_mut(4..6) {
            dst.copy_from_slice(&8u16.to_be_bytes());
        }
        let src_v6: Ipv6Addr = "fd00::5".parse().unwrap();
        if let Some(dst) = padded_v6.get_mut(8..24) {
            dst.copy_from_slice(&src_v6.octets());
        }
        let (src6, trim6) = validate_and_trim_ip(&padded_v6).unwrap();
        assert_eq!(src6, IpAddr::V6(src_v6));
        assert_eq!(trim6.len(), 48);
    }

    #[test]
    fn verify_source_allowed_rejects_spoofed_source() {
        let default_peer = Peer::new(
            KeyPair::generate().public(),
            [0u8; 32],
            vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
        );
        let specific_peer = Peer::new(
            KeyPair::generate().public(),
            [0u8; 32],
            vec![
                "10.0.0.2/32".parse().unwrap(),
                "fd00::2/128".parse().unwrap(),
            ],
        );
        let peers = [default_peer, specific_peer];
        assert!(verify_source_allowed(&peers, 0, "10.0.0.2".parse().unwrap()).is_err());
        assert!(verify_source_allowed(&peers, 1, "10.0.0.2".parse().unwrap()).is_ok());
        assert!(verify_source_allowed(&peers, 0, "fd00::2".parse().unwrap()).is_err());
        assert!(verify_source_allowed(&peers, 1, "fd00::2".parse().unwrap()).is_ok());
    }
}
