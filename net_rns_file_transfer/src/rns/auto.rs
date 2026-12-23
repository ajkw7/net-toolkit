//! `AutoInterface`: finds other Reticulum nodes on the local network by IPv6
//! link-local multicast and exchanges packets with them over UDP.
//!
//! Every node regularly multicasts a token derived from the group id and its
//! own link-local address. Hearing a valid token makes its sender a peer;
//! packets are then sent to each peer individually.

use crate::rns::crypto::sha256;
use crate::rns::interface::{
    INBOX_LEN, LastAnnounce, PacketInterface, RouteId, STOP_CHECK, lock, recv_datagram, recv_inbox,
};
use crate::rns::{RnsError, RnsResult};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Default UDP port for multicast peer discovery.
pub const AUTO_DISCOVERY_PORT: u16 = 29716;
/// Default UDP port for packets between peers.
pub const AUTO_DATA_PORT: u16 = 42671;
/// Default group id.
pub const AUTO_GROUP_ID: &str = "reticulum";

const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(1600);
const REVERSE_PEERING_INTERVAL: Duration = Duration::from_millis(5200);
const NIC_REFRESH_INTERVAL: Duration = Duration::from_secs(4);
const PEERING_TIMEOUT: Duration = Duration::from_secs(22);
/// The group id is no secret, so bound how many peers anyone can make us track.
const MAX_PEERS: usize = 256;

/// Settings of an [`AutoInterface`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoConfig {
    /// Only nodes with the same group id become peers.
    pub group_id: String,
    /// Multicast scope nibble: 2 link, 4 admin, 5 site, 8 organisation, 14 global.
    pub scope: u8,
    /// Whether to use a permanent rather than a temporary multicast address.
    pub permanent_address: bool,
    /// Port for peer discovery; the next higher one is used as well.
    pub discovery_port: u16,
    /// Port for packets between peers.
    pub data_port: u16,
    /// If not empty, the only system interfaces to use.
    pub devices: Vec<String>,
    /// System interfaces not to use.
    pub ignored_devices: Vec<String>,
}

impl Default for AutoConfig {
    fn default() -> Self {
        Self {
            group_id: AUTO_GROUP_ID.to_string(),
            scope: 2,
            permanent_address: false,
            discovery_port: AUTO_DISCOVERY_PORT,
            data_port: AUTO_DATA_PORT,
            devices: Vec::new(),
            ignored_devices: Vec::new(),
        }
    }
}

impl AutoConfig {
    /// The multicast address this group's nodes discover each other on.
    pub fn multicast_addr(&self) -> Ipv6Addr {
        let hash = sha256(self.group_id.as_bytes());
        let kind = u16::from(!self.permanent_address);
        let mut words = [0u16; 8];
        let prefix = [0xFF00 | (kind << 4) | u16::from(self.scope & 0x0F), 0];
        let hashed = hash
            .as_chunks::<2>()
            .0
            .iter()
            .skip(1)
            .map(|b| u16::from_be_bytes(*b));
        for (word, value) in words.iter_mut().zip(prefix.into_iter().chain(hashed)) {
            *word = value;
        }
        Ipv6Addr::from(words)
    }

    /// The token proving that `addr` belongs to this group.
    fn token(&self, addr: Ipv6Addr) -> [u8; 32] {
        sha256(format!("{}{addr}", self.group_id).as_bytes())
    }

    fn allows(&self, name: &str) -> bool {
        name != "lo0"
            && !self.ignored_devices.iter().any(|d| d == name)
            && (self.devices.is_empty() || self.devices.iter().any(|d| d == name))
    }
}

/// A system interface this node takes part on.
struct Nic {
    addr: Ipv6Addr,
    data: Arc<UdpSocket>,
    stop: Arc<AtomicBool>,
}

impl Drop for Nic {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

struct Peer {
    route: RouteId,
    last_heard: Instant,
    last_reverse: Option<Instant>,
    needs_announce: bool,
}

#[derive(Default)]
struct State {
    /// By system interface index.
    nics: HashMap<u32, Nic>,
    /// Interfaces that could not be set up, so that is only logged once.
    failed: HashSet<u32>,
    /// By link-local address and system interface index.
    peers: HashMap<(Ipv6Addr, u32), Peer>,
    next_route: u64,
}

struct Shared {
    config: AutoConfig,
    group: Ipv6Addr,
    discovery: UdpSocket,
    state: Mutex<State>,
    last_announce: LastAnnounce,
    inbox: SyncSender<(Vec<u8>, RouteId)>,
    stop: AtomicBool,
}

/// Peer-discovering local network interface, compatible with RNS `AutoInterface`.
pub struct AutoInterface {
    shared: Arc<Shared>,
    inbox: Mutex<Receiver<(Vec<u8>, RouteId)>>,
}

impl AutoInterface {
    /// Starts discovering peers on every suitable system interface. Interfaces
    /// that appear later are picked up as well.
    pub fn new(config: AutoConfig) -> RnsResult<Self> {
        let discovery = udp_socket(SocketAddrV6::new(
            Ipv6Addr::UNSPECIFIED,
            config.discovery_port,
            0,
            0,
        ))?;
        let (tx, rx) = sync_channel(INBOX_LEN);
        let shared = Arc::new(Shared {
            group: config.multicast_addr(),
            config,
            discovery,
            state: Mutex::default(),
            last_announce: LastAnnounce::default(),
            inbox: tx,
            stop: AtomicBool::new(false),
        });
        shared.refresh_nics();
        if lock(&shared.state).nics.is_empty() {
            log::warn!("no usable IPv6 link-local interface found; waiting for one to appear");
        }
        let worker = shared.clone();
        thread::spawn(move || worker.discovery_loop());
        let worker = shared.clone();
        thread::spawn(move || worker.maintenance_loop());
        Ok(Self {
            shared,
            inbox: Mutex::new(rx),
        })
    }

    /// Number of peers currently known.
    pub fn peer_count(&self) -> usize {
        lock(&self.shared.state).peers.len()
    }
}

impl Drop for AutoInterface {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        lock(&self.shared.state).nics.clear();
    }
}

/// Opens a UDP socket that can share a discovery port with other programs.
fn udp_socket(addr: SocketAddrV6) -> RnsResult<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(true)?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.bind(&addr.into())?;
    let socket = UdpSocket::from(socket);
    socket.set_read_timeout(Some(STOP_CHECK))?;
    Ok(socket)
}

/// Lists `(index, name, address)` of every IPv6 link-local interface address.
fn link_local_addresses() -> Vec<(u32, String, Ipv6Addr)> {
    let interfaces = match if_addrs::get_if_addrs() {
        Ok(list) => list,
        Err(e) => {
            log::warn!("could not list network interfaces: {e}");
            return Vec::new();
        }
    };
    interfaces
        .into_iter()
        .filter_map(|iface| match (iface.ip(), iface.index) {
            (IpAddr::V6(ip), Some(index)) if ip.is_unicast_link_local() => {
                Some((index, iface.name, ip))
            }
            _ => None,
        })
        .collect()
}

impl Shared {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Adopts new system interfaces and drops ones that are gone.
    fn refresh_nics(self: &Arc<Self>) {
        let mut found: HashMap<u32, (String, HashSet<Ipv6Addr>)> = HashMap::new();
        for (index, name, addr) in link_local_addresses() {
            if self.config.allows(&name) {
                let entry = found.entry(index).or_insert_with(|| (name, HashSet::new()));
                entry.1.insert(addr);
            }
        }
        let mut state = lock(&self.state);
        if self.stopped() {
            return; // nothing would ever stop the threads of a new interface
        }
        state
            .nics
            .retain(|index, nic| found.get(index).is_some_and(|(_, a)| a.contains(&nic.addr)));
        state.failed.retain(|index| found.contains_key(index));
        for (index, (name, addrs)) in found {
            if state.nics.contains_key(&index) {
                continue;
            }
            let Some(addr) = addrs.into_iter().min() else {
                continue;
            };
            match self.adopt(index, addr) {
                Ok(nic) => {
                    log::debug!("using network interface {name} ({addr})");
                    state.failed.remove(&index);
                    state.nics.insert(index, nic);
                }
                Err(e) => {
                    if state.failed.insert(index) {
                        log::warn!("cannot use network interface {name} ({addr}): {e}");
                    }
                }
            }
        }
    }

    fn adopt(self: &Arc<Self>, index: u32, addr: Ipv6Addr) -> RnsResult<Nic> {
        let config = &self.config;
        // Deliberately not shared: another Reticulum instance on this address
        // would otherwise silently take part of our packets.
        let data = UdpSocket::bind(SocketAddrV6::new(addr, config.data_port, 0, index))?;
        data.set_read_timeout(Some(STOP_CHECK))?;
        SockRef::from(&data).set_multicast_if_v6(index)?;
        let unicast_port = config
            .discovery_port
            .checked_add(1)
            .ok_or_else(|| RnsError::Limit("discovery port too high".into()))?;
        let unicast = udp_socket(SocketAddrV6::new(addr, unicast_port, 0, index))?;
        // Rejoining after the interface went away and came back fails harmlessly.
        if let Err(e) = self.discovery.join_multicast_v6(&self.group, index)
            && self
                .discovery
                .leave_multicast_v6(&self.group, index)
                .and_then(|()| self.discovery.join_multicast_v6(&self.group, index))
                .is_err()
        {
            return Err(e.into());
        }

        let data = Arc::new(data);
        let stop = Arc::new(AtomicBool::new(false));
        let (shared, nic_stop, socket) = (self.clone(), stop.clone(), data.clone());
        thread::spawn(move || {
            while !nic_stop.load(Ordering::SeqCst) {
                if let Some((pkt, from)) = recv_or_pause(&socket) {
                    shared.on_packet(pkt, from, index);
                }
            }
        });
        let (shared, nic_stop) = (self.clone(), stop.clone());
        thread::spawn(move || {
            while !nic_stop.load(Ordering::SeqCst) {
                if let Some((token, from)) = recv_or_pause(&unicast) {
                    shared.on_token(&token, from, Some(index));
                }
            }
        });
        Ok(Nic { addr, data, stop })
    }

    fn discovery_loop(&self) {
        while !self.stopped() {
            if let Some((token, from)) = recv_or_pause(&self.discovery) {
                self.on_token(&token, from, None);
            }
        }
    }

    /// Handles a discovery token received on the system interface `index`, or,
    /// if that is unknown, on the one named by the scope of the sender's address.
    fn on_token(&self, token: &[u8], from: SocketAddr, index: Option<u32>) {
        let SocketAddr::V6(from) = from else { return };
        let addr = *from.ip();
        let index = index.unwrap_or(from.scope_id());
        if token.get(..32) != Some(&self.config.token(addr)[..]) {
            return;
        }
        let mut state = lock(&self.state);
        let ours = state.nics.values().any(|nic| nic.addr == addr);
        if ours || !state.nics.contains_key(&index) {
            return;
        }
        let now = Instant::now();
        if let Some(peer) = state.peers.get_mut(&(addr, index)) {
            peer.last_heard = now;
        } else if state.peers.len() < MAX_PEERS {
            state.next_route += 1;
            let route = RouteId(state.next_route);
            log::debug!("found peer {addr} on interface {index}");
            state.peers.insert(
                (addr, index),
                Peer {
                    route,
                    last_heard: now,
                    last_reverse: None,
                    needs_announce: true,
                },
            );
        }
    }

    fn on_packet(&self, pkt: Vec<u8>, from: SocketAddr, index: u32) {
        let SocketAddr::V6(from) = from else { return };
        let route = {
            let mut state = lock(&self.state);
            let Some(peer) = state.peers.get_mut(&(*from.ip(), index)) else {
                return;
            };
            peer.last_heard = Instant::now();
            peer.route
        };
        let _ = self.inbox.try_send((pkt, route));
    }

    fn maintenance_loop(self: &Arc<Self>) {
        let mut last_refresh = Instant::now();
        while !self.stopped() {
            if last_refresh.elapsed() >= NIC_REFRESH_INTERVAL {
                self.refresh_nics();
                last_refresh = Instant::now();
            }
            self.maintain_peers();
            let next = Instant::now() + ANNOUNCE_INTERVAL;
            while Instant::now() < next && !self.stopped() {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    /// Announces us on every interface, and forgets or refreshes peers.
    fn maintain_peers(&self) {
        let now = Instant::now();
        let mut state = lock(&self.state);
        let State { nics, peers, .. } = &mut *state;
        for (&index, nic) in nics.iter() {
            let to = SocketAddrV6::new(self.group, self.config.discovery_port, 0, index);
            if let Err(e) = nic.data.send_to(&self.config.token(nic.addr), to) {
                log::debug!("could not announce on interface {index}: {e}");
            }
        }
        peers.retain(|(_, index), peer| {
            nics.contains_key(index) && now.duration_since(peer.last_heard) < PEERING_TIMEOUT
        });
        for (&(addr, index), peer) in peers.iter_mut() {
            let Some(nic) = nics.get(&index) else {
                continue;
            };
            // By now a new peer has had a round to learn about us.
            if peer.needs_announce && peer.last_reverse.is_some() {
                peer.needs_announce = false;
                if let Some(announce) = self.last_announce.get() {
                    let to = SocketAddrV6::new(addr, self.config.data_port, 0, index);
                    let _ = nic.data.send_to(&announce, to);
                }
            }
            if peer
                .last_reverse
                .is_none_or(|at| now.duration_since(at) >= REVERSE_PEERING_INTERVAL)
            {
                peer.last_reverse = Some(now);
                let port = self.config.discovery_port.saturating_add(1);
                let to = SocketAddrV6::new(addr, port, 0, index);
                let _ = nic.data.send_to(&self.config.token(nic.addr), to);
            }
        }
    }

    /// Sends to the peer behind `route`, or to all peers.
    fn transmit(&self, packet: &[u8], route: Option<RouteId>) -> RnsResult<()> {
        let targets: Vec<(Arc<UdpSocket>, SocketAddrV6)> = {
            let state = lock(&self.state);
            state
                .peers
                .iter()
                .filter(|(_, peer)| route.is_none_or(|r| r == peer.route))
                .filter_map(|(&(addr, index), _)| {
                    let socket = state.nics.get(&index)?.data.clone();
                    Some((
                        socket,
                        SocketAddrV6::new(addr, self.config.data_port, 0, index),
                    ))
                })
                .collect()
        };
        if route.is_some() && targets.is_empty() {
            return Err(RnsError::NotFound("peer is no longer reachable".into()));
        }
        for (socket, to) in targets {
            if let Err(e) = socket.send_to(packet, to) {
                log::debug!("could not send to {to}: {e}");
                if route.is_some() {
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }
}

/// Receives a datagram, briefly pausing after an error so a broken socket
/// does not keep its thread spinning.
fn recv_or_pause(socket: &UdpSocket) -> Option<(Vec<u8>, SocketAddr)> {
    recv_datagram(socket).unwrap_or_else(|e| {
        log::debug!("receive error: {e}");
        thread::sleep(STOP_CHECK);
        None
    })
}

impl PacketInterface for AutoInterface {
    fn send(&self, packet: &[u8]) -> RnsResult<()> {
        self.shared.last_announce.note(packet);
        self.shared.transmit(packet, None)
    }

    fn recv_timeout(&self, timeout: Duration) -> RnsResult<Option<Vec<u8>>> {
        Ok(self.recv_from(timeout)?.map(|(pkt, _)| pkt))
    }

    fn send_to(&self, packet: &[u8], route: RouteId) -> RnsResult<()> {
        self.shared.transmit(packet, Some(route))
    }

    fn recv_from(&self, timeout: Duration) -> RnsResult<Option<(Vec<u8>, RouteId)>> {
        recv_inbox(&self.inbox, timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_group_matches_the_reference_address() {
        // As computed by RNS 1.6.2 for group id "reticulum".
        assert_eq!(
            AutoConfig::default().multicast_addr().to_string(),
            "ff12:0:d70b:fb1c:16e4:5e39:485e:31e1"
        );
    }

    #[test]
    fn device_lists_select_interfaces() {
        let mut config = AutoConfig::default();
        assert!(config.allows("eth0"));
        assert!(!config.allows("lo0"));
        config.ignored_devices = vec!["eth0".into()];
        assert!(!config.allows("eth0"));
        config.devices = vec!["eth1".into()];
        assert!(config.allows("eth1"));
        assert!(!config.allows("eth2"));
    }
}
