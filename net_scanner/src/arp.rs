//! ARP (RFC 826) host discovery: broadcasts a "who has `target_ip`?"
//! request per target on the local Ethernet segment and collects
//! whichever hosts answer within a timeout — the technique behind tools
//! like `arp-scan`/`nmap -PR`, and far more reliable on a LAN than ICMP
//! (many hosts firewall ping but can't firewall ARP without losing IP
//! connectivity entirely).
//!
//! Needs raw layer-2 frame access — the same `pnet`/capture-backend
//! story as `net_sniffer`'s live capture, including the same `npcap`
//! Cargo feature gate on Windows (off by default: without it, [`scan`]
//! returns an error naming the feature instead of failing to build).
//! See the README.

use crate::error::ScanError;
use std::net::Ipv4Addr;
use std::time::Duration;

/// ARP requests sent back-to-back before a short pause.
#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
const SEND_BATCH: usize = 64;
/// Pause between batches (see [`SEND_BATCH`]) — caps the rate near 64k
/// frames/s.
#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
const SEND_BATCH_PAUSE: Duration = Duration::from_millis(1);

#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
use etherparse::{ArpEthIpv4Packet, ArpOperation, ArpPacketSlice, EtherType, Ethernet2Header};
#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
use pnet::datalink::{self, Channel, Config, MacAddr, NetworkInterface as CaptureInterface};
#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
use std::collections::{HashMap, HashSet};
#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
use std::time::Instant;

/// Maximum number of targets accepted in a single ARP sweep.
pub const MAX_TARGETS: usize = 65_536;

/// One host that answered an ARP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpResult {
    /// The host's IPv4 address (one of the scan's targets).
    pub ip: Ipv4Addr,
    /// The host's Ethernet MAC address, from the ARP reply.
    pub mac: [u8; 6],
}

/// Broadcasts an ARP request for each address `targets` yields, then
/// listens for replies until `timeout` elapses. `targets` is typically
/// [`ipnetwork::Ipv4Network::iter`] — bounded by the network's own
/// prefix length, so a `/24` sends 256 requests, a `/16` sends 65536,
/// and so on; pick a prefix no bigger than you're prepared to wait on.
///
/// # Errors
/// Returns [`ScanError::NoInterface`] if `interface_name` doesn't match
/// any interface (or, with `interface_name: None`, if no interface
/// looks suitable), or [`ScanError::SocketSetup`]/[`ScanError::SocketIo`]
/// if opening the capture channel or sending/reading fails.
pub fn scan(
    targets: impl IntoIterator<Item = Ipv4Addr>,
    interface_name: Option<&str>,
    timeout: Duration,
) -> Result<Vec<ArpResult>, ScanError> {
    #[cfg(all(target_os = "windows", not(feature = "npcap")))]
    {
        let _ = (targets, interface_name, timeout);
        Err(ScanError::SocketSetup(
            "ARP scanning is not supported on this platform without the \"npcap\" Cargo \
             feature (build with `--features npcap`); see the README"
                .to_string(),
        ))
    }

    #[cfg(any(not(target_os = "windows"), feature = "npcap"))]
    {
        let targets: Vec<Ipv4Addr> = targets.into_iter().take(MAX_TARGETS + 1).collect();
        if targets.len() > MAX_TARGETS {
            return Err(ScanError::TooManyTargets(targets.len()));
        }
        if targets.is_empty() {
            return Ok(Vec::new());
        }

        let interface = select_interface(interface_name, &targets)?;
        let (source_mac, source_ip) = interface_source_addrs(&interface)?;

        let read_timeout = timeout
            .min(Duration::from_millis(50))
            .max(Duration::from_millis(1));
        let config = Config {
            read_timeout: Some(read_timeout),
            read_buffer_size: 256 * 1024,
            ..Default::default()
        };
        let (mut tx, mut rx) = match datalink::channel(&interface, config)
            .map_err(|e| ScanError::SocketSetup(e.to_string()))?
        {
            Channel::Ethernet(tx, rx) => (tx, rx),
            _ => {
                return Err(ScanError::SocketSetup(
                    "unsupported datalink channel".to_string(),
                ));
            }
        };

        let mut pending: HashSet<Ipv4Addr> = HashSet::new();
        let mut found: HashMap<Ipv4Addr, [u8; 6]> = HashMap::new();
        for (sent, target) in targets.into_iter().enumerate() {
            pending.insert(target);
            let frame = build_request(source_mac, source_ip, target);
            tx.send_to(&frame, None)
                .ok_or_else(|| {
                    ScanError::SocketIo(std::io::Error::other("datalink send returned None"))
                })?
                .map_err(ScanError::SocketIo)?;
            // Pace the burst and drain replies so the capture ring doesn't drop early answers.
            if (sent + 1) % SEND_BATCH == 0 {
                drain_arp_replies(
                    &mut *rx,
                    &pending,
                    source_ip,
                    source_mac.octets(),
                    &mut found,
                )?;
                std::thread::sleep(SEND_BATCH_PAUSE);
            }
        }

        let deadline = Instant::now().checked_add(timeout);
        loop {
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                break;
            }
            if found.len() >= pending.len() {
                break;
            }
            match rx.next() {
                Ok(frame) => {
                    if let Some(reply) = parse_reply(frame)
                        && reply.target_ipv4_addr() == source_ip
                        && reply.target_mac == source_mac.octets()
                        && pending.contains(&reply.sender_ipv4_addr())
                    {
                        found
                            .entry(reply.sender_ipv4_addr())
                            .or_insert(reply.sender_mac);
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(ScanError::SocketIo(e)),
            }
        }

        Ok(found
            .into_iter()
            .map(|(ip, mac)| ArpResult { ip, mac })
            .collect())
    }
}

#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
fn interface_source_addrs(
    interface: &pnet::datalink::NetworkInterface,
) -> Result<(MacAddr, Ipv4Addr), ScanError> {
    let source_mac = interface
        .mac
        .ok_or_else(|| ScanError::NoInterface(format!("{} has no MAC address", interface.name)))?;
    let source_ip = interface
        .ips
        .iter()
        .find_map(|net| match net.ip() {
            std::net::IpAddr::V4(ip) => Some(ip),
            std::net::IpAddr::V6(_) => None,
        })
        .ok_or_else(|| ScanError::NoInterface(format!("{} has no IPv4 address", interface.name)))?;
    Ok((source_mac, source_ip))
}

#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
fn drain_arp_replies(
    rx: &mut dyn pnet::datalink::DataLinkReceiver,
    pending: &HashSet<Ipv4Addr>,
    source_ip: Ipv4Addr,
    source_mac: [u8; 6],
    found: &mut HashMap<Ipv4Addr, [u8; 6]>,
) -> Result<(), ScanError> {
    for _ in 0..64 {
        match rx.next() {
            Ok(frame) => {
                if let Some(reply) = parse_reply(frame)
                    && reply.target_ipv4_addr() == source_ip
                    && reply.target_mac == source_mac
                    && pending.contains(&reply.sender_ipv4_addr())
                {
                    found
                        .entry(reply.sender_ipv4_addr())
                        .or_insert(reply.sender_mac);
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                break;
            }
            Err(e) => return Err(ScanError::SocketIo(e)),
        }
    }
    Ok(())
}

/// Builds a broadcast Ethernet II frame carrying an ARP (RFC 826)
/// "who has `target_ip`?" request from `(source_mac, source_ip)`.
#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
fn build_request(source_mac: MacAddr, source_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
    let eth = Ethernet2Header {
        source: source_mac.octets(),
        destination: MacAddr::broadcast().octets(),
        ether_type: EtherType::ARP,
    };
    let arp = ArpEthIpv4Packet {
        operation: ArpOperation::REQUEST,
        sender_mac: source_mac.octets(),
        sender_ipv4: source_ip.octets(),
        target_mac: [0; 6],
        target_ipv4: target_ip.octets(),
    };

    let mut frame = eth.to_bytes().to_vec();
    frame.extend_from_slice(&arp.to_bytes());
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
    frame
}

/// Parses a received Ethernet frame as an ARP reply, returning `None`
/// if it's too short, isn't ARP, or isn't specifically a reply (as
/// opposed to some other host's own request) — every step is a checked
/// parse, since this reads frames from the live network, not data this
/// crate produced itself.
#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
fn parse_reply(frame: &[u8]) -> Option<ArpEthIpv4Packet> {
    let (eth, rest) = Ethernet2Header::from_slice(frame).ok()?;
    if eth.ether_type != EtherType::ARP {
        return None;
    }
    let arp = ArpPacketSlice::from_slice(rest).ok()?.to_packet();
    let arp = ArpEthIpv4Packet::try_from(arp).ok()?;
    (arp.operation == ArpOperation::REPLY).then_some(arp)
}

/// Fuzz-only entry point for `parse_reply`, which `fuzz/`'s external
/// `cargo fuzz` build can't otherwise reach (plain `fn`, not `pub`) —
/// this crate's real public API is `scan()`, not raw reply parsing.
/// Returns only whether parsing succeeded so `ArpEthIpv4Packet` doesn't
/// need its own visibility widened just for this.
#[cfg(all(fuzzing, any(not(target_os = "windows"), feature = "npcap")))]
#[doc(hidden)]
pub fn fuzz_parse_reply(frame: &[u8]) -> bool {
    parse_reply(frame).is_some()
}

#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
fn select_interface(
    requested: Option<&str>,
    targets: &[Ipv4Addr],
) -> Result<CaptureInterface, ScanError> {
    let interfaces = datalink::interfaces();

    if let Some(name) = requested {
        let iface = interfaces
            .into_iter()
            .find(|i| i.name == name)
            .ok_or_else(|| ScanError::NoInterface(name.to_string()))?;
        if !iface.mac.is_some_and(|m| m != MacAddr::zero()) {
            return Err(ScanError::NoInterface(format!(
                "{name} has no usable MAC address"
            )));
        }
        return Ok(iface);
    }

    let eligible: Vec<CaptureInterface> = interfaces
        .into_iter()
        .filter(|iface| {
            !iface.is_loopback()
                && iface.is_up()
                && iface.mac.is_some_and(|m| m != MacAddr::zero())
                && iface.ips.iter().any(|ip| ip.is_ipv4())
        })
        .collect();

    if let Some(matching) = eligible.iter().find(|iface| {
        iface.ips.iter().any(|net| match net {
            pnet::ipnetwork::IpNetwork::V4(v4) => targets.iter().any(|t| v4.contains(*t)),
            pnet::ipnetwork::IpNetwork::V6(_) => false,
        })
    }) {
        return Ok(matching.clone());
    }

    eligible
        .into_iter()
        .next()
        .ok_or_else(|| ScanError::NoInterface("no suitable interface found".to_string()))
}

#[cfg(all(test, any(not(target_os = "windows"), feature = "npcap")))]
mod tests {
    use super::*;

    #[test]
    fn build_request_round_trips_through_the_parser() {
        let source_mac = MacAddr::new(0x02, 0, 0, 0, 0, 1);
        let frame = build_request(
            source_mac,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
        );

        let (eth, rest) = Ethernet2Header::from_slice(&frame).unwrap();
        assert_eq!(eth.destination, MacAddr::broadcast().octets());
        assert_eq!(eth.ether_type, EtherType::ARP);

        let arp = ArpEthIpv4Packet::try_from(ArpPacketSlice::from_slice(rest).unwrap().to_packet())
            .unwrap();
        assert_eq!(arp.operation, ArpOperation::REQUEST);
        assert_eq!(arp.sender_ipv4_addr(), Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(arp.target_ipv4_addr(), Ipv4Addr::new(10, 0, 0, 2));
    }

    #[test]
    fn parse_reply_recognizes_a_reply_and_rejects_a_request() {
        let responder_mac = MacAddr::new(0x02, 0, 0, 0, 0, 2);
        let reply = ArpEthIpv4Packet {
            operation: ArpOperation::REPLY,
            sender_mac: responder_mac.octets(),
            sender_ipv4: Ipv4Addr::new(10, 0, 0, 2).octets(),
            target_mac: MacAddr::new(0x02, 0, 0, 0, 0, 1).octets(),
            target_ipv4: Ipv4Addr::new(10, 0, 0, 1).octets(),
        };
        let mut frame = Ethernet2Header {
            source: responder_mac.octets(),
            destination: MacAddr::new(0x02, 0, 0, 0, 0, 1).octets(),
            ether_type: EtherType::ARP,
        }
        .to_bytes()
        .to_vec();
        frame.extend_from_slice(&reply.to_bytes());

        let parsed = parse_reply(&frame).unwrap();
        assert_eq!(parsed.sender_ipv4_addr(), Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(parsed.sender_mac, responder_mac.octets());

        let request = build_request(
            responder_mac,
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(10, 0, 0, 3),
        );
        assert!(parse_reply(&request).is_none());
    }

    #[test]
    fn parse_reply_never_panics_on_truncated_input() {
        for len in 0..30 {
            let short = vec![0u8; len];
            let _ = parse_reply(&short);
        }
    }
}
