//! NDP (RFC 4861) IPv6 Neighbor Discovery host sweep: sends Neighbor
//! Solicitation frames to each target's solicited-node multicast address
//! (`ff02::1:ffXX:XXXX`) and collects Neighbor Advertisement replies.
//!
//! Needs raw layer-2 frame access via `pnet`, gated behind the `npcap`
//! Cargo feature on Windows (matching [`crate::arp`]). The packet builder
//! and parser are always compiled so unit tests and fuzzing run on every
//! platform.

use crate::error::ScanError;
use etherparse::{
    EtherType, Ethernet2Header, Icmpv6Header, Icmpv6Type, IpNumber, Ipv6Header, Ipv6HeaderSlice,
};
use std::net::Ipv6Addr;
use std::time::Duration;

#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
use crate::datalink::{Capture, interface_named, ipv4_networks, os_source_v6, usable_interfaces};
#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
use pnet::datalink::{self, Channel, Config, MacAddr, NetworkInterface as CaptureInterface};
#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
use std::collections::{HashMap, HashSet};
#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
use std::time::Instant;

/// Maximum number of targets accepted in a single NDP sweep.
pub const MAX_TARGETS: usize = 65_536;

/// ICMPv6 type for Neighbor Solicitation (RFC 4861 §4.3).
const ICMPV6_TYPE_NS: u8 = 135;
/// ICMPv6 type for Neighbor Advertisement (RFC 4861 §4.4).
#[cfg(test)]
const ICMPV6_TYPE_NA: u8 = 136;
/// NDP Source Link-Layer Address option type (RFC 4861 §4.6.1).
const OPT_SOURCE_LLA: u8 = 1;
/// NDP Target Link-Layer Address option type (RFC 4861 §4.6.1).
const OPT_TARGET_LLA: u8 = 2;
/// Upper bound on TLV options scanned in one Neighbor Advertisement.
const MAX_NDP_OPTIONS: usize = 16;

#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
const SEND_BATCH: usize = 64;
#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
const SEND_BATCH_PAUSE: Duration = Duration::from_millis(1);

/// One host that answered an NDP Neighbor Solicitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NdpResult {
    /// The host's IPv6 address (target address from the Neighbor Advertisement).
    pub ip: Ipv6Addr,
    /// The host's Ethernet MAC address (Target Link-Layer Address option).
    pub mac: [u8; 6],
}

/// Computes the solicited-node multicast address `ff02::1:ffXX:XXXX` for
/// `target` (RFC 4291 §2.7.1).
pub fn solicited_node_multicast(target: Ipv6Addr) -> Ipv6Addr {
    let octets = target.octets();
    let b13 = *octets.get(13).unwrap_or(&0);
    let b14 = *octets.get(14).unwrap_or(&0);
    let b15 = *octets.get(15).unwrap_or(&0);
    Ipv6Addr::new(
        0xff02,
        0,
        0,
        0,
        0,
        1,
        0xff00 | u16::from(b13),
        u16::from_be_bytes([b14, b15]),
    )
}

/// Maps an IPv6 multicast address to its Ethernet multicast MAC address
/// `33:33:XX:XX:XX:XX` (RFC 2464 §7).
pub fn multicast_mac_for_v6(addr: Ipv6Addr) -> [u8; 6] {
    let o = addr.octets();
    [
        0x33,
        0x33,
        *o.get(12).unwrap_or(&0),
        *o.get(13).unwrap_or(&0),
        *o.get(14).unwrap_or(&0),
        *o.get(15).unwrap_or(&0),
    ]
}

/// Builds an Ethernet II + IPv6 + ICMPv6 Neighbor Solicitation frame
/// (RFC 4861 §4.3) with `hop_limit = 255`, valid ICMPv6 checksum, and a
/// Source Link-Layer Address option carrying `src_mac`.
pub fn build_solicitation(src_mac: [u8; 6], src_ip: Ipv6Addr, target_ip: Ipv6Addr) -> Vec<u8> {
    let dst_ip = solicited_node_multicast(target_ip);
    let dst_mac = multicast_mac_for_v6(dst_ip);

    let mut payload = Vec::with_capacity(24);
    payload.extend_from_slice(&target_ip.octets());
    payload.extend_from_slice(&[OPT_SOURCE_LLA, 1]);
    payload.extend_from_slice(&src_mac);

    let icmp_type = Icmpv6Type::Unknown {
        type_u8: ICMPV6_TYPE_NS,
        code_u8: 0,
        bytes5to8: [0; 4],
    };
    let icmp_len = 8 + payload.len();
    let icmp = Icmpv6Header::with_checksum(icmp_type, src_ip.octets(), dst_ip.octets(), &payload)
        .unwrap_or_else(|_| Icmpv6Header::new(icmp_type));

    let ip = Ipv6Header {
        traffic_class: 0,
        flow_label: etherparse::Ipv6FlowLabel::ZERO,
        payload_length: u16::try_from(icmp_len).unwrap_or(0),
        next_header: IpNumber::IPV6_ICMP,
        hop_limit: 255,
        source: src_ip.octets(),
        destination: dst_ip.octets(),
    };
    let eth = Ethernet2Header {
        source: src_mac,
        destination: dst_mac,
        ether_type: EtherType::IPV6,
    };

    let mut frame = Vec::with_capacity(14 + 40 + icmp_len);
    frame.extend_from_slice(&eth.to_bytes());
    frame.extend_from_slice(&ip.to_bytes());
    frame.extend_from_slice(&icmp.to_bytes());
    frame.extend_from_slice(&payload);
    frame
}

/// Parses an Ethernet II frame as an ICMPv6 Neighbor Advertisement
/// (RFC 4861 §4.4). Verifies `EtherType::IPV6`, IPv6 `hop_limit == 255`,
/// `next_header == IpNumber::IPV6_ICMP`, ICMPv6 checksum, type 136 / code 0,
/// and extracts the target IPv6 address and Target Link-Layer Address
/// option (type 2, len 1). Rejects zero-length options.
pub fn parse_advertisement(frame: &[u8]) -> Option<NdpResult> {
    let (eth, rest) = Ethernet2Header::from_slice(frame).ok()?;
    if eth.ether_type != EtherType::IPV6 {
        return None;
    }
    let ip = Ipv6HeaderSlice::from_slice(rest).ok()?;
    if ip.hop_limit() != 255 || ip.next_header() != IpNumber::IPV6_ICMP {
        return None;
    }
    let payload_len = usize::from(ip.payload_length());
    let icmp_bytes = rest.get(40..40usize.checked_add(payload_len)?)?;
    let (header, payload) = Icmpv6Header::from_slice(icmp_bytes).ok()?;

    let expected = Icmpv6Header::with_checksum(
        header.icmp_type,
        ip.source_addr().octets(),
        ip.destination_addr().octets(),
        payload,
    )
    .ok()?;
    if header.checksum != expected.checksum {
        return None;
    }

    match header.icmp_type {
        Icmpv6Type::NeighborAdvertisement(_) => {}
        _ => return None,
    }

    let target_bytes: [u8; 16] = payload.get(0..16)?.try_into().ok()?;
    let target_ip = Ipv6Addr::from(target_bytes);
    let mac = find_target_lla_option(payload.get(16..)?)?;
    Some(NdpResult { ip: target_ip, mac })
}

fn find_target_lla_option(options: &[u8]) -> Option<[u8; 6]> {
    let mut offset: usize = 0;
    for _ in 0..MAX_NDP_OPTIONS {
        if offset >= options.len() {
            return None;
        }
        let opt_type = *options.get(offset)?;
        let opt_len_units = usize::from(*options.get(offset.checked_add(1)?)?);
        if opt_len_units == 0 {
            return None;
        }
        let opt_bytes = opt_len_units.checked_mul(8)?;
        let end = offset.checked_add(opt_bytes)?;
        let opt_slice = options.get(offset..end)?;
        if opt_type == OPT_TARGET_LLA && opt_len_units == 1 {
            return opt_slice.get(2..8)?.try_into().ok();
        }
        offset = end;
    }
    None
}

/// Sends a Neighbor Solicitation for each address `targets` yields, then
/// listens for Neighbor Advertisement replies until `timeout` elapses.
///
/// # Errors
/// Returns [`ScanError::TooManyTargets`] if more than [`MAX_TARGETS`]
/// targets are given, [`ScanError::NoInterface`] if no suitable interface
/// is found, or [`ScanError::SocketSetup`]/[`ScanError::SocketIo`] on
/// capture-channel errors (including on Windows without `--features npcap`).
pub fn scan(
    targets: impl IntoIterator<Item = Ipv6Addr>,
    interface_name: Option<&str>,
    timeout: Duration,
) -> Result<Vec<NdpResult>, ScanError> {
    #[cfg(all(target_os = "windows", not(feature = "npcap")))]
    {
        let _ = (targets, interface_name, timeout);
        Err(ScanError::SocketSetup(
            "NDP scanning is not supported on this platform without the \"npcap\" Cargo \
             feature (build with `--features npcap`); see the README"
                .to_string(),
        ))
    }

    #[cfg(any(not(target_os = "windows"), feature = "npcap"))]
    {
        scan_datalink(targets, interface_name, timeout)
    }
}

#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
fn scan_datalink(
    targets: impl IntoIterator<Item = Ipv6Addr>,
    interface_name: Option<&str>,
    timeout: Duration,
) -> Result<Vec<NdpResult>, ScanError> {
    let targets: Vec<Ipv6Addr> = targets.into_iter().take(MAX_TARGETS + 1).collect();
    if targets.len() > MAX_TARGETS {
        return Err(ScanError::TooManyTargets(targets.len()));
    }
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let interface = select_interface_v6(interface_name, &targets)?;
    let (src_mac, src_ip) = interface_source_addrs_v6(&interface)?;

    let read_timeout = timeout
        .min(Duration::from_millis(50))
        .max(Duration::from_millis(1));
    let config = Config {
        read_timeout: Some(read_timeout),
        read_buffer_size: 256 * 1024,
        ..Default::default()
    };
    let (mut tx, rx) = match datalink::channel(&interface, config)
        .map_err(|e| ScanError::SocketSetup(e.to_string()))?
    {
        Channel::Ethernet(tx, rx) => (tx, rx),
        _ => {
            return Err(ScanError::SocketSetup(
                "unsupported datalink channel".to_string(),
            ));
        }
    };

    let capture = Capture::start(rx, parse_advertisement);

    let mut pending: HashSet<Ipv6Addr> = HashSet::new();
    let mut found: HashMap<Ipv6Addr, [u8; 6]> = HashMap::new();
    for (sent, target) in targets.into_iter().enumerate() {
        pending.insert(target);
        let frame = build_solicitation(src_mac.octets(), src_ip, target);
        tx.send_to(&frame, None)
            .ok_or_else(|| {
                ScanError::SocketIo(std::io::Error::other("datalink send returned None"))
            })?
            .map_err(ScanError::SocketIo)?;
        if (sent + 1) % SEND_BATCH == 0 {
            std::thread::sleep(SEND_BATCH_PAUSE);
            while let Some(reply) = capture.next(Duration::ZERO)? {
                record_reply(reply, &pending, &mut found);
            }
        }
    }

    let deadline = Instant::now().checked_add(timeout);
    while found.len() < pending.len() {
        let remaining = match deadline {
            Some(deadline) => deadline.saturating_duration_since(Instant::now()),
            None => timeout,
        };
        if remaining.is_zero() {
            break;
        }
        if let Some(reply) = capture.next(remaining)? {
            record_reply(reply, &pending, &mut found);
        }
    }

    Ok(found
        .into_iter()
        .map(|(ip, mac)| NdpResult { ip, mac })
        .collect())
}

#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
fn record_reply(
    reply: NdpResult,
    pending: &HashSet<Ipv6Addr>,
    found: &mut HashMap<Ipv6Addr, [u8; 6]>,
) {
    if pending.contains(&reply.ip) {
        found.entry(reply.ip).or_insert(reply.mac);
    }
}

#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
fn interface_source_addrs_v6(
    interface: &CaptureInterface,
) -> Result<(MacAddr, Ipv6Addr), ScanError> {
    let source_mac = interface
        .mac
        .ok_or_else(|| ScanError::NoInterface(format!("{} has no MAC address", interface.name)))?;
    let source_ip = source_v6(interface)
        .ok_or_else(|| ScanError::NoInterface(format!("{} has no IPv6 address", interface.name)))?;
    Ok((source_mac, source_ip))
}

/// The address to send solicitations from: preferably link-local, otherwise
/// any IPv6 address of the interface.
#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
fn source_v6(interface: &CaptureInterface) -> Option<Ipv6Addr> {
    let own = || {
        interface.ips.iter().filter_map(|net| match net.ip() {
            std::net::IpAddr::V6(ip) => Some(ip),
            std::net::IpAddr::V4(_) => None,
        })
    };
    own()
        .find(Ipv6Addr::is_unicast_link_local)
        .or_else(|| own().next())
        .or_else(|| {
            // `pnet` lists only IPv4 addresses on Windows, so ask the OS
            // which address it would use towards a link-local neighbour.
            let neighbour = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
            os_source_v6(neighbour, interface.index).filter(Ipv6Addr::is_unicast_link_local)
        })
}

#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
fn select_interface_v6(
    requested: Option<&str>,
    targets: &[Ipv6Addr],
) -> Result<CaptureInterface, ScanError> {
    if let Some(name) = requested {
        return interface_named(name);
    }
    let mut eligible = usable_interfaces();
    eligible.retain(|iface| source_v6(iface).is_some());
    if cfg!(windows) {
        // Disconnected adapters keep a link-local address but lose their
        // IPv4 one: try them last.
        eligible.sort_by_key(|iface| ipv4_networks(iface).next().is_none());
    }
    let matching = eligible.iter().position(|iface| {
        if cfg!(windows) {
            // No IPv6 networks to compare with; ask the OS for a route.
            targets
                .first()
                .is_some_and(|&target| os_source_v6(target, iface.index).is_some())
        } else {
            iface.ips.iter().any(|net| match net {
                pnet::ipnetwork::IpNetwork::V6(v6) => targets.iter().any(|t| v6.contains(*t)),
                pnet::ipnetwork::IpNetwork::V4(_) => false,
            })
        }
    });
    eligible
        .into_iter()
        .nth(matching.unwrap_or(0))
        .ok_or_else(|| ScanError::NoInterface("no suitable interface found".to_string()))
}

/// Fuzz-only entry point for `parse_advertisement`.
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_parse_advertisement(frame: &[u8]) -> bool {
    parse_advertisement(frame).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_advertisement(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        target_ip: Ipv6Addr,
        hop_limit: u8,
        options: &[u8],
    ) -> Vec<u8> {
        let mut payload = Vec::with_capacity(16 + options.len());
        payload.extend_from_slice(&target_ip.octets());
        payload.extend_from_slice(options);

        let icmp_type = Icmpv6Type::Unknown {
            type_u8: ICMPV6_TYPE_NA,
            code_u8: 0,
            bytes5to8: [0x60, 0x00, 0x00, 0x00],
        };
        let icmp =
            Icmpv6Header::with_checksum(icmp_type, src_ip.octets(), dst_ip.octets(), &payload)
                .unwrap();
        let icmp_len = 8 + payload.len();
        let ip = Ipv6Header {
            traffic_class: 0,
            flow_label: etherparse::Ipv6FlowLabel::ZERO,
            payload_length: u16::try_from(icmp_len).unwrap(),
            next_header: IpNumber::IPV6_ICMP,
            hop_limit,
            source: src_ip.octets(),
            destination: dst_ip.octets(),
        };
        let eth = Ethernet2Header {
            source: src_mac,
            destination: dst_mac,
            ether_type: EtherType::IPV6,
        };

        let mut frame = Vec::with_capacity(14 + 40 + icmp_len);
        frame.extend_from_slice(&eth.to_bytes());
        frame.extend_from_slice(&ip.to_bytes());
        frame.extend_from_slice(&icmp.to_bytes());
        frame.extend_from_slice(&payload);
        frame
    }

    #[test]
    fn solicitation_round_trips_structure_and_checksum() {
        let src_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let src_ip = "fe80::1".parse().unwrap();
        let target_ip = "fe80::1234:5678".parse().unwrap();
        let frame = build_solicitation(src_mac, src_ip, target_ip);

        let (eth, rest) = Ethernet2Header::from_slice(&frame).unwrap();
        assert_eq!(eth.ether_type, EtherType::IPV6);
        assert_eq!(eth.source, src_mac);
        assert_eq!(eth.destination, [0x33, 0x33, 0xff, 0x34, 0x56, 0x78]);

        let ip = Ipv6HeaderSlice::from_slice(rest).unwrap();
        assert_eq!(ip.hop_limit(), 255);
        assert_eq!(ip.next_header(), IpNumber::IPV6_ICMP);
        assert_eq!(
            ip.destination_addr(),
            "ff02::1:ff34:5678".parse::<Ipv6Addr>().unwrap()
        );

        let icmp_bytes = rest.get(40..40 + usize::from(ip.payload_length())).unwrap();
        let (hdr, payload) = Icmpv6Header::from_slice(icmp_bytes).unwrap();
        assert_eq!(hdr.icmp_type, Icmpv6Type::NeighborSolicitation);
        let recomputed = Icmpv6Header::with_checksum(
            hdr.icmp_type,
            ip.source_addr().octets(),
            ip.destination_addr().octets(),
            payload,
        )
        .unwrap();
        assert_eq!(hdr.checksum, recomputed.checksum);
        assert_eq!(payload.get(0..16).unwrap(), &target_ip.octets());
        assert_eq!(
            payload.get(16..24).unwrap(),
            &[1, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55]
        );
    }

    #[test]
    fn parse_advertisement_accepts_valid_na() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let target: Ipv6Addr = "fe80::2".parse().unwrap();
        let opts = [OPT_TARGET_LLA, 1, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let frame = build_advertisement(
            mac,
            [0x02, 0, 0, 0, 0, 1],
            target,
            "fe80::1".parse().unwrap(),
            target,
            255,
            &opts,
        );
        assert_eq!(
            parse_advertisement(&frame),
            Some(NdpResult { ip: target, mac })
        );
    }

    #[test]
    fn parse_advertisement_rejects_bad_hop_limit_and_checksum() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let target: Ipv6Addr = "fe80::2".parse().unwrap();
        let opts = [OPT_TARGET_LLA, 1, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

        let bad_hop = build_advertisement(
            mac,
            [0x02, 0, 0, 0, 0, 1],
            target,
            "fe80::1".parse().unwrap(),
            target,
            64,
            &opts,
        );
        assert_eq!(parse_advertisement(&bad_hop), None);

        let mut bad_csum = build_advertisement(
            mac,
            [0x02, 0, 0, 0, 0, 1],
            target,
            "fe80::1".parse().unwrap(),
            target,
            255,
            &opts,
        );
        if let Some(b) = bad_csum.get_mut(56) {
            *b ^= 0xff;
        }
        assert_eq!(parse_advertisement(&bad_csum), None);
    }

    #[test]
    fn parse_advertisement_rejects_zero_length_option() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let target: Ipv6Addr = "fe80::2".parse().unwrap();
        let opts = [OPT_TARGET_LLA, 0, 0, 0, 0, 0, 0, 0];
        let frame = build_advertisement(
            mac,
            [0x02, 0, 0, 0, 0, 1],
            target,
            "fe80::1".parse().unwrap(),
            target,
            255,
            &opts,
        );
        assert_eq!(parse_advertisement(&frame), None);
    }

    #[test]
    fn parse_advertisement_never_panics_on_truncated_frames() {
        for len in 0..80 {
            let short = vec![0u8; len];
            assert_eq!(parse_advertisement(&short), None);
        }
    }

    /// Only looks at the local interfaces; sends nothing.
    #[cfg(any(not(target_os = "windows"), feature = "npcap"))]
    #[test]
    fn select_interface_finds_every_interface_that_has_a_link_local_address() {
        let target = "fe80::1234".parse().unwrap();
        let with_link_local = usable_interfaces().into_iter().filter(|iface| {
            os_source_v6(target, iface.index).is_some_and(|ip| ip.is_unicast_link_local())
        });
        for iface in with_link_local {
            let (_, source) = interface_source_addrs_v6(&iface).unwrap();
            assert!(source.is_unicast_link_local());
            select_interface_v6(None, &[target]).unwrap();
            select_interface_v6(Some(&iface.name), &[target]).unwrap();
        }
    }
}
