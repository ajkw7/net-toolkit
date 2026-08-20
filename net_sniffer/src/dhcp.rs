//! Parses DHCPv4 (RFC 2131) messages: the fixed BOOTP header plus the
//! subset of options (message type, requested address, hostname, lease
//! time) most useful for spotting DHCP activity on the wire — not a
//! full options table. Every field is read with checked (`.get()`)
//! access and the whole parse returns `None` rather than panicking on
//! truncated or malformed input — this runs directly on
//! unauthenticated broadcast traffic.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use crate::{
    cli::{Args, ProtocolFilter},
    colors,
    stats::Stats,
    util::{ipv4_from_bytes, mac_from_bytes, read_be_u32, sanitize_for_terminal},
};

const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const OPTION_PAD: u8 = 0;
const OPTION_HOSTNAME: u8 = 12;
const OPTION_REQUESTED_IP: u8 = 50;
const OPTION_LEASE_TIME: u8 = 51;
const OPTION_MESSAGE_TYPE: u8 = 53;
const OPTION_END: u8 = 255;

/// A DHCPv4 message type (option 53), per RFC 2131 §3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DhcpMessageType {
    /// `DHCPDISCOVER`.
    Discover,
    /// `DHCPOFFER`.
    Offer,
    /// `DHCPREQUEST`.
    Request,
    /// `DHCPDECLINE`.
    Decline,
    /// `DHCPACK`.
    Ack,
    /// `DHCPNAK`.
    Nak,
    /// `DHCPRELEASE`.
    Release,
    /// `DHCPINFORM`.
    Inform,
    /// A value outside `1..=8` — a future/vendor-specific message type.
    Other(u8),
}

impl DhcpMessageType {
    fn from_byte(b: u8) -> Self {
        match b {
            1 => Self::Discover,
            2 => Self::Offer,
            3 => Self::Request,
            4 => Self::Decline,
            5 => Self::Ack,
            6 => Self::Nak,
            7 => Self::Release,
            8 => Self::Inform,
            other => Self::Other(other),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Discover => "DISCOVER",
            Self::Offer => "OFFER",
            Self::Request => "REQUEST",
            Self::Decline => "DECLINE",
            Self::Ack => "ACK",
            Self::Nak => "NAK",
            Self::Release => "RELEASE",
            Self::Inform => "INFORM",
            Self::Other(_) => "OTHER",
        }
    }
}

/// A parsed DHCPv4 message: the fixed BOOTP header fields plus a few
/// commonly useful options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpMessage {
    /// `1` = BOOTREQUEST (client to server), `2` = BOOTREPLY (server to client).
    pub op: u8,
    /// Transaction ID, correlating a client's messages to the server's replies.
    pub xid: u32,
    /// Client-supplied address (only set once the client already has one).
    pub ciaddr: Ipv4Addr,
    /// Server-offered/assigned address (BOOTP's "your" address).
    pub yiaddr: Ipv4Addr,
    /// The client's hardware (MAC) address, if `htype`/`hlen` indicate Ethernet.
    pub client_mac: Option<[u8; 6]>,
    /// Option 53.
    pub message_type: Option<DhcpMessageType>,
    /// Option 50.
    pub requested_ip: Option<Ipv4Addr>,
    /// Option 12.
    pub hostname: Option<String>,
    /// Option 51, in seconds.
    pub lease_time: Option<u32>,
}

/// Parses a DHCPv4 message: the fixed 236-byte BOOTP header, the magic
/// cookie, and options. `None` for anything shorter than the fixed
/// header, missing the magic cookie, or otherwise malformed.
pub fn parse(payload: &[u8]) -> Option<DhcpMessage> {
    let op = *payload.first()?;
    let htype = *payload.get(1)?;
    let hlen = *payload.get(2)?;
    let xid = read_be_u32(payload, 4)?;
    let ciaddr = ipv4_at(payload, 12)?;
    let yiaddr = ipv4_at(payload, 16)?;

    let client_mac = if htype == 1 && hlen == 6 {
        payload.get(28..34)?.try_into().ok()
    } else {
        None
    };

    if payload.get(236..240)? != MAGIC_COOKIE {
        return None;
    }

    let mut message = DhcpMessage {
        op,
        xid,
        ciaddr,
        yiaddr,
        client_mac,
        message_type: None,
        requested_ip: None,
        hostname: None,
        lease_time: None,
    };

    parse_options(payload.get(240..)?, &mut message);

    Some(message)
}

fn ipv4_at(payload: &[u8], offset: usize) -> Option<Ipv4Addr> {
    ipv4_from_bytes(payload.get(offset..offset + 4)?)
}

fn parse_options(mut options: &[u8], message: &mut DhcpMessage) {
    loop {
        let Some(&tag) = options.first() else {
            return;
        };

        if tag == OPTION_END {
            return;
        }
        if tag == OPTION_PAD {
            let Some(rest) = options.get(1..) else {
                return;
            };
            options = rest;
            continue;
        }

        let Some(&len) = options.get(1) else {
            return;
        };
        let Some(value) = options.get(2..2 + usize::from(len)) else {
            return;
        };

        apply_option(tag, value, message);

        let Some(rest) = options.get(2 + usize::from(len)..) else {
            return;
        };
        options = rest;
    }
}

fn apply_option(tag: u8, value: &[u8], message: &mut DhcpMessage) {
    match tag {
        OPTION_MESSAGE_TYPE => {
            if let Some(&b) = value.first() {
                message.message_type = Some(DhcpMessageType::from_byte(b));
            }
        }
        OPTION_REQUESTED_IP => {
            if let Some(ip) = ipv4_from_bytes(value) {
                message.requested_ip = Some(ip);
            }
        }
        OPTION_HOSTNAME => {
            if let Ok(s) = std::str::from_utf8(value) {
                message.hostname = Some(s.to_string());
            }
        }
        OPTION_LEASE_TIME => {
            if let Some(bytes) = value.get(0..4).and_then(|s| s.try_into().ok()) {
                message.lease_time = Some(u32::from_be_bytes(bytes));
            }
        }
        _ => {}
    }
}

/// Parses a UDP payload as a DHCPv4 message and, if recognized, logs it.
pub fn handle_dhcp(
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    payload: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
) -> bool {
    if !args.protocol_enabled(&ProtocolFilter::Dhcp) {
        return false;
    }

    if !args.host_allowed(src, dst) {
        return false;
    }

    if !args.port_allowed(sport, dport) {
        return false;
    }

    let Some(message) = parse(payload) else {
        return false;
    };

    stats.dhcp();

    let type_str = message
        .message_type
        .map_or("UNKNOWN", DhcpMessageType::as_str);
    let mac_str = message
        .client_mac
        .and_then(|m| mac_from_bytes(&m))
        .unwrap_or_else(|| "?".to_string());

    println!(
        "{} {type_str} {}:{sport} → {}:{dport} xid={:#010x} chaddr={mac_str}{}{}",
        colors::dhcp("[DHCP]"),
        colors::address(src),
        colors::address(dst),
        message.xid,
        message
            .requested_ip
            .map(|ip| format!(" requested={ip}"))
            .unwrap_or_default(),
        message
            .hostname
            .as_ref()
            .map(|h| format!(" hostname={}", sanitize_for_terminal(h)))
            .unwrap_or_default(),
    );

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal well-formed DHCPDISCOVER-shaped message.
    fn discover_message(hostname: Option<&str>) -> Vec<u8> {
        let mut msg = vec![0u8; 236];
        *msg.first_mut().unwrap() = 1; // op = BOOTREQUEST
        *msg.get_mut(1).unwrap() = 1; // htype = Ethernet
        *msg.get_mut(2).unwrap() = 6; // hlen = 6
        msg.get_mut(4..8)
            .unwrap()
            .copy_from_slice(&0xDEADBEEFu32.to_be_bytes());
        msg.get_mut(28..34)
            .unwrap()
            .copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);

        msg.extend_from_slice(&MAGIC_COOKIE);
        msg.extend_from_slice(&[OPTION_MESSAGE_TYPE, 1, 1]); // DISCOVER

        if let Some(name) = hostname {
            msg.push(OPTION_HOSTNAME);
            msg.push(name.len() as u8);
            msg.extend_from_slice(name.as_bytes());
        }

        msg.push(OPTION_END);
        msg
    }

    #[test]
    fn parses_a_well_formed_discover_message() {
        let msg = discover_message(Some("laptop"));
        let parsed = parse(&msg).unwrap();

        assert_eq!(parsed.op, 1);
        assert_eq!(parsed.xid, 0xDEADBEEF);
        assert_eq!(
            parsed.client_mac,
            Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
        );
        assert_eq!(parsed.message_type, Some(DhcpMessageType::Discover));
        assert_eq!(parsed.hostname, Some("laptop".to_string()));
    }

    #[test]
    fn returns_none_without_the_magic_cookie() {
        let mut msg = discover_message(None);
        // Corrupt the magic cookie.
        *msg.get_mut(236).unwrap() = 0;
        assert_eq!(parse(&msg), None);
    }

    #[test]
    fn returns_none_for_a_payload_shorter_than_the_fixed_header() {
        assert_eq!(parse(&[0u8; 50]), None);
        assert_eq!(parse(&[]), None);
    }

    #[test]
    fn never_panics_on_arbitrary_short_or_truncated_input() {
        let full = discover_message(Some("laptop"));
        for len in 0..full.len() {
            let _ = parse(full.get(..len).unwrap());
        }
    }
}
