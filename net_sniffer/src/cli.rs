use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

use clap::{ArgAction, Parser};

/// A protocol selectable via `-p`/`--protocol`.
#[derive(clap::ValueEnum, Clone, Debug, PartialEq, Eq)]
pub enum ProtocolFilter {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// ICMP (IPv4).
    Icmp,
    /// ICMPv6.
    Icmpv6,
    /// ARP.
    Arp,
    /// DNS (over UDP).
    Dns,
    /// mDNS (multicast DNS, RFC 6762).
    Mdns,
    /// DHCPv4.
    Dhcp,
    /// Plaintext HTTP.
    Http,
    /// TLS (ClientHello/ServerHello, SNI, ECH, ALPN, JA4/JA4S).
    Tls,
    /// QUIC (v1/v2 Initial decrypt, CRYPTO reassembly, ECH/JA4, spin-bit RTT).
    Quic,
}

impl fmt::Display for ProtocolFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            ProtocolFilter::Tcp => "tcp",
            ProtocolFilter::Udp => "udp",
            ProtocolFilter::Icmp => "icmp",
            ProtocolFilter::Icmpv6 => "icmpv6",
            ProtocolFilter::Arp => "arp",
            ProtocolFilter::Dns => "dns",
            ProtocolFilter::Mdns => "mdns",
            ProtocolFilter::Dhcp => "dhcp",
            ProtocolFilter::Http => "http",
            ProtocolFilter::Tls => "tls",
            ProtocolFilter::Quic => "quic",
        };

        write!(f, "{}", name)
    }
}

#[derive(Parser, Debug, Clone)]
#[command(
    name = "net_sniffer",
    version,
    author,
    about = "Modern Rust packet sniffer"
)]
pub struct Args {
    /// Network interface to capture from
    #[arg(short = 'i', long)]
    pub interface: Option<String>,

    /// Only display packets to/from this host
    #[arg(long)]
    pub host: Option<IpAddr>,

    /// Only display packets using this TCP/UDP port
    #[arg(long)]
    pub port: Option<u16>,

    /// Maximum number of captured frames
    #[arg(short = 'n', long)]
    pub max_packets: Option<u64>,

    /// Show additional protocol information
    #[arg(short, long, action = ArgAction::SetTrue)]
    pub verbose: bool,

    /// Hex dump packet payloads
    #[arg(short = 'x', long, action = ArgAction::SetTrue)]
    pub hex: bool,

    /// Maximum payload bytes to hex dump per packet, when `--hex` is set.
    #[arg(long, default_value_t = 512)]
    pub hex_limit: usize,

    /// Disable ANSI colors
    #[arg(long, action = ArgAction::SetTrue)]
    pub no_color: bool,

    /// Write every captured frame to a libpcap-format file, in
    /// addition to the normal text output — readable by tcpdump,
    /// Wireshark, tshark, etc.
    #[arg(short = 'w', long, value_name = "FILE")]
    pub write: Option<PathBuf>,

    /// Drop root privileges to this user right after opening the capture
    /// socket. Recommended. Unix only.
    #[arg(long, value_name = "USER")]
    pub drop_privileges_to: Option<String>,

    /// Protocol filter
    ///
    /// Example:
    ///     -p tcp udp dns
    ///
    #[arg(
        short = 'p',
        long = "protocol",
        value_name = "PROTO",
        num_args = 1..,
        value_delimiter = ' '
    )]
    pub protocols: Vec<ProtocolFilter>,
}

impl Args {
    pub fn protocol_enabled(&self, protocol: &ProtocolFilter) -> bool {
        self.protocols.is_empty() || self.protocols.contains(protocol)
    }

    pub fn host_allowed(&self, src: IpAddr, dst: IpAddr) -> bool {
        match self.host {
            None => true,
            Some(ip) => ip == src || ip == dst,
        }
    }

    pub fn port_allowed(&self, src: u16, dst: u16) -> bool {
        match self.port {
            None => true,
            Some(p) => p == src || p == dst,
        }
    }
}
