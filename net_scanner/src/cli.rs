//! The `clap` arguments of the `net_scanner` program, also usable by an
//! embedding binary.

use clap::{Parser, Subcommand};
use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};
use std::net::IpAddr;

/// Active network scanning: ARP/NDP sweep, ICMP/ICMPv6 ping sweep, or TCP connect-scan.
#[derive(Parser, Debug)]
#[command(name = "net_scanner", version, author)]
pub struct Args {
    /// Which scan to run.
    #[command(subcommand)]
    pub command: Command,
}

/// One scan mode.
#[derive(Subcommand, Debug)]
pub enum Command {
    /// ARP sweep: who's actually on this IPv4 LAN segment.
    Arp {
        /// Network to sweep, e.g. `192.168.1.0/24`.
        cidr: Ipv4Network,
        /// Interface to send/receive on (default: pick the first
        /// suitable one — see [`crate::arp::scan`]).
        #[arg(long)]
        interface: Option<String>,
        /// How long to listen for replies after the last request, in
        /// milliseconds.
        #[arg(long, default_value_t = 2000, value_parser = clap::value_parser!(u64).range(1..))]
        timeout_ms: u64,
    },
    /// NDP sweep: who's actually on this IPv6 LAN segment.
    Ndp {
        /// Network to sweep, e.g. `fe80::/120` (minimum prefix `/112`).
        cidr: Ipv6Network,
        /// Interface to send/receive on (default: pick the first
        /// suitable one — see [`crate::ndp::scan`]).
        #[arg(long)]
        interface: Option<String>,
        /// How long to listen for replies after the last solicitation, in
        /// milliseconds.
        #[arg(long, default_value_t = 2000, value_parser = clap::value_parser!(u64).range(1..))]
        timeout_ms: u64,
    },
    /// ICMP/ICMPv6 ping sweep: who answers Echo Request.
    Ping {
        /// Network to sweep, e.g. `192.168.1.0/24` or `fd00::/120`.
        cidr: IpNetwork,
        /// How long to listen for replies after the last probe, in
        /// milliseconds.
        #[arg(long, default_value_t = 2000, value_parser = clap::value_parser!(u64).range(1..))]
        timeout_ms: u64,
    },
    /// TCP connect-scan: which ports on one host accept a connection.
    Port {
        /// Host to scan (IPv4 or IPv6).
        target: IpAddr,
        /// Ports to try.
        ports: Vec<u16>,
        /// Per-port connection timeout, in milliseconds.
        #[arg(long, default_value_t = 500, value_parser = clap::value_parser!(u64).range(1..))]
        timeout_ms: u64,
    },
}
