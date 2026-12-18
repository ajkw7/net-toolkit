//! The `clap` argument shape an embedding binary would parse. This
//! crate ships as a library only — see the README — so nothing here
//! runs `Args::parse()` itself.

use clap::{Parser, Subcommand};
use ipnetwork::Ipv4Network;
use std::net::Ipv4Addr;

/// Active network scanning: ARP sweep, ICMP ping sweep, or TCP connect-scan.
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
    /// ARP sweep: who's actually on this LAN segment.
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
    /// ICMP ping sweep: who answers Echo Request.
    Ping {
        /// Network to sweep, e.g. `192.168.1.0/24`.
        cidr: Ipv4Network,
        /// How long to listen for replies after the last probe, in
        /// milliseconds.
        #[arg(long, default_value_t = 2000, value_parser = clap::value_parser!(u64).range(1..))]
        timeout_ms: u64,
    },
    /// TCP connect-scan: which ports on one host accept a connection.
    Port {
        /// Host to scan.
        target: Ipv4Addr,
        /// Ports to try.
        ports: Vec<u16>,
        /// Per-port connection timeout, in milliseconds.
        #[arg(long, default_value_t = 500, value_parser = clap::value_parser!(u64).range(1..))]
        timeout_ms: u64,
    },
}
