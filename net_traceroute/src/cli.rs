//! The `clap` argument shape an embedding binary would parse. This
//! crate ships as a library only — see the README — so nothing here
//! runs `Args::parse()` itself.

use crate::{DEFAULT_MAX_HOPS, DEFAULT_PROBES_PER_HOP, ProbeProtocol, TraceConfig};
use clap::Parser;
use std::net::IpAddr;
use std::time::Duration;

/// Trace the route to a host.
#[derive(Parser, Debug)]
#[command(name = "net_traceroute", version, author)]
pub struct Args {
    /// Destination IPv4 or IPv6 address to trace.
    pub target: IpAddr,

    /// Probe protocol to use (`icmp`, `udp`, or `tcp`).
    #[arg(short = 'P', long, value_enum, default_value_t = ProbeProtocol::Icmp)]
    pub protocol: ProbeProtocol,

    /// Destination port for UDP or TCP probes (defaults: UDP 33434, TCP 80).
    #[arg(short = 'p', long)]
    pub port: Option<u16>,

    /// Fixed source port for UDP or TCP probes.
    #[arg(long)]
    pub src_port: Option<u16>,

    /// Disable Paris constant-flow-id checksum/header compensation.
    #[arg(long)]
    pub no_paris: bool,

    /// Maximum TTL/hop limit to probe before giving up.
    #[arg(short = 'm', long, default_value_t = DEFAULT_MAX_HOPS, value_parser = clap::value_parser!(u8).range(1..))]
    pub max_hops: u8,

    /// Probes sent per hop.
    #[arg(short = 'q', long, default_value_t = DEFAULT_PROBES_PER_HOP, value_parser = clap::value_parser!(u8).range(1..))]
    pub probes_per_hop: u8,

    /// Per-probe timeout, in milliseconds (TCP on Windows: at least 2500).
    #[arg(short = 'w', long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(1..))]
    pub timeout_ms: u64,
}

impl Args {
    /// Converts parsed CLI arguments into a [`TraceConfig`].
    #[must_use]
    pub fn to_config(&self) -> TraceConfig {
        TraceConfig {
            max_hops: self.max_hops,
            probes_per_hop: self.probes_per_hop,
            timeout: Duration::from_millis(self.timeout_ms),
            protocol: self.protocol,
            dst_port: self.port,
            src_port: self.src_port,
            paris: !self.no_paris,
        }
    }
}
