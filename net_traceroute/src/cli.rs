//! The `clap` argument shape an embedding binary would parse. This
//! crate ships as a library only — see the README — so nothing here
//! runs `Args::parse()` itself.

use crate::{DEFAULT_MAX_HOPS, DEFAULT_PROBES_PER_HOP};
use clap::Parser;
use std::net::Ipv4Addr;

/// Trace the route to a host.
#[derive(Parser, Debug)]
#[command(name = "net_traceroute", version, author)]
pub struct Args {
    /// Destination to trace.
    pub target: Ipv4Addr,

    /// Maximum TTL to probe before giving up.
    #[arg(short = 'm', long, default_value_t = DEFAULT_MAX_HOPS, value_parser = clap::value_parser!(u8).range(1..))]
    pub max_hops: u8,

    /// Probes sent per hop.
    #[arg(short = 'q', long, default_value_t = DEFAULT_PROBES_PER_HOP, value_parser = clap::value_parser!(u8).range(1..))]
    pub probes_per_hop: u8,

    /// Per-probe timeout, in milliseconds.
    #[arg(short = 'w', long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(1..))]
    pub timeout_ms: u64,
}
