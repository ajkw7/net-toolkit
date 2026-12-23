//! Shared capture-session state passed through the protocol dissection
//! pipeline (`handle_frame -> ipv4/ipv6 -> tcp/udp -> app dissectors`).

use std::sync::Arc;

use crate::{
    clock::CaptureClock, dns_cache::DnsCache, flow::FlowTable, quic::QuicConnectionTracker,
    stats::Stats,
};

/// Bundled shared trackers and counters for a single capture session.
#[derive(Clone)]
pub struct SniffContext {
    /// Per-protocol packet and byte counters.
    pub stats: Arc<Stats>,
    /// Bidirectional flow table with enriched metadata.
    pub flows: Arc<FlowTable>,
    /// QUIC connection ID, CRYPTO reassembly, and spin-bit RTT tracker.
    pub quic: Arc<QuicConnectionTracker>,
    /// Bounded TTL-aware DNS IP/hostname and HTTPS/SVCB metadata cache.
    pub dns_cache: Arc<DnsCache>,
    /// Time of the packet being dissected; `quic` and `dns_cache` follow it.
    pub clock: CaptureClock,
}

impl Default for SniffContext {
    fn default() -> Self {
        Self::new()
    }
}

impl SniffContext {
    /// Creates a fresh context with empty counters, tables, and caches.
    pub fn new() -> Self {
        let clock = CaptureClock::new();
        Self {
            stats: Arc::new(Stats::new()),
            flows: Arc::new(FlowTable::new()),
            quic: Arc::new(QuicConnectionTracker::with_clock(clock.clone())),
            dns_cache: Arc::new(DnsCache::with_clock(clock.clone())),
            clock,
        }
    }
}
