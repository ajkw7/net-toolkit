use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use std::{collections::HashMap, net::IpAddr, sync::RwLock, time::Instant};

use crate::{dns_cache::DnsCache, util::sanitize_for_terminal};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}

/// A connection's identity, direction-independent: `A:1234 -> B:80` and
/// `B:80 -> A:1234` hash and compare equal.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct FlowKey {
    pub protocol: Protocol,

    pub src: IpAddr,
    pub dst: IpAddr,

    pub sport: Option<u16>,
    pub dport: Option<u16>,
}

impl FlowKey {
    /// Canonicalizes `src`/`dst` by `(ip, port)` ordering so a reply
    /// packet produces the identical key.
    pub fn new(
        protocol: Protocol,
        a_ip: IpAddr,
        a_port: Option<u16>,
        b_ip: IpAddr,
        b_port: Option<u16>,
    ) -> Self {
        let key = if (a_ip, a_port) <= (b_ip, b_port) {
            Self {
                protocol,
                src: a_ip,
                dst: b_ip,
                sport: a_port,
                dport: b_port,
            }
        } else {
            Self {
                protocol,
                src: b_ip,
                dst: a_ip,
                sport: b_port,
                dport: a_port,
            }
        };

        // Canonicalization invariant (see doc comment above): the smaller
        // `(ip, port)` tuple must always land in `src`/`sport`, or a
        // reply packet's key wouldn't match the request's.
        debug_assert!(
            (key.src, key.sport) <= (key.dst, key.dport),
            "FlowKey must canonicalize to (src, sport) <= (dst, dport)"
        );

        key
    }
}

/// Protocol-level metadata attached to a tracked flow.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowMetadata {
    /// Hostname correlated from DNS answers (`A`/`AAAA`/`CNAME`/`ipv4hint`/`ipv6hint`).
    pub dns_name: Option<String>,
    /// Cleartext TLS/QUIC Server Name Indication (when not ECH-encrypted).
    pub sni: Option<String>,
    /// Outer decoy SNI seen in an ECH `OuterClientHello` (RFC 9849).
    pub outer_sni: Option<String>,
    /// Whether Encrypted Client Hello (ECH) was observed on this flow.
    pub ech_detected: bool,
    /// Negotiated or advertised ALPN protocol string.
    pub alpn: Option<String>,
    /// Client JA4 fingerprint string.
    pub ja4: Option<String>,
    /// Server JA4S fingerprint string.
    pub ja4s: Option<String>,
    /// Observed QUIC version number.
    pub quic_version: Option<u32>,
    /// Passive RTT estimate derived from QUIC short-header spin-bit flips.
    pub quic_spin_rtt: Option<Duration>,
}

#[derive(Clone)]
pub struct FlowStats {
    pub first_seen: Instant,
    pub last_seen: Instant,

    pub packets: u64,
    pub bytes: u64,
    /// Enriched protocol metadata discovered for this flow.
    pub metadata: FlowMetadata,
}

/// A flow untouched this long is evicted on the next sweep.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Hard cap on tracked flows, independent of idle-timeout eviction —
/// bounds a burst of spoofed-source 4-tuples that would otherwise grow
/// the table for up to `IDLE_TIMEOUT` before anything is evictable.
/// Already-tracked flows keep updating past the cap; only new ones are
/// dropped (still dissected/counted, just not tracked).
const MAX_FLOWS: usize = 100_000;

/// How often `update` checks for idle flows, capping eviction-scan cost
/// regardless of packet rate.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

pub struct FlowTable {
    table: RwLock<HashMap<FlowKey, FlowStats>>,
    last_sweep: Mutex<Instant>,
    // Latches so the "table full" warning logs once per saturation episode,
    // not once per dropped packet; cleared once a new flow fits again.
    warned_full: AtomicBool,
}

impl Default for FlowTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowTable {
    pub fn new() -> Self {
        Self {
            table: RwLock::new(HashMap::new()),
            last_sweep: Mutex::new(Instant::now()),
            warned_full: AtomicBool::new(false),
        }
    }

    pub fn update(&self, key: FlowKey, bytes: usize) {
        self.sweep_if_due();

        let mut table = self.table.write().unwrap_or_else(|poisoned| {
            log::warn!("flow table lock poisoned; recovering");
            poisoned.into_inner()
        });

        if let Some(flow) = table.get_mut(&key) {
            flow.last_seen = Instant::now();
            flow.packets += 1;
            flow.bytes += bytes as u64;
            return;
        }

        if table.len() >= MAX_FLOWS {
            if !self.warned_full.swap(true, Ordering::Relaxed) {
                log::warn!(
                    "flow table at capacity ({MAX_FLOWS} entries); dropping new flows \
                     (existing flows keep tracking normally)"
                );
            }
            return;
        }
        self.warned_full.store(false, Ordering::Relaxed);

        let now = Instant::now();
        table.insert(
            key,
            FlowStats {
                first_seen: now,
                last_seen: now,
                packets: 1,
                bytes: bytes as u64,
                metadata: FlowMetadata::default(),
            },
        );
    }

    /// Updates a flow's counters and fills `metadata.dns_name` from `dns_cache`
    /// if not already populated.
    pub fn update_with_dns(&self, key: FlowKey, bytes: usize, dns_cache: &DnsCache) {
        self.update(key.clone(), bytes);
        self.populate_dns(&key, dns_cache);
    }

    /// Populates `metadata.dns_name` from `dns_cache` if the flow exists and
    /// does not yet have a correlated DNS hostname.
    pub fn populate_dns(&self, key: &FlowKey, dns_cache: &DnsCache) {
        let candidate = dns_cache
            .lookup_ip(key.dst)
            .or_else(|| dns_cache.lookup_ip(key.src));
        let Some(name) = candidate else {
            return;
        };
        let mut table = self.table.write().unwrap_or_else(|poisoned| {
            log::warn!("flow table lock poisoned; recovering");
            poisoned.into_inner()
        });
        if let Some(flow) = table.get_mut(key)
            && flow.metadata.dns_name.is_none()
        {
            flow.metadata.dns_name = Some(name);
        }
    }

    /// Applies `update` to the [`FlowMetadata`] of `key`, creating a zero-byte
    /// entry if the flow is not yet present (subject to `MAX_FLOWS`).
    pub fn annotate(&self, key: &FlowKey, update: impl FnOnce(&mut FlowMetadata)) {
        let mut table = self.table.write().unwrap_or_else(|poisoned| {
            log::warn!("flow table lock poisoned; recovering");
            poisoned.into_inner()
        });
        if let Some(flow) = table.get_mut(key) {
            update(&mut flow.metadata);
            return;
        }
        if table.len() >= MAX_FLOWS {
            return;
        }
        let now = Instant::now();
        let mut metadata = FlowMetadata::default();
        update(&mut metadata);
        table.insert(
            key.clone(),
            FlowStats {
                first_seen: now,
                last_seen: now,
                packets: 0,
                bytes: 0,
                metadata,
            },
        );
    }

    /// Evicts flows idle past [`IDLE_TIMEOUT`], at most once per
    /// [`SWEEP_INTERVAL`].
    fn sweep_if_due(&self) {
        let mut last_sweep = self.last_sweep.lock().unwrap_or_else(|poisoned| {
            log::warn!("flow table sweep lock poisoned; recovering");
            poisoned.into_inner()
        });

        let now = Instant::now();

        if now.duration_since(*last_sweep) < SWEEP_INTERVAL {
            return;
        }

        *last_sweep = now;
        drop(last_sweep);

        let mut table = self.table.write().unwrap_or_else(|poisoned| {
            log::warn!("flow table lock poisoned; recovering");
            poisoned.into_inner()
        });

        table.retain(|_, flow| now.duration_since(flow.last_seen) < IDLE_TIMEOUT);
    }

    pub fn snapshot(&self) -> Vec<(FlowKey, FlowStats)> {
        self.table
            .read()
            .unwrap_or_else(|poisoned| {
                log::warn!("flow table lock poisoned; recovering");
                poisoned.into_inner()
            })
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn print_flows(&self) {
        let mut flows = self.snapshot();

        flows.sort_by_key(|(_, s)| std::cmp::Reverse(s.bytes));

        println!();
        println!("Top Flows");
        println!("=========");

        for (flow, stats) in flows.iter().take(20) {
            let duration = stats.last_seen.duration_since(stats.first_seen);
            let meta = format_flow_metadata(&stats.metadata);

            println!(
                "{:?} {}:{:?} -> {}:{:?} packets={} bytes={} duration={:?}{meta}",
                flow.protocol,
                flow.src,
                flow.sport,
                flow.dst,
                flow.dport,
                stats.packets,
                stats.bytes,
                duration,
            );
        }
    }
}

fn format_flow_metadata(meta: &FlowMetadata) -> String {
    let mut parts = Vec::new();
    if let Some(dns) = &meta.dns_name {
        parts.push(format!("dns={}", sanitize_for_terminal(dns)));
    }
    if let Some(sni) = &meta.sni {
        parts.push(format!("sni={}", sanitize_for_terminal(sni)));
    }
    if let Some(outer_sni) = &meta.outer_sni {
        parts.push(format!("outer_sni={}", sanitize_for_terminal(outer_sni)));
    }
    if meta.ech_detected {
        parts.push("ech=true".to_string());
    }
    if let Some(alpn) = &meta.alpn {
        parts.push(format!("alpn={}", sanitize_for_terminal(alpn)));
    }
    if let Some(ja4) = &meta.ja4 {
        parts.push(format!("ja4={ja4}"));
    }
    if let Some(ja4s) = &meta.ja4s {
        parts.push(format!("ja4s={ja4s}"));
    }
    if let Some(version) = meta.quic_version {
        parts.push(format!("quic={version:#010x}"));
    }
    if let Some(rtt) = meta.quic_spin_rtt {
        parts.push(format!("rtt={:.1}ms", rtt.as_secs_f64() * 1000.0));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" {}", parts.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn key_for(n: u32) -> FlowKey {
        FlowKey::new(
            Protocol::Tcp,
            IpAddr::V4(Ipv4Addr::from(n)),
            Some(1),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            Some(2),
        )
    }

    #[test]
    fn flow_summary_strips_control_bytes_from_packet_text() {
        let text = |s: &str| Some(format!("{s}\x1b[2J\x07"));
        let line = format_flow_metadata(&FlowMetadata {
            dns_name: text("d"),
            sni: text("s"),
            outer_sni: text("o"),
            alpn: text("a"),
            ..FlowMetadata::default()
        });
        assert_eq!(line, " dns=d.[2J. sni=s.[2J. outer_sni=o.[2J. alpn=a.[2J.");
    }

    #[test]
    fn update_caps_the_table_at_max_flows() {
        let table = FlowTable::new();

        for n in 0..(MAX_FLOWS as u32 + 5) {
            table.update(key_for(n), 10);
        }

        assert_eq!(table.snapshot().len(), MAX_FLOWS);
    }

    #[test]
    fn update_keeps_updating_existing_flows_once_the_table_is_full() {
        let table = FlowTable::new();

        for n in 0..(MAX_FLOWS as u32) {
            table.update(key_for(n), 10);
        }

        table.update(key_for(MAX_FLOWS as u32), 10); // dropped: at capacity
        assert_eq!(table.snapshot().len(), MAX_FLOWS);

        let existing = key_for(0); // still accumulates normally
        table.update(existing.clone(), 25);

        let snapshot = table.snapshot();
        let (_, stats) = snapshot.iter().find(|(k, _)| *k == existing).unwrap();
        assert_eq!(stats.packets, 2);
        assert_eq!(stats.bytes, 35);
    }
}
