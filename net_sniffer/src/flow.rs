use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use std::{collections::HashMap, net::IpAddr, sync::RwLock, time::Instant};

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

#[derive(Clone)]
pub struct FlowStats {
    pub first_seen: Instant,
    pub last_seen: Instant,

    pub packets: u64,
    pub bytes: u64,
}

/// A flow untouched this long is evicted on the next sweep.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Hard cap on tracked flows, independent of idle-timeout eviction — bounds
/// a burst of distinct (e.g. spoofed-source) 4-tuples that would otherwise
/// grow the table for up to `IDLE_TIMEOUT` before any entry is evictable.
/// Already-tracked flows keep updating past the cap; only new ones are
/// dropped (their packets are still dissected/counted, just not tracked).
const MAX_FLOWS: usize = 100_000;

/// How often `update` checks for idle flows to evict, capping the cost of
/// the eviction scan regardless of packet rate.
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

            println!(
                "{:?} {}:{:?} -> {}:{:?} packets={} bytes={} duration={:?}",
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
