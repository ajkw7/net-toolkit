//! Bounded, thread-safe, TTL-aware DNS response cache with RFC 2308 negative
//! caching support.

use crate::message::{DnsResponse, RecordData};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Cache lookup key uniquely identifying a DNS question and DNSSEC mode.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Normalized lowercase domain name without trailing dot.
    pub name: String,
    /// Numeric DNS record type (e.g. `1` = A, `28` = AAAA).
    pub qtype: u16,
    /// Whether DNSSEC validation/records were requested.
    pub dnssec: bool,
}

impl CacheKey {
    /// Builds a normalized cache key.
    pub fn new(name: &str, qtype: u16, dnssec: bool) -> Self {
        Self {
            name: name.trim_end_matches('.').to_ascii_lowercase(),
            qtype,
            dnssec,
        }
    }
}

/// Configuration for [`DnsCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    /// Maximum number of cached entries (default `4096`).
    pub max_entries: usize,
    /// Minimum TTL floor applied to positive cache entries (default `0s`).
    /// `max_ttl_cap` wins if it is lower.
    pub min_ttl_floor: Duration,
    /// Maximum TTL cap applied to positive cache entries (default `86_400s`).
    pub max_ttl_cap: Duration,
    /// Maximum TTL cap applied to RFC 2308 negative entries (default `300s`).
    pub max_negative_ttl: Duration,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: 4096,
            min_ttl_floor: Duration::ZERO,
            max_ttl_cap: Duration::from_secs(86_400),
            max_negative_ttl: Duration::from_secs(300),
        }
    }
}

struct CacheEntry {
    response: DnsResponse,
    inserted_at: Instant,
    expires_at: Instant,
}

/// Thread-safe, bounded DNS cache with expired-first and oldest eviction.
pub struct DnsCache {
    config: CacheConfig,
    entries: Mutex<HashMap<CacheKey, CacheEntry>>,
}

impl DnsCache {
    /// Creates a new cache with the given `config`.
    pub fn new(config: CacheConfig) -> Self {
        Self {
            config,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Looks up `key` at the current wall-clock instant.
    pub fn lookup(&self, key: &CacheKey) -> Option<DnsResponse> {
        self.lookup_at(key, Instant::now())
    }

    /// Looks up `key` at `now`, decrementing returned record TTLs by elapsed
    /// seconds and removing expired entries.
    pub fn lookup_at(&self, key: &CacheKey, now: Instant) -> Option<DnsResponse> {
        let mut guard = self.entries.lock().ok()?;
        let entry = guard.get(key)?;
        if now >= entry.expires_at {
            guard.remove(key);
            return None;
        }
        let elapsed_secs =
            u32::try_from(now.saturating_duration_since(entry.inserted_at).as_secs())
                .unwrap_or(u32::MAX);
        let mut resp = entry.response.clone();
        for rec in &mut resp.answers {
            rec.ttl = rec.ttl.saturating_sub(elapsed_secs);
        }
        for rec in &mut resp.authority {
            rec.ttl = rec.ttl.saturating_sub(elapsed_secs);
        }
        for rec in &mut resp.additional {
            rec.ttl = rec.ttl.saturating_sub(elapsed_secs);
        }
        resp.min_ttl = resp.min_ttl.saturating_sub(elapsed_secs);
        Some(resp)
    }

    /// Inserts `response` under `key` at the current wall-clock instant.
    pub fn insert(&self, key: CacheKey, response: DnsResponse) {
        self.insert_at(key, response, Instant::now());
    }

    /// Inserts `response` under `key` at `now`, respecting positive and
    /// RFC 2308 negative caching TTL rules. Responses with effective TTL `0`
    /// are not cached.
    pub fn insert_at(&self, key: CacheKey, response: DnsResponse, now: Instant) {
        self.insert_limited(key, response, now, Duration::MAX);
    }

    /// Like [`Self::insert_at`], but keeps the entry for at most `limit`,
    /// whatever the configured floor is.
    pub(crate) fn insert_limited(
        &self,
        key: CacheKey,
        response: DnsResponse,
        now: Instant,
        limit: Duration,
    ) {
        if self.config.max_entries == 0 {
            return;
        }
        let Some(ttl) = self.compute_ttl(&response) else {
            return;
        };
        let ttl = ttl.min(limit);
        if ttl.is_zero() {
            return;
        }
        let Some(expires_at) = now.checked_add(ttl) else {
            return;
        };

        let Ok(mut guard) = self.entries.lock() else {
            return;
        };

        if guard.len() >= self.config.max_entries && !guard.contains_key(&key) {
            self.evict_one(&mut guard, now);
        }

        guard.insert(
            key,
            CacheEntry {
                response,
                inserted_at: now,
                expires_at,
            },
        );
    }

    /// Clears all cached entries.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.clear();
        }
    }

    /// Returns the number of entries currently stored (including not-yet-purged
    /// expired entries).
    pub fn len(&self) -> usize {
        self.entries.lock().map_or(0, |g| g.len())
    }

    /// Returns `true` if the cache holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn compute_ttl(&self, response: &DnsResponse) -> Option<Duration> {
        if !response.has_data() {
            // RFC 2308 §5: negative TTL = min(SOA.ttl, SOA.minimum), capped at max_negative_ttl.
            let soa_ttl = response.authority.iter().find_map(|rec| {
                if let RecordData::Soa { minimum, .. } = rec.data {
                    Some(rec.ttl.min(minimum))
                } else {
                    None
                }
            })?;
            // Any CNAMEs on the way to the missing name expire as well.
            let ttl = response
                .answers
                .iter()
                .map(|r| r.ttl)
                .fold(soa_ttl, u32::min);
            if ttl == 0 {
                return None;
            }
            return Some(Duration::from_secs(u64::from(ttl)).min(self.config.max_negative_ttl));
        }

        if response.min_ttl == 0 {
            return None;
        }
        let raw = Duration::from_secs(u64::from(response.min_ttl));
        // Not `clamp`, which panics if the floor is above the cap.
        Some(
            raw.max(self.config.min_ttl_floor)
                .min(self.config.max_ttl_cap),
        )
    }

    fn evict_one(&self, map: &mut HashMap<CacheKey, CacheEntry>, now: Instant) {
        // Prefer evicting expired entries first.
        let expired_key = map
            .iter()
            .find(|(_, v)| now >= v.expires_at)
            .map(|(k, _)| k.clone());
        if let Some(k) = expired_key {
            map.remove(&k);
            return;
        }
        // Otherwise evict the oldest inserted entry.
        let oldest_key = map
            .iter()
            .min_by_key(|(_, v)| v.inserted_at)
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest_key {
            map.remove(&k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnssec::DnssecStatus;
    use crate::message::DnsRecord;
    use net_dns::{Class, ResponseCode, Type};
    use std::net::Ipv4Addr;

    fn positive_resp(name: &str, ttl: u32) -> DnsResponse {
        DnsResponse {
            name: name.to_string(),
            qtype: Type::A.0,
            rcode: ResponseCode::NO_ERROR,
            authoritative: false,
            authenticated_data: false,
            answers: vec![DnsRecord {
                name: name.to_string(),
                rtype: Type::A.0,
                cls: Class::IN.0,
                ttl,
                data: RecordData::A(Ipv4Addr::new(93, 184, 216, 34)),
                raw_rdata: vec![93, 184, 216, 34],
                canonical_rdata: Vec::new(),
                owner_wire: Vec::new(),
            }],
            authority: Vec::new(),
            additional: Vec::new(),
            min_ttl: ttl,
            dnssec_status: DnssecStatus::Unchecked,
        }
    }

    fn negative_resp(name: &str, rcode: ResponseCode, soa_ttl: u32, soa_min: u32) -> DnsResponse {
        DnsResponse {
            name: name.to_string(),
            qtype: Type::A.0,
            rcode,
            authoritative: true,
            authenticated_data: false,
            answers: Vec::new(),
            authority: vec![DnsRecord {
                name: "example.com".to_string(),
                rtype: Type::SOA.0,
                cls: Class::IN.0,
                ttl: soa_ttl,
                data: RecordData::Soa {
                    mname: "ns1.example.com".to_string(),
                    rname: "hostmaster.example.com".to_string(),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86_400,
                    minimum: soa_min,
                },
                raw_rdata: Vec::new(),
                canonical_rdata: Vec::new(),
                owner_wire: Vec::new(),
            }],
            additional: Vec::new(),
            min_ttl: 0,
            dnssec_status: DnssecStatus::Unchecked,
        }
    }

    #[test]
    fn positive_hit_decrements_ttl_and_expires() {
        let cache = DnsCache::new(CacheConfig::default());
        let key = CacheKey::new("Example.COM.", Type::A.0, false);
        let t0 = Instant::now();
        cache.insert_at(key.clone(), positive_resp("example.com", 60), t0);

        let hit = cache.lookup_at(&key, t0 + Duration::from_secs(25)).unwrap();
        assert_eq!(hit.min_ttl, 35);
        assert_eq!(hit.answers.first().unwrap().ttl, 35);

        assert!(
            cache
                .lookup_at(&key, t0 + Duration::from_secs(60))
                .is_none()
        );
        assert!(cache.is_empty());
    }

    #[test]
    fn zero_ttl_is_not_cached() {
        let cache = DnsCache::new(CacheConfig::default());
        let key = CacheKey::new("zero.example", Type::A.0, false);
        cache.insert_at(
            key.clone(),
            positive_resp("zero.example", 0),
            Instant::now(),
        );
        assert!(cache.is_empty());
    }

    #[test]
    fn negative_caching_uses_min_soa_ttl_and_minimum() {
        let cache = DnsCache::new(CacheConfig {
            max_negative_ttl: Duration::from_secs(300),
            ..CacheConfig::default()
        });
        let key = CacheKey::new("missing.example", Type::A.0, false);
        let t0 = Instant::now();
        cache.insert_at(
            key.clone(),
            negative_resp("missing.example", ResponseCode::NXDOMAIN, 60, 180),
            t0,
        );

        assert!(
            cache
                .lookup_at(&key, t0 + Duration::from_secs(59))
                .is_some()
        );
        assert!(
            cache
                .lookup_at(&key, t0 + Duration::from_secs(60))
                .is_none()
        );
    }

    fn seconds_cached(config: CacheConfig, response: DnsResponse) -> u64 {
        let cache = DnsCache::new(config);
        let key = CacheKey::new("x", Type::A.0, false);
        let t0 = Instant::now();
        cache.insert_at(key.clone(), response, t0);
        let entries = cache.entries.lock().unwrap();
        entries
            .get(&key)
            .map_or(0, |e| e.expires_at.duration_since(t0).as_secs())
    }

    #[test]
    fn a_missing_alias_target_is_cached_as_a_negative_answer() {
        let mut alias = negative_resp("www.example", ResponseCode::NO_ERROR, 60, 60);
        let mut cname = positive_resp("www.example", 86_400).answers;
        for record in &mut cname {
            record.data = RecordData::Cname("cdn.example".to_string());
            record.rtype = Type::CNAME.0;
        }
        alias.answers = cname;
        alias.min_ttl = 86_400;
        assert_eq!(seconds_cached(CacheConfig::default(), alias.clone()), 60);
        // It expires with the CNAME if that is sooner, and needs an SOA.
        for record in &mut alias.answers {
            record.ttl = 10;
        }
        assert_eq!(seconds_cached(CacheConfig::default(), alias.clone()), 10);
        alias.authority.clear();
        assert_eq!(seconds_cached(CacheConfig::default(), alias), 0);
    }

    #[test]
    fn a_floor_above_the_cap_does_not_panic() {
        let config = CacheConfig {
            min_ttl_floor: Duration::from_secs(300),
            max_ttl_cap: Duration::from_secs(60),
            ..CacheConfig::default()
        };
        assert_eq!(seconds_cached(config, positive_resp("a.example", 120)), 60);
    }

    #[test]
    fn eviction_prefers_expired_then_oldest() {
        let cache = DnsCache::new(CacheConfig {
            max_entries: 2,
            ..CacheConfig::default()
        });
        let t0 = Instant::now();
        let k1 = CacheKey::new("a.example", Type::A.0, false);
        let k2 = CacheKey::new("b.example", Type::A.0, false);
        let k3 = CacheKey::new("c.example", Type::A.0, false);

        cache.insert_at(k1.clone(), positive_resp("a.example", 10), t0);
        cache.insert_at(
            k2.clone(),
            positive_resp("b.example", 100),
            t0 + Duration::from_secs(1),
        );
        cache.insert_at(
            k3.clone(),
            positive_resp("c.example", 100),
            t0 + Duration::from_secs(15),
        );

        assert_eq!(cache.len(), 2);
        assert!(cache.lookup_at(&k1, t0 + Duration::from_secs(15)).is_none());
        assert!(cache.lookup_at(&k2, t0 + Duration::from_secs(15)).is_some());
        assert!(cache.lookup_at(&k3, t0 + Duration::from_secs(15)).is_some());
    }
}
