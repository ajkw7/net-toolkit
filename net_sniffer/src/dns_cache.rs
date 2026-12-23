//! Bounded, thread-safe, TTL-aware cache mapping resolved IP addresses to
//! DNS hostnames and hostnames to SVCB/HTTPS service metadata (ALPN, ECH).

use std::{
    collections::{BTreeMap, HashMap},
    hash::Hash,
    net::IpAddr,
    sync::RwLock,
    time::{Duration, Instant},
};

use crate::{clock::CaptureClock, util::read_be_u16};

/// Maximum number of IP -> hostname entries retained in [`DnsCache`].
pub const MAX_IP_ENTRIES: usize = 10_000;

/// Maximum number of hostname -> [`HttpsMetadata`] entries retained in [`DnsCache`].
pub const MAX_HTTPS_ENTRIES: usize = 10_000;

/// Minimum TTL applied to cached records (in seconds).
const MIN_TTL_SECS: u32 = 1;

/// Maximum TTL applied to cached records (24 hours, in seconds).
const MAX_TTL_SECS: u32 = 86_400;

/// ECHConfig version defined by RFC 9849.
const ECH_CONFIG_VERSION: u16 = 0xfe0d;

/// Upper bound on ECHConfig entries scanned inside a single `ECHConfigList`.
const MAX_ECH_CONFIGS: usize = 16;

/// Service metadata extracted from DNS `SVCB`/`HTTPS` records (RFC 9460).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpsMetadata {
    /// Advertised ALPN protocol identifiers (e.g. `h2`, `h3`).
    pub alpn: Vec<String>,
    /// Whether an `ech` SvcParam (key 5) was present.
    pub has_ech: bool,
    /// Public outer name extracted from the first valid ECHConfig, if any.
    pub ech_public_name: Option<String>,
}

struct CacheEntry<T> {
    value: T,
    expires_at: Instant,
    /// Tells apart entries that expire at the same instant.
    seq: u64,
}

/// A map of at most `capacity` entries that drops the one expiring soonest
/// to make room. `by_expiry` indexes every entry, so an insert into a full
/// map takes logarithmic time: it happens for every address in a hostile
/// DNS response.
struct TtlMap<K, V> {
    entries: HashMap<K, CacheEntry<V>>,
    by_expiry: BTreeMap<(Instant, u64), K>,
    next_seq: u64,
    capacity: usize,
}

impl<K: Eq + Hash + Clone, V> TtlMap<K, V> {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            by_expiry: BTreeMap::new(),
            next_seq: 0,
            capacity,
        }
    }

    fn insert(&mut self, key: K, value: V, expires_at: Instant) {
        if let Some(old) = self.entries.remove(&key) {
            self.by_expiry.remove(&(old.expires_at, old.seq));
        } else if self.entries.len() >= self.capacity
            && let Some((_, soonest)) = self.by_expiry.pop_first()
        {
            self.entries.remove(&soonest);
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.by_expiry.insert((expires_at, seq), key.clone());
        self.entries.insert(
            key,
            CacheEntry {
                value,
                expires_at,
                seq,
            },
        );
    }

    fn get(&self, key: &K, now: Instant) -> Option<&V> {
        let entry = self.entries.get(key)?;
        (now < entry.expires_at).then_some(&entry.value)
    }
}

struct CacheInner {
    ip_to_host: TtlMap<IpAddr, String>,
    host_to_https: TtlMap<String, HttpsMetadata>,
}

impl Default for CacheInner {
    fn default() -> Self {
        Self {
            ip_to_host: TtlMap::new(MAX_IP_ENTRIES),
            host_to_https: TtlMap::new(MAX_HTTPS_ENTRIES),
        }
    }
}

/// Bounded thread-safe TTL-aware DNS cache.
#[derive(Default)]
pub struct DnsCache {
    inner: RwLock<CacheInner>,
    clock: CaptureClock,
}

impl DnsCache {
    /// Creates an empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty cache whose TTLs run on `clock`.
    pub fn with_clock(clock: CaptureClock) -> Self {
        Self {
            inner: RwLock::default(),
            clock,
        }
    }

    /// Associates `ip` with `hostname` for `ttl_secs` (clamped to `[1, 86400]`).
    pub fn insert_ip(&self, ip: IpAddr, hostname: String, ttl_secs: u32) {
        let normalized = normalize_hostname(&hostname);
        if normalized.is_empty() {
            return;
        }
        let expires_at = self.clock.now() + clamped_ttl(ttl_secs);
        self.write().ip_to_host.insert(ip, normalized, expires_at);
    }

    /// Looks up the most recently cached non-expired hostname for `ip`.
    pub fn lookup_ip(&self, ip: IpAddr) -> Option<String> {
        let now = self.clock.now();
        self.read().ip_to_host.get(&ip, now).cloned()
    }

    /// Associates `hostname` with SVCB/HTTPS `metadata` for `ttl_secs`.
    pub fn insert_https_metadata(&self, hostname: String, metadata: HttpsMetadata, ttl_secs: u32) {
        let normalized = normalize_hostname(&hostname);
        if normalized.is_empty() {
            return;
        }
        let expires_at = self.clock.now() + clamped_ttl(ttl_secs);
        self.write()
            .host_to_https
            .insert(normalized, metadata, expires_at);
    }

    /// Looks up non-expired SVCB/HTTPS metadata for `hostname`.
    pub fn lookup_https_metadata(&self, hostname: &str) -> Option<HttpsMetadata> {
        let normalized = normalize_hostname(hostname);
        let now = self.clock.now();
        self.read().host_to_https.get(&normalized, now).cloned()
    }

    /// Looks up SVCB/HTTPS metadata by resolving `ip` -> hostname first.
    pub fn lookup_https_metadata_for_ip(&self, ip: IpAddr) -> Option<HttpsMetadata> {
        let host = self.lookup_ip(ip)?;
        self.lookup_https_metadata(&host)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, CacheInner> {
        self.inner.read().unwrap_or_else(|poisoned| {
            log::warn!("DNS cache read lock poisoned; recovering");
            poisoned.into_inner()
        })
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, CacheInner> {
        self.inner.write().unwrap_or_else(|poisoned| {
            log::warn!("DNS cache write lock poisoned; recovering");
            poisoned.into_inner()
        })
    }
}

/// Extracts the `public_name` from the first RFC 9849 `ECHConfig` (`0xfe0d`)
/// inside a DNS `ech` SvcParam `ECHConfigList`.
pub fn extract_ech_public_name(ech_config_list: &[u8]) -> Option<String> {
    let total_len = usize::from(read_be_u16(ech_config_list, 0)?);
    let mut rest = ech_config_list.get(2..2 + total_len)?;

    for _ in 0..MAX_ECH_CONFIGS {
        if rest.len() < 4 {
            break;
        }
        let version = read_be_u16(rest, 0)?;
        let config_len = usize::from(read_be_u16(rest, 2)?);
        let contents = rest.get(4..4 + config_len)?;
        rest = rest.get(4 + config_len..)?;

        if version == ECH_CONFIG_VERSION
            && let Some(name) = parse_ech_config_public_name(contents)
        {
            return Some(name);
        }
    }

    None
}

/// Parses `ECHConfigContents` (RFC 9849 §4) to extract `public_name`.
fn parse_ech_config_public_name(contents: &[u8]) -> Option<String> {
    // key_config: config_id(1) + kem_id(2) + public_key(u16 len + bytes) + cipher_suites(u16 len + bytes)
    let pub_key_len = usize::from(read_be_u16(contents, 3)?);
    let after_pub_key = contents.get(5 + pub_key_len..)?;
    let cipher_suites_len = usize::from(read_be_u16(after_pub_key, 0)?);
    let after_ciphers = after_pub_key.get(2 + cipher_suites_len..)?;
    // maximum_name_length(1) + public_name(u8 len + bytes)
    let name_len = usize::from(*after_ciphers.get(1)?);
    if name_len == 0 {
        return None;
    }
    let name_bytes = after_ciphers.get(2..2 + name_len)?;
    std::str::from_utf8(name_bytes).ok().map(str::to_string)
}

fn clamped_ttl(ttl_secs: u32) -> Duration {
    Duration::from_secs(u64::from(ttl_secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS)))
}

fn normalize_hostname(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn caches_and_normalizes_ip_and_https_metadata() {
        let cache = DnsCache::new();
        let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        cache.insert_ip(ip, "Example.COM.".to_string(), 60);
        assert_eq!(cache.lookup_ip(ip), Some("example.com".to_string()));

        cache.insert_https_metadata(
            "EXAMPLE.COM".to_string(),
            HttpsMetadata {
                alpn: vec!["h3".to_string(), "h2".to_string()],
                has_ech: true,
                ech_public_name: Some("cloudflare-ech.com".to_string()),
            },
            60,
        );
        let meta = cache.lookup_https_metadata_for_ip(ip).unwrap();
        assert_eq!(meta.alpn, vec!["h3", "h2"]);
        assert!(meta.has_ech);
        assert_eq!(meta.ech_public_name.as_deref(), Some("cloudflare-ech.com"));
    }

    #[test]
    fn a_full_map_drops_the_entry_expiring_soonest() {
        let now = Instant::now();
        let at = |secs| now + Duration::from_secs(secs);
        let mut map = TtlMap::new(3);
        map.insert('a', 1, at(10));
        map.insert('b', 2, at(20));
        map.insert('c', 3, at(20));
        map.insert('a', 4, at(30)); // re-inserted: 'b' now expires first
        map.insert('d', 5, at(25));
        let live = |key| map.get(&key, now).copied();
        assert_eq!(
            [live('a'), live('b'), live('c'), live('d')],
            [Some(4), None, Some(3), Some(5)]
        );
        assert_eq!(map.get(&'a', at(30)), None);
        assert_eq!((map.entries.len(), map.by_expiry.len()), (3, 3));
    }

    #[test]
    fn extracts_public_name_from_ech_config_list() {
        let public_name = b"cloudflare-ech.com";
        let mut contents = vec![0x01, 0x00, 0x20]; // config_id, kem_id
        contents.extend_from_slice(&4u16.to_be_bytes()); // public_key len
        contents.extend_from_slice(&[0xaa; 4]);
        contents.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites len
        contents.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        contents.push(64); // maximum_name_length
        contents.push(public_name.len() as u8);
        contents.extend_from_slice(public_name);

        let mut config = 0xfe0du16.to_be_bytes().to_vec();
        config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        config.extend_from_slice(&contents);

        let mut list = (config.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&config);

        assert_eq!(
            extract_ech_public_name(&list),
            Some("cloudflare-ech.com".to_string())
        );
    }
}
