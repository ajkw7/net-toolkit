//! Stateful [`Resolver`] combining caching, bounded retries with exponential
//! backoff, upstream failover, dual-stack `A`+`AAAA` queries, and optional
//! DNSSEC validation across DoH, DoT, and DoQ.

use crate::cache::{CacheConfig, CacheKey, DnsCache};
use crate::dnssec::{
    self, DnssecMode, DnssecStatus, TrustAnchor, ValidationLimits, Validator, ZoneCache,
    iana_root_trust_anchors,
};
use crate::doh::{self, HttpVersion};
use crate::doq::{self, merge_ip_results};
use crate::dot;
use crate::error::ResolverError;
use crate::message::{DnsResponse, QueryOptions};
use crate::tls::RootCertPolicy;
use net_dns::{ResponseCode, Type};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

/// Encrypted DNS transport protocol for an [`UpstreamConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    /// DNS-over-HTTPS (RFC 8484).
    Doh {
        /// Request path (e.g. `"/dns-query"`).
        path: String,
        /// HTTP version selection (`Auto`, `Http1`, `Http2`, `Http3`).
        http_version: HttpVersion,
    },
    /// DNS-over-TLS (RFC 7858).
    Dot,
    /// DNS-over-QUIC (RFC 9250).
    Doq,
}

/// Configuration for a single upstream resolver server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamConfig {
    /// Server hostname used for TLS SNI and certificate verification.
    pub server: String,
    /// Optional bootstrap IP address to avoid system DNS lookup.
    pub bootstrap: Option<IpAddr>,
    /// Optional port override (defaults to 443 for DoH/H3, 853 for DoT/DoQ).
    pub port: Option<u16>,
    /// Transport protocol.
    pub transport: Transport,
}

impl UpstreamConfig {
    /// Convenience constructor for a DoH upstream using [`doh::DEFAULT_PATH`]
    /// and [`HttpVersion::Auto`].
    pub fn doh(server: impl Into<String>) -> Self {
        Self {
            server: server.into(),
            bootstrap: None,
            port: None,
            transport: Transport::Doh {
                path: doh::DEFAULT_PATH.to_string(),
                http_version: HttpVersion::Auto,
            },
        }
    }

    /// Convenience constructor for a DoT upstream.
    pub fn dot(server: impl Into<String>) -> Self {
        Self {
            server: server.into(),
            bootstrap: None,
            port: None,
            transport: Transport::Dot,
        }
    }

    /// Convenience constructor for a DoQ upstream.
    pub fn doq(server: impl Into<String>) -> Self {
        Self {
            server: server.into(),
            bootstrap: None,
            port: None,
            transport: Transport::Doq,
        }
    }

    fn effective_port(&self) -> u16 {
        if let Some(p) = self.port {
            return p;
        }
        match self.transport {
            Transport::Doh { .. } => doh::PORT,
            Transport::Dot => dot::PORT,
            Transport::Doq => doq::PORT,
        }
    }
}

/// Retry and backoff policy applied per upstream before failing over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Maximum retries after the initial attempt (0 = no retries).
    pub max_retries: u32,
    /// Initial backoff delay before the first retry.
    pub initial_backoff: Duration,
    /// Upper bound on exponential backoff delay.
    pub max_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 2,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(1000),
        }
    }
}

/// Configuration for a stateful [`Resolver`].
#[derive(Debug, Clone)]
pub struct ResolverConfig {
    /// Ordered list of upstreams (primary, secondary, tertiary, ...).
    pub upstreams: Vec<UpstreamConfig>,
    /// Per-attempt timeout.
    pub timeout: Duration,
    /// Retry/backoff policy per upstream.
    pub retry: RetryPolicy,
    /// Cache configuration.
    pub cache: CacheConfig,
    /// TLS root certificate policy.
    pub root_certs: RootCertPolicy,
    /// DNSSEC mode (`Disabled`, `AdFlagOnly`, or `Validate`).
    pub dnssec_mode: DnssecMode,
    /// DNSSEC trust anchors (defaults to IANA Root KSK-2017 & KSK-2024).
    pub trust_anchors: Vec<TrustAnchor>,
    /// What validating one response may cost in `Validate` mode.
    pub validation: ValidationLimits,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            upstreams: Vec::new(),
            timeout: Duration::from_secs(5),
            retry: RetryPolicy::default(),
            cache: CacheConfig::default(),
            root_certs: RootCertPolicy::default(),
            dnssec_mode: DnssecMode::Disabled,
            trust_anchors: iana_root_trust_anchors(),
            validation: ValidationLimits::default(),
        }
    }
}

/// Stateful encrypted DNS resolver with caching, retries, failover, dual-stack
/// lookup, and optional DNSSEC validation.
pub struct Resolver {
    config: ResolverConfig,
    cache: DnsCache,
    zones: ZoneCache,
}

impl Resolver {
    /// Creates a new [`Resolver`] from `config`.
    ///
    /// # Errors
    /// Returns [`ResolverError::Connect`] if no upstreams are configured.
    pub fn new(config: ResolverConfig) -> Result<Self, ResolverError> {
        if config.upstreams.is_empty() {
            return Err(ResolverError::Connect(
                "resolver".to_string(),
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "at least one upstream resolver must be configured",
                ),
            ));
        }
        let cache = DnsCache::new(config.cache);
        Ok(Self {
            config,
            cache,
            zones: ZoneCache::default(),
        })
    }

    /// Resolves `name` for numeric record type `qtype`, consulting the cache
    /// first, retrying transient failures with bounded exponential backoff,
    /// failing over across configured upstreams, and applying DNSSEC policy.
    ///
    /// An upstream whose answer is unusable, including one that fails DNSSEC
    /// validation, is passed over for the next. Each answer has to pass
    /// validation by itself, so a bogus one is never returned.
    ///
    /// # Errors
    /// Returns [`ResolverError::InvalidName`] if `name` can't be asked for.
    /// Otherwise, if all upstreams fail: [`ResolverError::DnssecFailed`] if
    /// that was the matter with any of them, or else the last error.
    pub fn resolve(&self, name: &str, qtype: u16) -> Result<DnsResponse, ResolverError> {
        let use_dnssec = self.config.dnssec_mode != DnssecMode::Disabled;
        let key = CacheKey::new(name, qtype, use_dnssec);
        if let Some(cached) = self.cache.lookup(&key) {
            return Ok(cached);
        }

        let opts = QueryOptions {
            dnssec_ok: use_dnssec,
            checking_disabled: self.config.dnssec_mode == DnssecMode::Validate,
            request_ad: self.config.dnssec_mode == DnssecMode::AdFlagOnly,
            ..QueryOptions::default()
        };

        let mut last_err = None;
        for upstream in &self.config.upstreams {
            let result = self
                .query_upstream_with_retry(upstream, name, qtype, opts, None)
                .and_then(|resp| self.evaluate_dnssec(upstream, opts, resp));
            match result {
                Ok((resp, valid_for)) => {
                    self.cache
                        .insert_limited(key, resp.clone(), Instant::now(), valid_for);
                    return Ok(resp);
                }
                Err(err @ ResolverError::InvalidName(_)) => return Err(err),
                // Says more than whatever is wrong with the other upstreams.
                Err(_) if matches!(last_err, Some(ResolverError::DnssecFailed(_))) => {}
                Err(err) => last_err = Some(err),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ResolverError::Connect(
                "resolver".to_string(),
                std::io::Error::other("all upstreams failed"),
            )
        }))
    }

    /// Resolves `A` records for `name`.
    ///
    /// # Errors
    /// See [`Self::resolve`].
    pub fn resolve_a(&self, name: &str) -> Result<Vec<Ipv4Addr>, ResolverError> {
        self.resolve(name, Type::A.0)?.extract_a()
    }

    /// Resolves `AAAA` records for `name`.
    ///
    /// # Errors
    /// See [`Self::resolve`].
    pub fn resolve_aaaa(&self, name: &str) -> Result<Vec<Ipv6Addr>, ResolverError> {
        self.resolve(name, Type::AAAA.0)?.extract_aaaa()
    }

    /// Performs dual-stack `A` + `AAAA` resolution and merges the results.
    ///
    /// # Errors
    /// Returns [`ResolverError`] if both `A` and `AAAA` lookups fail.
    pub fn resolve_ips(&self, name: &str) -> Result<Vec<IpAddr>, ResolverError> {
        let a = self.resolve(name, Type::A.0).and_then(|r| r.extract_ips());
        let aaaa = self
            .resolve(name, Type::AAAA.0)
            .and_then(|r| r.extract_ips());
        merge_ip_results(a, aaaa)
    }

    /// Clears all entries from the resolver's cache.
    pub fn clear_cache(&self) {
        self.cache.clear();
        self.zones.clear();
    }

    fn query_upstream_with_retry(
        &self,
        upstream: &UpstreamConfig,
        name: &str,
        qtype: u16,
        opts: QueryOptions,
        deadline: Option<Instant>,
    ) -> Result<DnsResponse, ResolverError> {
        let attempts = self.config.retry.max_retries.saturating_add(1);
        let mut backoff = self.config.retry.initial_backoff;
        let mut last_err = None;

        for attempt in 0..attempts {
            let left = deadline.map_or(Duration::MAX, |d| {
                d.saturating_duration_since(Instant::now())
            });
            if left.is_zero() {
                break;
            }
            let timeout = self.config.timeout.min(left);
            match self.query_once(upstream, name, qtype, opts, timeout) {
                Ok(resp) => return Ok(resp),
                Err(err) => {
                    if !is_retryable_error(&err) {
                        return Err(err);
                    }
                    last_err = Some(err);
                    if attempt + 1 < attempts && !backoff.is_zero() {
                        std::thread::sleep(backoff.min(left));
                        backoff = backoff.saturating_mul(2).min(self.config.retry.max_backoff);
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ResolverError::Connect(
                upstream.server.clone(),
                std::io::Error::new(std::io::ErrorKind::TimedOut, "no time left for the query"),
            )
        }))
    }

    fn query_once(
        &self,
        upstream: &UpstreamConfig,
        name: &str,
        qtype: u16,
        opts: QueryOptions,
        timeout: Duration,
    ) -> Result<DnsResponse, ResolverError> {
        let port = upstream.effective_port();
        match &upstream.transport {
            Transport::Doh { path, http_version } => doh::resolve_records_with_policy(
                name,
                qtype,
                &upstream.server,
                upstream.bootstrap,
                port,
                path,
                *http_version,
                opts,
                &self.config.root_certs,
                timeout,
            ),
            Transport::Dot => dot::resolve_records_with_policy(
                name,
                qtype,
                &upstream.server,
                upstream.bootstrap,
                port,
                opts,
                &self.config.root_certs,
                timeout,
            ),
            Transport::Doq => doq::resolve_records_with_policy(
                name,
                qtype,
                &upstream.server,
                upstream.bootstrap,
                port,
                opts,
                &self.config.root_certs,
                timeout,
            ),
        }
    }

    /// Applies the DNSSEC policy to a response from `upstream`. Returns it
    /// with its status set, and how long that status may be relied on.
    fn evaluate_dnssec(
        &self,
        upstream: &UpstreamConfig,
        opts: QueryOptions,
        mut resp: DnsResponse,
    ) -> Result<(DnsResponse, Duration), ResolverError> {
        match self.config.dnssec_mode {
            DnssecMode::Disabled => {}
            DnssecMode::AdFlagOnly => {
                resp.dnssec_status = if resp.authenticated_data {
                    DnssecStatus::Secure
                } else {
                    DnssecStatus::Insecure
                };
            }
            DnssecMode::Validate => {
                let limits = self.config.validation;
                let deadline = Instant::now().checked_add(limits.timeout);
                let fetch = |name: &str, qtype| {
                    self.query_upstream_with_retry(upstream, name, qtype, opts, deadline)
                };
                let validated = Validator::new(
                    &self.config.trust_anchors,
                    dnssec::current_unix_secs(),
                    limits,
                    &self.zones,
                    fetch,
                )
                .validate(&resp)?;
                let valid_for = Duration::from_secs(u64::from(validated.valid_for));
                return Ok((validated.response, valid_for));
            }
        }
        Ok((resp, Duration::MAX))
    }
}

/// Whether asking the same upstream again might help.
fn is_retryable_error(err: &ResolverError) -> bool {
    match err {
        ResolverError::DnsRcode(code) => {
            *code == ResponseCode::SERVFAIL || *code == ResponseCode::REFUSED
        }
        ResolverError::Connect(_, _)
        | ResolverError::TlsIo(_)
        | ResolverError::Quic(_)
        | ResolverError::Http(_) => true,
        ResolverError::InvalidName(_)
        | ResolverError::DnssecFailed(_)
        | ResolverError::TlsSetup(_)
        | ResolverError::DnsMessage(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message;
    use crate::tls;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn spawn_dot_server(
        hits: Arc<AtomicUsize>,
        responses: Vec<Vec<u8>>,
    ) -> (u16, std::thread::JoinHandle<()>) {
        let server_cfg = tls::tests::test_server_config(&[]);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for raw_builder in responses {
                let Ok((tcp, _)) = listener.accept() else {
                    break;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let tls_conn = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                let mut stream = rustls::StreamOwned::new(tls_conn, tcp);
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).is_err() {
                    continue;
                }
                let qlen = usize::from(u16::from_be_bytes(len_buf));
                let mut q = vec![0u8; qlen];
                if stream.read_exact(&mut q).is_err() {
                    continue;
                }
                let id = u16::from_be_bytes([*q.first().unwrap_or(&0), *q.get(1).unwrap_or(&0)]);
                let mut resp = raw_builder;
                if let Some(pair) = resp.get_mut(0..2) {
                    pair.copy_from_slice(&id.to_be_bytes());
                }
                let rlen = u16::try_from(resp.len()).unwrap();
                let _ = stream.write_all(&rlen.to_be_bytes());
                let _ = stream.write_all(&resp);
                let _ = stream.flush();
            }
        });
        (port, handle)
    }

    fn servfail_packet(name: &str) -> Vec<u8> {
        let mut pkt = message::build_query(name, 0).unwrap();
        if let Some(b) = pkt.get_mut(2) {
            *b |= 0x80;
        }
        if let Some(b) = pkt.get_mut(3) {
            *b = (*b & 0xF0) | 2; // SERVFAIL
        }
        pkt
    }

    #[test]
    fn cache_hit_queries_upstream_only_once() {
        let hits = Arc::new(AtomicUsize::new(0));
        let ip = Ipv4Addr::new(192, 0, 2, 10);
        let (port, handle) = spawn_dot_server(
            Arc::clone(&hits),
            vec![message::tests::synthetic_a_response(
                "example.com",
                0,
                ip,
                120,
            )],
        );
        let resolver = Resolver::new(ResolverConfig {
            upstreams: vec![UpstreamConfig {
                server: "resolver.test".to_string(),
                bootstrap: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                port: Some(port),
                transport: Transport::Dot,
            }],
            root_certs: tls::tests::test_root_policy(),
            retry: RetryPolicy {
                max_retries: 0,
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::ZERO,
            },
            ..ResolverConfig::default()
        })
        .unwrap();

        assert_eq!(resolver.resolve_a("example.com").unwrap(), vec![ip]);
        assert_eq!(resolver.resolve_a("example.com").unwrap(), vec![ip]);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        handle.join().unwrap();
    }

    #[test]
    fn retry_then_succeed_on_servfail() {
        let hits = Arc::new(AtomicUsize::new(0));
        let ip = Ipv4Addr::new(198, 51, 100, 20);
        let (port, handle) = spawn_dot_server(
            Arc::clone(&hits),
            vec![
                servfail_packet("example.com"),
                message::tests::synthetic_a_response("example.com", 0, ip, 60),
            ],
        );
        let resolver = Resolver::new(ResolverConfig {
            upstreams: vec![UpstreamConfig {
                server: "resolver.test".to_string(),
                bootstrap: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                port: Some(port),
                transport: Transport::Dot,
            }],
            root_certs: tls::tests::test_root_policy(),
            retry: RetryPolicy {
                max_retries: 2,
                initial_backoff: Duration::from_millis(5),
                max_backoff: Duration::from_millis(20),
            },
            ..ResolverConfig::default()
        })
        .unwrap();

        assert_eq!(resolver.resolve_a("example.com").unwrap(), vec![ip]);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        handle.join().unwrap();
    }

    #[test]
    fn primary_failure_falls_back_to_secondary() {
        let secondary_hits = Arc::new(AtomicUsize::new(0));
        let ip = Ipv4Addr::new(203, 0, 113, 30);
        let (sec_port, handle) = spawn_dot_server(
            Arc::clone(&secondary_hits),
            vec![message::tests::synthetic_a_response(
                "example.com",
                0,
                ip,
                60,
            )],
        );
        // Bind and immediately drop to get an unused closed port.
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };

        let resolver = Resolver::new(ResolverConfig {
            upstreams: vec![
                UpstreamConfig {
                    server: "resolver.test".to_string(),
                    bootstrap: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    port: Some(dead_port),
                    transport: Transport::Dot,
                },
                UpstreamConfig {
                    server: "resolver.test".to_string(),
                    bootstrap: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    port: Some(sec_port),
                    transport: Transport::Dot,
                },
            ],
            root_certs: tls::tests::test_root_policy(),
            timeout: Duration::from_secs(2),
            retry: RetryPolicy {
                max_retries: 0,
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::ZERO,
            },
            ..ResolverConfig::default()
        })
        .unwrap();

        assert_eq!(resolver.resolve_a("example.com").unwrap(), vec![ip]);
        assert_eq!(secondary_hits.load(Ordering::SeqCst), 1);
        handle.join().unwrap();
    }

    #[test]
    fn dual_stack_merges_a_and_aaaa() {
        let hits = Arc::new(AtomicUsize::new(0));
        let v4 = Ipv4Addr::new(93, 184, 216, 34);
        let v6 = Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0x248, 0x1893, 0x25c8, 0x1946);
        let (port, handle) = spawn_dot_server(
            Arc::clone(&hits),
            vec![
                message::tests::synthetic_a_response("example.com", 0, v4, 60),
                message::tests::synthetic_aaaa_response("example.com", 0, v6, 60),
            ],
        );
        let resolver = Resolver::new(ResolverConfig {
            upstreams: vec![UpstreamConfig {
                server: "resolver.test".to_string(),
                bootstrap: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                port: Some(port),
                transport: Transport::Dot,
            }],
            root_certs: tls::tests::test_root_policy(),
            retry: RetryPolicy {
                max_retries: 0,
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::ZERO,
            },
            ..ResolverConfig::default()
        })
        .unwrap();

        let ips = resolver.resolve_ips("example.com").unwrap();
        assert_eq!(ips, vec![IpAddr::V4(v4), IpAddr::V6(v6)]);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        handle.join().unwrap();
    }

    fn failover(primary: Vec<u8>) -> (Result<Vec<Ipv4Addr>, ResolverError>, usize) {
        let good =
            message::tests::synthetic_a_response("example.com", 0, Ipv4Addr::new(1, 2, 3, 4), 60);
        let hits = Arc::new(AtomicUsize::new(0));
        let (bad_port, _) = spawn_dot_server(Arc::default(), vec![primary]);
        let (good_port, _) = spawn_dot_server(Arc::clone(&hits), vec![good]);
        let upstream = |port| UpstreamConfig {
            server: "resolver.test".to_string(),
            bootstrap: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port: Some(port),
            transport: Transport::Dot,
        };
        let resolver = Resolver::new(ResolverConfig {
            upstreams: vec![upstream(bad_port), upstream(good_port)],
            root_certs: tls::tests::test_root_policy(),
            retry: RetryPolicy {
                max_retries: 0,
                ..RetryPolicy::default()
            },
            ..ResolverConfig::default()
        })
        .unwrap();
        let result = resolver.resolve_a("example.com");
        (result, hits.load(Ordering::SeqCst))
    }

    #[test]
    fn any_unusable_answer_fails_over() {
        let with_flags = |high: u8, low: u8| {
            let mut pkt = message::build_query("example.com", 0).unwrap();
            pkt.get_mut(2..4).unwrap().copy_from_slice(&[high, low]);
            pkt
        };
        for (what, primary) in [
            ("FORMERR", with_flags(0x81, 0x81)),
            ("SERVFAIL", with_flags(0x81, 0x82)),
            ("NOTIMP", with_flags(0x81, 0x84)),
            ("REFUSED", with_flags(0x81, 0x85)),
            ("NOTAUTH", with_flags(0x81, 0x89)),
            ("TC=1", with_flags(0x83, 0x80)),
            ("garbage", vec![0; 5]),
        ] {
            let (result, hits) = failover(primary);
            assert_eq!(result.expect(what), [Ipv4Addr::new(1, 2, 3, 4)]);
            assert_eq!(hits, 1, "{what}");
        }
        // NXDOMAIN is an answer; the next upstream isn't asked to overrule it.
        let (result, hits) = failover(with_flags(0x81, 0x83));
        assert!(matches!(
            result,
            Err(ResolverError::DnsRcode(ResponseCode::NXDOMAIN))
        ));
        assert_eq!(hits, 0);
    }

    #[test]
    fn a_bogus_answer_fails_over_but_is_never_returned() {
        let (anchor, [keys, signed, unsigned]) = dnssec::tests::signed_example();
        let resolver = |servers: Vec<Vec<Vec<u8>>>| {
            let upstreams = servers.into_iter().map(|responses| UpstreamConfig {
                server: "resolver.test".to_string(),
                bootstrap: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                port: Some(spawn_dot_server(Arc::default(), responses).0),
                transport: Transport::Dot,
            });
            Resolver::new(ResolverConfig {
                upstreams: upstreams.collect(),
                root_certs: tls::tests::test_root_policy(),
                retry: RetryPolicy {
                    max_retries: 0,
                    ..RetryPolicy::default()
                },
                timeout: Duration::from_secs(3),
                dnssec_mode: DnssecMode::Validate,
                trust_anchors: vec![anchor.clone()],
                ..ResolverConfig::default()
            })
            .unwrap()
        };
        let stripped = vec![unsigned, keys.clone()];

        let good = resolver(vec![stripped.clone(), vec![signed, keys]]);
        let resp = good.resolve("example.com", Type::A.0).unwrap();
        assert_eq!(resp.dnssec_status, DnssecStatus::Secure);
        assert_eq!(resp.extract_a().unwrap(), [Ipv4Addr::new(192, 0, 2, 1)]);
        // Also from the cache.
        let again = good.resolve("example.com", Type::A.0).unwrap();
        assert_eq!(again.dnssec_status, DnssecStatus::Secure);

        // The reason isn't hidden by a second upstream that is just down.
        for others in [vec![], vec![vec![]], vec![stripped.clone()]] {
            let bad = resolver([vec![stripped.clone()], others].concat());
            assert!(matches!(
                bad.resolve("example.com", Type::A.0),
                Err(ResolverError::DnssecFailed(_))
            ));
            assert!(bad.cache.is_empty());
        }
    }
}
