//! An encrypted DNS resolver client supporting:
//! - DNS-over-HTTPS (RFC 8484, [`doh`]) over HTTP/1.1, HTTP/2, and HTTP/3
//! - DNS-over-TLS (RFC 7858, [`dot`])
//! - DNS-over-QUIC (RFC 9250, [`doq`])
//! - OS native root certificates via [`RootCertPolicy`]
//! - General DNS record types, `AAAA`, and EDNS0 options
//! - TTL-aware caching with RFC 2308 negative caching ([`cache`])
//! - Retries, exponential backoff, and upstream failover ([`resolver`])
//! - DNSSEC validation using `ring` ([`dnssec`])
//!
//! # Quick start
//!
//! ```no_run
//! use net_resolver::doh;
//! use std::time::Duration;
//!
//! let addrs = doh::resolve_a(
//!     "example.com",
//!     "cloudflare-dns.com",
//!     doh::DEFAULT_PATH,
//!     Duration::from_secs(5),
//! )?;
//! # Ok::<(), net_resolver::ResolverError>(())
//! ```

#![warn(missing_docs)]

pub mod cache;
pub mod cli;
pub mod dnssec;
pub mod doh;
pub mod doq;
pub mod dot;
pub mod error;
// Both private in normal builds — `cfg(fuzzing)` exposes them for `fuzz/`.
#[cfg(fuzzing)]
pub mod http;
#[cfg(not(fuzzing))]
mod http;
mod http2;
mod http3;
pub mod message;
mod quic;
pub mod resolver;
mod runtime;
pub mod tls;

pub use cache::{CacheConfig, CacheKey, DnsCache};
pub use dnssec::{DnssecMode, DnssecStatus, TrustAnchor, ValidationLimits};
pub use doh::HttpVersion;
pub use error::ResolverError;
pub use message::{DnsRecord, DnsResponse, QueryOptions, RecordData};
pub use resolver::{Resolver, ResolverConfig, RetryPolicy, Transport, UpstreamConfig};
pub use tls::RootCertPolicy;
