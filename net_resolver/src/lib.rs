//! A DNS-over-HTTPS (RFC 8484, [`doh`]) and DNS-over-TLS (RFC 7858,
//! [`dot`]) resolver client. Both connect with a real TLS 1.2/1.3
//! handshake (`rustls` with the `ring` crypto provider) and reuse
//! `dns_parser` for the actual DNS wire format — this crate's own work
//! is the transport around it: DoH's minimal hand-rolled HTTP/1.1 and
//! DoT's length-prefixed framing.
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

pub mod cli;
pub mod doh;
pub mod dot;
pub mod error;
// Both private in normal builds — see net_wireguard's identical note on
// its own `message` module for why `cfg(fuzzing)` (set by `cargo fuzz`)
// exposes them just for that crate's `fuzz/` targets, without widening
// this crate's real public API (`doh`/`dot`, not raw wire access).
#[cfg(fuzzing)]
pub mod http;
#[cfg(not(fuzzing))]
mod http;
#[cfg(fuzzing)]
pub mod message;
#[cfg(not(fuzzing))]
mod message;
mod tls;

pub use error::ResolverError;
