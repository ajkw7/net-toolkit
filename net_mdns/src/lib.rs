//! mDNS (RFC 6762) and DNS-SD (RFC 6763) service discovery over real
//! multicast, IPv4 and (best-effort) IPv6 — no simulated network, no
//! fake responses.
//!
//! - [`browse()`] sends a real PTR query to `224.0.0.251:5353` (and
//!   `[ff02::fb]:5353` when this host's IPv6 multicast joined
//!   successfully) and collects whatever [`ServiceInstance`]s answer
//!   within a timeout. [`Browser`] is the continuous counterpart —
//!   it keeps re-querying and maintaining a live, self-expiring view
//!   until told to stop, instead of one fixed-timeout snapshot.
//! - [`Responder`] probes for name conflicts (RFC 6762 §8.1) before
//!   joining the multicast group(s) and answering matching queries for
//!   services registered with it, including a "goodbye" (TTL 0)
//!   announcement when it's dropped.
//!
//! Wire encoding/decoding ([`record`]) follows RFC 6762/6763 directly —
//! see that module's docs for exactly what's covered (PTR/SRV/TXT/A/AAAA,
//! no name compression) and [`README.md`](https://github.com/ajkw7/net_toolkit/tree/main/net_mdns)
//! for what's deliberately out of scope. `Responder::new` fails outright
//! on a probe conflict rather than auto-renaming by default — a policy
//! choice this library shouldn't make silently — but
//! [`Responder::new_with_auto_rename`] opts into that behavior
//! explicitly for a caller who wants it.
//!
//! # Quick start
//!
//! ```no_run
//! use net_mdns::{ServiceRecord, TxtEntry, Responder, browse};
//! use std::net::Ipv4Addr;
//! use std::time::Duration;
//!
//! // Browse for HTTP services for 2 seconds:
//! let found = browse("_http._tcp", "local", Duration::from_secs(2))?;
//! for instance in &found {
//!     println!("{}: {:?}:{:?}", instance.instance_name, instance.host, instance.port);
//! }
//!
//! // Advertise one of our own:
//! let record = ServiceRecord {
//!     instance_name: "My Server".into(),
//!     service_type: "_http._tcp".into(),
//!     domain: "local".into(),
//!     host: "myhost.local".into(),
//!     port: 8080,
//!     txt: vec![TxtEntry::new("path", "/")],
//!     addresses_v4: vec![Ipv4Addr::new(192, 168, 1, 50)],
//!     addresses_v6: vec![],
//! };
//! let responder = Responder::new(vec![record])?;
//! // responder.run(&running) drives it until `running` is cleared.
//! # Ok::<(), net_mdns::MdnsError>(())
//! ```

#![warn(missing_docs)]

pub mod browse;
pub mod error;
pub mod record;
pub mod responder;
pub mod socket;

pub use browse::{Browser, browse};
pub use error::MdnsError;
pub use record::{ServiceInstance, ServiceRecord, TxtEntry};
pub use responder::Responder;
