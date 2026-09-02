//! Active network scanning: [`arp`] sweep, [`icmp`] ping sweep, and
//! [`tcp`] connect-scan for LAN host/service discovery — the active
//! counterpart to `net_sniffer`'s passive capture.
//!
//! [`arp::scan`] and [`icmp::scan`] send real probes on a raw
//! socket/capture channel and need corresponding privilege (see each
//! module's docs and the README); [`tcp::scan`] uses the OS's own
//! `connect()` and needs none.
//!
//! # Quick start
//!
//! ```no_run
//! use net_scanner::tcp;
//! use std::net::Ipv4Addr;
//! use std::time::Duration;
//!
//! let results = tcp::scan(Ipv4Addr::new(192, 168, 1, 1), [22, 80, 443], Duration::from_millis(500));
//! for result in results {
//!     println!("{result:?}");
//! }
//! ```

#![warn(missing_docs)]

pub mod arp;
pub mod cli;
pub mod error;
pub mod icmp;
pub mod tcp;

pub use error::ScanError;
