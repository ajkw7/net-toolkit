//! IPv4 ICMP traceroute (RFC 792): sends real Echo Requests with
//! increasing TTL on a raw socket and reports each hop's Time Exceeded
//! or, once the destination itself answers, Echo Reply — the same
//! technique Unix `traceroute` and Windows `tracert` use.
//!
//! Needs root (Unix) or an elevated/Administrator process (Windows) to
//! open the raw socket — see [`error::TracerouteError::SocketSetup`].
//!
//! # Quick start
//!
//! ```no_run
//! use net_traceroute::{trace, TraceConfig};
//! use std::net::Ipv4Addr;
//!
//! let hops = trace(Ipv4Addr::new(8, 8, 8, 8), &TraceConfig::default(), |hop| {
//!     println!("{hop:?}");
//! })?;
//! # Ok::<(), net_traceroute::TracerouteError>(())
//! ```

#![warn(missing_docs)]

pub mod cli;
pub mod error;
// Private in normal builds — see net_wireguard's identical note on its
// own `message` module for why `cfg(fuzzing)` (set by `cargo fuzz`)
// exposes it just for that crate's `fuzz/` target, without widening
// this crate's real public API (`trace`, not raw reply parsing).
#[cfg(fuzzing)]
pub mod packet;
#[cfg(not(fuzzing))]
mod packet;
mod socket;

pub use error::TracerouteError;
use packet::Reply;
use socket::IcmpSocket;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

static NEXT_ICMP_ID: AtomicU16 = AtomicU16::new(0);

fn next_icmp_id() -> u16 {
    let seq = NEXT_ICMP_ID.fetch_add(1, Ordering::Relaxed);
    ((std::process::id() & 0xffff) as u16).wrapping_add(seq)
}

/// Standard traceroute TTL ceiling — matches Unix `traceroute`'s and
/// Windows `tracert`'s own default.
pub const DEFAULT_MAX_HOPS: u8 = 30;
/// Standard traceroute probe count per hop.
pub const DEFAULT_PROBES_PER_HOP: u8 = 3;
/// Standard per-probe timeout before treating a hop as non-responsive.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(1);

/// Tuning knobs for [`trace`]. [`TraceConfig::default`] matches
/// traditional `traceroute`/`tracert` defaults.
#[derive(Debug, Clone, Copy)]
pub struct TraceConfig {
    /// Maximum TTL to probe before giving up on reaching the destination.
    pub max_hops: u8,
    /// Probes sent per TTL — several give a truer picture of a hop's
    /// latency/loss than one, since routers commonly rate-limit or
    /// deprioritize the ICMP Time Exceeded replies traceroute depends on.
    pub probes_per_hop: u8,
    /// How long to wait for a single probe's reply before counting it
    /// as lost.
    pub timeout: Duration,
}

impl Default for TraceConfig {
    fn default() -> Self {
        Self {
            max_hops: DEFAULT_MAX_HOPS,
            probes_per_hop: DEFAULT_PROBES_PER_HOP,
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

/// One probe's outcome.
#[derive(Debug, Clone, Copy)]
pub enum ProbeOutcome {
    /// A reply arrived within the timeout.
    Reply {
        /// The address that replied — an intermediate router (Time
        /// Exceeded) or the destination itself (Echo Reply).
        from: Ipv4Addr,
        /// Round-trip time from sending the probe to this reply.
        rtt: Duration,
        /// `true` once this is the destination's own Echo Reply —
        /// [`trace`] stops issuing further hops once any probe at a
        /// TTL sets this.
        reached_destination: bool,
        /// `true` if the reply was a Destination Unreachable rather
        /// than a Time Exceeded/Echo Reply — the path is blocked or
        /// down, not merely one more hop away.
        unreachable: bool,
    },
    /// No reply arrived within the configured timeout — traditional
    /// traceroute prints this hop as `*`.
    TimedOut,
}

/// One TTL's worth of probes.
#[derive(Debug, Clone)]
pub struct Hop {
    /// The TTL this hop's probes were sent with (1-indexed, matching
    /// traceroute convention: the first hop past this host is TTL 1).
    pub ttl: u8,
    /// One outcome per probe, in send order — `len()` is always
    /// [`TraceConfig::probes_per_hop`].
    pub probes: Vec<ProbeOutcome>,
}

/// Runs a traceroute to `target`, calling `on_hop` once per TTL as soon
/// as that hop's probes finish — so a caller can print progressively,
/// the way real traceroute output appears line by line, rather than
/// waiting for the whole trace. Also returns every [`Hop`] once done.
///
/// Stops early (before `config.max_hops`) once any probe reaches the
/// destination or gets a Destination Unreachable back — trying further
/// hops past either outcome can't learn anything more. Both bounds
/// (`max_hops` outer loop, `probes_per_hop` inner loop) are small,
/// caller-supplied `u8`s, so this always terminates in a small, fixed
/// number of probes even if every one times out.
///
/// # Errors
/// Returns [`TracerouteError::SocketSetup`] if opening the raw socket
/// fails (see the crate docs for the privilege it needs), or
/// [`TracerouteError::SocketIo`] if sending/reading fails for a reason
/// other than an ordinary timeout.
pub fn trace(
    target: Ipv4Addr,
    config: &TraceConfig,
    mut on_hop: impl FnMut(&Hop),
) -> Result<Vec<Hop>, TracerouteError> {
    let socket = IcmpSocket::open()?;
    let id = next_icmp_id();
    let mut hops = Vec::new();

    for ttl in 1..=config.max_hops {
        let mut probes = Vec::with_capacity(usize::from(config.probes_per_hop));
        let mut done = false;

        for probe_index in 0..config.probes_per_hop {
            let seq = u16::from(ttl) << 8 | u16::from(probe_index);
            let started = Instant::now();
            socket.send_probe(target, ttl, id, seq)?;

            probes.push(
                match socket.recv_reply(target, started, config.timeout, id, seq)? {
                    Some((reply, rtt)) => {
                        let (from, reached_destination, unreachable) = match reply {
                            Reply::HopExpired { from } => (from, false, false),
                            Reply::DestinationReached { from } => (from, true, false),
                            Reply::DestinationUnreachable { from } => (from, false, true),
                        };
                        done |= reached_destination || unreachable;
                        ProbeOutcome::Reply {
                            from,
                            rtt,
                            reached_destination,
                            unreachable,
                        }
                    }
                    None => ProbeOutcome::TimedOut,
                },
            );
        }

        let hop = Hop { ttl, probes };
        on_hop(&hop);
        hops.push(hop);

        if done {
            break;
        }
    }

    Ok(hops)
}
