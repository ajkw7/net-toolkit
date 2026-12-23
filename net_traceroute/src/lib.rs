//! IPv4 and IPv6 traceroute supporting ICMP/ICMPv6 Echo, Paris UDP, and
//! Paris TCP SYN probes.
//!
//! Opening raw ICMP/ICMPv6 (and raw TCP on Unix) sockets requires root /
//! `CAP_NET_RAW` on Unix or an elevated/Administrator process on Windows —
//! see [`error::TracerouteError::SocketSetup`].
//!
//! # Quick start
//!
//! ```no_run
//! use net_traceroute::{trace, TraceConfig};
//! use std::net::{IpAddr, Ipv4Addr};
//!
//! let target = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
//! let hops = trace(target, &TraceConfig::default(), |hop| {
//!     println!("{hop:?}");
//! })?;
//! # Ok::<(), net_traceroute::TracerouteError>(())
//! ```

#![warn(missing_docs)]

pub mod cli;
pub mod error;
// Private in normal builds — `cfg(fuzzing)` (set by `cargo fuzz`)
// exposes it for this crate's `fuzz/` target without widening the
// normal public API.
#[cfg(fuzzing)]
pub mod packet;
#[cfg(not(fuzzing))]
mod packet;
mod socket;

pub use error::TracerouteError;
use packet::Reply;
use socket::TraceSession;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

static NEXT_TRACE_ID: AtomicU16 = AtomicU16::new(0);

pub(crate) fn next_trace_id() -> u16 {
    let seq = NEXT_TRACE_ID.fetch_add(1, Ordering::Relaxed);
    ((std::process::id() & 0xffff) as u16).wrapping_add(seq)
}

/// Standard traceroute TTL/hop-limit ceiling.
pub const DEFAULT_MAX_HOPS: u8 = 30;
/// Standard traceroute probe count per hop.
pub const DEFAULT_PROBES_PER_HOP: u8 = 3;
/// Standard per-probe timeout before treating a hop as non-responsive.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(1);
/// Default destination port for UDP probes (classic traceroute base port).
pub const DEFAULT_UDP_PORT: u16 = 33434;
/// Default destination port for TCP probes.
pub const DEFAULT_TCP_PORT: u16 = 80;

/// Transport/control protocol used for traceroute probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum ProbeProtocol {
    /// ICMPv4 Echo Request (RFC 792) / ICMPv6 Echo Request (RFC 4443).
    #[default]
    Icmp,
    /// UDP probes matched via ICMP Time Exceeded / Port Unreachable.
    Udp,
    /// TCP SYN probes (raw SYN on Unix with connect fallback; non-blocking
    /// TCP connect on Windows) matched via ICMP Time Exceeded and SYN-ACK/RST.
    Tcp,
}

/// Tuning knobs for [`trace`]. [`TraceConfig::default`] uses ICMP Echo
/// with Paris flow-consistency compensation enabled.
#[derive(Debug, Clone, Copy)]
pub struct TraceConfig {
    /// Maximum TTL/hop limit to probe before giving up on reaching the
    /// destination.
    pub max_hops: u8,
    /// Probes sent per TTL/hop limit.
    pub probes_per_hop: u8,
    /// How long to wait for a single probe's reply before counting it as
    /// lost. On Windows, TCP probes wait at least 2.5 seconds: the OS takes
    /// about two seconds to report a refused connection, which is how a
    /// destination with a closed port answers.
    pub timeout: Duration,
    /// Probe protocol (`Icmp`, `Udp`, or `Tcp`).
    pub protocol: ProbeProtocol,
    /// Destination port for UDP/TCP probes. `None` uses
    /// [`DEFAULT_UDP_PORT`] for UDP and [`DEFAULT_TCP_PORT`] for TCP.
    pub dst_port: Option<u16>,
    /// Fixed source port for UDP/TCP probes. `None` chooses a
    /// deterministic ephemeral port for the session. TCP probes that go
    /// through `connect()` (always on Windows) move to another port after an
    /// unanswered probe, so that a late reply is not credited to the next
    /// one; a port given here is kept, giving up that protection.
    pub src_port: Option<u16>,
    /// Enable Paris traceroute flow-id/checksum compensation so ECMP
    /// routers keep probes on a single forwarding path.
    pub paris: bool,
}

impl Default for TraceConfig {
    fn default() -> Self {
        Self {
            max_hops: DEFAULT_MAX_HOPS,
            probes_per_hop: DEFAULT_PROBES_PER_HOP,
            timeout: DEFAULT_TIMEOUT,
            protocol: ProbeProtocol::default(),
            dst_port: None,
            src_port: None,
            paris: true,
        }
    }
}

/// One probe's outcome.
#[derive(Debug, Clone, Copy)]
pub enum ProbeOutcome {
    /// A reply arrived within the timeout.
    Reply {
        /// The address that replied — an intermediate router (Time
        /// Exceeded) or the destination itself.
        from: IpAddr,
        /// Round-trip time from sending the probe to this reply. For a
        /// refused TCP connection on Windows this includes about two seconds
        /// of retries by the OS.
        rtt: Duration,
        /// `true` once this reply indicates the destination was reached
        /// (Echo Reply, UDP Port Unreachable from target, or TCP
        /// SYN-ACK/RST/refusal from target).
        reached_destination: bool,
        /// `true` if the reply was a Destination Unreachable (other than
        /// UDP Port Unreachable from the target).
        unreachable: bool,
    },
    /// No reply arrived within the configured timeout — traditional
    /// traceroute prints this hop as `*`.
    TimedOut,
}

/// One TTL/hop-limit's worth of probes.
#[derive(Debug, Clone)]
pub struct Hop {
    /// The TTL/hop limit this hop's probes were sent with (1-indexed).
    pub ttl: u8,
    /// One outcome per probe, in send order — `len()` is always
    /// [`TraceConfig::probes_per_hop`].
    pub probes: Vec<ProbeOutcome>,
}

fn outcome_from_reply(reply: Reply, rtt: Duration) -> (ProbeOutcome, bool) {
    let (from, reached_destination, unreachable) = match reply {
        Reply::HopExpired { from } => (from, false, false),
        Reply::DestinationReached { from } => (from, true, false),
        Reply::DestinationUnreachable { from } => (from, false, true),
    };
    let done = reached_destination || unreachable;
    (
        ProbeOutcome::Reply {
            from,
            rtt,
            reached_destination,
            unreachable,
        },
        done,
    )
}

/// Runs a traceroute to `target`, calling `on_hop` once per hop as soon
/// as that hop's probes finish. Also returns every [`Hop`] once done.
///
/// Stops early (before `config.max_hops`) once any probe reaches the
/// destination or receives a Destination Unreachable. Both bounds
/// (`max_hops` outer loop, `probes_per_hop` inner loop) are finite `u8`
/// ranges.
///
/// # Errors
/// Returns [`TracerouteError::SocketSetup`] if opening the required
/// socket(s) fails, or [`TracerouteError::SocketIo`] if sending/reading
/// fails for a reason other than an ordinary timeout.
pub fn trace(
    target: IpAddr,
    config: &TraceConfig,
    mut on_hop: impl FnMut(&Hop),
) -> Result<Vec<Hop>, TracerouteError> {
    let mut session = TraceSession::open(target, config)?;
    let mut hops = Vec::new();

    for ttl in 1..=config.max_hops {
        let mut probes = Vec::with_capacity(usize::from(config.probes_per_hop));
        let mut done = false;

        for probe_index in 0..config.probes_per_hop {
            let started = Instant::now();
            let outcome = match session.probe(ttl, probe_index, started, config.timeout)? {
                Some((reply, rtt)) => {
                    let (outcome, hop_done) = outcome_from_reply(reply, rtt);
                    done |= hop_done;
                    outcome
                }
                None => ProbeOutcome::TimedOut,
            };
            probes.push(outcome);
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
