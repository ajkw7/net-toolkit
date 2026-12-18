//! [`ScanError`], this crate's single error type.

use thiserror::Error;

/// Errors from running a scan.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ScanError {
    /// Opening the raw socket/capture channel a scan needs failed —
    /// almost always a permissions problem: [`crate::arp`] needs a
    /// packet-capture backend (see the README's `npcap` note on
    /// Windows), [`crate::icmp`] needs root/CAP_NET_RAW (Unix) or an
    /// elevated process (Windows).
    #[error("opening the socket for this scan failed: {0}")]
    SocketSetup(String),

    /// No suitable network interface was found (or the requested one
    /// doesn't exist) for [`crate::arp::scan`].
    #[error("no suitable network interface found: {0}")]
    NoInterface(String),

    /// More targets than a 16-bit sequence number or single sweep can
    /// distinguish; scanning them would silently misattribute replies or
    /// exhaust memory, so the scan is refused instead. Split the target
    /// list into smaller batches.
    #[error("too many targets for one sweep ({0}; max {max})", max = crate::icmp::MAX_TARGETS)]
    TooManyTargets(usize),

    /// Sending a probe or reading a reply failed for a reason other
    /// than a plain timeout (which isn't an error — every scan in this
    /// crate treats "nothing replied" as a normal, reportable result,
    /// not a failure).
    #[error("socket I/O failed: {0}")]
    SocketIo(std::io::Error),
}
