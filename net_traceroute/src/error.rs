//! [`TracerouteError`], this crate's single error type.

use thiserror::Error;

/// Errors from running a traceroute.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TracerouteError {
    /// Opening the raw ICMP socket failed — almost always a permissions
    /// problem: a raw socket needs root (Unix) or an elevated/Administrator
    /// process (Windows).
    #[error(
        "opening a raw ICMP socket failed (needs root/CAP_NET_RAW on Unix, \
         an elevated process on Windows): {0}"
    )]
    SocketSetup(std::io::Error),

    /// Sending a probe or reading a reply failed for a reason other than a
    /// plain timeout (which isn't an error — see [`crate::trace`]).
    #[error("socket I/O failed: {0}")]
    SocketIo(std::io::Error),
}
