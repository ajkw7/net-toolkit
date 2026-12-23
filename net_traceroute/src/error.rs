//! [`TracerouteError`], this crate's single error type.

use thiserror::Error;

/// Errors from running a traceroute.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TracerouteError {
    /// Opening a socket failed — raw ICMP/ICMPv6 (and raw TCP on Unix)
    /// sockets require root/`CAP_NET_RAW` on Unix or an
    /// elevated/Administrator process on Windows.
    #[error(
        "opening a traceroute socket failed (raw ICMP/ICMPv6 sockets need \
         root/CAP_NET_RAW on Unix, an elevated process on Windows): {0}"
    )]
    SocketSetup(std::io::Error),

    /// Sending a probe or reading a reply failed for a reason other than a
    /// plain timeout (which isn't an error — see [`crate::trace`]).
    #[error("socket I/O failed: {0}")]
    SocketIo(std::io::Error),
}
