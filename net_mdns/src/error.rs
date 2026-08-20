//! The crate's single error type, so callers don't need to depend on
//! `dns-parser`'s or `socket2`'s error types themselves.

use thiserror::Error;

/// Errors from browsing for, resolving, or advertising an mDNS/DNS-SD
/// service.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum MdnsError {
    /// A domain name (a service type, instance name, or host) didn't fit
    /// DNS's own constraints — a label over 63 bytes, an empty label
    /// (e.g. `..`), or the whole name over 255 bytes.
    #[error("invalid domain name {0:?}")]
    InvalidName(String),

    /// A TXT record value was too long to encode: RFC 6763 §6.1 bounds
    /// each individual key/value string to 255 bytes.
    #[error("TXT record entry {0:?} is longer than 255 bytes")]
    TxtEntryTooLong(String),

    /// A TXT record key was empty or contained `=`. RFC 6763 §6.4
    /// reserves `=` as the key/value separator, so a key containing one
    /// can't round-trip — decoding it back would split at the wrong
    /// point instead of reproducing the key that was encoded.
    #[error("invalid TXT record key {0:?}: must be non-empty and not contain '='")]
    InvalidTxtKey(String),

    /// Opening or configuring the multicast UDP socket failed (bind,
    /// join-multicast, or a socket option).
    #[error("multicast socket setup failed: {0}")]
    SocketSetup(std::io::Error),

    /// Sending or receiving a UDP datagram failed.
    #[error("multicast socket I/O failed: {0}")]
    SocketIo(std::io::Error),

    /// A name [`crate::Responder::new`] was about to claim (an instance
    /// name or host name) turned out to already be in use by another
    /// responder on the network, discovered by probing (RFC 6762 §8.1)
    /// before advertising it.
    #[error("name {0:?} is already in use on the network")]
    NameConflict(String),
}
