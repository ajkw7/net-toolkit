//! [`WireGuardError`], this crate's single error type.

use thiserror::Error;

/// Errors from the WireGuard handshake, transport, or tunnel layers.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WireGuardError {
    /// A received message was too short, too long, or an unknown type
    /// to be a valid WireGuard message.
    #[error("malformed WireGuard message: {0}")]
    MalformedMessage(&'static str),

    /// A handshake message's `mac1` didn't verify — it wasn't produced
    /// by someone who knows this peer's static public key, so it's
    /// dropped before any expensive crypto or state change.
    #[error("mac1 verification failed")]
    InvalidMac1,

    /// The AEAD tag on a handshake field or transport packet didn't
    /// verify — wrong keys, or the message was corrupted/tampered with.
    /// Never distinguishes which, to avoid handing an attacker an oracle.
    #[error("AEAD authentication failed")]
    AeadAuthFailed,

    /// A handshake message arrived that doesn't fit this handshake's
    /// current state (e.g. a response when none was expected).
    #[error("unexpected message for the current handshake state: {0}")]
    UnexpectedMessage(&'static str),

    /// A transport data message's counter was rejected by the replay
    /// window — already seen, or too far behind the newest counter seen.
    #[error("replayed or too-old transport counter")]
    Replayed,

    /// A Handshake Initiation's timestamp wasn't strictly newer than the
    /// last one accepted from this peer (whitepaper §5.4.2's anti-replay
    /// rule for the handshake itself, distinct from [`Self::Replayed`]'s
    /// transport-data replay window) — an old captured Initiation was
    /// replayed.
    #[error("replayed handshake initiation timestamp")]
    ReplayedHandshake,

    /// A session's message counter reached `Reject-After-Messages`
    /// (2^64 - 2^13 - 1) — the whitepaper requires refusing to send or
    /// receive any further transport messages on this session; a new
    /// handshake is required.
    #[error("session message limit reached; a new handshake is required")]
    SessionExpired,

    /// Opening or configuring the TUN device failed.
    #[error("TUN device setup failed: {0}")]
    TunSetup(String),

    /// Reading/writing the TUN device or the UDP socket failed.
    #[error("I/O failed: {0}")]
    Io(std::io::Error),

    /// No handshake/session exists yet for a peer a caller tried to
    /// send transport data to.
    #[error("no active session with this peer yet")]
    NoSession,

    /// Parsing a `wg-quick` configuration file failed.
    #[error("invalid WireGuard configuration: {0}")]
    InvalidConfig(String),
}
