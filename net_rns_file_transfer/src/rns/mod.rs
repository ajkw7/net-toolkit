//! Pure-Rust Reticulum Network Stack (RNS) protocol primitives.
//!
//! Provides identity/crypto, packet framing, announce validation/caching,
//! encrypted links, windowed resources, interface framing/transports, and
//! Reticulum config parsing without any Python runtime dependency.

pub mod announce;
pub mod auto;
pub mod config_file;
pub mod crypto;
pub mod interface;
pub mod link;
pub mod packet;
pub mod resource;
pub mod stamp;

/// Standard Reticulum packet MTU in bytes.
pub const MTU: usize = 500;

/// Minimum wire header size (`HEADER_1`: flags + hops + dest_hash + context).
pub const HEADER_MINSIZE: usize = 19;

/// Maximum wire header size (`HEADER_2`: flags + hops + transport_id + dest_hash + context).
pub const HEADER_MAXSIZE: usize = 35;

/// Length of a truncated SHA-256 hash used for destination, identity, and link hashes.
pub const TRUNCATED_HASH_LEN: usize = 16;

/// Length of the destination name hash inside an announce payload.
pub const NAME_HASH_LEN: usize = 10;

/// Length of the random hash inside an announce payload.
pub const RANDOM_HASH_LEN: usize = 10;

/// Length of an optional X25519 ratchet public key inside an announce payload.
pub const RATCHET_KEY_LEN: usize = 32;

/// Length of an Ed25519 signature in bytes.
pub const SIGNATURE_LEN: usize = 64;

/// Length of a combined X25519 + Ed25519 public key in bytes.
pub const PUBLIC_KEY_LEN: usize = 64;

/// Length of a combined X25519 + Ed25519 private key in bytes.
pub const PRIVATE_KEY_LEN: usize = 64;

/// Overhead of an RNS Token (16-byte IV + 32-byte HMAC-SHA256).
pub const TOKEN_OVERHEAD: usize = 48;

/// Length of the Link signalling trailer (3 bytes).
pub const LINK_SIGNALLING_LEN: usize = 3;

/// Maximum plaintext bytes that fit in a single encrypted Link packet.
pub const LINK_MDU: usize = 431;

/// Minimum IFAC size reserved by Reticulum MTU calculations.
pub const IFAC_MIN_SIZE: usize = 1;

/// Errors produced by the pure-Rust RNS stack.
#[derive(Debug, thiserror::Error)]
pub enum RnsError {
    /// Invalid key, token, or signature material.
    #[error("crypto error: {0}")]
    Crypto(String),

    /// Malformed or truncated wire packet or payload.
    #[error("invalid wire format: {0}")]
    Wire(String),

    /// A resource or frame exceeded a configured size limit.
    #[error("size limit exceeded: {0}")]
    Limit(String),

    /// A requested peer identity or link was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// I/O error from an interface or identity file.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for the RNS stack.
pub type RnsResult<T> = std::result::Result<T, RnsError>;
