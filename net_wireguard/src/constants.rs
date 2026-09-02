//! Fixed protocol constants, all cited to the WireGuard whitepaper
//! (Donenfeld, NDSS 2017) §5.4 unless noted, cross-checked against
//! Cloudflare's `boringtun` (`noise/handshake.rs`, `noise/timers.rs`).

use std::time::Duration;

/// Label mixed into the key `mac1` is computed under.
pub const LABEL_MAC1: &[u8; 8] = b"mac1----";
/// Label mixed into the key a cookie is encrypted under.
pub const LABEL_COOKIE: &[u8; 8] = b"cookie--";

/// `Hash(CONSTRUCTION)` — every handshake's starting chaining key.
pub const INITIAL_CHAIN_KEY: [u8; 32] = [
    96, 226, 109, 174, 243, 39, 239, 192, 46, 195, 53, 226, 160, 37, 210, 208, 22, 235, 66, 6, 248,
    114, 119, 245, 45, 56, 209, 152, 139, 120, 205, 54,
];
/// `Hash(INITIAL_CHAIN_KEY || IDENTIFIER)` — every handshake's starting hash.
pub const INITIAL_CHAIN_HASH: [u8; 32] = [
    34, 17, 179, 97, 8, 26, 197, 102, 105, 18, 67, 219, 69, 138, 213, 50, 45, 156, 108, 102, 34,
    147, 232, 183, 14, 225, 156, 101, 186, 7, 158, 243,
];

/// Handshake Initiation message type byte.
pub const MSG_HANDSHAKE_INIT: u8 = 1;
/// Handshake Response message type byte.
pub const MSG_HANDSHAKE_RESPONSE: u8 = 2;
/// Cookie Reply message type byte.
pub const MSG_COOKIE_REPLY: u8 = 3;
/// Transport Data message type byte.
pub const MSG_TRANSPORT_DATA: u8 = 4;

/// Wire size of a Handshake Initiation message.
pub const HANDSHAKE_INIT_LEN: usize = 148;
/// Wire size of a Handshake Response message.
pub const HANDSHAKE_RESPONSE_LEN: usize = 92;
/// Wire size of a Cookie Reply message.
pub const COOKIE_REPLY_LEN: usize = 64;
/// Wire size of a Transport Data message's fixed header (before the
/// variable-length encrypted payload).
pub const TRANSPORT_HEADER_LEN: usize = 16;

/// After this many messages on one session, a peer should proactively
/// start a new handshake rather than wait for [`REKEY_AFTER_TIME`].
/// Not currently checked — this crate's opportunistic rekeying is
/// time-based only (see the README's "Known gaps"); kept as a named,
/// correctly-valued constant ready for whenever that's extended.
#[allow(dead_code)]
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// After this many messages, a session is expired outright — no more
/// messages may be sent or received on it (whitepaper §6.1/6.2, a hard
/// MUST). `boringtun` does not enforce this counter-based limit itself
/// (time-based limits only); this crate enforces it explicitly.
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13) - 1;
/// A session older than this should be rekeyed opportunistically.
pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
/// A session older than this is expired outright, regardless of message count.
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
/// How long an initiator keeps retrying a handshake before giving up.
/// Part of the whitepaper §6 retry/keepalive timer state machine this
/// crate doesn't implement (see the README's "Known gaps") — this
/// device's `should_initiate` is opportunistic-only, with no retry
/// backoff or give-up logic yet.
#[allow(dead_code)]
pub const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
/// Minimum spacing between handshake-initiation retransmissions. Same
/// scope note as [`REKEY_ATTEMPT_TIME`].
#[allow(dead_code)]
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
/// Send a keepalive if nothing else was sent this long after last
/// receiving authenticated data. Same scope note as [`REKEY_ATTEMPT_TIME`]
/// — this crate never sends passive keepalives.
#[allow(dead_code)]
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// The responder-side cookie secret (`R_m`, whitepaper §5.3) rotates
/// this often. Unused: this crate never generates its own cookies to
/// rotate a secret for (see [`crate::mac::encrypt_cookie`]'s own note).
#[allow(dead_code)]
pub const COOKIE_SECRET_ROTATE: Duration = Duration::from_secs(120);
/// A `mac2`/cookie is only honored if the peer's last received cookie
/// is younger than this (whitepaper §5.4.4's `L̃_m ≥ 120` condition).
pub const COOKIE_VALID_TIME: Duration = Duration::from_secs(120);

#[cfg(test)]
mod tests {
    use super::*;
    use blake2::Blake2s256;
    use digest::Digest;

    // Cross-checked against boringtun's own precomputed constants
    // (noise/handshake.rs `INITIAL_CHAIN_KEY`/`INITIAL_CHAIN_HASH`) —
    // this test derives them independently, from the whitepaper's own
    // "Construction"/"Identifier" strings (§5.4), via this crate's own
    // Blake2s256 usage, so a match here confirms both this crate's
    // hashing is wired correctly AND boringtun's published constants,
    // rather than trusting either alone. `CONSTRUCTION`/`IDENTIFIER`
    // live only here, not in the main constants list, since production
    // code always starts from the precomputed `INITIAL_CHAIN_KEY`/
    // `INITIAL_CHAIN_HASH` instead (matching boringtun's own optimization).
    #[test]
    fn initial_chain_key_and_hash_match_boringtuns_precomputed_constants() {
        const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
        const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";

        let chain_key: [u8; 32] = Blake2s256::digest(CONSTRUCTION).into();
        assert_eq!(chain_key, INITIAL_CHAIN_KEY);

        let mut hasher = Blake2s256::new();
        hasher.update(chain_key);
        hasher.update(IDENTIFIER);
        let chain_hash: [u8; 32] = hasher.finalize().into();
        assert_eq!(chain_hash, INITIAL_CHAIN_HASH);
    }
}
