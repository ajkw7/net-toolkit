//! `mac1`/`mac2` (whitepaper §5.4.4) and the Cookie Reply mechanism
//! (§5.4.7, §5.3) that `mac2` backs. `mac1` is mandatory on every
//! handshake message and always verified; `mac2`/cookies are this
//! crate's data-plane primitives for that mechanism (compute, encrypt,
//! decrypt) — see the crate README's "Known gaps" for what's
//! intentionally not wired up (the load-triggered rate limiter itself).

use crate::constants::{LABEL_COOKIE, LABEL_MAC1};
use crate::crypto;
use crate::error::WireGuardError;

/// The per-peer key `mac1` is computed under:
/// `Hash(LABEL_MAC1 || peer_static_public)`. Depends only on the peer's
/// static public key, so a caller can precompute this once per peer.
#[must_use]
pub fn mac1_key(peer_static_public: &[u8; 32]) -> [u8; 32] {
    crypto::hash2(LABEL_MAC1, peer_static_public)
}

/// The key a cookie is `Xaead`-encrypted/decrypted under:
/// `Hash(LABEL_COOKIE || peer_static_public)`.
#[must_use]
pub fn cookie_key(peer_static_public: &[u8; 32]) -> [u8; 32] {
    crypto::hash2(LABEL_COOKIE, peer_static_public)
}

/// `mac1 := Mac(mac1_key, message_prefix)` — `message_prefix` is every
/// byte of the message before the `mac1` field itself.
#[must_use]
pub fn compute_mac1(mac1_key: &[u8; 32], message_prefix: &[u8]) -> [u8; 16] {
    crypto::mac(mac1_key, message_prefix)
}

/// Verifies a received `mac1`.
///
/// # Errors
/// Returns [`WireGuardError::InvalidMac1`] if it doesn't match —
/// meaning the sender didn't know this peer's static public key, so
/// the message is dropped before any expensive crypto or state change
/// (whitepaper §5.4.4's whole point).
pub fn verify_mac1(
    mac1_key: &[u8; 32],
    message_prefix: &[u8],
    received: &[u8; 16],
) -> Result<(), WireGuardError> {
    let expected = compute_mac1(mac1_key, message_prefix);
    if constant_time_eq(&expected, received) {
        Ok(())
    } else {
        Err(WireGuardError::InvalidMac1)
    }
}

/// `mac2 := Mac(cookie, message_prefix)` — `message_prefix` is every
/// byte of the message before the `mac2` field (i.e. including `mac1`).
/// `cookie` is `None` if this peer holds no valid cookie, giving the
/// all-zero `mac2` the whitepaper specifies for that case.
#[must_use]
pub fn compute_mac2(cookie: Option<&[u8; 16]>, message_prefix: &[u8]) -> [u8; 16] {
    match cookie {
        Some(cookie) => crypto::mac(cookie, message_prefix),
        None => [0u8; 16],
    }
}

/// Encrypts a cookie value for a Cookie Reply message:
/// `Xaead(cookie_key, nonce, cookie, provoking_mac1)` — `provoking_mac1`
/// (the AAD) is the `mac1` field of the message this reply is answering.
///
/// Exercised by this module's own tests (round-tripped against
/// [`decrypt_cookie`]) but not currently called by [`crate::device`],
/// which never *sends* a Cookie Reply — that needs a load-triggered
/// rate limiter this crate doesn't implement (see the README's "Known
/// gaps"). The mechanism itself is complete and correct; only the
/// policy of *when* to use it is missing.
#[allow(dead_code)]
#[must_use]
pub fn encrypt_cookie(
    cookie_key: &[u8; 32],
    nonce: &[u8; 24],
    cookie: &[u8; 16],
    provoking_mac1: &[u8; 16],
) -> [u8; 32] {
    let ciphertext = crypto::xaead_encrypt(cookie_key, nonce, cookie, provoking_mac1);
    let mut out = [0u8; 32];
    out.copy_from_slice(&ciphertext);
    out
}

/// Decrypts a received Cookie Reply's cookie value.
///
/// # Errors
/// Returns [`WireGuardError::AeadAuthFailed`] if `cookie_key`/`nonce`/
/// `provoking_mac1` don't match how it was encrypted, or it was
/// corrupted.
pub fn decrypt_cookie(
    cookie_key: &[u8; 32],
    nonce: &[u8; 24],
    encrypted_cookie: &[u8; 32],
    provoking_mac1: &[u8; 16],
) -> Result<[u8; 16], WireGuardError> {
    let plaintext = crypto::xaead_decrypt(cookie_key, nonce, encrypted_cookie, provoking_mac1)?;
    plaintext
        .try_into()
        .map_err(|_| WireGuardError::MalformedMessage("decrypted cookie was not 16 bytes"))
}

/// Compares two equal-length byte arrays without branching on their
/// content, so how long the comparison takes doesn't leak how many
/// leading bytes matched — important here since [`verify_mac1`]
/// compares against a value derived from this peer's own static key.
fn constant_time_eq(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac1_round_trips() {
        let peer_static = [9u8; 32];
        let key = mac1_key(&peer_static);
        let prefix = b"a handshake message prefix";

        let mac1 = compute_mac1(&key, prefix);
        assert!(verify_mac1(&key, prefix, &mac1).is_ok());
    }

    #[test]
    fn mac1_rejects_a_tampered_prefix() {
        let peer_static = [9u8; 32];
        let key = mac1_key(&peer_static);
        let mac1 = compute_mac1(&key, b"original prefix");
        assert!(matches!(
            verify_mac1(&key, b"tampered prefix!", &mac1),
            Err(WireGuardError::InvalidMac1)
        ));
    }

    #[test]
    fn mac2_is_zero_without_a_cookie() {
        assert_eq!(compute_mac2(None, b"anything"), [0u8; 16]);
    }

    #[test]
    fn mac2_matches_when_both_sides_hold_the_same_cookie() {
        let cookie = [3u8; 16];
        let mac2 = compute_mac2(Some(&cookie), b"prefix");
        assert_eq!(mac2, compute_mac2(Some(&cookie), b"prefix"));
        assert_ne!(mac2, [0u8; 16]);
    }

    #[test]
    fn cookie_round_trips() {
        let peer_static = [5u8; 32];
        let key = cookie_key(&peer_static);
        let nonce = [1u8; 24];
        let cookie = [7u8; 16];
        let provoking_mac1 = [2u8; 16];

        let encrypted = encrypt_cookie(&key, &nonce, &cookie, &provoking_mac1);
        let decrypted = decrypt_cookie(&key, &nonce, &encrypted, &provoking_mac1).unwrap();
        assert_eq!(decrypted, cookie);
    }

    #[test]
    fn cookie_decrypt_rejects_the_wrong_provoking_mac1() {
        let key = cookie_key(&[5u8; 32]);
        let nonce = [1u8; 24];
        let encrypted = encrypt_cookie(&key, &nonce, &[7u8; 16], &[2u8; 16]);
        assert!(decrypt_cookie(&key, &nonce, &encrypted, &[9u8; 16]).is_err());
    }
}
