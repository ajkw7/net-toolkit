//! `mac1`/`mac2` (whitepaper §5.4.4) and the Cookie Reply mechanism
//! (§5.4.7, §5.3) that `mac2` backs. `mac1` is mandatory on every
//! handshake message and always verified; `mac2`/cookies are this
//! crate's data-plane primitives for that mechanism (compute, encrypt,
//! decrypt) — see the crate README's "Known gaps" for what's
//! intentionally not wired up (the load-triggered rate limiter itself).

use crate::constants::{COOKIE_REPLY_LEN, COOKIE_SECRET_ROTATE, LABEL_COOKIE, LABEL_MAC1};
use crate::crypto;
use crate::error::WireGuardError;
use crate::keys;
use crate::message;
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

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

/// Computes the stateless per-source cookie `Mac(R_m, ip || port)` (whitepaper §5.4.7).
#[must_use]
pub fn compute_cookie(secret: &[u8; 32], addr: SocketAddr) -> [u8; 16] {
    let mut input = Vec::with_capacity(18);
    match addr.ip() {
        IpAddr::V4(ip) => input.extend_from_slice(&ip.octets()),
        IpAddr::V6(ip) => input.extend_from_slice(&ip.octets()),
    }
    input.extend_from_slice(&addr.port().to_be_bytes());
    crypto::mac(secret, &input)
}

/// Verifies a received `mac2` against the expected cookie for the sender.
///
/// # Errors
/// Returns [`WireGuardError::InvalidMac1`] if `mac2` does not match.
pub fn verify_mac2(
    cookie: &[u8; 16],
    message_prefix: &[u8],
    received: &[u8; 16],
) -> Result<(), WireGuardError> {
    let expected = compute_mac2(Some(cookie), message_prefix);
    if constant_time_eq(&expected, received) {
        Ok(())
    } else {
        Err(WireGuardError::InvalidMac1)
    }
}

/// Result of [`CookieGuard::check_or_reply`] on an inbound handshake message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieDecision {
    /// Proceed with handshake processing.
    Accept,
    /// Under load and missing a valid `mac2`: reply with this Cookie Reply.
    SendCookieReply([u8; COOKIE_REPLY_LEN]),
}

/// Load-triggered rate limiter and rotating cookie secret (`R_m`) enforcing
/// WireGuard §5.4.7 `mac2` cookies when handshake arrival rate exceeds capacity.
pub struct CookieGuard {
    secret: [u8; 32],
    rotated_at: Instant,
    recent_handshakes: VecDeque<Instant>,
    max_per_second: usize,
}

impl Drop for CookieGuard {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl CookieGuard {
    /// Creates a new guard that begins demanding `mac2` cookies once more
    /// than `max_per_second` valid-`mac1` handshakes arrive within 1 second.
    #[must_use]
    pub fn new(max_per_second: usize) -> Self {
        Self::new_at(max_per_second, Instant::now())
    }

    /// Creates a new guard initialized at an explicit `now` timestamp.
    #[must_use]
    pub fn new_at(max_per_second: usize, now: Instant) -> Self {
        Self {
            secret: keys::random_bytes::<32>(),
            rotated_at: now,
            recent_handshakes: VecDeque::new(),
            max_per_second,
        }
    }

    fn maybe_rotate(&mut self, now: Instant) {
        if now.saturating_duration_since(self.rotated_at) >= COOKIE_SECRET_ROTATE {
            self.secret = keys::random_bytes::<32>();
            self.rotated_at = now;
        }
    }

    fn record_and_check_load(&mut self, now: Instant) -> bool {
        let cutoff = Duration::from_secs(1);
        while let Some(&front) = self.recent_handshakes.front() {
            if now.saturating_duration_since(front) >= cutoff {
                self.recent_handshakes.pop_front();
            } else {
                break;
            }
        }
        let under_load = self.recent_handshakes.len() >= self.max_per_second;
        if self.recent_handshakes.len() <= self.max_per_second.saturating_mul(2) {
            self.recent_handshakes.push_back(now);
        }
        under_load
    }

    /// Evaluates whether an inbound handshake (already verified for `mac1`)
    /// may proceed or should receive a Cookie Reply demanding `mac2`.
    #[allow(clippy::too_many_arguments)]
    pub fn check_or_reply(
        &mut self,
        now: Instant,
        local_cookie_key: &[u8; 32],
        addr: SocketAddr,
        sender_index: u32,
        mac1: &[u8; 16],
        mac2: &[u8; 16],
        prefix_for_mac2: &[u8],
    ) -> CookieDecision {
        self.maybe_rotate(now);
        if !self.record_and_check_load(now) {
            return CookieDecision::Accept;
        }
        let expected_cookie = compute_cookie(&self.secret, addr);
        if verify_mac2(&expected_cookie, prefix_for_mac2, mac2).is_ok() {
            return CookieDecision::Accept;
        }
        let nonce = keys::random_bytes::<24>();
        let encrypted = encrypt_cookie(local_cookie_key, &nonce, &expected_cookie, mac1);
        let reply = message::build_cookie_reply(sender_index, nonce, encrypted);
        CookieDecision::SendCookieReply(reply)
    }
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

    #[test]
    fn cookie_guard_demands_mac2_under_load_and_accepts_valid_cookie() {
        let peer_static = [5u8; 32];
        let key = cookie_key(&peer_static);
        let addr: SocketAddr = "198.51.100.7:51820".parse().unwrap();
        let mac1 = [0x22u8; 16];
        let prefix = b"handshake-prefix-with-mac1";
        let now = Instant::now();

        let mut guard = CookieGuard::new_at(1, now);
        // First packet is below load limit -> accepted.
        assert_eq!(
            guard.check_or_reply(now, &key, addr, 10, &mac1, &[0u8; 16], prefix),
            CookieDecision::Accept
        );
        // Second packet hits load limit without mac2 -> cookie reply.
        let decision = guard.check_or_reply(now, &key, addr, 11, &mac1, &[0u8; 16], prefix);
        assert!(matches!(decision, CookieDecision::SendCookieReply(_)));
        let CookieDecision::SendCookieReply(raw_reply) = decision else {
            return;
        };
        let reply = message::parse_cookie_reply(&raw_reply).unwrap();
        assert_eq!(reply.receiver_index, 11);
        let cookie = decrypt_cookie(&key, &reply.nonce, &reply.encrypted_cookie, &mac1).unwrap();
        let mac2 = compute_mac2(Some(&cookie), prefix);

        // Retrying with valid mac2 passes even under load.
        assert_eq!(
            guard.check_or_reply(now, &key, addr, 12, &mac1, &mac2, prefix),
            CookieDecision::Accept
        );
    }
}
