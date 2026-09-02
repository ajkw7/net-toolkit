//! The Noise_IKpsk2 handshake state machine (whitepaper §5.4.2/5.4.3),
//! verified step-by-step against `boringtun`'s `noise/handshake.rs`
//! (see the research this module was built from — every `ck`/`h`
//! update below is in the exact order boringtun performs it).
//!
//! Split into an [`Initiator`] (stateful — it must hold its ephemeral
//! secret and partial `(ck, h)` between sending the Initiation and
//! receiving the Response) and two free functions for the responder
//! side ([`decrypt_initiation`] then [`build_response`]), split so a
//! caller can look up the peer (and its PSK) by the static public key
//! [`decrypt_initiation`] reveals, before committing to a response —
//! mirroring how a real implementation's peer registry has to work.

use crate::constants::{INITIAL_CHAIN_HASH, INITIAL_CHAIN_KEY};
use crate::crypto;
use crate::error::WireGuardError;
use crate::keys::KeyPair;
use crate::message::{self, HandshakeInit, HandshakeResponse};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A completed handshake's two transport keys — zeroized on drop, since
/// this is the actual key material that protects all traffic for the
/// life of the session.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TransportKeys {
    /// Key this side encrypts outgoing transport data with.
    pub send_key: [u8; 32],
    /// Key this side decrypts incoming transport data with.
    pub recv_key: [u8; 32],
}

/// TAI64N-format (djb, <https://cr.yp.to/libtai/tai64.html>) "now",
/// for the Initiation's `timestamp` field — WireGuard uses it purely as
/// a per-peer monotonic counter to reject a replayed old Initiation
/// (whitepaper §5.4.2), not for cross-peer clock sync, so this doesn't
/// track leap seconds beyond TAI64's own fixed 1970-epoch offset of 10
/// (the same simplification real WireGuard implementations make).
fn tai64n_now() -> [u8; 12] {
    const TAI64_UNIX_EPOCH_OFFSET: u64 = (1u64 << 62) + 10;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mut buf = [0u8; 12];
    buf[..8].copy_from_slice(&(now.as_secs() + TAI64_UNIX_EPOCH_OFFSET).to_be_bytes());
    buf[8..].copy_from_slice(&now.subsec_nanos().to_be_bytes());
    buf
}

/// An in-progress handshake from the initiator's side — created by
/// [`Initiator::start`], consumed by [`Initiator::consume_response`].
pub struct Initiator {
    chaining_key: [u8; 32],
    hash: [u8; 32],
    local_ephemeral: KeyPair,
}

impl Initiator {
    /// Builds a Handshake Initiation to `peer_static_public`, returning
    /// both the in-progress state (to later feed the response into) and
    /// the message bytes to send — `mac1` already computed; `mac2` set
    /// from `cookie` if one is held, all-zero otherwise (whitepaper §5.4.4).
    #[must_use]
    pub fn start(
        local_static: &KeyPair,
        peer_static_public: &[u8; 32],
        psk: &[u8; 32],
        sender_index: u32,
        cookie: Option<&[u8; 16]>,
    ) -> (Self, [u8; crate::constants::HANDSHAKE_INIT_LEN]) {
        let local_ephemeral = KeyPair::generate();

        let chaining_key = INITIAL_CHAIN_KEY;
        let hash = crypto::hash2(&INITIAL_CHAIN_HASH, peer_static_public);

        let chaining_key = crypto::kdf1(&chaining_key, &local_ephemeral.public());
        let hash = crypto::hash2(&hash, &local_ephemeral.public());

        let (chaining_key, key) =
            crypto::kdf2(&chaining_key, &local_ephemeral.dh(peer_static_public));
        let encrypted_static = crypto::aead_encrypt(&key, 0, &local_static.public(), &hash);
        let hash = crypto::hash2(&hash, &encrypted_static);

        let (chaining_key, key) = crypto::kdf2(&chaining_key, &local_static.dh(peer_static_public));
        let encrypted_timestamp = crypto::aead_encrypt(&key, 0, &tai64n_now(), &hash);
        let hash = crypto::hash2(&hash, &encrypted_timestamp);

        let mut buf = message::build_handshake_init(
            sender_index,
            local_ephemeral.public(),
            encrypted_static
                .try_into()
                .expect("Aead of a 32-byte static key with a 16-byte tag is always 48 bytes"),
            encrypted_timestamp
                .try_into()
                .expect("Aead of a 12-byte timestamp with a 16-byte tag is always 28 bytes"),
        );
        apply_macs(
            &mut buf,
            crate::constants::HANDSHAKE_INIT_LEN - 32,
            peer_static_public,
            cookie,
        );

        let _ = psk; // mixed in on the response side (whitepaper §5.4.3) — see `build_response`.
        (
            Self {
                chaining_key,
                hash,
                local_ephemeral,
            },
            buf,
        )
    }

    /// Processes the peer's Handshake Response, completing the
    /// handshake and deriving this side's transport keys.
    ///
    /// # Errors
    /// Returns [`WireGuardError::AeadAuthFailed`] if the response
    /// wasn't produced by a peer holding the corresponding private
    /// keys/PSK (wrong peer, wrong PSK, or a corrupted/tampered message).
    pub fn consume_response(
        self,
        local_static: &KeyPair,
        response: &HandshakeResponse,
        psk: &[u8; 32],
    ) -> Result<TransportKeys, WireGuardError> {
        let hash = crypto::hash2(&self.hash, &response.ephemeral);
        let chaining_key = crypto::kdf1(&self.chaining_key, &response.ephemeral);
        let chaining_key =
            crypto::kdf1(&chaining_key, &self.local_ephemeral.dh(&response.ephemeral));
        let chaining_key = crypto::kdf1(&chaining_key, &local_static.dh(&response.ephemeral));

        let (chaining_key, tau, key) = crypto::kdf3(&chaining_key, psk);
        let hash = crypto::hash2(&hash, &tau);
        crypto::aead_decrypt(&key, 0, &response.encrypted_nothing, &hash)?;

        let (key_a, key_b) = crypto::kdf2(&chaining_key, &[]);
        // Initiator role: send with the first derived key, receive with the second.
        Ok(TransportKeys {
            send_key: key_a,
            recv_key: key_b,
        })
    }
}

/// The state recovered from a Handshake Initiation, before the
/// responder decides how to answer it — see the module docs for why
/// this is split from [`build_response`].
pub struct DecryptedInitiation {
    chaining_key: [u8; 32],
    hash: [u8; 32],
    peer_ephemeral: [u8; 32],
    /// The initiator's static public key — look this up in the peer
    /// registry to find its PSK (and confirm it's a known peer at all)
    /// before calling [`build_response`].
    pub peer_static_public: [u8; 32],
    /// The initiator's TAI64N timestamp — reject this handshake if it's
    /// not strictly greater than the last one seen from this peer
    /// (whitepaper §5.4.2's anti-replay rule; tracking "the last one
    /// seen" is per-peer state this module doesn't itself hold — see
    /// [`crate::peer::Peer::accepts_timestamp`], which [`crate::device`]
    /// checks before doing anything else with a decrypted Initiation).
    pub timestamp: [u8; 12],
    /// The initiator's chosen session index — echo this as
    /// `receiver_index` in the response.
    pub sender_index: u32,
}

/// Decrypts a Handshake Initiation far enough to learn who sent it —
/// does not yet commit to answering it. Caller must still have called
/// [`crate::mac::verify_mac1`] (and checked `mac2`/cookie policy) before
/// this, since this does the AEAD work `mac1` exists to gate.
///
/// # Errors
/// Returns [`WireGuardError::AeadAuthFailed`] if `init` wasn't produced
/// by a real Noise_IKpsk2 initiator addressing `local_static` (garbage,
/// or addressed to a different responder key).
pub fn decrypt_initiation(
    local_static: &KeyPair,
    init: &HandshakeInit,
) -> Result<DecryptedInitiation, WireGuardError> {
    let chaining_key = INITIAL_CHAIN_KEY;
    let hash = crypto::hash2(&INITIAL_CHAIN_HASH, &local_static.public());

    let chaining_key = crypto::kdf1(&chaining_key, &init.ephemeral);
    let hash = crypto::hash2(&hash, &init.ephemeral);

    let (chaining_key, key) = crypto::kdf2(&chaining_key, &local_static.dh(&init.ephemeral));
    let peer_static_public: [u8; 32] =
        crypto::aead_decrypt(&key, 0, &init.encrypted_static, &hash)?
            .try_into()
            .map_err(|_| {
                WireGuardError::MalformedMessage("decrypted static key was not 32 bytes")
            })?;
    let hash = crypto::hash2(&hash, &init.encrypted_static);

    let (chaining_key, key) = crypto::kdf2(&chaining_key, &local_static.dh(&peer_static_public));
    let timestamp: [u8; 12] = crypto::aead_decrypt(&key, 0, &init.encrypted_timestamp, &hash)?
        .try_into()
        .map_err(|_| WireGuardError::MalformedMessage("decrypted timestamp was not 12 bytes"))?;
    let hash = crypto::hash2(&hash, &init.encrypted_timestamp);

    Ok(DecryptedInitiation {
        chaining_key,
        hash,
        peer_ephemeral: init.ephemeral,
        peer_static_public,
        timestamp,
        sender_index: init.sender_index,
    })
}

/// Builds this side's Handshake Response, completing the handshake and
/// deriving the responder's transport keys.
#[must_use]
pub fn build_response(
    decrypted: &DecryptedInitiation,
    psk: &[u8; 32],
    sender_index: u32,
    cookie: Option<&[u8; 16]>,
) -> (
    [u8; crate::constants::HANDSHAKE_RESPONSE_LEN],
    TransportKeys,
) {
    let local_ephemeral = KeyPair::generate();

    let hash = crypto::hash2(&decrypted.hash, &local_ephemeral.public());
    let chaining_key = crypto::kdf1(&decrypted.chaining_key, &local_ephemeral.public());
    let chaining_key = crypto::kdf1(
        &chaining_key,
        &local_ephemeral.dh(&decrypted.peer_ephemeral),
    );
    let chaining_key = crypto::kdf1(
        &chaining_key,
        &local_ephemeral.dh(&decrypted.peer_static_public),
    );

    let (chaining_key, tau, key) = crypto::kdf3(&chaining_key, psk);
    let hash = crypto::hash2(&hash, &tau);
    let encrypted_nothing = crypto::aead_encrypt(&key, 0, &[], &hash);

    let mut buf = message::build_handshake_response(
        sender_index,
        decrypted.sender_index,
        local_ephemeral.public(),
        encrypted_nothing
            .try_into()
            .expect("Aead of an empty plaintext with a 16-byte tag is always 16 bytes"),
    );
    apply_macs(
        &mut buf,
        crate::constants::HANDSHAKE_RESPONSE_LEN - 32,
        &decrypted.peer_static_public,
        cookie,
    );

    let (key_a, key_b) = crypto::kdf2(&chaining_key, &[]);
    // Responder role: receive with the first derived key, send with the second.
    let keys = TransportKeys {
        send_key: key_b,
        recv_key: key_a,
    };
    (buf, keys)
}

/// Computes and writes `mac1` (always) and `mac2` (if `cookie` is
/// held) into the last 32 bytes of a just-built handshake message.
/// `mac_boundary` is the offset `mac1` starts at (`message_len - 32`).
fn apply_macs(
    buf: &mut [u8],
    mac_boundary: usize,
    peer_static_public: &[u8; 32],
    cookie: Option<&[u8; 16]>,
) {
    let mac1_key = crate::mac::mac1_key(peer_static_public);
    let Some(prefix) = buf.get(..mac_boundary) else {
        return;
    };
    let mac1 = crate::mac::compute_mac1(&mac1_key, prefix);
    if let Some(slot) = buf.get_mut(mac_boundary..mac_boundary + 16) {
        slot.copy_from_slice(&mac1);
    }

    let Some(prefix_with_mac1) = buf.get(..mac_boundary + 16) else {
        return;
    };
    let mac2 = crate::mac::compute_mac2(cookie, prefix_with_mac1);
    if let Some(slot) = buf.get_mut(mac_boundary + 16..mac_boundary + 32) {
        slot.copy_from_slice(&mac2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{parse_handshake_init, parse_handshake_response};

    #[test]
    fn a_full_handshake_derives_matching_transport_keys_on_both_sides() {
        let initiator_static = KeyPair::generate();
        let responder_static = KeyPair::generate();
        let psk = [0u8; 32];

        let (initiator, init_bytes) =
            Initiator::start(&initiator_static, &responder_static.public(), &psk, 1, None);

        let init = parse_handshake_init(&init_bytes).unwrap();
        let decrypted = decrypt_initiation(&responder_static, &init).unwrap();
        assert_eq!(decrypted.peer_static_public, initiator_static.public());

        let (response_bytes, responder_keys) = build_response(&decrypted, &psk, 2, None);

        let response = parse_handshake_response(&response_bytes).unwrap();
        let initiator_keys = initiator
            .consume_response(&initiator_static, &response, &psk)
            .unwrap();

        assert_eq!(initiator_keys.send_key, responder_keys.recv_key);
        assert_eq!(initiator_keys.recv_key, responder_keys.send_key);
        assert_ne!(initiator_keys.send_key, initiator_keys.recv_key);
    }

    #[test]
    fn a_handshake_with_mismatched_psks_fails_to_complete() {
        let initiator_static = KeyPair::generate();
        let responder_static = KeyPair::generate();

        let (initiator, init_bytes) = Initiator::start(
            &initiator_static,
            &responder_static.public(),
            &[1u8; 32],
            1,
            None,
        );
        let init = parse_handshake_init(&init_bytes).unwrap();
        let decrypted = decrypt_initiation(&responder_static, &init).unwrap();
        let (response_bytes, _) = build_response(&decrypted, &[2u8; 32], 2, None);
        let response = parse_handshake_response(&response_bytes).unwrap();

        assert!(matches!(
            initiator.consume_response(&initiator_static, &response, &[1u8; 32]),
            Err(WireGuardError::AeadAuthFailed)
        ));
    }

    #[test]
    fn decrypt_initiation_fails_for_the_wrong_responder_key() {
        let initiator_static = KeyPair::generate();
        let responder_static = KeyPair::generate();
        let wrong_responder = KeyPair::generate();

        let (_, init_bytes) = Initiator::start(
            &initiator_static,
            &responder_static.public(),
            &[0u8; 32],
            1,
            None,
        );
        let init = parse_handshake_init(&init_bytes).unwrap();

        assert!(decrypt_initiation(&wrong_responder, &init).is_err());
    }

    #[test]
    fn handshake_messages_carry_a_verifiable_mac1() {
        let initiator_static = KeyPair::generate();
        let responder_static = KeyPair::generate();

        let (_, init_bytes) = Initiator::start(
            &initiator_static,
            &responder_static.public(),
            &[0u8; 32],
            1,
            None,
        );

        let key = crate::mac::mac1_key(&responder_static.public());
        let init = parse_handshake_init(&init_bytes).unwrap();
        assert!(crate::mac::verify_mac1(&key, &init_bytes[..116], &init.mac1).is_ok());
    }
}
