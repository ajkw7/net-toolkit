//! The primitives the whitepaper's §5.4 defines on top of BLAKE2s and
//! ChaCha20-Poly1305 — `Hash`, `Mac`, `Hmac`, `Kdfₙ`, `Aead`/`Xaead` —
//! kept separate from anything protocol-shaped (message layout,
//! handshake state) so each one is independently testable against the
//! constants boringtun cross-checks against the paper.
//!
//! [`hmac`] is hand-composed from BLAKE2s's own [`Digest`] impl rather
//! than the `hmac`/`hkdf` crates: those require an `EagerHash`-bound
//! digest, but BLAKE2s's own block buffering is structurally "Lazy" (it
//! needs one block of lookahead to know which block is the last, to
//! apply BLAKE2's own finalization flag) — a real incompatibility
//! between these crate versions, confirmed by the compiler, not a
//! shortcut. HMAC (RFC 2104) is simple and precisely specified enough
//! that composing it directly from an already-audited hash is function
//! composition, not a new primitive.

use crate::error::WireGuardError;
use blake2::{Blake2s256, Blake2sMac};
use chacha20poly1305::aead::array::Array;
use chacha20poly1305::aead::{Aead as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use digest::{Digest, KeyInit, Mac as _, consts::U16};
use zeroize::Zeroizing;

/// BLAKE2s's block size (RFC 7693 §3, and confirmed directly in the
/// `blake2` crate's own macro instantiation for `Blake2sVarCore`) —
/// [`hmac`] pads/hashes its key to this length per RFC 2104.
const BLAKE2S_BLOCK_LEN: usize = 64;

/// `Hash(a || b)` (whitepaper §5.4): unkeyed BLAKE2s, 32-byte output.
pub fn hash2(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    hasher.update(a);
    hasher.update(b);
    hasher.finalize().into()
}

/// `Mac(key, data)` (whitepaper §5.4): *keyed* BLAKE2s (a native keyed
/// hash, not HMAC — see the module docs), 16-byte output. Used for
/// `mac1`/`mac2` and the cookie's own MAC (each over one contiguous
/// message-prefix slice), never for `ck`/`h` chaining (that's [`hmac`]).
pub fn mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = Blake2sMac::<U16>::new_from_slice(key).expect(
        "BLAKE2s key is at most 32 bytes, always true for the fixed-size keys this crate passes",
    );
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// `Hmac(key, input)` (whitepaper §5.4): ordinary HMAC (RFC 2104) over
/// unkeyed BLAKE2s, 32-byte output — the primitive `Kdfₙ` is built
/// from. Distinct from [`mac2`]'s native-keyed-hash construction — see
/// the module docs for why this isn't the `hmac` crate.
fn hmac(key: &[u8], input: &[u8]) -> [u8; 32] {
    let mut key_block = Zeroizing::new([0u8; BLAKE2S_BLOCK_LEN]);
    if key.len() > BLAKE2S_BLOCK_LEN {
        let hashed: [u8; 32] = Blake2s256::digest(key).into();
        if let Some(dst) = key_block.get_mut(..32) {
            dst.copy_from_slice(&hashed);
        }
    } else if let Some(dst) = key_block.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new(*key_block);
    let mut opad = Zeroizing::new(*key_block);
    for byte in ipad.iter_mut() {
        *byte ^= 0x36;
    }
    for byte in opad.iter_mut() {
        *byte ^= 0x5c;
    }

    let mut inner = Blake2s256::new();
    inner.update(*ipad);
    inner.update(input);
    let inner_hash = inner.finalize();

    let mut outer = Blake2s256::new();
    outer.update(*opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// `Kdf1(key, input)`: whitepaper §5.4's `Kdfₙ` formula with `n=1`.
pub fn kdf1(key: &[u8], input: &[u8]) -> [u8; 32] {
    kdf::<1>(key, input)[0]
}

/// `Kdf2(key, input)`: `Kdfₙ` with `n=2`.
pub fn kdf2(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let [a, b] = kdf::<2>(key, input);
    (a, b)
}

/// `Kdf3(key, input)`: `Kdfₙ` with `n=3`.
pub fn kdf3(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let [a, b, c] = kdf::<3>(key, input);
    (a, b, c)
}

/// `Kdfₙ(key, input)` (whitepaper §5.4): `τ₀ := Hmac(key, input)`,
/// `τ₁ := Hmac(τ₀, 0x1)`, `τᵢ := Hmac(τ₀, τᵢ₋₁ ‖ i)`, returning
/// `(τ₁, ..., τₙ)` — this is exactly HKDF-Expand (RFC 5869) with an
/// empty `info` and `τ₀` as the PRK, which is what the paper means by
/// "this is the HKDF function"; implemented directly here (rather than
/// via the `hkdf` crate — see the module docs) since `N` is always a
/// small compile-time constant (1..=3), so this loop is trivially bounded.
fn kdf<const N: usize>(key: &[u8], input: &[u8]) -> [[u8; 32]; N] {
    let t0 = Zeroizing::new(hmac(key, input));
    let mut out = [[0u8; 32]; N];
    // buf holds `τᵢ₋₁ ‖ i`: 32 bytes of the previous output plus a
    // 1-byte counter, or just the 1-byte counter for τ1 (i=0 has no
    // previous output to prepend).
    let mut buf = Zeroizing::new([0u8; 33]);
    for i in 0..N {
        #[allow(clippy::cast_possible_truncation)] // i+1 is always 1..=3
        let counter = (i + 1) as u8;
        let input_len = if i == 0 {
            if let Some(b) = buf.get_mut(0) {
                *b = counter;
            }
            1
        } else {
            let previous = i
                .checked_sub(1)
                .and_then(|p| out.get(p))
                .copied()
                .unwrap_or_default();
            if let Some(dst) = buf.get_mut(..32) {
                dst.copy_from_slice(&previous);
            }
            if let Some(b) = buf.get_mut(32) {
                *b = counter;
            }
            33
        };
        let tau = buf
            .get(..input_len)
            .map(|slice| hmac(&*t0, slice))
            .unwrap_or_default();
        if let Some(dst) = out.get_mut(i) {
            *dst = tau;
        }
    }
    out
}

/// `Aead(key, counter, plaintext, aad)` (whitepaper §5.4): ChaCha20-
/// Poly1305 (RFC 8439) with a 12-byte nonce of 4 zero bytes followed by
/// `counter` as little-endian — never a random nonce, since every
/// `key` here is used with a caller-tracked, never-repeating counter
/// (a fresh per-message key during the handshake, always counter 0; an
/// incrementing per-message counter for transport data).
pub fn aead_encrypt(key: &[u8; 32], counter: u64, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(&Array::from(*key));
    cipher
        .encrypt(&nonce_from_counter(counter), Payload { msg: plaintext, aad })
        .expect("ChaCha20Poly1305 encryption of an in-memory WireGuard message never exceeds the cipher's ~256 GiB length limit")
}

/// The decrypting half of [`aead_encrypt`].
///
/// # Errors
/// Returns [`WireGuardError::AeadAuthFailed`] if `key`/`counter`/`aad`
/// don't match how `ciphertext` was produced, or it was corrupted.
pub fn aead_decrypt(
    key: &[u8; 32],
    counter: u64,
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, WireGuardError> {
    let cipher = ChaCha20Poly1305::new(&Array::from(*key));
    cipher
        .decrypt(
            &nonce_from_counter(counter),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| WireGuardError::AeadAuthFailed)
}

fn nonce_from_counter(counter: u64) -> chacha20poly1305::Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    Array::from(bytes)
}

/// `Xaead(key, nonce, plaintext, aad)` (whitepaper §5.4): XChaCha20-
/// Poly1305 with the caller's own random 24-byte `nonce` — used only
/// for the Cookie Reply message's cookie field, never elsewhere.
pub fn xaead_encrypt(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(&Array::from(*key));
    cipher
        .encrypt(&Array::from(*nonce), Payload { msg: plaintext, aad })
        .expect("XChaCha20Poly1305 encryption of a 16-byte cookie never exceeds the cipher's length limit")
}

/// The decrypting half of [`xaead_encrypt`].
///
/// # Errors
/// Returns [`WireGuardError::AeadAuthFailed`] if the key/nonce/aad
/// don't match, or `ciphertext` was corrupted.
pub fn xaead_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, WireGuardError> {
    let cipher = XChaCha20Poly1305::new(&Array::from(*key));
    cipher
        .decrypt(
            &Array::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| WireGuardError::AeadAuthFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf2_matches_the_hmac_chain_formula_by_hand() {
        let key = [0x11u8; 32];
        let input = b"some DH output";

        let (t1, t2) = kdf2(&key, input);

        // τ0 := Hmac(key, input); τ1 := Hmac(τ0, 0x1); τ2 := Hmac(τ0, τ1‖0x2).
        let t0 = hmac(&key, input);
        let expected_t1 = hmac(&t0, &[0x01]);
        let mut t1_then_two = expected_t1.to_vec();
        t1_then_two.push(0x02);
        let expected_t2 = hmac(&t0, &t1_then_two);

        assert_eq!(t1, expected_t1);
        assert_eq!(t2, expected_t2);
    }

    #[test]
    fn aead_round_trips() {
        let key = [0x42u8; 32];
        let ciphertext = aead_encrypt(&key, 7, b"hello wireguard", b"aad");
        let plaintext = aead_decrypt(&key, 7, &ciphertext, b"aad").unwrap();
        assert_eq!(plaintext, b"hello wireguard");
    }

    #[test]
    fn aead_decrypt_rejects_the_wrong_counter() {
        let key = [0x42u8; 32];
        let ciphertext = aead_encrypt(&key, 7, b"hello", b"");
        assert!(matches!(
            aead_decrypt(&key, 8, &ciphertext, b""),
            Err(WireGuardError::AeadAuthFailed)
        ));
    }

    #[test]
    fn xaead_round_trips() {
        let key = [0x77u8; 32];
        let nonce = [0x01u8; 24];
        let ciphertext = xaead_encrypt(&key, &nonce, b"a cookie value..", b"mac1");
        let plaintext = xaead_decrypt(&key, &nonce, &ciphertext, b"mac1").unwrap();
        assert_eq!(plaintext, b"a cookie value..");
    }

    #[test]
    fn mac_is_deterministic_and_key_dependent() {
        let a = mac(&[1u8; 32], b"helloworld");
        let b = mac(&[1u8; 32], b"helloworld");
        let c = mac(&[2u8; 32], b"helloworld");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
