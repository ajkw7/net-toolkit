//! X25519 (RFC 7748) keypairs — WireGuard's `DH-Generate`/`DH` (§5.4).
//! `x25519_dalek` does the actual curve math (already verified against
//! RFC 7748 by that crate's own test suite); this module just gives it
//! WireGuard-shaped names and a `[u8; 32]` public-key representation
//! that fits directly into this crate's message structs.

use crate::error::WireGuardError;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// A static (long-term) or ephemeral X25519 keypair. WireGuard reuses
/// the same key type for both roles — only how long a caller keeps one
/// around differs.
pub struct KeyPair {
    secret: StaticSecret,
    public: [u8; 32],
}

impl KeyPair {
    /// Generates a new keypair from the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let secret = StaticSecret::random();
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    /// Loads a keypair from an existing 32-byte static secret (e.g. one
    /// read from a config file).
    #[must_use]
    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        let secret = StaticSecret::from(secret);
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    /// This keypair's public key.
    #[must_use]
    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    /// `DH(self, peer_public)` (whitepaper §5.4): the raw X25519 shared
    /// secret. Rejects non-contributory (low-order point) DH outputs per
    /// RFC 7748 §6.1 / WireGuard spec.
    pub(crate) fn dh(&self, peer_public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, WireGuardError> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*peer_public));
        if !shared.was_contributory() {
            return Err(WireGuardError::MalformedMessage(
                "non-contributory X25519 public key",
            ));
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }
}

/// Generates a CSPRNG `u32` (for random local session indices).
pub(crate) fn random_u32() -> u32 {
    let bytes = random_bytes::<4>();
    u32::from_le_bytes(bytes)
}

/// Generates `N` CSPRNG bytes (`N <= 32`) using the same OS CSPRNG
/// source as `x25519_dalek::StaticSecret::random`.
pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    let source = Zeroizing::new(StaticSecret::random().to_bytes());
    let mut out = [0u8; N];
    if let Some(src) = source.get(..N) {
        out.copy_from_slice(src);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dh_agrees_between_both_sides() {
        let alice = KeyPair::generate();
        let bob = KeyPair::generate();

        assert_eq!(
            *alice.dh(&bob.public()).unwrap(),
            *bob.dh(&alice.public()).unwrap()
        );
    }

    #[test]
    fn dh_rejects_low_order_point() {
        let alice = KeyPair::generate();
        assert!(alice.dh(&[0u8; 32]).is_err());
    }

    #[test]
    fn from_secret_bytes_reproduces_the_same_public_key() {
        let original = KeyPair::generate();
        let reloaded = KeyPair::from_secret_bytes(original.secret.to_bytes());
        assert_eq!(original.public(), reloaded.public());
    }
}
