//! Proof-of-work stamps, without which Reticulum 1.6 and later ignore
//! announces and link requests.
//!
//! A stamp of cost `c` makes the SHA-256 of some material and the stamp at most
//! `2^(256 - c)`, which takes `2^c` attempts to find on average.

use crate::rns::crypto::{Identity, fill_random, sha256};
use crate::rns::{PUBLIC_KEY_LEN, RnsResult, TRUNCATED_HASH_LEN};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

/// Length of an announce stamp.
pub const STAMP_LEN: usize = 14;
/// Length of the extension that carries a stamp at the end of an announce.
pub const EXTENSION_LEN: usize = 2 + STAMP_LEN + 2;
const EXTENSION_MARKER: u8 = 0xC1;
const MAX_WORKERS: usize = 4;

/// The cost of a stamp in bits, in steps of 1/256.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct StampCost(u16);

impl StampCost {
    /// No stamp needed.
    pub const NONE: Self = Self(0);
    /// What the reference implementation spends on an announce (25 bits).
    pub const ANNOUNCE: Self = Self(25 << 8);
    /// Assumed for link requests to peers that announced no cost (12.5 bits).
    pub const LINK_DEFAULT: Self = Self((12 << 8) + 128);
    /// The highest cost peers may ask for (100 bits).
    const CAP: Self = Self(100 << 8);
    /// Least work by which a stamp is told from other data that looks like one.
    const RECOGNISED: Self = Self(8 << 8);

    /// What the first half of a hash must stay below.
    fn target(self) -> u128 {
        const MANTISSA_BITS: u32 = 33;
        if self == Self::NONE {
            return u128::MAX;
        }
        let exponent = 128 * 256 - u32::from(self.0.min(Self::CAP.0));
        // The reference looks the mantissa up in a table of rounded values;
        // being stricter by a little makes any rounding irrelevant.
        let mantissa = (f64::from(exponent % 256) / 256.0 + f64::from(MANTISSA_BITS)).exp2();
        let mantissa = mantissa as u128 - 2;
        let shift = exponent / 256;
        if shift >= MANTISSA_BITS {
            mantissa << (shift - MANTISSA_BITS)
        } else {
            mantissa >> (MANTISSA_BITS - shift)
        }
    }

    fn accepts(self, digest: &[u8]) -> bool {
        digest
            .first_chunk()
            .is_some_and(|half| u128::from_be_bytes(*half) < self.target())
    }
}

/// Runs `attempt` on several threads until one of them succeeds, or returns
/// `None` once `keep_going` returns false.
fn search<T: Send>(
    attempt: impl Fn() -> RnsResult<Option<T>> + Sync,
    keep_going: impl Fn() -> bool + Sync,
) -> RnsResult<Option<T>> {
    // Leaves some of the processor to others.
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get() / 2);
    let done = AtomicBool::new(false);
    let result = Mutex::new(Ok(None));
    std::thread::scope(|scope| {
        for _ in 0..workers.clamp(1, MAX_WORKERS) {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) && keep_going() {
                    let outcome = attempt();
                    if !matches!(outcome, Ok(None)) {
                        *result.lock().unwrap_or_else(PoisonError::into_inner) = outcome;
                        done.store(true, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    result.into_inner().unwrap_or_else(PoisonError::into_inner)
}

/// Searches a stamp for `material` that is worth `cost`.
pub fn find_stamp(
    material: &[u8],
    cost: StampCost,
    keep_going: impl Fn() -> bool + Sync,
) -> RnsResult<Option<[u8; STAMP_LEN]>> {
    const BATCH: u64 = 1 << 14;
    let prefix = Sha256::new_with_prefix(material);
    let attempt = || {
        let mut stamp = [0u8; STAMP_LEN];
        fill_random(&mut stamp)?;
        for counter in 0..BATCH {
            if let Some(tail) = stamp.last_chunk_mut() {
                *tail = counter.to_be_bytes();
            }
            if cost.accepts(&prefix.clone().chain_update(stamp).finalize()) {
                return Ok(Some(stamp));
            }
        }
        Ok(None)
    };
    search(attempt, keep_going)
}

/// Whether `stamp` for `material` is worth `cost`.
pub fn is_valid_stamp(material: &[u8], stamp: &[u8], cost: StampCost) -> bool {
    cost.accepts(&sha256(&[material, stamp].concat()))
}

/// Generates the ephemeral keys of a request for a link to `dest_hash`: there,
/// the X25519 public key is itself the stamp.
pub fn stamped_link_keys(
    dest_hash: &[u8; TRUNCATED_HASH_LEN],
    cost: StampCost,
    keep_going: impl Fn() -> bool + Sync,
) -> RnsResult<Option<Identity>> {
    let base = Identity::generate()?;
    if cost == StampCost::NONE {
        return Ok(Some(base));
    }
    let mut material = [0u8; TRUNCATED_HASH_LEN + 32];
    let (dest_part, key_part) = material.split_at_mut(TRUNCATED_HASH_LEN);
    dest_part.copy_from_slice(dest_hash);
    key_part.copy_from_slice(&base.public_identity().ed25519_pub);
    let attempt = || {
        let mut secret = [0u8; 32];
        fill_random(&mut secret)?;
        let public = PublicKey::from(&StaticSecret::from(secret)).to_bytes();
        let found = is_valid_stamp(&material, &public, cost).then_some(secret);
        secret.zeroize();
        Ok(found)
    };
    let Some(mut secret) = search(attempt, keep_going)? else {
        return Ok(None);
    };
    let mut private = base.to_private_bytes();
    if let Some(half) = private.first_chunk_mut() {
        *half = secret;
    }
    secret.zeroize();
    let keys = Identity::from_private_bytes(&private);
    private.zeroize();
    keys.map(Some)
}

/// What an announce stamp has to be computed for.
pub fn announce_material(
    dest_hash: &[u8; TRUNCATED_HASH_LEN],
    public_key: &[u8; PUBLIC_KEY_LEN],
    name_hash: &[u8],
) -> Vec<u8> {
    [&dest_hash[..], &public_key[..], name_hash].concat()
}

/// Builds the bytes that follow the application data of a stamped announce.
/// `link_cost` is what the destination asks of link requests.
pub fn announce_extension(stamp: &[u8; STAMP_LEN], link_cost: StampCost) -> Vec<u8> {
    let [whole, fraction] = link_cost.0.to_be_bytes();
    [&[EXTENSION_MARKER, 0][..], stamp, &[fraction, whole]].concat()
}

/// Separates the application data of an announce from the extension, if there
/// is one, and returns the link cost it states.
pub fn split_extension<'a>(material: &[u8], app_data: &'a [u8]) -> (&'a [u8], Option<StampCost>) {
    let split = app_data.split_last_chunk::<EXTENSION_LEN>();
    let Some((rest, [EXTENSION_MARKER, _flags, stamp @ .., fraction, whole])) = split else {
        return (app_data, None);
    };
    let cost = StampCost(u16::from_be_bytes([*whole, *fraction]));
    if cost > StampCost::CAP || !is_valid_stamp(material, stamp, StampCost::RECOGNISED) {
        return (app_data, None);
    }
    (rest, Some(cost))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_match_the_reference() {
        // RNS.Stamps.target_from_cost(), first 16 bytes.
        for (cost, reference) in [
            (0x0080, 0xb504_f333_c000_0000_0000_0000_0000_0000),
            (0x0800, 0x0100_0000_0000_0000_0000_0000_0000_0000),
            (0x0c80, 0x000b_504f_333c_0000_0000_0000_0000_0000),
            (0x0fcd, 0x0001_25e8_5711_8000_0000_0000_0000_0000),
            (0x1780, 0x0000_016a_09e6_6780_0000_0000_0000_0000),
            (0x1900, 0x0000_0080_0000_0000_0000_0000_0000_0000),
            (0x2800, 0x0000_0000_0100_0000_0000_0000_0000_0000_u128),
        ] {
            let target = StampCost(cost).target();
            assert!(target <= reference, "{cost:x}");
            assert!(reference - target <= reference >> 30, "{cost:x}");
        }
    }

    #[test]
    fn finds_stamps_and_gives_up_when_told() {
        let cost = StampCost(12 << 8);
        let stamp = find_stamp(b"material", cost, || true).unwrap().unwrap();
        assert!(is_valid_stamp(b"material", &stamp, cost));
        assert!(!is_valid_stamp(b"other", &stamp, StampCost(60 << 8)));
        let mut rounds = AtomicBool::new(true);
        let once = || rounds.swap(false, Ordering::Relaxed);
        assert_eq!(find_stamp(b"x", StampCost::CAP, once).unwrap(), None);
        assert!(!*rounds.get_mut());
    }

    #[test]
    fn link_keys_are_stamped_and_usable() {
        let dest = [3; TRUNCATED_HASH_LEN];
        let cost = StampCost(6 << 8);
        let keys = stamped_link_keys(&dest, cost, || true).unwrap().unwrap();
        let public = keys.public_identity();
        let material = [&dest[..], &public.ed25519_pub].concat();
        assert!(is_valid_stamp(&material, &public.x25519_pub, cost));
        let other = Identity::generate().unwrap();
        assert_eq!(
            keys.x25519_exchange(&other.public_identity().x25519_pub),
            other.x25519_exchange(&public.x25519_pub)
        );
    }

    #[test]
    fn extension_is_split_from_app_data() {
        let stamp = find_stamp(b"m", StampCost::RECOGNISED, || true)
            .unwrap()
            .unwrap();
        let extension = announce_extension(&stamp, StampCost::LINK_DEFAULT);
        assert_eq!(extension.get(16..), Some(&[0x80, 0x0c][..]));
        let data = [b"app", &extension[..]].concat();
        let (app, cost) = split_extension(b"m", &data);
        assert_eq!((app, cost), (&b"app"[..], Some(StampCost::LINK_DEFAULT)));
        assert_eq!(split_extension(b"m", b"app"), (&b"app"[..], None));
        let unrelated = [&[EXTENSION_MARKER; 1][..], &[0xFF; 17]].concat();
        assert_eq!(split_extension(b"m", &unrelated), (&unrelated[..], None));
    }
}
