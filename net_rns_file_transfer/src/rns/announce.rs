//! Reticulum `ANNOUNCE` payload builder, Ed25519 verifier, and bounded recall cache.

use crate::rns::crypto::{Identity, PublicIdentity, destination_hash, fill_random, name_hash};
use crate::rns::interface::RouteId;
use crate::rns::stamp::{StampCost, announce_material, split_extension};
use crate::rns::{
    NAME_HASH_LEN, PUBLIC_KEY_LEN, RANDOM_HASH_LEN, RATCHET_KEY_LEN, RnsError, RnsResult,
    SIGNATURE_LEN, TRUNCATED_HASH_LEN,
};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Length of the emission time that ends an announce's random hash.
const EMITTED_LEN: usize = 5;

/// A path this old is replaced by whatever announce arrives next, so a peer
/// whose clock was set back becomes reachable again.
const PATH_EXPIRY: Duration = Duration::from_secs(1800);

/// Maximum number of recalled peer identities held in memory.
pub const MAX_RECALLED_IDENTITIES: usize = 4096;

/// How a destination can be reached, learned from the packet that announced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Path {
    /// Where the announce arrived.
    pub route: RouteId,
    /// The transport node that relayed it, if the destination is not a direct neighbour.
    pub transport_id: Option<[u8; TRUNCATED_HASH_LEN]>,
    /// Hop count of the announce.
    pub hops: u8,
}

/// An announced destination.
#[derive(Debug, Clone)]
pub struct KnownPeer {
    /// Verified identity of the destination.
    pub identity: PublicIdentity,
    /// Best known path to it.
    pub path: Path,
    /// Proof of work it asks of link requests, if it said so.
    pub link_cost: Option<StampCost>,
    emitted: u64,
    learned_at: Instant,
}

/// Verified contents of a Reticulum `ANNOUNCE` packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announce {
    /// Destination hash from the enclosing packet header.
    pub dest_hash: [u8; TRUNCATED_HASH_LEN],
    /// Verified public identity of the announcing peer.
    pub identity: PublicIdentity,
    /// 10-byte destination name hash.
    pub name_hash: [u8; NAME_HASH_LEN],
    /// 10-byte random nonce hash.
    pub random_hash: [u8; RANDOM_HASH_LEN],
    /// Optional 32-byte X25519 ratchet key (when `context_flag` is set).
    pub ratchet: Option<[u8; RATCHET_KEY_LEN]>,
    /// Optional application data attached to the announce.
    pub app_data: Option<Vec<u8>>,
    /// Proof of work the peer asks of link requests, if it said so.
    pub link_cost: Option<StampCost>,
}

impl Announce {
    /// When the announcing peer says it emitted this announce (Unix seconds).
    pub fn emitted(&self) -> u64 {
        self.random_hash
            .iter()
            .skip(RANDOM_HASH_LEN - EMITTED_LEN)
            .fold(0, |acc, b| (acc << 8) | u64::from(*b))
    }

    /// Builds and signs a new `ANNOUNCE` packet payload for `(app_name, aspects)`.
    pub fn build(
        identity: &Identity,
        app_name: &str,
        aspects: &[&str],
        app_data: Option<&[u8]>,
    ) -> RnsResult<([u8; TRUNCATED_HASH_LEN], Vec<u8>)> {
        let dest_hash = destination_hash(app_name, aspects, &identity.identity_hash());
        let nh = name_hash(app_name, aspects);
        // Five random bytes followed by the emission time, which transport
        // nodes compare to tell a newer announce from an older one.
        let mut random_hash = [0u8; RANDOM_HASH_LEN];
        fill_random(&mut random_hash)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        // Shifting out the top three bytes leaves the low 40 bits in front.
        for (dst, src) in random_hash
            .iter_mut()
            .skip(RANDOM_HASH_LEN - EMITTED_LEN)
            .zip((now << 24).to_be_bytes())
        {
            *dst = src;
        }

        let pub_bytes = identity.public_identity().to_bytes();
        let mut signed = Vec::with_capacity(
            TRUNCATED_HASH_LEN
                + PUBLIC_KEY_LEN
                + NAME_HASH_LEN
                + RANDOM_HASH_LEN
                + app_data.map_or(0, <[u8]>::len),
        );
        signed.extend_from_slice(&dest_hash);
        signed.extend_from_slice(&pub_bytes);
        signed.extend_from_slice(&nh);
        signed.extend_from_slice(&random_hash);
        if let Some(ad) = app_data {
            signed.extend_from_slice(ad);
        }
        let sig = identity.sign(&signed)?;

        let mut payload = Vec::with_capacity(
            PUBLIC_KEY_LEN
                + NAME_HASH_LEN
                + RANDOM_HASH_LEN
                + SIGNATURE_LEN
                + app_data.map_or(0, <[u8]>::len),
        );
        payload.extend_from_slice(&pub_bytes);
        payload.extend_from_slice(&nh);
        payload.extend_from_slice(&random_hash);
        payload.extend_from_slice(&sig);
        if let Some(ad) = app_data {
            payload.extend_from_slice(ad);
        }
        Ok((dest_hash, payload))
    }

    /// Parses and cryptographically verifies an `ANNOUNCE` payload.
    pub fn parse_and_verify(
        dest_hash: [u8; TRUNCATED_HASH_LEN],
        context_flag: bool,
        payload: &[u8],
    ) -> RnsResult<Self> {
        let ratchet_len = if context_flag { RATCHET_KEY_LEN } else { 0 };
        let min_len =
            PUBLIC_KEY_LEN + NAME_HASH_LEN + RANDOM_HASH_LEN + ratchet_len + SIGNATURE_LEN;
        if payload.len() < min_len {
            return Err(RnsError::Wire("announce payload truncated".into()));
        }

        let mut pos = 0usize;
        let pub_slice = payload
            .get(pos..pos + PUBLIC_KEY_LEN)
            .ok_or_else(|| RnsError::Wire("missing announce pubkey".into()))?;
        let identity = PublicIdentity::from_bytes(pub_slice)?;
        pos += PUBLIC_KEY_LEN;

        let mut nh = [0u8; NAME_HASH_LEN];
        nh.copy_from_slice(
            payload
                .get(pos..pos + NAME_HASH_LEN)
                .ok_or_else(|| RnsError::Wire("missing announce name_hash".into()))?,
        );
        pos += NAME_HASH_LEN;

        let mut random_hash = [0u8; RANDOM_HASH_LEN];
        random_hash.copy_from_slice(
            payload
                .get(pos..pos + RANDOM_HASH_LEN)
                .ok_or_else(|| RnsError::Wire("missing announce random_hash".into()))?,
        );
        pos += RANDOM_HASH_LEN;

        let ratchet = if context_flag {
            let mut rk = [0u8; RATCHET_KEY_LEN];
            rk.copy_from_slice(
                payload
                    .get(pos..pos + RATCHET_KEY_LEN)
                    .ok_or_else(|| RnsError::Wire("missing announce ratchet".into()))?,
            );
            pos += RATCHET_KEY_LEN;
            Some(rk)
        } else {
            None
        };

        let sig = payload
            .get(pos..pos + SIGNATURE_LEN)
            .ok_or_else(|| RnsError::Wire("missing announce signature".into()))?;
        pos += SIGNATURE_LEN;

        let app_data = payload
            .get(pos..)
            .filter(|s| !s.is_empty())
            .map(<[u8]>::to_vec);

        let mut signed = Vec::with_capacity(
            TRUNCATED_HASH_LEN
                + PUBLIC_KEY_LEN
                + NAME_HASH_LEN
                + RANDOM_HASH_LEN
                + ratchet_len
                + app_data.as_ref().map_or(0, Vec::len),
        );
        signed.extend_from_slice(&dest_hash);
        signed.extend_from_slice(pub_slice);
        signed.extend_from_slice(&nh);
        signed.extend_from_slice(&random_hash);
        if let Some(rk) = &ratchet {
            signed.extend_from_slice(rk);
        }
        if let Some(ad) = &app_data {
            signed.extend_from_slice(ad);
        }

        identity.verify(&signed, sig)?;

        // Verify the destination hash actually binds to (name_hash, identity_hash).
        let mut expected_mat = [0u8; NAME_HASH_LEN + TRUNCATED_HASH_LEN];
        if let Some(dst) = expected_mat.get_mut(..NAME_HASH_LEN) {
            dst.copy_from_slice(&nh);
        }
        if let Some(dst) = expected_mat.get_mut(NAME_HASH_LEN..) {
            dst.copy_from_slice(&identity.identity_hash());
        }
        let expected_dest = crate::rns::crypto::truncated_hash(&expected_mat);
        if expected_dest != dest_hash {
            return Err(RnsError::Crypto(
                "announce destination_hash does not match identity".into(),
            ));
        }

        let material = announce_material(&dest_hash, &identity.to_bytes(), &nh);
        let (own_data, link_cost) =
            split_extension(&material, app_data.as_deref().unwrap_or_default());
        let app_data = (!own_data.is_empty()).then(|| own_data.to_vec());

        Ok(Self {
            dest_hash,
            identity,
            name_hash: nh,
            random_hash,
            ratchet,
            app_data,
            link_cost,
        })
    }
}

/// Bounded FIFO recall cache of announced destinations.
#[derive(Debug, Default)]
pub struct AnnounceCache {
    entries: HashMap<[u8; TRUNCATED_HASH_LEN], KnownPeer>,
    order: VecDeque<[u8; TRUNCATED_HASH_LEN]>,
}

impl AnnounceCache {
    /// Creates an empty recall cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a verified announce, evicting the oldest entry when
    /// [`MAX_RECALLED_IDENTITIES`] is reached. Returns whether the announce was
    /// new, as opposed to a copy of a known one that took another path.
    pub fn insert(&mut self, announce: &Announce, path: Path, now: Instant) -> bool {
        let peer = KnownPeer {
            identity: announce.identity.clone(),
            path,
            link_cost: announce.link_cost,
            emitted: announce.emitted(),
            learned_at: now,
        };
        if let Some(known) = self.entries.get_mut(&announce.dest_hash) {
            let expired = now.saturating_duration_since(known.learned_at) > PATH_EXPIRY;
            let newer = expired || peer.emitted > known.emitted;
            if newer || (peer.emitted == known.emitted && path.hops < known.path.hops) {
                *known = peer;
            }
            return newer;
        }
        while self.entries.len() >= MAX_RECALLED_IDENTITIES {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(announce.dest_hash);
        self.entries.insert(announce.dest_hash, peer);
        true
    }

    /// Recalls a previously announced destination.
    pub fn recall(&self, dest_hash: &[u8; TRUNCATED_HASH_LEN]) -> Option<&KnownPeer> {
        self.entries.get(dest_hash)
    }

    /// Returns the number of cached identities.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no identities are cached.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Fuzzing entrypoint for announce parsing and signature verification.
#[cfg(fuzzing)]
pub fn fuzz_parse_announce(
    dest_hash: [u8; TRUNCATED_HASH_LEN],
    context_flag: bool,
    payload: &[u8],
) {
    let _ = Announce::parse_and_verify(dest_hash, context_flag, payload);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn announce_build_verify_and_tamper() {
        let id = Identity::generate().unwrap();
        let (dest, payload) =
            Announce::build(&id, "net_file_transfer", &["transfer"], Some(b"v1")).unwrap();
        let parsed = Announce::parse_and_verify(dest, false, &payload).unwrap();
        assert_eq!(parsed.identity.identity_hash(), id.identity_hash());
        assert_eq!(parsed.app_data.as_deref(), Some(&b"v1"[..]));

        let mut bad = payload.clone();
        if let Some(b) = bad.last_mut() {
            *b ^= 0xFF;
        }
        assert!(Announce::parse_and_verify(dest, false, &bad).is_err());
    }

    fn announce(dest: u32, emitted: u64) -> Announce {
        let id = Identity::generate().unwrap();
        let (_, payload) = Announce::build(&id, "app", &["x"], None).unwrap();
        let dest_hash = destination_hash("app", &["x"], &id.identity_hash());
        let mut ann = Announce::parse_and_verify(dest_hash, false, &payload).unwrap();
        ann.dest_hash = [0; TRUNCATED_HASH_LEN];
        for (dst, src) in ann.dest_hash.iter_mut().zip(dest.to_be_bytes()) {
            *dst = src;
        }
        for (dst, src) in ann
            .random_hash
            .iter_mut()
            .skip(5)
            .zip((emitted << 24).to_be_bytes())
        {
            *dst = src;
        }
        ann
    }

    fn path(route: u64, hops: u8) -> Path {
        Path {
            route: RouteId(route),
            transport_id: None,
            hops,
        }
    }

    #[test]
    fn announce_carries_its_emission_time() {
        let id = Identity::generate().unwrap();
        let (dest, payload) = Announce::build(&id, "app", &["x"], None).unwrap();
        let ann = Announce::parse_and_verify(dest, false, &payload).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(now.abs_diff(ann.emitted()) <= 2);
    }

    #[test]
    fn cache_prefers_newer_then_shorter_paths() {
        let mut cache = AnnounceCache::new();
        let now = Instant::now();
        let dest = announce(1, 0).dest_hash;
        assert!(cache.insert(&announce(1, 100), path(1, 3), now));
        assert!(!cache.insert(&announce(1, 100), path(2, 1), now));
        assert_eq!(cache.recall(&dest).unwrap().path, path(2, 1));
        // A replayed old announce must not divert the path.
        assert!(!cache.insert(&announce(1, 50), path(3, 0), now));
        assert_eq!(cache.recall(&dest).unwrap().path, path(2, 1));
        assert!(cache.insert(&announce(1, 200), path(4, 5), now));
        assert_eq!(cache.recall(&dest).unwrap().path, path(4, 5));
        // Unless what we know is stale.
        let later = now + PATH_EXPIRY + Duration::from_secs(1);
        assert!(cache.insert(&announce(1, 50), path(3, 0), later));
    }

    #[test]
    fn cache_evicts_oldest_at_capacity() {
        let mut cache = AnnounceCache::new();
        let now = Instant::now();
        let mut ann = announce(0, 1);
        let first = ann.dest_hash;
        for i in 0..=(MAX_RECALLED_IDENTITIES as u32) {
            for (dst, src) in ann.dest_hash.iter_mut().zip(i.to_be_bytes()) {
                *dst = src;
            }
            cache.insert(&ann, path(0, 0), now);
        }
        assert_eq!(cache.len(), MAX_RECALLED_IDENTITIES);
        assert!(cache.recall(&first).is_none());
    }
}
