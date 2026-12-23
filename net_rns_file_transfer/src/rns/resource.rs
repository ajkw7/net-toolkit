//! Reticulum `Resource` transfer: advertisement framing, hashmap updates,
//! windowed part requests, retransmission, timeouts, and delivery proofs.
//!
//! [`ResourceSender`] and [`ResourceReceiver`] are state machines without
//! any I/O or clock of their own: the caller feeds them decrypted packets and
//! the current time and transmits whatever they return. They follow the
//! behaviour of `RNS.Resource` in the reference implementation.

use crate::rns::crypto::{Token, TokenKey, fill_random, sha256};
use crate::rns::packet::{Context, DestinationType, Packet, PacketType};
use crate::rns::{
    HEADER_MAXSIZE, IFAC_MIN_SIZE, LINK_MDU, MTU, RnsError, RnsResult, TRUNCATED_HASH_LEN,
};
use rmpv::Value;
use std::collections::HashMap;
use std::io::Read;
use std::time::{Duration, Instant};

/// Resource SDU (maximum payload bytes per `RESOURCE` data packet).
pub const RESOURCE_SDU: usize = MTU - HEADER_MAXSIZE - IFAC_MIN_SIZE; // 464 bytes

/// Length of each part's truncated map hash.
pub const MAPHASH_LEN: usize = 4;

/// Length of the random nonce prefix prepended before encrypting a resource payload.
pub const RANDOM_PREFIX_LEN: usize = 4;

/// Window size in parts at the start of a transfer.
pub const WINDOW_INIT: usize = 4;
/// Smallest window a transfer shrinks to.
pub const WINDOW_MIN: usize = 2;
/// Largest window until a link has proven to be fast.
pub const WINDOW_MAX_SLOW: usize = 10;
/// Largest window on very slow links.
pub const WINDOW_MAX_VERY_SLOW: usize = 4;
/// Largest window in parts.
pub const WINDOW_MAX: usize = 75;

/// Advertisement bytes that are not hashmap.
const ADV_OVERHEAD: usize = 134;
/// Map hashes carried by one advertisement or hashmap update.
pub const HASHMAP_MAX_LEN: usize = (LINK_MDU - ADV_OVERHEAD) / MAPHASH_LEN;
/// Map hashes must be unique within any run of this many parts, because both
/// sides look parts up by map hash inside a sliding range of that size.
pub const COLLISION_GUARD_SIZE: usize = 2 * WINDOW_MAX + HASHMAP_MAX_LEN;

const WINDOW_FLEXIBILITY: usize = 4;
const FAST_RATE_THRESHOLD: u32 = 4;
const VERY_SLOW_RATE_THRESHOLD: u32 = 2;
/// Bytes per second above which a link counts as fast (50 kbit/s).
const RATE_FAST: f64 = 50_000.0 / 8.0;
/// Bytes per second below which a link counts as very slow (2 kbit/s).
const RATE_VERY_SLOW: f64 = 2_000.0 / 8.0;

const MAX_RETRIES: u32 = 16;
const MAX_ADV_RETRIES: u32 = 4;
const MAX_PROOF_RETRIES: u32 = 9;
const TRAFFIC_TIMEOUT_FACTOR: f64 = 6.0;
const PROOF_TIMEOUT_FACTOR: f64 = 3.0;
const PART_TIMEOUT_FACTOR: f64 = 4.0;
const PART_TIMEOUT_FACTOR_AFTER_RTT: f64 = 2.0;
const HMU_WAIT_FACTOR: f64 = 3.5;
const PROCESSING_GRACE: f64 = 1.0;
const PROOF_GRACE: f64 = 4.0;
const SENDER_GRACE: f64 = 10.0;
const RETRY_GRACE: f64 = 0.25;
const PER_RETRY_DELAY: f64 = 0.5;
/// Rough number of bytes exchanged while establishing a link.
const ESTABLISHMENT_COST: f64 = 250.0;
/// How long to wait for the very first part at most, as the speed of the link
/// is little more than a guess until then.
const MAX_FIRST_PART_WAIT: f64 = 10.0;
/// Upper bound on any single computed wait, so a bogus RTT cannot stall us.
const MAX_WAIT_SECS: f64 = 600.0;

const HASHMAP_NOT_EXHAUSTED: u8 = 0x00;
const HASHMAP_EXHAUSTED: u8 = 0xFF;
const HASHMAP_EMPTY: u8 = 0xFE;

/// Flag: payload is encrypted with the Link `TokenKey`.
pub const FLAG_ENCRYPTED: u8 = 0x01;
/// Flag: payload is bzip2-compressed.
pub const FLAG_COMPRESSED: u8 = 0x02;
/// Flag: payload is split across multiple RNS segments.
pub const FLAG_SPLIT: u8 = 0x04;
/// Flag: payload carries a Link `REQUEST`.
pub const FLAG_IS_REQUEST: u8 = 0x08;
/// Flag: payload carries a Link `RESPONSE`.
pub const FLAG_IS_RESPONSE: u8 = 0x10;
/// Flag: plaintext begins with `[3-byte BE metadata len || msgpack(metadata)]`.
pub const FLAG_HAS_METADATA: u8 = 0x20;

/// Maximum metadata blob length: what its 3-byte length prefix can express.
pub const MAX_METADATA_LEN: usize = 0xFF_FFFF;

fn wait(secs: f64) -> Duration {
    if secs.is_finite() {
        Duration::from_secs_f64(secs.clamp(0.0, MAX_WAIT_SECS))
    } else {
        Duration::from_secs_f64(MAX_WAIT_SECS)
    }
}

/// Wire-level `ResourceAdvertisement` msgpack dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceAdvertisement {
    /// Transfer size (encrypted bytes) of this segment.
    pub transfer_size: u64,
    /// Uncompressed size including any metadata prefix, over all segments.
    pub data_size: u64,
    /// Number of parts in this segment.
    pub parts_count: u64,
    /// SHA-256 of this segment's uncompressed data and `random_hash`.
    pub hash: [u8; 32],
    /// Random 4-byte value mixed into the resource and map hashes.
    pub random_hash: [u8; RANDOM_PREFIX_LEN],
    /// Hash of the first segment (equals `hash` for non-split resources).
    pub original_hash: [u8; 32],
    /// 1-based segment index.
    pub segment_index: u64,
    /// Total segments.
    pub total_segments: u64,
    /// Request id if this resource carries a Link request/response.
    pub request_id: Option<[u8; TRUNCATED_HASH_LEN]>,
    /// Bitfield flags (`FLAG_*`).
    pub flags: u8,
    /// The first [`HASHMAP_MAX_LEN`] concatenated map hashes, or empty.
    pub hashmap: Vec<u8>,
}

fn bytes_field<const N: usize>(value: &Value, name: &str) -> RnsResult<[u8; N]> {
    value
        .as_slice()
        .and_then(|b| <[u8; N]>::try_from(b).ok())
        .ok_or_else(|| {
            RnsError::Wire(format!(
                "ResourceAdvertisement field {name} must be {N} bytes"
            ))
        })
}

impl ResourceAdvertisement {
    /// Serializes this advertisement to msgpack bytes that fit one link packet.
    pub fn to_bytes(&self) -> RnsResult<Vec<u8>> {
        let full = self.encode(&self.hashmap)?;
        if full.len() <= LINK_MDU {
            return Ok(full);
        }
        // Too long: advertise without a hashmap, the receiver will ask for it.
        self.encode(&[])
    }

    fn encode(&self, hashmap: &[u8]) -> RnsResult<Vec<u8>> {
        let bin = |b: &[u8]| Value::Binary(b.to_vec());
        let map = Value::Map(vec![
            ("t".into(), self.transfer_size.into()),
            ("d".into(), self.data_size.into()),
            ("n".into(), self.parts_count.into()),
            ("h".into(), bin(&self.hash)),
            ("r".into(), bin(&self.random_hash)),
            ("o".into(), bin(&self.original_hash)),
            ("i".into(), self.segment_index.into()),
            ("l".into(), self.total_segments.into()),
            (
                "q".into(),
                self.request_id.as_ref().map_or(Value::Nil, |q| bin(q)),
            ),
            ("f".into(), self.flags.into()),
            ("m".into(), bin(hashmap)),
        ]);
        rmp_serde::to_vec(&map)
            .map_err(|e| RnsError::Wire(format!("failed to encode ResourceAdvertisement: {e}")))
    }

    /// Parses a msgpack-encoded `ResourceAdvertisement`.
    pub fn from_bytes(raw: &[u8]) -> RnsResult<Self> {
        let value: Value = rmp_serde::from_slice(raw)
            .map_err(|e| RnsError::Wire(format!("failed to decode ResourceAdvertisement: {e}")))?;
        let entries = value
            .as_map()
            .ok_or_else(|| RnsError::Wire("ResourceAdvertisement is not a map".into()))?;
        let get = |name: &str| {
            entries
                .iter()
                .find(|(k, _)| k.as_str() == Some(name))
                .map(|(_, v)| v)
                .ok_or_else(|| RnsError::Wire(format!("ResourceAdvertisement lacks field {name}")))
        };
        let uint = |name: &str| {
            get(name)?.as_u64().ok_or_else(|| {
                RnsError::Wire(format!(
                    "ResourceAdvertisement field {name} is not an unsigned integer"
                ))
            })
        };
        let hashmap = get("m")?
            .as_slice()
            .ok_or_else(|| RnsError::Wire("ResourceAdvertisement hashmap is not binary".into()))?
            .to_vec();
        let request_id = match get("q")? {
            Value::Nil => None,
            other => Some(bytes_field(other, "q")?),
        };
        let adv = Self {
            transfer_size: uint("t")?,
            data_size: uint("d")?,
            parts_count: uint("n")?,
            hash: bytes_field(get("h")?, "h")?,
            random_hash: bytes_field(get("r")?, "r")?,
            original_hash: bytes_field(get("o")?, "o")?,
            segment_index: uint("i")?,
            total_segments: uint("l")?,
            request_id,
            flags: u8::try_from(uint("f")?)
                .map_err(|_| RnsError::Wire("ResourceAdvertisement flags out of range".into()))?,
            hashmap,
        };
        adv.validate()?;
        Ok(adv)
    }

    fn validate(&self) -> RnsResult<()> {
        if self.parts_count == 0
            || self.parts_count != self.transfer_size.div_ceil(RESOURCE_SDU as u64)
        {
            return Err(RnsError::Wire(
                "ResourceAdvertisement parts_count does not match its transfer size".into(),
            ));
        }
        let first_segment = self.parts_count.min(HASHMAP_MAX_LEN as u64) as usize;
        if !self.hashmap.is_empty() && self.hashmap.len() != first_segment * MAPHASH_LEN {
            return Err(RnsError::Wire(
                "ResourceAdvertisement hashmap has the wrong length".into(),
            ));
        }
        if self.segment_index == 0 || self.segment_index > self.total_segments {
            return Err(RnsError::Wire(
                "ResourceAdvertisement segment index out of range".into(),
            ));
        }
        Ok(())
    }

    /// Whether the resource carries a metadata prefix.
    pub fn has_metadata(&self) -> bool {
        (self.flags & FLAG_HAS_METADATA) != 0
    }

    /// Whether the resource is encrypted.
    pub fn is_encrypted(&self) -> bool {
        (self.flags & FLAG_ENCRYPTED) != 0
    }

    /// Whether the resource is bzip2-compressed.
    pub fn is_compressed(&self) -> bool {
        (self.flags & FLAG_COMPRESSED) != 0
    }

    /// Whether the resource carries a Link request.
    pub fn is_request(&self) -> bool {
        self.request_id.is_some() && (self.flags & FLAG_IS_REQUEST) != 0
    }

    /// Whether the resource carries a Link response.
    pub fn is_response(&self) -> bool {
        self.request_id.is_some() && (self.flags & FLAG_IS_RESPONSE) != 0
    }
}

/// Computes the 4-byte map hash for a single encrypted resource part.
pub fn part_map_hash(part: &[u8], random_hash: &[u8; RANDOM_PREFIX_LEN]) -> [u8; MAPHASH_LEN] {
    let mut buf = Vec::with_capacity(part.len() + RANDOM_PREFIX_LEN);
    buf.extend_from_slice(part);
    buf.extend_from_slice(random_hash);
    let digest = sha256(&buf);
    let mut out = [0u8; MAPHASH_LEN];
    if let Some(src) = digest.get(..MAPHASH_LEN) {
        out.copy_from_slice(src);
    }
    out
}

/// Encodes optional metadata prefix `[3-byte BE len || msgpack(metadata)]` ahead of `data`.
pub fn prepend_metadata(metadata: Option<&rmpv::Value>, data: &[u8]) -> RnsResult<(bool, Vec<u8>)> {
    let Some(meta) = metadata else {
        return Ok((false, data.to_vec()));
    };
    let meta_bytes = rmp_serde::to_vec(meta)
        .map_err(|e| RnsError::Wire(format!("failed to encode resource metadata: {e}")))?;
    if meta_bytes.len() > MAX_METADATA_LEN {
        return Err(RnsError::Limit(
            "resource metadata exceeds its 3-byte length".into(),
        ));
    }
    let len = meta_bytes.len() as u32;
    let mut out = Vec::with_capacity(3 + meta_bytes.len() + data.len());
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.extend_from_slice(&meta_bytes);
    out.extend_from_slice(data);
    Ok((true, out))
}

/// Extracts an optional metadata prefix `[3-byte BE len || msgpack(metadata)]`.
pub fn strip_metadata(
    has_metadata: bool,
    plain: &[u8],
) -> RnsResult<(Option<rmpv::Value>, Vec<u8>)> {
    if !has_metadata {
        return Ok((None, plain.to_vec()));
    }
    if plain.len() < 3 {
        return Err(RnsError::Wire("resource metadata header truncated".into()));
    }
    let b0 = usize::from(plain.first().copied().unwrap_or(0));
    let b1 = usize::from(plain.get(1).copied().unwrap_or(0));
    let b2 = usize::from(plain.get(2).copied().unwrap_or(0));
    let meta_len = (b0 << 16) | (b1 << 8) | b2;
    if meta_len > MAX_METADATA_LEN || 3 + meta_len > plain.len() {
        return Err(RnsError::Wire(
            "resource metadata length out of bounds".into(),
        ));
    }
    let meta_slice = plain
        .get(3..3 + meta_len)
        .ok_or_else(|| RnsError::Wire("missing metadata slice".into()))?;
    let meta: rmpv::Value = rmp_serde::from_slice(meta_slice)
        .map_err(|e| RnsError::Wire(format!("failed to decode resource metadata: {e}")))?;
    let payload = plain
        .get(3 + meta_len..)
        .ok_or_else(|| RnsError::Wire("missing payload after metadata".into()))?
        .to_vec();
    Ok((Some(meta), payload))
}

/// Decompresses a bzip2 payload while strictly enforcing `max_size`.
pub fn decompress_bz2_bounded(compressed: &[u8], max_size: u64) -> RnsResult<Vec<u8>> {
    let decoder = bzip2_rs::DecoderReader::new(compressed);
    let mut out = Vec::new();
    let limit = max_size.saturating_add(1);
    decoder
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|e| RnsError::Wire(format!("bzip2 decompression failed: {e}")))?;
    if (out.len() as u64) > max_size {
        return Err(RnsError::Limit(format!(
            "decompressed resource exceeded max size {max_size}"
        )));
    }
    Ok(out)
}

fn link_packet(
    link_id: [u8; TRUNCATED_HASH_LEN],
    packet_type: PacketType,
    context: Context,
    data: Vec<u8>,
) -> Packet {
    Packet::new_header1(DestinationType::Link, packet_type, link_id, context, data)
}

/// Computes the delivery proof for a resource segment.
fn proof_for(body: &[u8], hash: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(body.len() + hash.len());
    input.extend_from_slice(body);
    input.extend_from_slice(hash);
    sha256(&input)
}

/// The packet proving that the resource `hash` was received intact.
fn proof_packet(link_id: [u8; TRUNCATED_HASH_LEN], hash: &[u8; 32], proof: &[u8; 32]) -> Packet {
    let mut payload = Vec::with_capacity(64);
    payload.extend_from_slice(hash);
    payload.extend_from_slice(proof);
    link_packet(link_id, PacketType::Proof, Context::ResourcePrf, payload)
}

/// Splits `encrypted` into parts and computes their map hashes. Returns `None`
/// if two parts within [`COLLISION_GUARD_SIZE`] of each other share a map
/// hash, which would make them indistinguishable to the receiver.
fn build_hashmap(
    encrypted: &[u8],
    random_hash: &[u8; RANDOM_PREFIX_LEN],
) -> Option<Vec<[u8; MAPHASH_LEN]>> {
    let mut hashes = Vec::with_capacity(encrypted.len().div_ceil(RESOURCE_SDU));
    let mut last_seen: HashMap<[u8; MAPHASH_LEN], usize> = HashMap::new();
    for (idx, part) in encrypted.chunks(RESOURCE_SDU).enumerate() {
        let mh = part_map_hash(part, random_hash);
        if let Some(prev) = last_seen.insert(mh, idx)
            && idx - prev <= COLLISION_GUARD_SIZE
        {
            return None;
        }
        hashes.push(mh);
    }
    Some(hashes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SenderPhase {
    Advertised,
    Transferring,
    AwaitingProof,
}

/// What a [`ResourceSender`] wants done after its timers were checked.
#[derive(Debug)]
pub enum SenderPoll {
    /// Nothing is due.
    Idle,
    /// The advertisement went unanswered and should be sent again.
    Readvertise,
    /// Ask the receiver to repeat its proof by sending this packet.
    QueryProof(Packet),
    /// The receiver stopped responding.
    TimedOut,
}

/// Sending side of an in-flight Reticulum `Resource`.
pub struct ResourceSender {
    /// Target link id.
    pub link_id: [u8; TRUNCATED_HASH_LEN],
    /// Resource hash.
    pub hash: [u8; 32],
    /// Advertisement describing this resource.
    pub advertisement: ResourceAdvertisement,
    encrypted: Vec<u8>,
    map_hashes: Vec<[u8; MAPHASH_LEN]>,
    expected_proof: [u8; 32],
    sent: Vec<bool>,
    sent_count: usize,
    /// Lowest part index the receiver may still ask for.
    receiver_min_height: usize,
    phase: SenderPhase,
    retries_left: u32,
    last_activity: Instant,
    rtt: f64,
}

impl ResourceSender {
    /// Prepares a new `ResourceSender` from raw `data`, optional `metadata`, and `link_key`.
    pub fn prepare(
        link_id: [u8; TRUNCATED_HASH_LEN],
        link_key: &TokenKey,
        data: &[u8],
        metadata: Option<&Value>,
        extra_flags: u8,
        request_id: Option<[u8; TRUNCATED_HASH_LEN]>,
        rtt: f64,
    ) -> RnsResult<Self> {
        let (has_meta, body) = prepend_metadata(metadata, data)?;
        let mut plaintext = vec![0u8; RANDOM_PREFIX_LEN];
        fill_random(&mut plaintext)?;
        plaintext.extend_from_slice(&body);
        let encrypted = Token::encrypt(link_key, &plaintext)?;

        let (random_hash, map_hashes) = loop {
            let mut candidate = [0u8; RANDOM_PREFIX_LEN];
            fill_random(&mut candidate)?;
            if let Some(hashes) = build_hashmap(&encrypted, &candidate) {
                break (candidate, hashes);
            }
        };
        let mut hash_input = body.clone();
        hash_input.extend_from_slice(&random_hash);
        let hash = sha256(&hash_input);

        let mut flags = FLAG_ENCRYPTED | extra_flags;
        if has_meta {
            flags |= FLAG_HAS_METADATA;
        }
        let parts_count = map_hashes.len();
        let advertisement = ResourceAdvertisement {
            transfer_size: encrypted.len() as u64,
            data_size: body.len() as u64,
            parts_count: parts_count as u64,
            hash,
            random_hash,
            original_hash: hash,
            segment_index: 1,
            total_segments: 1,
            request_id,
            flags,
            hashmap: map_hashes
                .iter()
                .take(HASHMAP_MAX_LEN)
                .flatten()
                .copied()
                .collect(),
        };
        Ok(Self {
            link_id,
            hash,
            advertisement,
            expected_proof: proof_for(&body, &hash),
            encrypted,
            map_hashes,
            sent: vec![false; parts_count],
            sent_count: 0,
            receiver_min_height: 0,
            phase: SenderPhase::Advertised,
            retries_left: MAX_ADV_RETRIES,
            last_activity: Instant::now(),
            rtt,
        })
    }

    /// Number of parts in this resource.
    pub fn parts_count(&self) -> usize {
        self.map_hashes.len()
    }

    /// Fraction of the parts sent at least once, in `0.0..=1.0`.
    pub fn progress(&self) -> f64 {
        (self.sent_count as f64) / (self.map_hashes.len().max(1) as f64)
    }

    /// Builds the `RESOURCE_ADV` packet for this resource.
    pub fn build_adv_packet(&self, link_key: &TokenKey) -> RnsResult<Packet> {
        let enc = Token::encrypt(link_key, &self.advertisement.to_bytes()?)?;
        Ok(link_packet(
            self.link_id,
            PacketType::Data,
            Context::ResourceAdv,
            enc,
        ))
    }

    fn part_packet(&self, idx: usize) -> Option<Packet> {
        let start = idx.checked_mul(RESOURCE_SDU)?;
        let end = (start + RESOURCE_SDU).min(self.encrypted.len());
        let part = self.encrypted.get(start..end)?;
        Some(link_packet(
            self.link_id,
            PacketType::Data,
            Context::Resource,
            part.to_vec(),
        ))
    }

    /// Returns the hash of the resource that a decrypted `RESOURCE_REQ` is about.
    pub fn requested_resource(plain: &[u8]) -> Option<[u8; 32]> {
        let start = match plain.first()? {
            &HASHMAP_EXHAUSTED => 1 + MAPHASH_LEN,
            _ => 1,
        };
        plain.get(start..start + 32)?.try_into().ok()
    }

    /// Handles a decrypted `RESOURCE_REQ`, returning the packets to transmit.
    /// An error means the receiver is out of step and the transfer is lost.
    pub fn handle_request(
        &mut self,
        plain: &[u8],
        link_key: &TokenKey,
        now: Instant,
    ) -> RnsResult<Vec<Packet>> {
        let kind = plain.first().copied().unwrap_or(HASHMAP_NOT_EXHAUSTED);
        let exhausted = kind == HASHMAP_EXHAUSTED;
        let hashes_start = 1 + if exhausted { MAPHASH_LEN } else { 0 } + 32;
        let requested = plain
            .get(hashes_start..)
            .ok_or_else(|| RnsError::Wire("resource request truncated".into()))?;

        self.last_activity = now;
        self.retries_left = MAX_PROOF_RETRIES;
        if self.phase == SenderPhase::Advertised {
            self.phase = SenderPhase::Transferring;
        }

        let mut out = Vec::new();
        let scope_start = self.receiver_min_height;
        let scope_end = (scope_start + COLLISION_GUARD_SIZE).min(self.map_hashes.len());
        for wanted in requested
            .as_chunks::<MAPHASH_LEN>()
            .0
            .iter()
            .take(WINDOW_MAX)
        {
            let found = self
                .map_hashes
                .get(scope_start..scope_end)
                .and_then(|scope| scope.iter().position(|mh| mh == wanted));
            let Some(idx) = found.map(|pos| scope_start + pos) else {
                continue;
            };
            let Some(pkt) = self.part_packet(idx) else {
                continue;
            };
            out.push(pkt);
            if let Some(sent) = self.sent.get_mut(idx)
                && !*sent
            {
                *sent = true;
                self.sent_count += 1;
            }
        }

        if exhausted || kind == HASHMAP_EMPTY {
            let segment = if exhausted {
                self.next_hashmap_segment(plain, scope_start, scope_end)?
            } else {
                0
            };
            out.push(self.hashmap_update(segment, link_key)?);
        }
        if self.sent_count == self.map_hashes.len() {
            self.phase = SenderPhase::AwaitingProof;
        }
        Ok(out)
    }

    /// Finds which hashmap segment follows the last map hash the receiver has.
    fn next_hashmap_segment(
        &mut self,
        plain: &[u8],
        scope_start: usize,
        scope_end: usize,
    ) -> RnsResult<usize> {
        let last_known = plain.get(1..=MAPHASH_LEN);
        let height = self
            .map_hashes
            .get(scope_start..scope_end)
            .and_then(|scope| {
                scope
                    .iter()
                    .position(|mh| Some(mh.as_slice()) == last_known)
            })
            .map(|pos| scope_start + pos + 1)
            .filter(|h| h.is_multiple_of(HASHMAP_MAX_LEN) && *h < self.map_hashes.len())
            .ok_or_else(|| RnsError::Wire("resource hashmap request out of sequence".into()))?;
        self.receiver_min_height = height.saturating_sub(1 + WINDOW_MAX);
        Ok(height / HASHMAP_MAX_LEN)
    }

    fn hashmap_update(&self, segment: usize, link_key: &TokenKey) -> RnsResult<Packet> {
        let hashmap: Vec<u8> = self
            .map_hashes
            .iter()
            .skip(segment * HASHMAP_MAX_LEN)
            .take(HASHMAP_MAX_LEN)
            .flatten()
            .copied()
            .collect();
        let update = Value::Array(vec![Value::from(segment as u64), Value::Binary(hashmap)]);
        let packed = rmp_serde::to_vec(&update)
            .map_err(|e| RnsError::Wire(format!("failed to encode hashmap update: {e}")))?;
        let mut plain = self.hash.to_vec();
        plain.extend_from_slice(&packed);
        Ok(link_packet(
            self.link_id,
            PacketType::Data,
            Context::ResourceHmu,
            Token::encrypt(link_key, &plain)?,
        ))
    }

    /// Verifies a `RESOURCE_PRF` payload (`resource_hash(32) || proof(32)`).
    pub fn verify_proof(&self, payload: &[u8]) -> bool {
        payload.len() == 64
            && payload.get(..32) == Some(&self.hash[..])
            && payload.get(32..) == Some(&self.expected_proof[..])
    }

    /// Checks this transfer's timers.
    pub fn poll(&mut self, now: Instant) -> SenderPoll {
        let idle = now.saturating_duration_since(self.last_activity);
        match self.phase {
            SenderPhase::Advertised => {
                if idle < wait(self.rtt * TRAFFIC_TIMEOUT_FACTOR + PROCESSING_GRACE) {
                    return SenderPoll::Idle;
                }
                if self.retries_left == 0 {
                    return SenderPoll::TimedOut;
                }
                self.retries_left -= 1;
                self.last_activity = now;
                SenderPoll::Readvertise
            }
            SenderPhase::Transferring => {
                let retries = f64::from(MAX_RETRIES);
                let backoff = PER_RETRY_DELAY * retries * (retries + 1.0) / 2.0;
                let limit = self.rtt * TRAFFIC_TIMEOUT_FACTOR * retries + SENDER_GRACE + backoff;
                if idle < wait(limit) {
                    SenderPoll::Idle
                } else {
                    SenderPoll::TimedOut
                }
            }
            SenderPhase::AwaitingProof => {
                if idle < wait(self.rtt * PROOF_TIMEOUT_FACTOR + PROOF_GRACE) {
                    return SenderPoll::Idle;
                }
                if self.retries_left == 0 {
                    return SenderPoll::TimedOut;
                }
                self.retries_left -= 1;
                self.last_activity = now;
                let proof = proof_packet(self.link_id, &self.hash, &self.expected_proof);
                SenderPoll::QueryProof(link_packet(
                    self.link_id,
                    PacketType::Data,
                    Context::CacheRequest,
                    proof.full_hash().to_vec(),
                ))
            }
        }
    }
}

/// One verified resource segment.
#[derive(Debug, Clone)]
pub struct CompletedSegment {
    /// The advertisement it was announced with.
    pub advertisement: ResourceAdvertisement,
    /// Decrypted, decompressed bytes, still including any metadata prefix.
    pub body: Vec<u8>,
    /// The `RESOURCE_PRF` packet acknowledging it.
    pub proof: Packet,
}

/// A complete resource, assembled from all of its segments.
#[derive(Debug, Clone)]
pub struct CompletedResource {
    /// Hash of the (first segment of the) resource.
    pub hash: [u8; 32],
    /// Optional decoded metadata.
    pub metadata: Option<Value>,
    /// Verified payload bytes.
    pub data: Vec<u8>,
    /// Advertisement flags.
    pub flags: u8,
    /// Optional request id.
    pub request_id: Option<[u8; TRUNCATED_HASH_LEN]>,
}

/// Joins the segments of a split resource. A resource with a single segment
/// passes straight through.
#[derive(Debug)]
pub struct SegmentAssembly {
    first: ResourceAdvertisement,
    received: u64,
    body: Vec<u8>,
    last_activity: Instant,
}

impl SegmentAssembly {
    /// Starts an assembly for the resource whose first segment is `adv`.
    pub fn new(adv: &ResourceAdvertisement, now: Instant) -> RnsResult<Self> {
        if adv.segment_index != 1 {
            return Err(RnsError::Wire(
                "split resource does not start with its first segment".into(),
            ));
        }
        Ok(Self {
            first: adv.clone(),
            received: 0,
            body: Vec::new(),
            last_activity: now,
        })
    }

    /// Whether `adv` announces the segment this assembly needs next.
    pub fn expects(&self, adv: &ResourceAdvertisement) -> bool {
        adv.segment_index == self.received + 1
            && adv.total_segments == self.first.total_segments
            && adv.data_size == self.first.data_size
            && (adv.segment_index == 1 || adv.original_hash == self.first.original_hash)
    }

    /// Time since the last segment was completed.
    pub fn idle(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.last_activity)
    }

    /// Adds the next segment, returning the whole resource after the last one.
    pub fn push(
        &mut self,
        adv: &ResourceAdvertisement,
        body: &[u8],
        now: Instant,
    ) -> RnsResult<Option<CompletedResource>> {
        let total = self.body.len() as u64 + body.len() as u64;
        if !self.expects(adv) || total > self.first.data_size {
            return Err(RnsError::Wire("unexpected resource segment".into()));
        }
        self.body.extend_from_slice(body);
        self.received += 1;
        self.last_activity = now;
        if self.received < self.first.total_segments {
            return Ok(None);
        }
        if total != self.first.data_size {
            return Err(RnsError::Wire(
                "resource size differs from its advertisement".into(),
            ));
        }
        let (metadata, data) = strip_metadata(self.first.has_metadata(), &self.body)?;
        Ok(Some(CompletedResource {
            hash: self.first.original_hash,
            metadata,
            data,
            flags: self.first.flags,
            request_id: self.first.request_id,
        }))
    }
}

/// Outcome of feeding one `RESOURCE` packet to a [`ResourceReceiver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartOutcome {
    /// Not a part this resource is waiting for.
    Ignored,
    /// Stored; more requested parts are still in flight.
    Stored,
    /// Stored, and this plaintext should now be sent as a `RESOURCE_REQ`.
    Request(Vec<u8>),
    /// All parts have arrived.
    Complete,
}

/// What a [`ResourceReceiver`] wants done after its timers were checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiverPoll {
    /// Nothing is due.
    Idle,
    /// Send this plaintext as a `RESOURCE_REQ`.
    Request(Vec<u8>),
    /// The sender stopped responding.
    TimedOut,
}

/// Flow-control state carried from one resource to the next on the same link.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinkPace {
    window: usize,
    window_max: usize,
    /// Expected bytes per second in flight.
    rate: f64,
}

/// Receiving side of an in-flight Reticulum `Resource` segment.
pub struct ResourceReceiver {
    /// Target link id.
    pub link_id: [u8; TRUNCATED_HASH_LEN],
    /// Advertisement describing the incoming segment.
    pub adv: ResourceAdvertisement,
    /// Known map hashes; grows with every hashmap update.
    map_hashes: Vec<[u8; MAPHASH_LEN]>,
    parts: Vec<Option<Vec<u8>>>,
    received_count: usize,
    /// Index of the first part not received yet.
    next_missing: usize,
    outstanding: usize,
    waiting_for_hashmap: bool,
    window: usize,
    window_min: usize,
    window_max: usize,
    fast_rounds: u32,
    very_slow_rounds: u32,
    /// Expected bytes per second in flight.
    rate: f64,
    round_started: Instant,
    round_bytes: usize,
    any_part_received: bool,
    last_activity: Instant,
    retries_left: u32,
}

impl ResourceReceiver {
    /// Creates a new `ResourceReceiver` from a validated `ResourceAdvertisement`
    /// announcing at most `max_data_size` bytes. `rtt` is the link's round-trip
    /// time in seconds; `pace` what an earlier resource on the link learned.
    pub fn from_adv(
        link_id: [u8; TRUNCATED_HASH_LEN],
        adv: ResourceAdvertisement,
        max_data_size: u64,
        rtt: f64,
        pace: Option<LinkPace>,
        now: Instant,
    ) -> RnsResult<Self> {
        // Encryption adds the random prefix, IV, HMAC, and padding; and bzip2
        // is only used where it shrinks the data.
        let max_transfer = max_data_size.saturating_add(128);
        if adv.data_size > max_data_size || adv.transfer_size > max_transfer {
            return Err(RnsError::Limit(format!(
                "resource size {} exceeds max {max_data_size}",
                adv.data_size.max(adv.transfer_size)
            )));
        }
        adv.validate()?;
        let map_hashes = adv.hashmap.as_chunks::<MAPHASH_LEN>().0.to_vec();
        let parts_count = adv.parts_count as usize;
        let pace = pace.unwrap_or(LinkPace {
            window: WINDOW_INIT,
            window_max: WINDOW_MAX_SLOW,
            rate: ESTABLISHMENT_COST / rtt.max(0.001),
        });
        Ok(Self {
            link_id,
            adv,
            map_hashes,
            parts: vec![None; parts_count],
            received_count: 0,
            next_missing: 0,
            outstanding: 0,
            waiting_for_hashmap: false,
            window: pace.window.clamp(WINDOW_MIN, WINDOW_MAX),
            window_min: WINDOW_MIN,
            window_max: pace.window_max.clamp(WINDOW_MIN, WINDOW_MAX),
            fast_rounds: 0,
            very_slow_rounds: 0,
            rate: pace.rate,
            round_started: now,
            round_bytes: 0,
            any_part_received: false,
            last_activity: now,
            retries_left: MAX_RETRIES,
        })
    }

    /// Returns completion fraction in `0.0..=1.0`.
    pub fn progress(&self) -> f64 {
        (self.received_count as f64) / (self.parts.len().max(1) as f64)
    }

    /// Returns `true` when all parts have arrived.
    pub fn is_complete(&self) -> bool {
        self.received_count >= self.parts.len()
    }

    /// Flow-control state to seed the link's next resource with.
    pub fn pace(&self) -> LinkPace {
        LinkPace {
            window: self.window,
            window_max: self.window_max,
            rate: self.rate,
        }
    }

    /// Builds the next `RESOURCE_REQ` plaintext: up to a window of missing
    /// parts, plus a request for more hashmap if the known part of it ends
    /// inside the window.
    pub fn next_request(&mut self, now: Instant) -> Vec<u8> {
        let mut wanted = Vec::new();
        let mut count = 0usize;
        let mut kind = HASHMAP_NOT_EXHAUSTED;
        for idx in self.next_missing..(self.next_missing + self.window).min(self.parts.len()) {
            if !matches!(self.parts.get(idx), Some(None)) {
                continue;
            }
            if let Some(mh) = self.map_hashes.get(idx) {
                wanted.extend_from_slice(mh);
                count += 1;
            } else {
                kind = HASHMAP_EXHAUSTED;
                break;
            }
        }
        let mut plain = Vec::with_capacity(1 + MAPHASH_LEN + 32 + wanted.len());
        if let Some(last) = self.map_hashes.last() {
            plain.push(kind);
            if kind == HASHMAP_EXHAUSTED {
                plain.extend_from_slice(last);
            }
        } else {
            kind = HASHMAP_EMPTY;
            plain.push(kind);
        }
        plain.extend_from_slice(&self.adv.hash);
        plain.extend_from_slice(&wanted);

        self.waiting_for_hashmap = kind != HASHMAP_NOT_EXHAUSTED;
        self.outstanding = count;
        self.round_started = now;
        self.round_bytes = 0;
        self.last_activity = now;
        plain
    }

    /// The request to send again when the sender repeats its advertisement,
    /// which shows that it has not received any yet.
    pub fn repeat_first_request(&mut self, now: Instant) -> Option<Vec<u8>> {
        (!self.any_part_received).then(|| self.next_request(now))
    }

    /// Handles a decrypted `RESOURCE_HMU` (without its leading resource hash).
    /// Returns the next `RESOURCE_REQ` plaintext if one is due.
    pub fn handle_hashmap_update(
        &mut self,
        packed: &[u8],
        now: Instant,
    ) -> RnsResult<Option<Vec<u8>>> {
        let bad = || RnsError::Wire("invalid resource hashmap update".into());
        let value: Value = rmp_serde::from_slice(packed).map_err(|_| bad())?;
        let (segment, hashmap) = match value.as_array().map(Vec::as_slice) {
            Some([segment, hashmap]) => (
                segment.as_u64().ok_or_else(bad)?,
                hashmap.as_slice().ok_or_else(bad)?,
            ),
            _ => return Err(bad()),
        };
        let known = self.map_hashes.len();
        if !self.waiting_for_hashmap || segment != (known / HASHMAP_MAX_LEN) as u64 {
            return Ok(None); // a repeat of an update we already have
        }
        let (hashes, rest) = hashmap.as_chunks::<MAPHASH_LEN>();
        let expected = (self.parts.len() - known).min(HASHMAP_MAX_LEN);
        if !rest.is_empty() || hashes.len() != expected {
            return Err(bad());
        }
        self.map_hashes.extend_from_slice(hashes);
        self.waiting_for_hashmap = false;
        self.last_activity = now;
        self.retries_left = MAX_RETRIES;
        Ok((self.outstanding == 0).then(|| self.next_request(now)))
    }

    /// Accepts one incoming `RESOURCE` data part.
    pub fn receive_part(&mut self, part: &[u8], now: Instant) -> PartOutcome {
        let mh = part_map_hash(part, &self.adv.random_hash);
        let found = self
            .map_hashes
            .iter()
            .enumerate()
            .skip(self.next_missing)
            .take(WINDOW_MAX)
            .find(|(_, known)| **known == mh)
            .map(|(idx, _)| idx);
        let Some(slot) = found.and_then(|idx| self.parts.get_mut(idx)) else {
            return PartOutcome::Ignored;
        };
        if slot.is_some() {
            return PartOutcome::Ignored;
        }
        *slot = Some(part.to_vec());
        self.received_count += 1;
        self.round_bytes += part.len();
        self.outstanding = self.outstanding.saturating_sub(1);
        self.any_part_received = true;
        self.last_activity = now;
        self.retries_left = MAX_RETRIES;
        while matches!(self.parts.get(self.next_missing), Some(Some(_))) {
            self.next_missing += 1;
        }

        if self.is_complete() {
            return PartOutcome::Complete;
        }
        if self.outstanding > 0 {
            return PartOutcome::Stored;
        }
        self.finish_round(now);
        if self.waiting_for_hashmap {
            return PartOutcome::Stored;
        }
        PartOutcome::Request(self.next_request(now))
    }

    /// Adjusts the window after every part of a request has arrived.
    fn finish_round(&mut self, now: Instant) {
        if self.window < self.window_max {
            self.window += 1;
            if self.window - self.window_min >= WINDOW_FLEXIBILITY {
                self.window_min += 1;
            }
        }
        let secs = now
            .saturating_duration_since(self.round_started)
            .as_secs_f64()
            .max(0.000_1);
        self.rate = (self.round_bytes as f64) / secs;
        if self.rate > RATE_FAST {
            self.fast_rounds += 1;
            if self.fast_rounds >= FAST_RATE_THRESHOLD {
                self.window_max = WINDOW_MAX;
            }
        } else if self.rate < RATE_VERY_SLOW && self.fast_rounds == 0 {
            self.very_slow_rounds += 1;
            if self.very_slow_rounds >= VERY_SLOW_RATE_THRESHOLD {
                self.window_max = WINDOW_MAX_VERY_SLOW;
                self.window = self.window.min(self.window_max);
                self.window_min = self.window_min.min(self.window);
            }
        }
    }

    /// Checks this transfer's timers.
    pub fn poll(&mut self, now: Instant) -> ReceiverPoll {
        if self.is_complete() {
            return ReceiverPoll::Idle;
        }
        let rate = self.rate.max(1.0);
        let sdu = RESOURCE_SDU as f64;
        let in_flight = if self.any_part_received {
            PART_TIMEOUT_FACTOR_AFTER_RTT * (self.outstanding as f64) * sdu / rate
        } else {
            let guess = PART_TIMEOUT_FACTOR * (self.outstanding.max(3) as f64) * sdu / rate;
            guess.min(MAX_FIRST_PART_WAIT)
        };
        let hashmap = if self.waiting_for_hashmap {
            HMU_WAIT_FACTOR * sdu / rate
        } else {
            0.0
        };
        let retries_used = f64::from(MAX_RETRIES - self.retries_left);
        let limit = in_flight + hashmap + RETRY_GRACE + retries_used * PER_RETRY_DELAY;
        if now.saturating_duration_since(self.last_activity) < wait(limit) {
            return ReceiverPoll::Idle;
        }
        if self.retries_left == 0 {
            return ReceiverPoll::TimedOut;
        }
        self.retries_left -= 1;
        if self.window > self.window_min {
            self.window -= 1;
        }
        if self.window_max > self.window_min {
            self.window_max -= 1;
        }
        ReceiverPoll::Request(self.next_request(now))
    }

    /// Decrypts, decompresses, and verifies the completed segment.
    pub fn finalize(&self, link_key: &TokenKey, max_data_size: u64) -> RnsResult<CompletedSegment> {
        let mut transferred = Vec::with_capacity(self.received_count * RESOURCE_SDU);
        for slot in &self.parts {
            let part = slot
                .as_ref()
                .ok_or_else(|| RnsError::Wire("resource is not yet complete".into()))?;
            transferred.extend_from_slice(part);
        }
        let plain = if self.adv.is_encrypted() {
            Token::decrypt(link_key, &transferred)?
        } else {
            transferred
        };
        let payload = plain
            .get(RANDOM_PREFIX_LEN..)
            .ok_or_else(|| RnsError::Wire("resource lacks its random prefix".into()))?;
        let body = if self.adv.is_compressed() {
            decompress_bz2_bounded(payload, max_data_size.min(self.adv.data_size))?
        } else {
            payload.to_vec()
        };

        let mut hash_input = body.clone();
        hash_input.extend_from_slice(&self.adv.random_hash);
        if sha256(&hash_input) != self.adv.hash {
            return Err(RnsError::Crypto("resource SHA-256 mismatch".into()));
        }
        let proof = proof_for(&body, &self.adv.hash);
        Ok(CompletedSegment {
            advertisement: self.adv.clone(),
            proof: proof_packet(self.link_id, &self.adv.hash, &proof),
            body,
        })
    }
}

/// Fuzzing entrypoint for `ResourceAdvertisement` msgpack parsing.
#[cfg(fuzzing)]
pub fn fuzz_parse_resource_adv(raw: &[u8]) {
    let _ = ResourceAdvertisement::from_bytes(raw);
}

#[cfg(test)]
mod tests;
