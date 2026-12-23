//! Dissects QUIC packets (RFC 9000 / RFC 9369):
//! - Cleartext long-header fields (version, type, DCID, SCID) and Version Negotiation.
//! - Coalesced QUIC packets inside a single UDP datagram (bounded to `MAX_COALESCED_PACKETS`).
//! - RFC 9001 / RFC 9369 Initial-packet decryption (QUIC v1 and QUIC v2).
//! - Decrypted Initial frame parsing (`PADDING`, `PING`, `ACK`, `CRYPTO`, `CONNECTION_CLOSE`)
//!   with bounded per-handshake `CRYPTO` stream reassembly feeding [`crate::tls`] for SNI,
//!   ALPN, ECH (`0xfe0d`), and JA4/JA4S extraction.
//! - Short-header (1-RTT) DCID tracking, RFC 9000 §9 connection migration recovery, and
//!   passive spin-bit RTT estimation (RFC 9000 §17.3.1).
//!
//! Handshake and 1-RTT packet payloads use negotiated TLS secrets not derivable from
//! cleartext on the wire and remain encrypted.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use crate::{
    cli::{Args, ProtocolFilter},
    clock::CaptureClock,
    colors,
    context::SniffContext,
    crypto_stream::CryptoStream,
    flow::{FlowKey, Protocol},
    quic_crypto::{self, InitialKeys, QUIC_VERSION_1, QUIC_VERSION_2},
    tls::{self, EchInfo},
    util::{hex_bytes, read_be_u32, sanitize_for_terminal},
};

const HEADER_FORM_LONG: u8 = 0x80;
/// Mandated `1` in both header forms (RFC 9000 §17.2/§17.3).
const FIXED_BIT: u8 = 0x40;
/// Short-header Spin Bit (RFC 9000 §17.3.1).
const SPIN_BIT: u8 = 0x20;
/// RFC 9000 §17.2: maximum connection ID length in v1/v2.
const MAX_CONNECTION_ID_LEN: usize = 20;
/// Maximum coalesced QUIC packets walked in a single UDP datagram.
const MAX_COALESCED_PACKETS: usize = 16;
/// Maximum frames parsed inside a single decrypted Initial payload, not
/// counting `PADDING`.
const MAX_FRAMES_PER_PACKET: usize = 256;
/// Maximum ACK ranges skipped inside a single ACK frame.
const MAX_ACK_RANGES: u64 = 128;
/// Memory all tracked handshakes may use together. Anyone can forge valid
/// Initial packets from any number of source addresses, so a limit for each
/// connection alone would not bound the total.
const MAX_HANDSHAKE_MEMORY: usize = 64 * 1024 * 1024;
/// Memory charged for a handshake on top of its buffered `CRYPTO` data.
const HANDSHAKE_OVERHEAD: usize = 512;
/// Handshakes remembered for one connection-table entry: clients may run
/// several connections to a server from a single socket.
const MAX_HANDSHAKES_PER_FLOW: usize = 4;
/// Sanity cap on passive spin-bit RTT samples.
const MAX_SPIN_RTT: Duration = Duration::from_secs(30);

const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_CONNECTIONS: usize = 100_000;
const MAX_TRACKED_CIDS: usize = 200_000;
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// The long-header packet types defined for QUIC v1/v2 (RFC 9000 / RFC 9369).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LongPacketType {
    /// Initial handshake packet.
    Initial,
    /// 0-RTT early application data packet.
    ZeroRtt,
    /// TLS Handshake packet.
    Handshake,
    /// Address-validation Retry packet.
    Retry,
}

impl LongPacketType {
    fn from_bits(bits: u8, version: u32) -> Self {
        if version == QUIC_VERSION_2 {
            // RFC 9369 §3.2: v2 rotates long-header packet types.
            match bits & 0b11 {
                0 => Self::Retry,
                1 => Self::Initial,
                2 => Self::ZeroRtt,
                _ => Self::Handshake,
            }
        } else {
            match bits & 0b11 {
                0 => Self::Initial,
                1 => Self::ZeroRtt,
                2 => Self::Handshake,
                _ => Self::Retry,
            }
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "Initial",
            Self::ZeroRtt => "0-RTT",
            Self::Handshake => "Handshake",
            Self::Retry => "Retry",
        }
    }
}

/// Cleartext fields parsed from one QUIC packet header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicPacket {
    /// Version Negotiation packet (`version == 0`).
    VersionNegotiation {
        /// Destination Connection ID.
        dcid: Vec<u8>,
        /// Source Connection ID.
        scid: Vec<u8>,
    },
    /// Long-header packet (Initial, 0-RTT, Handshake, Retry).
    Long {
        /// Long-header packet type.
        packet_type: LongPacketType,
        /// Declared QUIC version.
        version: u32,
        /// Destination Connection ID.
        dcid: Vec<u8>,
        /// Source Connection ID.
        scid: Vec<u8>,
    },
    /// Short-header (1-RTT) packet.
    Short {
        /// Destination Connection ID if its length was known.
        dcid: Option<Vec<u8>>,
    },
}

/// The source/destination address+port 4-tuple bundled for [`handle_quic`].
#[derive(Clone, Copy)]
pub struct Endpoints {
    /// Source IP address.
    pub src: IpAddr,
    /// Destination IP address.
    pub dst: IpAddr,
    /// Source UDP port.
    pub sport: u16,
    /// Destination UDP port.
    pub dport: u16,
}

/// Parses the cleartext header of a single QUIC packet.
pub fn parse_header(payload: &[u8], dcid_len: Option<u8>) -> Option<QuicPacket> {
    let first = *payload.first()?;

    if first & HEADER_FORM_LONG == 0 {
        if first & FIXED_BIT == 0 {
            return None;
        }
        let min_len = 1 + usize::from(dcid_len.unwrap_or(0)) + 17;
        if payload.len() < min_len {
            return None;
        }
        let dcid = dcid_len.and_then(|len| payload.get(1..1 + usize::from(len)));
        return Some(QuicPacket::Short {
            dcid: dcid.map(<[u8]>::to_vec),
        });
    }

    let version = read_be_u32(payload, 1)?;
    if version == 0 {
        let (dcid, next) = read_connection_id_with_max(payload, 5, usize::from(u8::MAX))?;
        let (scid, _) = read_connection_id_with_max(payload, next, usize::from(u8::MAX))?;
        return Some(QuicPacket::VersionNegotiation { dcid, scid });
    }

    if first & FIXED_BIT == 0 {
        return None;
    }

    let (dcid, next) = read_connection_id_with_max(payload, 5, MAX_CONNECTION_ID_LEN)?;
    let (scid, _) = read_connection_id_with_max(payload, next, MAX_CONNECTION_ID_LEN)?;

    Some(QuicPacket::Long {
        packet_type: LongPacketType::from_bits(first >> 4, version),
        version,
        dcid,
        scid,
    })
}

fn read_connection_id_with_max(
    payload: &[u8],
    offset: usize,
    max_len: usize,
) -> Option<(Vec<u8>, usize)> {
    let len = usize::from(*payload.get(offset)?);
    if len > max_len {
        return None;
    }
    let start = offset + 1;
    let cid = payload.get(start..start + len)?.to_vec();
    Some((cid, start + len))
}

/// Reads one QUIC variable-length integer (RFC 9000 §16).
fn read_varint(payload: &[u8], offset: usize) -> Option<(u64, usize)> {
    let first = *payload.get(offset)?;
    let len = 1usize << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for &b in payload.get(offset + 1..offset + len)? {
        value = (value << 8) | u64::from(b);
    }
    Some((value, offset + len))
}

/// Returns `(pn_offset, protected_length)` for a QUIC Initial packet.
fn initial_pn_offset_and_length(payload: &[u8], after_scid: usize) -> Option<(usize, usize)> {
    let (token_len, after_token_len) = read_varint(payload, after_scid)?;
    let after_token = after_token_len.checked_add(usize::try_from(token_len).ok()?)?;
    let (length, pn_offset) = read_varint(payload, after_token)?;
    let length = usize::try_from(length).ok()?;
    if pn_offset.checked_add(length)? > payload.len() {
        return None;
    }
    Some((pn_offset, length))
}

/// Returns the total wire length of a coalesced long-header packet if determinable.
fn long_packet_total_len(slice: &[u8], packet: &QuicPacket) -> Option<usize> {
    let QuicPacket::Long {
        packet_type,
        dcid,
        scid,
        ..
    } = packet
    else {
        return None;
    };
    let after_scid = 1 + 4 + 1 + dcid.len() + 1 + scid.len();
    match packet_type {
        LongPacketType::Initial => {
            let (pn_offset, length) = initial_pn_offset_and_length(slice, after_scid)?;
            pn_offset.checked_add(length)
        }
        LongPacketType::ZeroRtt | LongPacketType::Handshake => {
            let (length, pn_offset) = read_varint(slice, after_scid)?;
            let length = usize::try_from(length).ok()?;
            let total = pn_offset.checked_add(length)?;
            (total <= slice.len()).then_some(total)
        }
        LongPacketType::Retry => None,
    }
}

/// Parses `CRYPTO` frame `(offset, data)` chunks from a decrypted Initial payload.
pub fn parse_initial_frames(plaintext: &[u8]) -> Vec<(u64, &[u8])> {
    let mut crypto_chunks = Vec::new();
    let mut pos = 0usize;

    for _ in 0..MAX_FRAMES_PER_PACKET {
        // Clients spread long runs of these one-byte frames between others.
        while plaintext.get(pos) == Some(&0x00) {
            pos += 1;
        }
        let Some(&frame_type) = plaintext.get(pos) else {
            break;
        };
        match frame_type {
            0x01 => pos += 1, // PING
            0x02 | 0x03 => {
                let Some(next) = skip_ack_frame(plaintext, pos + 1, frame_type == 0x03) else {
                    break;
                };
                pos = next;
            }
            0x06 => {
                let Some((offset, next)) = read_varint(plaintext, pos + 1) else {
                    break;
                };
                let Some((len, data_start)) = read_varint(plaintext, next) else {
                    break;
                };
                let Ok(len_usize) = usize::try_from(len) else {
                    break;
                };
                let Some(data_end) = data_start.checked_add(len_usize) else {
                    break;
                };
                let Some(data) = plaintext.get(data_start..data_end) else {
                    break;
                };
                crypto_chunks.push((offset, data));
                pos = data_end;
            }
            0x1c | 0x1d => {
                let Some(next) = skip_connection_close(plaintext, pos + 1, frame_type == 0x1c)
                else {
                    break;
                };
                pos = next;
            }
            _ => break,
        }
    }

    crypto_chunks
}

fn skip_ack_frame(buf: &[u8], mut pos: usize, has_ecn: bool) -> Option<usize> {
    let (_, next) = read_varint(buf, pos)?; // largest_acked
    let (_, next) = read_varint(buf, next)?; // ack_delay
    let (range_count, next) = read_varint(buf, next)?;
    let (_, next) = read_varint(buf, next)?; // first_ack_range
    pos = next;

    let bounded = range_count.min(MAX_ACK_RANGES);
    for _ in 0..bounded {
        let (_, next) = read_varint(buf, pos)?; // gap
        let (_, next) = read_varint(buf, next)?; // ack_range_len
        pos = next;
    }
    if has_ecn {
        let (_, next) = read_varint(buf, pos)?;
        let (_, next) = read_varint(buf, next)?;
        let (_, next) = read_varint(buf, next)?;
        pos = next;
    }
    Some(pos)
}

fn skip_connection_close(buf: &[u8], mut pos: usize, has_frame_type: bool) -> Option<usize> {
    let (_, next) = read_varint(buf, pos)?; // error_code
    pos = next;
    if has_frame_type {
        let (_, next) = read_varint(buf, pos)?; // frame_type
        pos = next;
    }
    let (reason_len, reason_start) = read_varint(buf, pos)?;
    let reason_len = usize::try_from(reason_len).ok()?;
    let end = reason_start.checked_add(reason_len)?;
    (end <= buf.len()).then_some(end)
}

/// Tracks short-header Spin Bit transitions to estimate passive RTT.
#[derive(Default, Clone)]
struct SpinState {
    last_spin: Option<bool>,
    /// When the value last changed. The first value seen isn't a change: how
    /// long it had been in use is unknown.
    last_flip: Option<Instant>,
}

impl SpinState {
    fn observe(&mut self, spin: bool, now: Instant) -> Option<Duration> {
        let previous = self.last_spin.replace(spin)?;
        if previous == spin {
            return None;
        }
        let rtt = now.checked_duration_since(self.last_flip.replace(now)?)?;
        (rtt <= MAX_SPIN_RTT && !rtt.is_zero()).then_some(rtt)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowEndpoints {
    a: (IpAddr, u16),
    b: (IpAddr, u16),
}

impl FlowEndpoints {
    fn new(src: IpAddr, sport: u16, dst: IpAddr, dport: u16) -> (Self, bool) {
        let (src_t, dst_t) = ((src, sport), (dst, dport));
        if src_t <= dst_t {
            (Self { a: src_t, b: dst_t }, true)
        } else {
            (Self { a: dst_t, b: src_t }, false)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ConnectionKey(u64);

#[derive(Default, Clone)]
struct ConnectionState {
    scid_len_a: Option<u8>,
    scid_len_b: Option<u8>,
    /// Keys of [`Tracker::handshakes`], oldest first.
    handshakes: Vec<u64>,
    spin_a: SpinState,
    spin_b: SpinState,
}

/// The Initial packets of one QUIC connection, identified by the Destination
/// Connection ID that its Initial keys are derived from (RFC 9001 §5.2): the
/// one in the client's first Initial, or in its first after a Retry.
struct Handshake {
    connection: ConnectionKey,
    client: (IpAddr, u16),
    key_dcid: Vec<u8>,
    client_scid: Vec<u8>,
    /// Connection ID chosen by a Retry, which the client's next Initial uses
    /// as its Destination Connection ID and to derive new keys from.
    retry_scid: Option<Vec<u8>>,
    version: u32,
    client_keys: InitialKeys,
    server_keys: InitialKeys,
    client_crypto: CryptoStream,
    server_crypto: CryptoStream,
}

impl Handshake {
    fn memory(&self) -> usize {
        HANDSHAKE_OVERHEAD + self.client_crypto.memory() + self.server_crypto.memory()
    }

    /// Removes this handshake's packet protection from `packet`.
    fn decrypt(&self, packet: &InitialPacket<'_>, is_client: bool) -> Option<Vec<u8>> {
        // RFC 9369 §4.1: the server may answer in the other version, with
        // keys from the same connection ID.
        let other_version = (packet.version != self.version)
            .then(|| quic_crypto::derive_initial_keys_for_version(&self.key_dcid, packet.version));
        let (client_keys, server_keys) = other_version
            .as_ref()
            .map_or((&self.client_keys, &self.server_keys), |(c, s)| (c, s));
        packet.decrypt(if is_client { client_keys } else { server_keys })
    }

    /// The next complete handshake message from one side, if there is one.
    fn take_message(&mut self, is_client: bool) -> Option<Vec<u8>> {
        if is_client {
            let message = self.client_crypto.take_message()?;
            self.client_crypto.finish();
            return Some(message);
        }
        let message = self.server_crypto.take_message()?;
        if tls::is_hello_retry_request(&message) {
            // Another ClientHello and the real ServerHello follow.
            self.client_crypto.resume();
        } else {
            self.server_crypto.finish();
        }
        Some(message)
    }
}

/// A protected Initial packet and the header fields needed to decrypt it.
struct InitialPacket<'a> {
    /// The UDP payload from the start of this packet.
    bytes: &'a [u8],
    version: u32,
    dcid: &'a [u8],
    scid: &'a [u8],
    pn_offset: usize,
    length: usize,
}

impl<'a> InitialPacket<'a> {
    fn new(bytes: &'a [u8], version: u32, dcid: &'a [u8], scid: &'a [u8]) -> Option<Self> {
        let after_scid = 1 + 4 + 1 + dcid.len() + 1 + scid.len();
        let (pn_offset, length) = initial_pn_offset_and_length(bytes, after_scid)?;
        Some(Self {
            bytes,
            version,
            dcid,
            scid,
            pn_offset,
            length,
        })
    }

    fn decrypt(&self, keys: &InitialKeys) -> Option<Vec<u8>> {
        quic_crypto::decrypt_initial(self.bytes, keys, self.pn_offset, self.length)
    }
}

struct DecryptedInitial {
    plaintext: Vec<u8>,
    is_client: bool,
    /// Key of [`Tracker::handshakes`]; `None` if the tracker is full.
    handshake: Option<u64>,
}

struct Tracker {
    next_key: u64,
    flow_to_connection: HashMap<FlowEndpoints, (ConnectionKey, bool)>,
    connections: HashMap<ConnectionKey, ConnectionState>,
    cids: HashMap<Vec<u8>, (ConnectionKey, bool)>,
    cid_lens: BTreeSet<u8>,
    last_seen: HashMap<ConnectionKey, Instant>,
    last_sweep: Option<Instant>,
    warned_connections_full: bool,
    warned_cids_full: bool,
    /// Numbered in the order they began, so the first is the oldest.
    handshakes: BTreeMap<u64, Handshake>,
    next_handshake: u64,
    /// Sum of [`Handshake::memory`] over `handshakes`.
    handshake_memory: usize,
    max_handshake_memory: usize,
}

impl Default for Tracker {
    fn default() -> Self {
        Self {
            next_key: 0,
            flow_to_connection: HashMap::new(),
            connections: HashMap::new(),
            cids: HashMap::new(),
            cid_lens: BTreeSet::new(),
            last_seen: HashMap::new(),
            last_sweep: None,
            warned_connections_full: false,
            warned_cids_full: false,
            handshakes: BTreeMap::new(),
            next_handshake: 0,
            handshake_memory: 0,
            max_handshake_memory: MAX_HANDSHAKE_MEMORY,
        }
    }
}

impl Tracker {
    fn remove_handshake(&mut self, id: u64) {
        let Some(handshake) = self.handshakes.remove(&id) else {
            return;
        };
        self.handshake_memory -= handshake.memory();
        if let Some(state) = self.connections.get_mut(&handshake.connection) {
            state.handshakes.retain(|&other| other != id);
        }
    }

    /// Changes a handshake, then drops the oldest ones if that took the total
    /// over the memory limit. A real handshake needs its entry for a few
    /// round trips only, so under a flood the oldest matter least.
    fn update_handshake<R>(
        &mut self,
        id: u64,
        update: impl FnOnce(&mut Handshake) -> R,
    ) -> Option<R> {
        let handshake = self.handshakes.get_mut(&id)?;
        let before = handshake.memory();
        let result = update(handshake);
        self.handshake_memory = self.handshake_memory - before + handshake.memory();
        self.enforce_handshake_memory();
        Some(result)
    }

    fn enforce_handshake_memory(&mut self) {
        while self.handshake_memory > self.max_handshake_memory
            && let Some((&oldest, _)) = self.handshakes.first_key_value()
        {
            self.remove_handshake(oldest);
        }
    }

    fn begin_handshake(&mut self, handshake: Handshake) -> u64 {
        let id = self.next_handshake;
        self.next_handshake += 1;
        let state = self.connections.entry(handshake.connection).or_default();
        state.spin_a = SpinState::default();
        state.spin_b = SpinState::default();
        state.handshakes.push(id);
        let surplus = (state.handshakes.len() > MAX_HANDSHAKES_PER_FLOW)
            .then(|| state.handshakes.first().copied())
            .flatten();
        self.handshake_memory += handshake.memory();
        self.handshakes.insert(id, handshake);
        if let Some(surplus) = surplus {
            self.remove_handshake(surplus);
        }
        self.enforce_handshake_memory();
        id
    }

    /// The handshakes seen between two endpoints, newest first.
    fn handshakes_of(&self, flow: &FlowEndpoints) -> Vec<u64> {
        self.flow_to_connection
            .get(flow)
            .and_then(|(key, _)| self.connections.get(key))
            .map(|state| state.handshakes.iter().rev().copied().collect())
            .unwrap_or_default()
    }

    fn sweep_if_due(&mut self, now: Instant) {
        // Replayed timestamps can go back; start a new interval then.
        if let Some(last) = self.last_sweep
            && now
                .checked_duration_since(last)
                .is_some_and(|elapsed| elapsed < SWEEP_INTERVAL)
        {
            return;
        }
        self.last_sweep = Some(now);

        let stale: HashSet<ConnectionKey> = self
            .last_seen
            .iter()
            .filter(|&(_, &seen)| now.duration_since(seen) >= CONNECTION_IDLE_TIMEOUT)
            .map(|(&key, _)| key)
            .collect();
        if stale.is_empty() {
            return;
        }

        self.connections.retain(|key, _| !stale.contains(key));
        self.handshakes
            .retain(|_, handshake| !stale.contains(&handshake.connection));
        self.handshake_memory = self.handshakes.values().map(Handshake::memory).sum();
        self.flow_to_connection
            .retain(|_, (key, _)| !stale.contains(key));
        self.cids.retain(|_, (key, _)| !stale.contains(key));
        self.cid_lens = self
            .cids
            .keys()
            .filter_map(|cid| u8::try_from(cid.len()).ok())
            .collect();
        self.last_seen.retain(|key, _| !stale.contains(key));
        self.warned_connections_full = false;
        self.warned_cids_full = false;
    }

    fn resolve(&mut self, flow: FlowEndpoints, now: Instant) -> Option<(ConnectionKey, bool)> {
        if let Some(&existing) = self.flow_to_connection.get(&flow) {
            self.last_seen.insert(existing.0, now);
            return Some(existing);
        }
        if self.flow_to_connection.len() >= MAX_CONNECTIONS {
            if !self.warned_connections_full {
                self.warned_connections_full = true;
                log::warn!(
                    "QUIC connection tracker at capacity ({MAX_CONNECTIONS} entries); \
                     dropping new connections"
                );
            }
            return None;
        }
        let key = ConnectionKey(self.next_key);
        self.next_key += 1;
        let value = (key, true);
        self.flow_to_connection.insert(flow, value);
        self.last_seen.insert(key, now);
        Some(value)
    }
}

/// Shared per-session tracker for QUIC CIDs, Initial decryption keys,
/// `CRYPTO` stream reassembly, and passive spin-bit RTT.
#[derive(Default)]
pub struct QuicConnectionTracker {
    inner: Mutex<Tracker>,
    clock: CaptureClock,
}

impl QuicConnectionTracker {
    /// Creates an empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty tracker that times packets with `clock`.
    pub fn with_clock(clock: CaptureClock) -> Self {
        Self {
            inner: Mutex::default(),
            clock,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Tracker> {
        self.inner.lock().unwrap_or_else(|poisoned| {
            log::warn!("QUIC connection tracker lock poisoned; recovering");
            poisoned.into_inner()
        })
    }

    /// Returns `true` if `src:sport <-> dst:dport` is already tracked as QUIC.
    pub fn recognizes_flow(&self, src: IpAddr, sport: u16, dst: IpAddr, dport: u16) -> bool {
        let (flow, _) = FlowEndpoints::new(src, sport, dst, dport);
        self.lock().flow_to_connection.contains_key(&flow)
    }

    fn record_scid_len(&self, src: IpAddr, sport: u16, dst: IpAddr, dport: u16, scid: &[u8]) {
        let (flow, src_is_a_raw) = FlowEndpoints::new(src, sport, dst, dport);
        let len = scid.len() as u8;
        let now = self.clock.now();
        let mut tracker = self.lock();
        tracker.sweep_if_due(now);
        let Some((key, flow_a_is_role_a)) = tracker.resolve(flow, now) else {
            return;
        };
        let src_is_a = src_is_a_raw == flow_a_is_role_a;
        let state = tracker.connections.entry(key).or_default();
        if src_is_a {
            state.scid_len_a = Some(len);
        } else {
            state.scid_len_b = Some(len);
        }
        if !scid.is_empty() {
            if tracker.cids.len() < MAX_TRACKED_CIDS || tracker.cids.contains_key(scid) {
                tracker.cids.insert(scid.to_vec(), (key, src_is_a));
                tracker.cid_lens.insert(len);
            } else if !tracker.warned_cids_full {
                tracker.warned_cids_full = true;
                log::warn!("QUIC connection-ID tracker at capacity ({MAX_TRACKED_CIDS} entries)");
            }
        }
    }

    fn dcid_len_for(&self, src: IpAddr, sport: u16, dst: IpAddr, dport: u16) -> Option<u8> {
        let (flow, src_is_a_raw) = FlowEndpoints::new(src, sport, dst, dport);
        let now = self.clock.now();
        let mut tracker = self.lock();
        tracker.sweep_if_due(now);
        let &(key, flow_a_is_role_a) = tracker.flow_to_connection.get(&flow)?;
        tracker.last_seen.insert(key, now);
        let src_is_a = src_is_a_raw == flow_a_is_role_a;
        let state = tracker.connections.get(&key)?;
        if src_is_a {
            state.scid_len_b
        } else {
            state.scid_len_a
        }
    }

    fn recover_migrated_dcid(
        &self,
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        dport: u16,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        let (flow, src_is_a_raw) = FlowEndpoints::new(src, sport, dst, dport);
        let now = self.clock.now();
        let mut tracker = self.lock();
        tracker.sweep_if_due(now);
        if tracker.flow_to_connection.contains_key(&flow) {
            return None;
        }
        let lens: Vec<u8> = tracker.cid_lens.iter().rev().copied().collect();
        for len in lens {
            let Some(candidate) = payload.get(1..1 + usize::from(len)) else {
                continue;
            };
            if let Some(&(key, cid_owner_is_a)) = tracker.cids.get(candidate) {
                let flow_a_is_role_a = if src_is_a_raw {
                    !cid_owner_is_a
                } else {
                    cid_owner_is_a
                };
                if tracker.flow_to_connection.len() < MAX_CONNECTIONS {
                    tracker
                        .flow_to_connection
                        .insert(flow, (key, flow_a_is_role_a));
                    tracker.last_seen.insert(key, now);
                }
                return Some(candidate.to_vec());
            }
        }
        None
    }

    /// Removes an Initial packet's protection and finds the handshake it
    /// belongs to, starting a new one for a client's first Initial.
    fn decrypt_initial(
        &self,
        endpoints: Endpoints,
        packet: &InitialPacket<'_>,
    ) -> Option<DecryptedInitial> {
        let Endpoints {
            src,
            dst,
            sport,
            dport,
        } = endpoints;
        let (flow, _) = FlowEndpoints::new(src, sport, dst, dport);
        let now = self.clock.now();
        let mut tracker = self.lock();
        tracker.sweep_if_due(now);

        // Known handshakes first. The keys stay the same when the client
        // switches to the connection ID the server chose, so that ID says
        // nothing here; only the authentication tag does.
        let known = tracker.handshakes_of(&flow);
        for &id in &known {
            let Some(handshake) = tracker.handshakes.get(&id) else {
                continue;
            };
            let is_client = handshake.client == (src, sport);
            if let Some(plaintext) = handshake.decrypt(packet, is_client) {
                return Some(DecryptedInitial {
                    plaintext,
                    is_client,
                    handshake: Some(id),
                });
            }
        }

        // Keys from the packet's own connection ID fit only a client's first
        // Initial, or its first after a Retry.
        let (client_keys, server_keys) =
            quic_crypto::derive_initial_keys_for_version(packet.dcid, packet.version);
        let plaintext = packet.decrypt(&client_keys)?;
        let after_retry = known.iter().copied().find(|id| {
            tracker.handshakes.get(id).is_some_and(|handshake| {
                handshake.client == (src, sport)
                    && handshake.retry_scid.as_deref() == Some(packet.dcid)
            })
        });
        let handshake = if let Some(id) = after_retry {
            // Same connection: the client repeats its ClientHello from the
            // start of the stream, so what was collected so far stays valid.
            tracker.update_handshake(id, |handshake| {
                handshake.key_dcid = packet.dcid.to_vec();
                handshake.retry_scid = None;
                handshake.version = packet.version;
                handshake.client_keys = client_keys;
                handshake.server_keys = server_keys;
            });
            Some(id)
        } else {
            tracker.resolve(flow, now).map(|(connection, _)| {
                tracker.begin_handshake(Handshake {
                    connection,
                    client: (src, sport),
                    key_dcid: packet.dcid.to_vec(),
                    client_scid: packet.scid.to_vec(),
                    retry_scid: None,
                    version: packet.version,
                    client_keys,
                    server_keys,
                    client_crypto: CryptoStream::default(),
                    server_crypto: CryptoStream::default(),
                })
            })
        };
        Some(DecryptedInitial {
            plaintext,
            is_client: true,
            handshake,
        })
    }

    /// Notes the connection ID a server's Retry tells the client to use.
    fn record_retry(&self, endpoints: Endpoints, dcid: &[u8], scid: &[u8]) {
        let (flow, _) = FlowEndpoints::new(
            endpoints.src,
            endpoints.sport,
            endpoints.dst,
            endpoints.dport,
        );
        let mut tracker = self.lock();
        for id in tracker.handshakes_of(&flow) {
            if let Some(handshake) = tracker.handshakes.get_mut(&id)
                && handshake.client == (endpoints.dst, endpoints.dport)
                && handshake.client_scid == dcid
            {
                handshake.retry_scid = Some(scid.to_vec());
                return;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn set_max_handshake_memory(&self, bytes: usize) {
        self.lock().max_handshake_memory = bytes;
    }

    #[cfg(test)]
    pub(crate) fn handshake_memory(&self) -> usize {
        self.lock().handshake_memory
    }

    fn push_crypto_frames(&self, handshake: u64, is_client: bool, chunks: &[(u64, &[u8])]) {
        self.lock().update_handshake(handshake, |handshake| {
            let stream = if is_client {
                &mut handshake.client_crypto
            } else {
                &mut handshake.server_crypto
            };
            for &(offset, data) in chunks {
                stream.push(offset, data);
            }
        });
    }

    fn take_message(&self, handshake: u64, is_client: bool) -> Option<Vec<u8>> {
        self.lock()
            .update_handshake(handshake, |handshake| handshake.take_message(is_client))
            .flatten()
    }

    fn record_spin_bit(&self, endpoints: Endpoints, spin: bool) -> Option<Duration> {
        let (flow, src_is_a_raw) = FlowEndpoints::new(
            endpoints.src,
            endpoints.sport,
            endpoints.dst,
            endpoints.dport,
        );
        let now = self.clock.now();
        let mut tracker = self.lock();
        let &(key, flow_a_is_role_a) = tracker.flow_to_connection.get(&flow)?;
        tracker.last_seen.insert(key, now);
        let src_is_a = src_is_a_raw == flow_a_is_role_a;
        let state = tracker.connections.entry(key).or_default();
        if src_is_a {
            state.spin_a.observe(spin, now)
        } else {
            state.spin_b.observe(spin, now)
        }
    }
}

/// Dissects one UDP payload containing one or more coalesced QUIC packets.
pub fn handle_quic(endpoints: Endpoints, payload: &[u8], args: &Args, ctx: &SniffContext) -> bool {
    if !args.protocol_enabled(&ProtocolFilter::Quic)
        || !args.host_allowed(endpoints.src, endpoints.dst)
        || !args.port_allowed(endpoints.sport, endpoints.dport)
    {
        return false;
    }

    let mut offset = 0usize;
    let mut handled_any = false;

    for _ in 0..MAX_COALESCED_PACKETS {
        let Some(slice) = payload.get(offset..) else {
            break;
        };
        if slice.is_empty() {
            break;
        }
        let Some(consumed) = handle_single_packet(endpoints, slice, args, ctx) else {
            break;
        };
        handled_any = true;
        if consumed == 0 {
            break;
        }
        offset = offset.saturating_add(consumed);
    }

    handled_any
}

fn handle_single_packet(
    endpoints: Endpoints,
    slice: &[u8],
    args: &Args,
    ctx: &SniffContext,
) -> Option<usize> {
    let Endpoints {
        src,
        dst,
        sport,
        dport,
    } = endpoints;

    let dcid_len = ctx.quic.dcid_len_for(src, sport, dst, dport);
    let packet = match parse_header(slice, dcid_len) {
        Some(QuicPacket::Short { dcid: None }) if dcid_len.is_none() => {
            let recovered = ctx
                .quic
                .recover_migrated_dcid(src, sport, dst, dport, slice);
            QuicPacket::Short { dcid: recovered }
        }
        Some(p) => p,
        None => return None,
    };

    let flow_key = FlowKey::new(Protocol::Udp, src, Some(sport), dst, Some(dport));
    let mut spin_rtt = None;

    match &packet {
        QuicPacket::Long {
            packet_type,
            version,
            scid,
            ..
        } if *packet_type != LongPacketType::Retry => {
            ctx.quic.record_scid_len(src, sport, dst, dport, scid);
            let ver = *version;
            ctx.flows.annotate(&flow_key, |meta| {
                meta.quic_version = Some(ver);
            });
        }
        QuicPacket::Long { dcid, scid, .. } => ctx.quic.record_retry(endpoints, dcid, scid),
        QuicPacket::Short { .. } => {
            let spin = slice.first().is_some_and(|b| b & SPIN_BIT != 0);
            spin_rtt = ctx.quic.record_spin_bit(endpoints, spin);
            if let Some(rtt) = spin_rtt {
                ctx.flows.annotate(&flow_key, |meta| {
                    meta.quic_spin_rtt = Some(rtt);
                });
            }
        }
        _ => {}
    }

    let decrypted = if let QuicPacket::Long {
        packet_type: LongPacketType::Initial,
        version,
        dcid,
        scid,
        ..
    } = &packet
        && (*version == QUIC_VERSION_1 || *version == QUIC_VERSION_2)
    {
        InitialPacket::new(slice, *version, dcid, scid)
            .and_then(|initial| ctx.quic.decrypt_initial(endpoints, &initial))
    } else {
        None
    };

    ctx.stats.quic();
    print_packet(
        &packet,
        endpoints,
        decrypted.as_ref().map(|d| d.plaintext.as_slice()),
        spin_rtt,
        args,
    );

    if let Some(DecryptedInitial {
        plaintext,
        is_client,
        handshake: Some(handshake),
    }) = &decrypted
    {
        let chunks = parse_initial_frames(plaintext);
        ctx.quic.push_crypto_frames(*handshake, *is_client, &chunks);
        while let Some(message) = ctx.quic.take_message(*handshake, *is_client) {
            process_hello(endpoints, *is_client, &message, &flow_key, ctx);
        }
    }

    Some(long_packet_total_len(slice, &packet).unwrap_or(slice.len()))
}

/// Logs a complete hello message and annotates its flow.
fn process_hello(
    endpoints: Endpoints,
    is_client: bool,
    message: &[u8],
    flow_key: &FlowKey,
    ctx: &SniffContext,
) {
    if is_client {
        if let Some(info) = tls::parse_client_hello(message, 'q') {
            let dns_name = ctx
                .dns_cache
                .lookup_ip(endpoints.dst)
                .or_else(|| ctx.dns_cache.lookup_ip(endpoints.src));
            log_quic_client_hello(endpoints, &info, dns_name.as_deref(), ctx);
            tls::annotate_client_hello(&ctx.flows, flow_key, &info, dns_name);
        }
    } else if let Some(info) = tls::parse_server_hello(message, 'q') {
        println!(
            "{} {}:{} → {}:{} {}",
            colors::quic("[QUIC-TLS]"),
            colors::address(endpoints.src),
            endpoints.sport,
            colors::address(endpoints.dst),
            endpoints.dport,
            tls::server_hello_fields(&info),
        );
        ctx.flows.annotate(flow_key, |meta| {
            meta.ja4s = Some(info.ja4s.clone());
            if info.ech_hrr_confirmation {
                meta.ech_detected = true;
            }
        });
    }
}

fn log_quic_client_hello(
    endpoints: Endpoints,
    info: &tls::ClientHelloInfo,
    dns_name: Option<&str>,
    ctx: &SniffContext,
) {
    let mut fields = Vec::new();
    match &info.ech {
        Some(EchInfo::Outer {
            kdf_id,
            aead_id,
            config_id,
            ..
        }) => {
            ctx.stats.ech();
            if let Some(sni) = &info.sni {
                fields.push(format!("outer_sni={}", sanitize_for_terminal(sni)));
            }
            fields.push(format!(
                "ech=outer(cfg={config_id},kdf={kdf_id:#06x},aead={aead_id:#06x})"
            ));
            if let Some(dns) = dns_name {
                fields.push(format!("dns={}", sanitize_for_terminal(dns)));
            }
        }
        Some(EchInfo::Inner) => {
            ctx.stats.ech();
            if let Some(sni) = &info.sni {
                fields.push(format!("sni={}", sanitize_for_terminal(sni)));
            }
            fields.push("ech=inner".to_string());
        }
        None => {
            if let Some(sni) = &info.sni {
                fields.push(format!("sni={}", sanitize_for_terminal(sni)));
            }
        }
    }
    if !info.alpn.is_empty() {
        fields.push(format!(
            "alpn={}",
            sanitize_for_terminal(&info.alpn.join(","))
        ));
    }
    fields.push(format!("ja4={}", info.ja4));
    println!(
        "{} {}:{} → {}:{} {}",
        colors::quic("[QUIC-TLS]"),
        colors::address(endpoints.src),
        endpoints.sport,
        colors::address(endpoints.dst),
        endpoints.dport,
        fields.join(" "),
    );
}

fn print_packet(
    packet: &QuicPacket,
    endpoints: Endpoints,
    decrypted_initial: Option<&[u8]>,
    spin_rtt: Option<Duration>,
    args: &Args,
) {
    let tag = colors::quic("[QUIC]");
    let src = colors::address(endpoints.src);
    let dst = colors::address(endpoints.dst);
    let sport = endpoints.sport;
    let dport = endpoints.dport;

    match packet {
        QuicPacket::VersionNegotiation { dcid, scid } => {
            println!(
                "{tag} version-negotiation {src}:{sport} → {dst}:{dport} dcid={} scid={}",
                hex_bytes(dcid),
                hex_bytes(scid),
            );
        }
        QuicPacket::Long {
            packet_type,
            version,
            dcid,
            scid,
        } => {
            print!(
                "{tag} {} v{version:#010x} {src}:{sport} → {dst}:{dport} dcid={} scid={}",
                packet_type.as_str(),
                hex_bytes(dcid),
                hex_bytes(scid),
            );
            match (packet_type, decrypted_initial) {
                (LongPacketType::Initial, Some(plaintext)) => {
                    println!(" decrypted={} bytes", plaintext.len());
                    if args.hex {
                        crate::util::hex_dump(plaintext, args.hex_limit);
                    }
                }
                (LongPacketType::Initial, None) => println!(" decrypted=no"),
                _ => println!(),
            }
        }
        QuicPacket::Short { dcid } => {
            let dcid_part = dcid
                .as_deref()
                .map(|d| format!(" dcid={}", hex_bytes(d)))
                .unwrap_or_default();
            let rtt_part = spin_rtt
                .map(|r| format!(" rtt={:.1}ms", r.as_secs_f64() * 1000.0))
                .unwrap_or_default();
            println!(
                "{tag} short-header (1-RTT) {src}:{sport} → {dst}:{dport}{dcid_part}{rtt_part}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn long_header(packet_type_bits: u8, version: u32, dcid: &[u8], scid: &[u8]) -> Vec<u8> {
        let mut packet = vec![HEADER_FORM_LONG | FIXED_BIT | (packet_type_bits << 4)];
        packet.extend_from_slice(&version.to_be_bytes());
        packet.push(dcid.len() as u8);
        packet.extend_from_slice(dcid);
        packet.push(scid.len() as u8);
        packet.extend_from_slice(scid);
        packet.extend_from_slice(&[0xAA; 20]);
        packet
    }

    fn test_args() -> Args {
        Args {
            interface: None,
            host: None,
            port: None,
            max_packets: None,
            verbose: false,
            hex: false,
            hex_limit: 512,
            no_color: false,
            write: None,
            drop_privileges_to: None,
            protocols: Vec::new(),
        }
    }

    fn addrs() -> (IpAddr, IpAddr) {
        (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2]))
    }

    #[test]
    fn parses_initial_and_v2_packet_types() {
        let v1 = long_header(0, QUIC_VERSION_1, &[1, 2, 3, 4], &[5, 6]);
        assert_eq!(
            parse_header(&v1, None),
            Some(QuicPacket::Long {
                packet_type: LongPacketType::Initial,
                version: QUIC_VERSION_1,
                dcid: vec![1, 2, 3, 4],
                scid: vec![5, 6],
            })
        );
        let v2_initial = [0xd0, 0x6b, 0x33, 0x43, 0xcf, 0, 0];
        assert!(matches!(
            parse_header(&v2_initial, None),
            Some(QuicPacket::Long {
                packet_type: LongPacketType::Initial,
                version: QUIC_VERSION_2,
                ..
            })
        ));
    }

    #[test]
    fn parse_initial_frames_extracts_crypto_past_padding_ping_ack() {
        let mut buf = vec![0x00, 0x00, 0x01]; // PADDING, PADDING, PING
        buf.extend_from_slice(&[0x02, 0x01, 0x00, 0x00, 0x00]); // ACK
        buf.extend_from_slice(&[0x06, 0x00, 0x05]); // CRYPTO offset=0 len=5
        buf.extend_from_slice(b"hello");
        let frames = parse_initial_frames(&buf);
        assert_eq!(frames, vec![(0, b"hello".as_slice())]);
    }

    #[test]
    fn spin_bit_rtt_is_the_time_between_two_changes() {
        let mut spin = SpinState::default();
        let t0 = Instant::now();
        let at = |ms| t0 + Duration::from_millis(ms);
        assert_eq!(spin.observe(false, at(0)), None);
        assert_eq!(spin.observe(false, at(5)), None);
        // The value may have been in use long before the first packet seen.
        assert_eq!(spin.observe(true, at(8)), None);
        assert_eq!(spin.observe(false, at(33)), Some(Duration::from_millis(25)));
        // Out-of-order capture timestamps give no sample.
        assert_eq!(spin.observe(true, at(30)), None);
    }

    #[test]
    fn handles_coalesced_initial_plus_short_header() {
        let (client, server) = addrs();
        let ctx = SniffContext::new();
        let args = test_args();

        // Coalesced: Initial (length=20) + Short header (22 bytes)
        let mut pkt = vec![HEADER_FORM_LONG | FIXED_BIT, 0, 0, 0, 1]; // v1 Initial
        pkt.push(4);
        pkt.extend_from_slice(&[1, 2, 3, 4]); // dcid
        pkt.push(4);
        pkt.extend_from_slice(&[5, 6, 7, 8]); // scid
        pkt.push(0); // token_len = 0
        pkt.push(20); // length = 20
        pkt.extend_from_slice(&[0xAA; 20]); // protected payload
        pkt.push(FIXED_BIT | SPIN_BIT); // short header
        pkt.extend_from_slice(&[0xBB; 21]);

        let ep = Endpoints {
            src: client,
            dst: server,
            sport: 50000,
            dport: 443,
        };
        assert!(handle_quic(ep, &pkt, &args, &ctx));
        assert!(ctx.quic.recognizes_flow(client, 50000, server, 443));
    }

    #[test]
    fn rejects_short_or_invalid_inputs_without_panicking() {
        let full = long_header(0, 1, &[1, 2, 3, 4], &[5, 6]);
        for len in 0..full.len() {
            let _ = parse_header(full.get(..len).unwrap(), None);
        }
        assert_eq!(parse_header(&[0x00], None), None);
    }

    #[test]
    fn handles_migrated_flow_and_spin_bit_end_to_end() {
        let (client, server) = addrs();
        let ctx = SniffContext::new();
        let args = test_args();
        let server_hs = long_header(2, 1, &[1, 2, 3, 4], &[0xAA; 6]);
        assert!(handle_quic(
            Endpoints {
                src: server,
                dst: client,
                sport: 443,
                dport: 51234,
            },
            &server_hs,
            &args,
            &ctx
        ));
        let mut migrated_short = vec![FIXED_BIT | 0x01];
        migrated_short.extend_from_slice(&[0xAA; 6]);
        migrated_short.extend_from_slice(&[0xBB; 17]);
        assert!(handle_quic(
            Endpoints {
                src: client,
                dst: server,
                sport: 61234,
                dport: 443,
            },
            &migrated_short,
            &args,
            &ctx
        ));
        assert_eq!(ctx.quic.dcid_len_for(client, 61234, server, 443), Some(6));
    }
}
