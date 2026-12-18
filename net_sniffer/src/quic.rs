//! Parses just the cleartext long-header fields of a QUIC packet (RFC
//! 9000 §17.2): header form, packet type, version, and connection IDs.
//! Scope is deliberately narrow — no header protection removal, no
//! payload decryption, nothing past what's plaintext on the wire.
//!
//! Short-header (1-RTT) packets don't self-describe their Destination
//! Connection ID length — only the two endpoints know it, from the
//! handshake — so parsing one needs [`QuicConnectionTracker`] to have
//! already seen that handshake: every long-header packet carries its own
//! Source Connection ID with an explicit length, and RFC 9000 forbids a
//! peer from changing its issued CID length within one connection, so a
//! peer's SCID length is the DCID length every short-header packet *to*
//! that peer uses from then on. A short-header packet in a flow this
//! dissector hasn't seen a handshake for (capture started mid-connection,
//! or Initial/Handshake packets were lost/filtered) still can't be
//! parsed further — reported honestly (`dcid: None`), not guessed.
//!
//! [`QuicConnectionTracker`] indexes by Connection ID *value*, not just
//! UDP 4-tuple — RFC 9000 §5.1 designed the CID mechanism precisely so
//! network elements can associate packets sharing a CID with the same
//! flow, which lets a short-header packet on a never-before-seen 4-tuple
//! (RFC 9000 §9 connection migration) still resolve, as long as it
//! carries a CID some earlier long-header packet already announced. What
//! this can't follow: a peer rotating to a *fresh* CID never announced in
//! cleartext (`NEW_CONNECTION_ID`, sent inside encrypted 1-RTT packets
//! this dissector doesn't decrypt) — nothing on the wire ties that value
//! back to its connection, so it's unparseable, same as an unrecognized flow.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use crate::{
    cli::{Args, ProtocolFilter},
    colors, quic_crypto,
    stats::Stats,
    util::{self, hex_bytes, read_be_u32},
};

const HEADER_FORM_LONG: u8 = 0x80;
/// Mandated `1` in both header forms (RFC 9000 §17.2/§17.3) — the only
/// structural invariant checkable without connection state, so it's used
/// to reject non-QUIC noise on the same port.
const FIXED_BIT: u8 = 0x40;
/// RFC 9000 §17.2: "In QUIC version 1, this value MUST NOT exceed 20."
/// Used here as a plausibility check, not a protocol-version-specific rule.
const MAX_CONNECTION_ID_LEN: usize = 20;

/// The long-header packet types defined for QUIC version 1 (RFC 9000 §17.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LongPacketType {
    /// The first packet of a connection attempt.
    Initial,
    /// Carries 0-RTT application data sent before the handshake completes.
    ZeroRtt,
    /// Carries the TLS handshake at the QUIC layer.
    Handshake,
    /// Sent by a server to validate a client's address before committing state.
    Retry,
}

impl LongPacketType {
    fn from_bits(bits: u8, version: u32) -> Self {
        const QUIC_V2: u32 = 0x6b33_43cf;
        if version == QUIC_V2 {
            // RFC 9369 §3.2: v2 rotates long-header packet types by +1 mod 4.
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

/// The cleartext fields read from one QUIC packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicPacket {
    /// A Version Negotiation packet (long header, `version == 0`).
    VersionNegotiation {
        /// Destination Connection ID, echoed from the client's original packet.
        dcid: Vec<u8>,
        /// Source Connection ID.
        scid: Vec<u8>,
    },
    /// An ordinary long-header packet.
    Long {
        /// The long-header packet type.
        packet_type: LongPacketType,
        /// The QUIC version this packet declares.
        version: u32,
        /// Destination Connection ID.
        dcid: Vec<u8>,
        /// Source Connection ID.
        scid: Vec<u8>,
    },
    /// A short-header (1-RTT) packet. `dcid` is `Some` when
    /// [`QuicConnectionTracker`] already knew this flow's negotiated DCID
    /// length and `payload` was long enough to contain it; `None`
    /// otherwise — see the module doc for why that's expected, not a
    /// parse failure.
    Short {
        /// Destination Connection ID, if its length was known.
        dcid: Option<Vec<u8>>,
    },
}

/// Parses the header-form/type/version/connection-ID fields of one QUIC
/// packet. `dcid_len` is the negotiated Destination Connection ID length
/// for a short-header packet in this flow, if [`QuicConnectionTracker`]
/// already knows it (irrelevant for a long header, which always carries
/// its own explicit length). `None` for input too short for a header,
/// one with the Fixed Bit unset, or a long header whose connection-ID
/// length is implausibly large.
pub fn parse_header(payload: &[u8], dcid_len: Option<u8>) -> Option<QuicPacket> {
    let first = *payload.first()?;

    if first & HEADER_FORM_LONG == 0 {
        if first & FIXED_BIT == 0 {
            return None;
        }
        // RFC 9000 §17.3.1 / RFC 9001 §5.4.2: a 1-RTT packet carries at least
        // 1 flags byte + DCID + >=1 packet-number byte + 16-byte AEAD tag.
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
        // RFC 9000 §17.2.1: Version Negotiation does not require the Fixed Bit
        // and allows connection ID lengths up to 255.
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

/// Reads one length-prefixed connection ID starting at `payload[offset]`
/// (a 1-byte length followed by that many bytes), returning the ID and
/// the offset of the byte just past it.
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

/// Reads one QUIC variable-length integer (RFC 9000 §16) starting at
/// `payload[offset]`: the first byte's top 2 bits select a 1/2/4/8-byte
/// encoding; the remaining 6/14/30/62 bits (this byte's low 6 plus every
/// later byte) are the value. Returns the value and the offset past it.
fn read_varint(payload: &[u8], offset: usize) -> Option<(u64, usize)> {
    let first = *payload.get(offset)?;
    let len = 1usize << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for &b in payload.get(offset + 1..offset + len)? {
        value = (value << 8) | u64::from(b);
    }
    Some((value, offset + len))
}

/// For an Initial packet only (RFC 9000 §17.2.2): past its Destination/
/// Source Connection IDs (`after_scid`, [`parse_header`]'s `next` offset
/// for the SCID), reads the Token Length varint, skips that many Token
/// bytes, then reads the Length varint — returning the (still
/// header-protected) Packet Number field's offset and the Length value
/// (bytes from there through the end of the packet: PN + payload + AEAD
/// tag), everything [`crate::quic_crypto::decrypt_initial`] needs to
/// locate and decrypt it. `None` on truncated or implausible input (a
/// Length exceeding what's left in `payload`).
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

/// One UDP flow's two endpoints, canonically ordered (the same idea as
/// [`crate::flow::FlowKey`]) so a packet in either direction looks up
/// the same [`QuicConnectionTracker`] entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowEndpoints {
    a: (IpAddr, u16),
    b: (IpAddr, u16),
}

impl FlowEndpoints {
    /// Canonicalizes `(src, sport)`/`(dst, dport)` into `(a, b)`,
    /// returning the key alongside whether `src` landed in `a`.
    fn new(src: IpAddr, sport: u16, dst: IpAddr, dport: u16) -> (Self, bool) {
        let (src_t, dst_t) = ((src, sport), (dst, dport));
        if src_t <= dst_t {
            (Self { a: src_t, b: dst_t }, true)
        } else {
            (Self { a: dst_t, b: src_t }, false)
        }
    }
}

/// An opaque identifier for one logical QUIC connection — unlike
/// [`FlowEndpoints`], stable even after the connection migrates to a new
/// UDP 4-tuple (RFC 9000 §9), as long as the new 4-tuple's packets still
/// use a Connection ID this tracker has already observed. See the
/// module doc for what this can and can't recognize as the same
/// connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ConnectionKey(u64);

/// The most recent Source Connection ID length each of one connection's
/// two endpoints has announced (in a long-header packet) — `None` until
/// that endpoint's first long-header packet is seen. `a`/`b` are fixed
/// by [`FlowEndpoints::new`]'s ordering of the 4-tuple this connection
/// was *first* recognized on — a later 4-tuple reached via migration
/// recovery reuses the same [`ConnectionKey`] and `a`/`b` roles rather
/// than re-deriving them (and potentially flipping which endpoint is
/// which) from its own ordering.
#[derive(Default, Clone)]
struct ConnectionState {
    scid_len_a: Option<u8>,
    scid_len_b: Option<u8>,
    /// The Destination Connection ID this connection's client Initial
    /// packets carry — set the first time an Initial packet actually
    /// AEAD-decrypts under "this packet's own DCID, client keys" (see
    /// [`QuicConnectionTracker::record_client_initial_dcid`]), which only
    /// a real client Initial packet can do. RFC 9001 §5.2 derives *both*
    /// directions' Initial keys from this value, but only a client
    /// Initial's header carries it — a server Initial's header DCID is
    /// the client's SCID instead — so decrypting a server Initial needs
    /// it recalled here.
    client_initial_dcid: Option<Vec<u8>>,
}

/// A connection untouched this long is evicted on the next sweep — same
/// idea and value as `flow::IDLE_TIMEOUT`.
const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Hard cap on tracked connections (`flow_to_connection`/`connections`),
/// independent of idle eviction — mirrors `flow::MAX_FLOWS`: bounds a
/// burst of distinct 4-tuples before anything is evictable yet.
/// Already-tracked connections keep updating past the cap; only new ones
/// (and new migration-recovered 4-tuples for an existing connection,
/// past the same cap) are dropped.
const MAX_CONNECTIONS: usize = 100_000;
/// Hard cap on `Tracker::cids`. Unlike `MAX_CONNECTIONS`, this can grow
/// even for a single already-tracked connection: every distinct SCID a
/// long-header packet announces gets its own entry, used only to support
/// migration recovery ([`QuicConnectionTracker::recover_migrated_dcid`]).
/// Past the cap, a newly-announced SCID's own length tracking (in
/// `Tracker::connections`, unaffected — bounded to one value per role
/// already) still updates; only its entry here (and thus its ability to
/// be recognized after a future migration) is skipped.
const MAX_TRACKED_CIDS: usize = 200_000;
/// How often a touch checks for idle connections, capping eviction-scan
/// cost regardless of packet rate — mirrors `flow::SWEEP_INTERVAL`.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// [`QuicConnectionTracker`]'s locked state: connections indexed both by
/// whichever 4-tuples currently resolve to them (the fast path) and by
/// every Connection ID value ever seen used as an SCID (the migration-
/// recovery path — see [`QuicConnectionTracker::recover_migrated_dcid`]).
#[derive(Default)]
struct Tracker {
    next_key: u64,
    /// Each flow's `ConnectionKey`, plus whether that flow's own
    /// canonical `a` endpoint (see [`FlowEndpoints::new`]) plays the
    /// connection-wide role `a` — `true` for the flow that first
    /// established the connection; a migration-recovered flow (a
    /// different 4-tuple resolving to the same key) can carry `false`
    /// instead, when the address change flipped which physical endpoint
    /// sorts first, so the two directions' `scid_len_a`/`scid_len_b`
    /// stay attached to the same physical endpoints rather than swapping.
    flow_to_connection: HashMap<FlowEndpoints, (ConnectionKey, bool)>,
    connections: HashMap<ConnectionKey, ConnectionState>,
    /// Every Connection ID value some long-header packet has announced
    /// as its own SCID, mapped to the connection it belongs to and
    /// whether its announcer plays role `a` there (same meaning as
    /// `flow_to_connection`'s bool).
    cids: HashMap<Vec<u8>, (ConnectionKey, bool)>,
    /// Every distinct length among `cids`' keys — usually just one or
    /// two in practice, and inherently bounded to at most
    /// `MAX_CONNECTION_ID_LEN + 1` values regardless of `cids`' own
    /// size — tried in turn against an unrecognized short-header
    /// packet's leading bytes.
    cid_lens: BTreeSet<u8>,
    last_seen: HashMap<ConnectionKey, Instant>,
    last_sweep: Option<Instant>,
    warned_connections_full: bool,
    warned_cids_full: bool,
}

impl Tracker {
    /// Evicts connections idle past [`CONNECTION_IDLE_TIMEOUT`], at most
    /// once per [`SWEEP_INTERVAL`] — same pattern as
    /// `flow::FlowTable::sweep_if_due`, applied to `connections`/
    /// `flow_to_connection`/`cids` together since they're all indexed by
    /// the same [`ConnectionKey`].
    fn sweep_if_due(&mut self, now: Instant) {
        if let Some(last) = self.last_sweep
            && now.duration_since(last) < SWEEP_INTERVAL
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

    /// The connection `flow` currently resolves to, and whether `flow`'s
    /// own canonical `a` endpoint plays the connection-wide role `a` (see
    /// the field doc on `flow_to_connection`) — allocating a fresh
    /// [`ConnectionKey`] the first time this exact 4-tuple is seen.
    /// Never itself performs migration recovery — see
    /// [`QuicConnectionTracker::recover_migrated_dcid`] for that. `None`
    /// if `flow` is new and [`MAX_CONNECTIONS`] is already reached — this
    /// update is simply not tracked, like `flow::FlowTable::update` past
    /// `MAX_FLOWS`.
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
                     dropping new connections (existing ones keep tracking normally)"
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

/// Learns each QUIC connection's negotiated Destination Connection ID
/// length per direction from the Source Connection ID each endpoint
/// announces in its own long-header packets, so a later short-header
/// packet can be parsed (see the module doc for scope) — and separately
/// tracks each connection's client Initial DCID, for decrypting server
/// Initial packets (see `ConnectionState`). Shared across every packet
/// [`handle_quic`] processes in one capture session — construct one and
/// pass it to every call, like [`crate::flow::FlowTable`].
#[derive(Default)]
pub struct QuicConnectionTracker {
    inner: Mutex<Tracker>,
}

impl QuicConnectionTracker {
    /// An empty tracker, with no flows learned yet.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Tracker> {
        self.inner.lock().unwrap_or_else(|poisoned| {
            log::warn!("QUIC connection tracker lock poisoned; recovering");
            poisoned.into_inner()
        })
    }

    /// Records that `src` (one endpoint of the `src:sport <-> dst:dport`
    /// flow) just announced `scid` as its own Source Connection ID —
    /// from now on a short-header packet from `dst` to `src` carries a
    /// Destination Connection ID of exactly `scid`'s length, and
    /// [`Self::recover_migrated_dcid`] can recognize `scid`'s bytes again
    /// later even on a different 4-tuple.
    fn record_scid_len(&self, src: IpAddr, sport: u16, dst: IpAddr, dport: u16, scid: &[u8]) {
        let (flow, src_is_a_raw) = FlowEndpoints::new(src, sport, dst, dport);
        // scid.len() <= MAX_CONNECTION_ID_LEN (20), checked by
        // read_connection_id, so this cast never truncates.
        let len = scid.len() as u8;
        let now = Instant::now();
        let mut tracker = self.lock();
        tracker.sweep_if_due(now);
        let Some((key, flow_a_is_role_a)) = tracker.resolve(flow, now) else {
            return; // at MAX_CONNECTIONS capacity; see Tracker::resolve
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
                log::warn!(
                    "QUIC connection-ID tracker at capacity ({MAX_TRACKED_CIDS} entries); \
                     new connection IDs won't be recognized after a future migration"
                );
            }
        }
    }

    /// The Destination Connection ID length a short-header packet from
    /// `src` to `dst` should be parsed with: the Source Connection ID
    /// length `dst` most recently announced, if this 4-tuple already
    /// resolved to a known connection. Doesn't attempt migration
    /// recovery — see [`Self::recover_migrated_dcid`] for the fallback
    /// [`handle_quic`] tries when this returns `None`.
    fn dcid_len_for(&self, src: IpAddr, sport: u16, dst: IpAddr, dport: u16) -> Option<u8> {
        let (flow, src_is_a_raw) = FlowEndpoints::new(src, sport, dst, dport);
        let now = Instant::now();
        let mut tracker = self.lock();
        tracker.sweep_if_due(now);
        let &(key, flow_a_is_role_a) = tracker.flow_to_connection.get(&flow)?;
        tracker.last_seen.insert(key, now);
        let src_is_a = src_is_a_raw == flow_a_is_role_a;
        let state = tracker.connections.get(&key)?;
        // dst is the endpoint src *isn't* — whichever of a/b that is.
        if src_is_a {
            state.scid_len_b
        } else {
            state.scid_len_a
        }
    }

    /// Resolves a short-header packet's Destination Connection ID even
    /// when `src:sport <-> dst:dport` hasn't been seen before, by
    /// matching `payload`'s leading bytes against every Connection ID
    /// value this tracker has ever seen announced (RFC 9000 §9: a
    /// connection migrating to a new UDP 4-tuple keeps using a CID the
    /// other side already knows) — recovering what [`Self::dcid_len_for`]
    /// alone can't, since it only recognizes an already-indexed 4-tuple.
    /// On a match, remembers this 4-tuple against the recovered
    /// connection so later packets resolve via the fast path instead of
    /// re-guessing every time. `None` if the 4-tuple is unrecognized at
    /// every CID length this tracker has seen.
    fn recover_migrated_dcid(
        &self,
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        dport: u16,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        let (flow, src_is_a_raw) = FlowEndpoints::new(src, sport, dst, dport);
        let now = Instant::now();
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
                // The matched CID is this packet's DCID: what `dst`
                // announced as its own SCID, so `dst` plays
                // `cid_owner_is_a`'s role and `src` (the connection's
                // only other endpoint) plays the opposite one — from
                // there, `flow`'s own role assignment follows from which
                // physical endpoint (src or dst) happens to be `flow.a`.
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

    /// Records `dcid` as this connection's client Initial DCID — see
    /// [`ConnectionState::client_initial_dcid`]. Overwrites any prior value
    /// so a client Initial re-sent after Retry updates the remembered DCID.
    fn record_client_initial_dcid(
        &self,
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        dport: u16,
        dcid: &[u8],
    ) {
        let (flow, _) = FlowEndpoints::new(src, sport, dst, dport);
        let now = Instant::now();
        let mut tracker = self.lock();
        tracker.sweep_if_due(now);
        let Some((key, _)) = tracker.resolve(flow, now) else {
            return; // at MAX_CONNECTIONS capacity; see Tracker::resolve
        };
        let state = tracker.connections.entry(key).or_default();
        // Update even if previously set so a client Initial re-sent after Retry
        // updates the remembered Initial DCID.
        state.client_initial_dcid = Some(dcid.to_vec());
    }

    /// This connection's client Initial DCID, if a client Initial packet
    /// has been seen (and successfully decrypted) yet — see
    /// [`ConnectionState::client_initial_dcid`].
    fn client_initial_dcid_for(
        &self,
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        dport: u16,
    ) -> Option<Vec<u8>> {
        let (flow, _) = FlowEndpoints::new(src, sport, dst, dport);
        let now = Instant::now();
        let mut tracker = self.lock();
        tracker.sweep_if_due(now);
        let &(key, _) = tracker.flow_to_connection.get(&flow)?;
        tracker.last_seen.insert(key, now);
        tracker.connections.get(&key)?.client_initial_dcid.clone()
    }
}

/// The source/destination address+port 4-tuple, bundled only for
/// [`handle_quic`] — it needs one more parameter (`tracker`) than a flat
/// `src, dst, sport, dport` list fits under clippy's argument-count limit.
#[derive(Clone, Copy)]
pub struct Endpoints {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
}

/// Attempts RFC 9001 §5 decryption of an Initial packet's payload —
/// trying, in order, "`payload` is the client's own Initial" (its `dcid`
/// field is exactly the RFC 9001 §5.2 key-derivation value) then
/// "`payload` is the server's reply" (`tracker`'s remembered client
/// Initial DCID for this flow, if one has already decrypted — a server
/// Initial's own header DCID is the client's SCID, not the
/// key-derivation value, so it can't be used directly). Records a
/// newly-confirmed client Initial DCID into `tracker` on the first
/// successful client-side decrypt. `None` if neither interpretation's
/// AEAD tag verifies (including having no remembered DCID to try yet),
/// or `payload` is too short/malformed to locate its Packet Number field.
fn try_decrypt_initial(
    payload: &[u8],
    dcid: &[u8],
    scid_len: usize,
    endpoints: Endpoints,
    tracker: &QuicConnectionTracker,
) -> Option<Vec<u8>> {
    let Endpoints {
        src,
        dst,
        sport,
        dport,
    } = endpoints;

    // 1 (header-form/type byte) + 4 (version) + 1 (DCID len) + dcid.len()
    // + 1 (SCID len) + scid_len: everything `parse_header` already
    // consumed to reach this packet's `dcid`/`scid`.
    let after_scid = 1 + 4 + 1 + dcid.len() + 1 + scid_len;
    let (pn_offset, length) = initial_pn_offset_and_length(payload, after_scid)?;

    let (client_keys, _) = quic_crypto::derive_initial_keys(dcid);
    if let Some(plaintext) = quic_crypto::decrypt_initial(payload, &client_keys, pn_offset, length)
    {
        tracker.record_client_initial_dcid(src, sport, dst, dport, dcid);
        return Some(plaintext);
    }

    let remembered = tracker.client_initial_dcid_for(src, sport, dst, dport)?;
    let (_, server_keys) = quic_crypto::derive_initial_keys(&remembered);
    quic_crypto::decrypt_initial(payload, &server_keys, pn_offset, length)
}

/// Parses a UDP payload as a QUIC packet header and, if recognized, logs
/// it — additionally attempting RFC 9001 Initial-packet decryption (see
/// `try_decrypt_initial`); every other packet type stays
/// cleartext-fields-only, per the module doc. `tracker` learns/supplies
/// negotiated connection-ID lengths and client Initial DCIDs across
/// calls — see [`QuicConnectionTracker`].
pub fn handle_quic(
    endpoints: Endpoints,
    payload: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
    tracker: &QuicConnectionTracker,
) -> bool {
    let Endpoints {
        src,
        dst,
        sport,
        dport,
    } = endpoints;

    if !args.protocol_enabled(&ProtocolFilter::Quic) {
        return false;
    }

    if !args.host_allowed(src, dst) {
        return false;
    }

    if !args.port_allowed(sport, dport) {
        return false;
    }

    let dcid_len = tracker.dcid_len_for(src, sport, dst, dport);
    let packet = match parse_header(payload, dcid_len) {
        // 4-tuple wasn't recognized (dcid_len was None) — try RFC 9000
        // §9 migration recovery before giving up on this short-header
        // packet's DCID. If dcid_len *was* known but parsing still came
        // up empty, that's plain truncation, not migration, so there's
        // no point re-trying the same lookup.
        Some(QuicPacket::Short { dcid: None }) if dcid_len.is_none() => {
            let recovered = tracker.recover_migrated_dcid(src, sport, dst, dport, payload);
            QuicPacket::Short { dcid: recovered }
        }
        Some(packet) => packet,
        None => return false,
    };

    // Version Negotiation and Retry deliberately excluded: neither
    // establishes a 1-RTT DCID (after Retry the server picks a fresh SCID).
    if let QuicPacket::Long {
        packet_type, scid, ..
    } = &packet
        && *packet_type != LongPacketType::Retry
    {
        tracker.record_scid_len(src, sport, dst, dport, scid);
    }

    let decrypted_initial = if let QuicPacket::Long {
        packet_type: LongPacketType::Initial,
        version: 1,
        dcid,
        scid,
        ..
    } = &packet
    {
        try_decrypt_initial(payload, dcid, scid.len(), endpoints, tracker)
    } else {
        None
    };

    stats.quic();
    print_packet(
        &packet,
        src,
        dst,
        sport,
        dport,
        decrypted_initial.as_deref(),
        args,
    );

    true
}

fn print_packet(
    packet: &QuicPacket,
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    decrypted_initial: Option<&[u8]>,
    args: &Args,
) {
    let tag = colors::quic("[QUIC]");
    let src = colors::address(src);
    let dst = colors::address(dst);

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
                        util::hex_dump(plaintext, args.hex_limit);
                    }
                }
                (LongPacketType::Initial, None) => println!(" decrypted=no"),
                _ => println!(),
            }
        }
        QuicPacket::Short { dcid: Some(dcid) } => {
            println!(
                "{tag} short-header (1-RTT) {src}:{sport} → {dst}:{dport} dcid={}",
                hex_bytes(dcid),
            );
        }
        QuicPacket::Short { dcid: None } => {
            println!("{tag} short-header (1-RTT) {src}:{sport} → {dst}:{dport}");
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
        packet.extend_from_slice(&[0xAA; 20]); // stand-in for the rest of the packet
        packet
    }

    #[test]
    fn parses_an_initial_long_header_packet() {
        let packet = long_header(0, 1, &[1, 2, 3, 4], &[5, 6]);
        assert_eq!(
            parse_header(&packet, None),
            Some(QuicPacket::Long {
                packet_type: LongPacketType::Initial,
                version: 1,
                dcid: vec![1, 2, 3, 4],
                scid: vec![5, 6],
            })
        );
    }

    #[test]
    fn parses_each_long_packet_type() {
        for (bits, expected) in [
            (0u8, LongPacketType::Initial),
            (1, LongPacketType::ZeroRtt),
            (2, LongPacketType::Handshake),
            (3, LongPacketType::Retry),
        ] {
            let packet = long_header(bits, 1, &[], &[]);
            let parsed = parse_header(&packet, None);
            assert!(
                matches!(
                    parsed,
                    Some(QuicPacket::Long { packet_type, .. }) if packet_type == expected
                ),
                "bits {bits:#04b}: expected {expected:?}, got {parsed:?}"
            );
        }
    }

    #[test]
    fn recognizes_version_negotiation() {
        let packet = long_header(0, 0, &[1, 2], &[3, 4]);
        assert_eq!(
            parse_header(&packet, None),
            Some(QuicPacket::VersionNegotiation {
                dcid: vec![1, 2],
                scid: vec![3, 4],
            })
        );
    }

    #[test]
    fn short_header_without_a_known_dcid_len_reports_no_connection_id() {
        let mut packet = vec![FIXED_BIT | 0x01, 0xAA, 0xBB, 0xCC];
        packet.extend_from_slice(&[0u8; 17]);
        assert_eq!(
            parse_header(&packet, None),
            Some(QuicPacket::Short { dcid: None })
        );
        assert_eq!(parse_header(&[FIXED_BIT | 0x01], None), None);
    }

    #[test]
    fn short_header_with_a_known_dcid_len_extracts_it() {
        let mut packet = vec![FIXED_BIT | 0x01, 0xAA, 0xBB, 0xCC];
        packet.extend_from_slice(&[0u8; 17]);
        assert_eq!(
            parse_header(&packet, Some(3)),
            Some(QuicPacket::Short {
                dcid: Some(vec![0xAA, 0xBB, 0xCC]),
            })
        );
    }

    #[test]
    fn short_header_with_a_known_dcid_len_longer_than_the_packet_returns_none() {
        let packet = vec![FIXED_BIT | 0x01, 0xAA, 0xBB];
        assert_eq!(parse_header(&packet, Some(8)), None);
    }

    #[test]
    fn rejects_a_packet_with_the_fixed_bit_unset() {
        assert_eq!(parse_header(&[0x00], None), None);
        assert_eq!(parse_header(&[HEADER_FORM_LONG], None), None);
    }

    #[test]
    fn rejects_an_implausibly_long_connection_id() {
        let mut packet = vec![HEADER_FORM_LONG | FIXED_BIT];
        packet.extend_from_slice(&1u32.to_be_bytes());
        packet.push(255); // dcid_len far past the 20-byte v1 cap
        assert_eq!(parse_header(&packet, None), None);
    }

    #[test]
    fn never_panics_on_arbitrary_short_or_truncated_input() {
        let full = long_header(0, 1, &[1, 2, 3, 4], &[5, 6]);
        for len in 0..full.len() {
            let _ = parse_header(full.get(..len).unwrap(), None);
        }
        for byte in 0..=255u8 {
            let _ = parse_header(&[byte], None);
            let _ = parse_header(&[byte], Some(byte));
        }
    }

    fn addrs() -> (IpAddr, IpAddr) {
        (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2]))
    }

    #[test]
    fn tracker_supplies_the_dcid_len_the_peer_announced() {
        let (client, server) = addrs();
        let tracker = QuicConnectionTracker::new();

        // Server announces a 6-byte SCID (its own connection ID) to the client.
        tracker.record_scid_len(server, 443, client, 51234, &[0xAA; 6]);

        // A short-header packet FROM the client TO the server carries a
        // DCID of that same length — the server told the client to use it.
        assert_eq!(tracker.dcid_len_for(client, 51234, server, 443), Some(6));
        // The reverse direction is still unknown: the client hasn't
        // announced its own SCID yet.
        assert_eq!(tracker.dcid_len_for(server, 443, client, 51234), None);
    }

    #[test]
    fn tracker_tracks_both_directions_independently() {
        let (client, server) = addrs();
        let tracker = QuicConnectionTracker::new();

        tracker.record_scid_len(client, 51234, server, 443, &[0xBB; 8]); // client's own SCID
        tracker.record_scid_len(server, 443, client, 51234, &[0xCC; 4]); // server's own SCID

        // Packets FROM the server carry a DCID of the length the CLIENT announced.
        assert_eq!(tracker.dcid_len_for(server, 443, client, 51234), Some(8));
        // Packets FROM the client carry a DCID of the length the SERVER announced.
        assert_eq!(tracker.dcid_len_for(client, 51234, server, 443), Some(4));
    }

    #[test]
    fn tracker_is_unaffected_by_an_unrelated_flow() {
        let (client, server) = addrs();
        let other_client = IpAddr::from([10, 0, 0, 3]);
        let tracker = QuicConnectionTracker::new();

        tracker.record_scid_len(server, 443, client, 51234, &[0xAA; 6]);

        assert_eq!(tracker.dcid_len_for(other_client, 51234, server, 443), None);
    }

    #[test]
    fn tracker_caps_the_number_of_distinct_connections_tracked() {
        let (_, server) = addrs();
        let tracker = QuicConnectionTracker::new();

        for n in 0..(MAX_CONNECTIONS as u32 + 5) {
            let client = IpAddr::from(n.to_be_bytes());
            tracker.record_scid_len(client, 51234, server, 443, &[0xAA; 4]);
        }

        assert_eq!(
            tracker.inner.lock().unwrap().flow_to_connection.len(),
            MAX_CONNECTIONS
        );
    }

    #[test]
    fn tracker_caps_the_number_of_tracked_connection_ids() {
        let (client, server) = addrs();
        let tracker = QuicConnectionTracker::new();

        for n in 0..(MAX_TRACKED_CIDS as u32 + 5) {
            tracker.record_scid_len(client, 51234, server, 443, &n.to_be_bytes());
        }

        assert_eq!(tracker.inner.lock().unwrap().cids.len(), MAX_TRACKED_CIDS);
    }

    #[test]
    fn recover_migrated_dcid_finds_a_known_cid_on_an_unrecognized_4_tuple() {
        let (client, server) = addrs();
        let tracker = QuicConnectionTracker::new();
        tracker.record_scid_len(server, 443, client, 51234, &[0xAA; 6]);

        // Same client, but a new source port (RFC 9000 §9 migration) —
        // dcid_len_for alone wouldn't recognize this 4-tuple at all.
        let migrated_port = 61234;
        assert_eq!(
            tracker.dcid_len_for(client, migrated_port, server, 443),
            None
        );

        let mut payload = vec![FIXED_BIT | 0x01];
        payload.extend_from_slice(&[0xAA; 6]); // the server's already-known SCID
        payload.extend_from_slice(&[0xBB; 4]); // stand-in for the rest of the packet
        let recovered = tracker.recover_migrated_dcid(client, migrated_port, server, 443, &payload);
        assert_eq!(recovered, Some(vec![0xAA; 6]));

        // The new 4-tuple is now cached against the recovered connection,
        // so later packets on it resolve via the ordinary fast path.
        assert_eq!(
            tracker.dcid_len_for(client, migrated_port, server, 443),
            Some(6)
        );
    }

    #[test]
    fn recover_migrated_dcid_returns_none_for_a_genuinely_unknown_cid() {
        let (client, server) = addrs();
        let tracker = QuicConnectionTracker::new();
        tracker.record_scid_len(server, 443, client, 51234, &[0xAA; 6]);

        let mut payload = vec![FIXED_BIT | 0x01];
        payload.extend_from_slice(&[0xFF; 6]); // never announced by anyone
        payload.extend_from_slice(&[0xBB; 4]);
        assert_eq!(
            tracker.recover_migrated_dcid(client, 61234, server, 443, &payload),
            None
        );
    }

    /// Migration to a *new IP address* (not just a new port) can flip
    /// which endpoint sorts first in `FlowEndpoints::new`'s canonical
    /// ordering. Roles must stay attached to the same physical endpoints
    /// across that flip, not swap.
    #[test]
    fn recover_migrated_dcid_preserves_roles_across_an_address_change_that_flips_the_canonical_order()
     {
        let (client, server) = addrs(); // client 10.0.0.1 < server 10.0.0.2
        let tracker = QuicConnectionTracker::new();

        tracker.record_scid_len(client, 51234, server, 443, &[0xBB; 8]); // client's own SCID
        tracker.record_scid_len(server, 443, client, 51234, &[0xAA; 6]); // server's own SCID
        assert_eq!(tracker.dcid_len_for(server, 443, client, 51234), Some(8));
        assert_eq!(tracker.dcid_len_for(client, 51234, server, 443), Some(6));

        // Client migrates to a new IP numerically GREATER than the
        // server's — the opposite of the pre-migration ordering.
        let migrated_client = IpAddr::from([10, 0, 0, 5]);
        let migrated_port = 61234;

        let mut payload = vec![FIXED_BIT | 0x01];
        payload.extend_from_slice(&[0xAA; 6]); // the server's already-known SCID
        payload.extend_from_slice(&[0xBB; 4]);
        let recovered =
            tracker.recover_migrated_dcid(migrated_client, migrated_port, server, 443, &payload);
        assert_eq!(recovered, Some(vec![0xAA; 6]));

        // Despite the flipped address ordering, roles stay attached to
        // the same physical endpoints: the migrated client still gets the
        // DCID length the SERVER announced, and vice versa.
        assert_eq!(
            tracker.dcid_len_for(migrated_client, migrated_port, server, 443),
            Some(6),
        );
        assert_eq!(
            tracker.dcid_len_for(server, 443, migrated_client, migrated_port),
            Some(8),
        );

        // A fresh long-header packet from the migrated client must update
        // the CLIENT's own slot, not the server's.
        tracker.record_scid_len(migrated_client, migrated_port, server, 443, &[0xCC; 4]);
        assert_eq!(
            tracker.dcid_len_for(server, 443, migrated_client, migrated_port),
            Some(4),
        );
        assert_eq!(
            tracker.dcid_len_for(migrated_client, migrated_port, server, 443),
            Some(6),
            "the server's own SCID length must be untouched by the client's post-migration announcement",
        );
    }

    /// End-to-end through `handle_quic`: after the server's Initial
    /// announces its SCID, a short-header packet from the same client on
    /// a different source port (RFC 9000 §9 migration) still gets its
    /// Destination Connection ID recognized, instead of the
    /// dcid_len_for lookup alone reporting an unparseable unknown flow.
    #[test]
    fn handle_quic_recognizes_a_migrated_flow_by_connection_id() {
        let (client, server) = addrs();
        let args = test_args();
        let stats = Arc::new(Stats::new());
        let tracker = QuicConnectionTracker::new();

        let server_initial = long_header(2, 1, &[1, 2, 3, 4], &[0xAA; 6]);
        assert!(handle_quic(
            Endpoints {
                src: server,
                dst: client,
                sport: 443,
                dport: 51234,
            },
            &server_initial,
            &args,
            &stats,
            &tracker,
        ));

        let mut migrated_short = vec![FIXED_BIT | 0x01];
        migrated_short.extend_from_slice(&[0xAA; 6]); // the server's announced scid
        migrated_short.extend_from_slice(&[0xBB; 17]);
        let migrated_port = 61234; // a new source port, not the original 51234
        assert!(handle_quic(
            Endpoints {
                src: client,
                dst: server,
                sport: migrated_port,
                dport: 443,
            },
            &migrated_short,
            &args,
            &stats,
            &tracker,
        ));

        // The migrated 4-tuple is now recognized on its own, without
        // needing another migration-recovery pass.
        assert_eq!(
            tracker.dcid_len_for(client, migrated_port, server, 443),
            Some(6)
        );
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

    /// End-to-end through `handle_quic` itself (not just `parse_header`/
    /// `QuicConnectionTracker` in isolation): the server's Initial
    /// announces its 6-byte SCID, and a later client short-header packet
    /// is recognized with a Destination Connection ID of that length —
    /// proving the lookup-before-parse, record-after-parse orchestration
    /// is wired to the right flow and direction.
    #[test]
    fn handle_quic_learns_a_scid_and_applies_it_to_a_later_short_header_packet() {
        let (client, server) = addrs();
        let args = test_args();
        let stats = Arc::new(Stats::new());
        let tracker = QuicConnectionTracker::new();

        let server_initial = long_header(2, 1, &[1, 2, 3, 4], &[0xAA; 6]);
        assert!(handle_quic(
            Endpoints {
                src: server,
                dst: client,
                sport: 443,
                dport: 51234,
            },
            &server_initial,
            &args,
            &stats,
            &tracker,
        ));

        let mut client_short = vec![FIXED_BIT | 0x01];
        client_short.extend_from_slice(&[0xAA; 6]); // dcid: the server's announced scid
        client_short.extend_from_slice(&[0xBB; 17]); // stand-in for PN + AEAD tag
        assert!(handle_quic(
            Endpoints {
                src: client,
                dst: server,
                sport: 51234,
                dport: 443,
            },
            &client_short,
            &args,
            &stats,
            &tracker,
        ));

        assert_eq!(tracker.dcid_len_for(client, 51234, server, 443), Some(6));
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap(), 16).unwrap())
            .collect()
    }

    /// The RFC 9001 Appendix A.2/A.3 example packets (same source as
    /// `quic_crypto`'s own tests) driven through this module's
    /// `try_decrypt_initial` — its offset arithmetic (`after_scid`,
    /// [`initial_pn_offset_and_length`]) and [`QuicConnectionTracker`]
    /// wiring, not `quic_crypto`'s crypto primitives (already verified
    /// there). The two packets illustrate why a remembered client
    /// Initial DCID is necessary at all: the server packet's own header
    /// DCID (the client's empty SCID from the A.2 example) is *not* the
    /// RFC 9001 §5.2 key-derivation value — only the remembered one from
    /// the client packet is.
    #[test]
    fn try_decrypt_initial_decrypts_both_directions_of_a_real_handshake() {
        let (client, server) = addrs();
        let tracker = QuicConnectionTracker::new();

        let client_protected = unhex(concat!(
            "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11",
            "d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399",
            "1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c",
            "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212",
            "30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5",
            "457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208",
            "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec",
            "4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3",
            "485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db",
            "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c",
            "7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8",
            "9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556",
            "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74",
            "68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a",
            "c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00",
            "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632",
            "291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964",
            "25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd",
            "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff",
            "ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198",
            "e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd",
            "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73",
            "203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f",
            "cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e",
            "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade",
            "a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047",
            "90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2",
            "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4",
            "40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0",
            "6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e",
            "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0",
            "be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400",
            "54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab",
            "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9",
            "f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4",
            "056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064",
            "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241",
            "e221af44860018ab0856972e194cd934",
        ));
        let client_dcid = unhex("8394c8f03e515708");
        let client_endpoints = Endpoints {
            src: client,
            dst: server,
            sport: 51234,
            dport: 443,
        };
        let client_plaintext = try_decrypt_initial(
            &client_protected,
            &client_dcid,
            0,
            client_endpoints,
            &tracker,
        )
        .expect("client Initial decrypts using its own DCID field");
        assert_eq!(client_plaintext.len(), 1162); // 1182 (Length) - 4 (pn) - 16 (tag)
        // Full byte match is covered by quic_crypto's own test of this
        // vector; this module's addition is the offset arithmetic and
        // tracker wiring, checked below.
        assert_eq!(
            tracker.client_initial_dcid_for(client, 51234, server, 443),
            Some(client_dcid)
        );

        // The server's reply: its header DCID (the client's empty SCID
        // from above) is deliberately *not* passed as `dcid` here —
        // only `tracker`'s remembered one is, exactly as
        // `try_decrypt_initial` does internally when the "own DCID"
        // attempt fails.
        let server_protected = unhex(concat!(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a",
            "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3",
            "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84",
            "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4",
            "2158407dd074ee",
        ));
        let server_endpoints = Endpoints {
            src: server,
            dst: client,
            sport: 443,
            dport: 51234,
        };
        let server_plaintext = try_decrypt_initial(
            &server_protected,
            &[], // this packet's own (empty) DCID field — deliberately wrong
            8,
            server_endpoints,
            &tracker,
        )
        .expect("server Initial decrypts using the tracker's remembered client DCID");
        let expected_server_payload = unhex(concat!(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739",
            "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94",
            "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00",
            "020304",
        ));
        assert_eq!(server_plaintext, expected_server_payload); // 117 (Length) - 2 (pn) - 16 (tag) = 99
    }

    #[test]
    fn initial_pn_offset_and_length_rejects_overflowing_token_length_without_panicking() {
        // 8-byte QUIC varint encoding the max 62-bit value (0x3FFF_FFFF_FFFF_FFFF).
        let payload = [0xFFu8; 8];
        assert_eq!(initial_pn_offset_and_length(&payload, 0), None);
    }

    #[test]
    fn empty_scid_does_not_hijack_unrelated_short_header_packets() {
        let tracker = QuicConnectionTracker::new();
        let client: IpAddr = "192.0.2.1".parse().unwrap();
        let server: IpAddr = "192.0.2.2".parse().unwrap();
        tracker.record_scid_len(client, 50000, server, 443, &[]);

        let other_a: IpAddr = "198.51.100.1".parse().unwrap();
        let other_b: IpAddr = "198.51.100.2".parse().unwrap();
        let short_pkt = [0x40u8, 1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(
            tracker.recover_migrated_dcid(other_a, 12345, other_b, 443, &short_pkt),
            None
        );
    }

    #[test]
    fn version_negotiation_allows_zero_fixed_bit_and_v2_decodes_packet_types() {
        // Long header with fixed bit = 0, version = 0 (Version Negotiation).
        let vn = [0x80, 0, 0, 0, 0, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8, 0, 0, 0, 1];
        assert!(matches!(
            parse_header(&vn, None),
            Some(QuicPacket::VersionNegotiation { .. })
        ));

        // QUIC v2 (0x6b3343cf) Initial has bits 0b01 (0xd0) and Retry has bits 0b00 (0xc0).
        let v2_initial = [0xd0, 0x6b, 0x33, 0x43, 0xcf, 0, 0];
        assert!(matches!(
            parse_header(&v2_initial, None),
            Some(QuicPacket::Long {
                packet_type: LongPacketType::Initial,
                version: 0x6b33_43cf,
                ..
            })
        ));
        let v2_retry = [0xc0, 0x6b, 0x33, 0x43, 0xcf, 0, 0];
        assert!(matches!(
            parse_header(&v2_retry, None),
            Some(QuicPacket::Long {
                packet_type: LongPacketType::Retry,
                version: 0x6b33_43cf,
                ..
            })
        ));
    }

    #[test]
    fn recover_migrated_dcid_does_not_hijack_existing_flow_and_retry_scid_not_recorded() {
        let tracker = QuicConnectionTracker::new();
        let c_ip: IpAddr = "192.0.2.1".parse().unwrap();
        let s_ip: IpAddr = "198.51.100.1".parse().unwrap();

        // Record an unrelated connection with CID [0xaa, 0xbb, 0xcc, 0xdd].
        let other_a: IpAddr = "192.0.2.9".parse().unwrap();
        tracker.record_scid_len(other_a, 1111, s_ip, 443, &[0xaa, 0xbb, 0xcc, 0xdd]);

        // Establish flow (c_ip:2222 -> s_ip:443) via client SCID [1, 2, 3, 4],
        // so flow_to_connection already contains this 4-tuple even though
        // server SCID length is still None.
        tracker.record_scid_len(c_ip, 2222, s_ip, 443, &[1, 2, 3, 4]);
        let mut short_pkt = vec![FIXED_BIT | 0x01, 0xaa, 0xbb, 0xcc, 0xdd];
        short_pkt.extend_from_slice(&[0u8; 17]);
        assert_eq!(
            tracker.recover_migrated_dcid(c_ip, 2222, s_ip, 443, &short_pkt),
            None
        );

        // A Retry packet must not pollute dcid_len_for / cid_lens.
        let retry_pkt = [0xf0, 0, 0, 0, 1, 2, 1, 2, 4, 9, 9, 9, 9];
        let args = test_args();
        let stats = Arc::new(Stats::new());
        let retry_ep = Endpoints {
            src: "198.51.100.2".parse().unwrap(),
            dst: "192.0.2.50".parse().unwrap(),
            sport: 443,
            dport: 5555,
        };
        assert!(handle_quic(retry_ep, &retry_pkt, &args, &stats, &tracker));
        assert_eq!(
            tracker.dcid_len_for(retry_ep.dst, retry_ep.dport, retry_ep.src, retry_ep.sport),
            None
        );
    }
}
