//! One configured peer: its identity, `AllowedIPs`, and handshake/session
//! lifecycle including previous-session retention, unconfirmed responder
//! session staging, and WireGuard §6 retry/keepalive timers.

use crate::config::PeerConfig;
use crate::constants::{
    HANDSHAKE_INIT_LEN, KEEPALIVE_TIMEOUT, REJECT_AFTER_TIME, REKEY_AFTER_MESSAGES,
    REKEY_AFTER_TIME, REKEY_ATTEMPT_TIME, REKEY_TIMEOUT, REKEY_TIMEOUT_JITTER_MAX,
};
use crate::error::WireGuardError;
use crate::handshake::{self, DecryptedInitiation, Initiator, TransportKeys};
use crate::keys::{self, KeyPair};
use crate::session::Session;
use ipnetwork::IpNetwork;
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Outbound packets held while a handshake is in progress; the oldest is
/// dropped beyond this (the Linux implementation's `MAX_STAGED_PACKETS`).
const MAX_STAGED_PACKETS: usize = 128;

/// Actions recommended by [`Peer::tick`] for the enclosing [`crate::device::Device`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerTickActions {
    /// Start or retry a handshake initiation with this peer.
    pub initiate_handshake: bool,
    /// Transmit an empty keepalive packet on the active session.
    pub send_keepalive: bool,
    /// Local session indices evicted due to expiry, retry give-up, or another
    /// handshake.
    pub retired_indices: Vec<u32>,
}

/// A configured peer and its live handshake/session state.
pub struct Peer {
    /// This peer's static public key — its permanent identity.
    pub static_public: [u8; 32],
    psk: [u8; 32],
    /// IP ranges this peer is allowed to send from / route to (`AllowedIPs`).
    pub allowed_ips: Vec<IpNetwork>,
    /// Last known UDP endpoint to send handshakes/data to.
    pub endpoint: Option<SocketAddr>,

    session: Option<Session>,
    /// This side's chosen session index for the active session.
    local_index: Option<u32>,
    /// The peer's chosen session index for the active session.
    remote_index: Option<u32>,
    /// Previous session retained briefly across rekey so in-flight packets
    /// encrypted under the superseded keypair are not dropped.
    previous_session: Option<(u32, Session)>,
    /// Unconfirmed responder session staged until the initiator sends its
    /// first authenticated transport packet on this index.
    next_session: Option<(u32, u32, Session)>,
    session_started: Option<Instant>,
    initiated_by_us: bool,
    pending: Option<(u32, Initiator)>,
    /// Local indices given up since the last [`Self::tick`], which reports them.
    retired: Vec<u32>,
    /// When a handshake message was last sent.
    last_initiated: Option<Instant>,
    /// Random delay added to the handshake timers.
    jitter: Duration,
    handshake_attempt_started: Option<Instant>,
    retry_attempts: u32,
    /// There is something to send and no fresh session to send it on. The
    /// only reason, besides `awaiting_reply_since`, to contact a peer.
    handshake_wanted: bool,
    /// When data was first sent without anything authenticated coming back.
    awaiting_reply_since: Option<Instant>,
    /// When data was first received without anything being sent back.
    unacknowledged_since: Option<Instant>,
    /// Last authenticated packet in either direction (persistent keepalive).
    last_traversal: Option<Instant>,
    staged: VecDeque<Vec<u8>>,
    persistent_keepalive: Option<Duration>,
    held_cookie: Option<([u8; 16], Instant)>,
    last_handshake_timestamp: Option<[u8; 12]>,
    last_init_mac1: Option<(u32, [u8; 16])>,
}

fn random_jitter() -> Duration {
    REKEY_TIMEOUT_JITTER_MAX.mul_f64(f64::from(keys::random_u32()) / f64::from(u32::MAX))
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.psk.zeroize();
        if let Some((ref mut cookie, _)) = self.held_cookie {
            cookie.zeroize();
        }
        if let Some((_, ref mut mac1)) = self.last_init_mac1 {
            mac1.zeroize();
        }
    }
}

impl Peer {
    /// Configures a new peer. `psk` is `[0u8; 32]` when no PSK is used.
    #[must_use]
    pub fn new(static_public: [u8; 32], psk: [u8; 32], allowed_ips: Vec<IpNetwork>) -> Self {
        Self {
            static_public,
            psk,
            allowed_ips,
            endpoint: None,
            session: None,
            local_index: None,
            remote_index: None,
            previous_session: None,
            next_session: None,
            session_started: None,
            initiated_by_us: false,
            pending: None,
            retired: Vec::new(),
            last_initiated: None,
            jitter: random_jitter(),
            handshake_attempt_started: None,
            retry_attempts: 0,
            handshake_wanted: false,
            awaiting_reply_since: None,
            unacknowledged_since: None,
            last_traversal: None,
            staged: VecDeque::new(),
            persistent_keepalive: None,
            held_cookie: None,
            last_handshake_timestamp: None,
            last_init_mac1: None,
        }
    }

    /// Constructs a [`Peer`] from a parsed [`PeerConfig`].
    #[must_use]
    pub fn from_config(cfg: &PeerConfig) -> Self {
        let mut peer = Self::new(cfg.public_key, cfg.preshared_key, cfg.allowed_ips.clone());
        peer.endpoint = cfg.endpoint;
        peer.persistent_keepalive = cfg.persistent_keepalive;
        peer
    }

    /// Sets an optional persistent keepalive interval (`None` disables it).
    pub fn set_persistent_keepalive(&mut self, interval: Option<Duration>) {
        self.persistent_keepalive = interval;
    }

    /// Returns the `mac1` of the in-flight Initiation whose `sender_index`
    /// equals `index`, if any, without consuming it.
    pub(crate) fn init_mac1_for(&self, index: u32) -> Option<[u8; 16]> {
        let (stored_idx, mac1) = self.last_init_mac1?;
        (stored_idx == index).then_some(mac1)
    }

    /// Local index of an in-flight (unanswered) handshake, if any.
    #[must_use]
    pub fn pending_index(&self) -> Option<u32> {
        self.pending.as_ref().map(|(index, _)| *index)
    }

    /// Local index of the retained previous session, if any.
    #[must_use]
    pub fn previous_index(&self) -> Option<u32> {
        self.previous_session.as_ref().map(|(idx, _)| *idx)
    }

    /// Local index of the staged (unconfirmed) responder session, if any.
    #[must_use]
    pub fn next_index(&self) -> Option<u32> {
        self.next_session.as_ref().map(|(idx, _, _)| *idx)
    }

    /// All local session indices currently owned by this peer.
    #[must_use]
    pub fn local_indices(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(4);
        if let Some(i) = self.local_index {
            out.push(i);
        }
        if let Some((i, _)) = self.previous_session {
            out.push(i);
        }
        if let Some((i, _, _)) = self.next_session {
            out.push(i);
        }
        if let Some((i, _)) = self.pending {
            out.push(i);
        }
        out.extend(&self.retired);
        out
    }

    /// Records a cookie received from this peer in a Cookie Reply.
    pub fn store_cookie(&mut self, cookie: [u8; 16]) {
        self.held_cookie = Some((cookie, Instant::now()));
        self.last_init_mac1 = None;
    }

    /// Returns the currently valid cookie for `mac2`, if any.
    #[must_use]
    pub fn current_cookie(&self) -> Option<[u8; 16]> {
        let (cookie, received_at) = self.held_cookie?;
        (received_at.elapsed() < crate::constants::COOKIE_VALID_TIME).then_some(cookie)
    }

    /// Whether `addr` falls within this peer's `AllowedIPs`.
    #[must_use]
    pub fn allows(&self, addr: IpAddr) -> bool {
        self.allowed_ips.iter().any(|net| net.contains(addr))
    }

    /// Returns the longest CIDR prefix length in `AllowedIPs` that contains `addr`.
    pub(crate) fn longest_match_prefix(&self, addr: IpAddr) -> Option<u8> {
        self.allowed_ips
            .iter()
            .filter(|net| net.contains(addr))
            .map(IpNetwork::prefix)
            .max()
    }

    /// Whether a Handshake Initiation's TAI64N `timestamp` is strictly newer
    /// than the last accepted timestamp from this peer.
    #[must_use]
    pub fn accepts_timestamp(&self, timestamp: &[u8; 12]) -> bool {
        match &self.last_handshake_timestamp {
            Some(last) => timestamp > last,
            None => true,
        }
    }

    /// Records `timestamp` as the newest accepted Handshake Initiation timestamp.
    pub fn record_handshake_timestamp(&mut self, timestamp: [u8; 12]) {
        self.last_handshake_timestamp = Some(timestamp);
    }

    /// Whether this peer has a live active session.
    #[must_use]
    pub fn has_session(&self) -> bool {
        self.session.is_some()
    }

    fn retry_backoff(&self) -> Duration {
        let shift = self.retry_attempts.saturating_sub(1).min(2);
        let mult = 1u32 << shift;
        REKEY_TIMEOUT.saturating_mul(mult) + self.jitter
    }

    /// Whether it is time to start or retry a handshake now.
    #[must_use]
    pub fn should_initiate(&self) -> bool {
        self.should_initiate_at(Instant::now())
    }

    /// Whether it is time to start or retry a handshake as of `now`: when
    /// there is something to send without a fresh session, or when sent data
    /// went unanswered for `KEEPALIVE_TIMEOUT` + `REKEY_TIMEOUT`. An idle
    /// peer is left alone (whitepaper §6.1).
    #[must_use]
    pub fn should_initiate_at(&self, now: Instant) -> bool {
        if self.pending.is_some() {
            let timed_out = self
                .handshake_attempt_started
                .is_some_and(|t| now.saturating_duration_since(t) >= REKEY_ATTEMPT_TIME);
            if timed_out {
                return false;
            }
            return self
                .last_initiated
                .is_some_and(|t| now.saturating_duration_since(t) >= self.retry_backoff());
        }
        if self
            .last_initiated
            .is_some_and(|t| now.saturating_duration_since(t) < REKEY_TIMEOUT)
        {
            return false;
        }
        self.handshake_wanted
            || self.awaiting_reply_since.is_some_and(|t| {
                now.saturating_duration_since(t) >= KEEPALIVE_TIMEOUT + REKEY_TIMEOUT + self.jitter
            })
    }

    /// Whether the active session can still encrypt at `now`.
    fn session_usable_at(&self, now: Instant) -> bool {
        self.session.as_ref().is_some_and(|s| !s.expired_at(now))
    }

    fn session_age(&self, now: Instant) -> Duration {
        self.session_started
            .map_or(Duration::ZERO, |t| now.saturating_duration_since(t))
    }

    /// Holds an outbound packet until a session exists, and asks for a
    /// handshake.
    pub(crate) fn stage(&mut self, packet: &[u8]) {
        if self.staged.len() >= MAX_STAGED_PACKETS {
            self.staged.pop_front();
        }
        self.staged.push_back(packet.to_vec());
        self.handshake_wanted = true;
    }

    /// Hands back the packets held by [`Self::stage`], oldest first.
    pub(crate) fn take_staged(&mut self) -> VecDeque<Vec<u8>> {
        std::mem::take(&mut self.staged)
    }

    /// Timer updates for an authenticated packet from the peer.
    fn note_received(&mut self, is_data: bool, now: Instant) {
        self.last_traversal = Some(now);
        self.awaiting_reply_since = None;
        if is_data {
            // Not restarted by later packets: a steady one-way stream must
            // still be answered every KEEPALIVE_TIMEOUT.
            self.unacknowledged_since.get_or_insert(now);
        }
        // §6.2: last chance for the initiator to rekey before REJECT_AFTER_TIME.
        if self.initiated_by_us
            && self.session.is_some()
            && self.session_age(now) >= REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT
        {
            self.handshake_wanted = true;
        }
    }

    /// Ends the handshake attempt, now that there is a new active session.
    fn end_attempt(&mut self) {
        self.last_init_mac1 = None;
        self.handshake_attempt_started = None;
        self.retry_attempts = 0;
        self.handshake_wanted = false;
    }

    /// Timer updates once a handshake with the peer has succeeded.
    fn note_handshake(&mut self, now: Instant) {
        self.last_traversal = Some(now);
        self.awaiting_reply_since = None;
        self.unacknowledged_since = None;
    }

    /// Advances WireGuard §6 timers at explicit timestamp `now`, expiring
    /// stale sessions, enforcing `REKEY_ATTEMPT_TIME`, and deciding whether
    /// to initiate/retry a handshake or send a passive/persistent keepalive.
    pub fn tick(&mut self, now: Instant) -> PeerTickActions {
        let mut actions = PeerTickActions {
            retired_indices: std::mem::take(&mut self.retired),
            ..PeerTickActions::default()
        };

        if let Some((prev_idx, ref prev)) = self.previous_session
            && prev.expired_at(now)
        {
            self.previous_session = None;
            actions.retired_indices.push(prev_idx);
        }
        if let Some((next_idx, _, ref next)) = self.next_session
            && next.expired_at(now)
        {
            self.next_session = None;
            actions.retired_indices.push(next_idx);
        }
        if self.session.as_ref().is_some_and(|s| s.expired_at(now)) {
            self.session = None;
            self.session_started = None;
            self.remote_index = None;
            if let Some(idx) = self.local_index.take() {
                actions.retired_indices.push(idx);
            }
        }

        if self.pending.is_some()
            && self
                .handshake_attempt_started
                .is_some_and(|t| now.saturating_duration_since(t) >= REKEY_ATTEMPT_TIME)
        {
            if let Some((idx, _)) = self.pending.take() {
                actions.retired_indices.push(idx);
            }
            self.last_init_mac1 = None;
            self.last_initiated = None;
            self.handshake_attempt_started = None;
            self.retry_attempts = 0;
            // Give up until there is something new to send.
            self.handshake_wanted = false;
            self.awaiting_reply_since = None;
            self.staged.clear();
        }

        // Persistent keepalives go on after a session ends, so for these
        // peers alone an idle tunnel is re-established.
        let persistent_due = self.persistent_keepalive.is_some_and(|interval| {
            self.last_traversal
                .is_none_or(|t| now.saturating_duration_since(t) >= interval)
        });
        if persistent_due && self.session.is_none() {
            self.handshake_wanted = true;
        }

        actions.initiate_handshake = self.should_initiate_at(now);

        if self.session.is_some() {
            let passive_due = self
                .unacknowledged_since
                .is_some_and(|t| now.saturating_duration_since(t) >= KEEPALIVE_TIMEOUT);
            if passive_due || persistent_due {
                actions.send_keepalive = true;
                self.unacknowledged_since = None;
            }
        }

        actions
    }

    /// Starts a new handshake initiation.
    ///
    /// # Errors
    /// Returns [`WireGuardError::MalformedMessage`] if this peer's static
    /// public key is a low-order X25519 point.
    pub fn initiate(
        &mut self,
        local_static: &KeyPair,
        local_index: u32,
        cookie: Option<&[u8; 16]>,
    ) -> Result<[u8; HANDSHAKE_INIT_LEN], WireGuardError> {
        self.initiate_at(local_static, local_index, cookie, Instant::now())
    }

    /// Starts a new handshake initiation with an explicit `now` timestamp.
    ///
    /// # Errors
    /// Returns [`WireGuardError::MalformedMessage`] on a low-order peer key.
    pub fn initiate_at(
        &mut self,
        local_static: &KeyPair,
        local_index: u32,
        cookie: Option<&[u8; 16]>,
        now: Instant,
    ) -> Result<[u8; HANDSHAKE_INIT_LEN], WireGuardError> {
        let (initiator, bytes) = Initiator::start(
            local_static,
            &self.static_public,
            &self.psk,
            local_index,
            cookie,
        )?;
        self.last_init_mac1 = bytes
            .get(HANDSHAKE_INIT_LEN - 32..HANDSHAKE_INIT_LEN - 16)
            .and_then(|m| <[u8; 16]>::try_from(m).ok())
            .map(|mac1| (local_index, mac1));
        self.pending = Some((local_index, initiator));
        self.last_initiated = Some(now);
        self.jitter = random_jitter();
        self.last_traversal = Some(now);
        self.handshake_wanted = false;
        self.awaiting_reply_since = None;
        if self.handshake_attempt_started.is_none() {
            self.handshake_attempt_started = Some(now);
            self.retry_attempts = 1;
        } else {
            self.retry_attempts = self.retry_attempts.saturating_add(1);
        }
        Ok(bytes)
    }

    /// Completes a handshake this peer initiated, retaining the prior active
    /// session as `previous_session` for in-flight packets.
    /// Returns `(evicted_previous_index, discarded_pending_index)`.
    ///
    /// # Errors
    /// Returns [`WireGuardError::UnexpectedMessage`] or [`WireGuardError::AeadAuthFailed`].
    pub fn complete_handshake(
        &mut self,
        local_static: &KeyPair,
        response: &crate::message::HandshakeResponse,
    ) -> Result<(Option<u32>, Option<u32>), WireGuardError> {
        self.complete_handshake_at(local_static, response, Instant::now())
    }

    /// Completes a handshake this peer initiated at an explicit `now` timestamp.
    ///
    /// # Errors
    /// Returns [`WireGuardError::UnexpectedMessage`] or [`WireGuardError::AeadAuthFailed`].
    pub fn complete_handshake_at(
        &mut self,
        local_static: &KeyPair,
        response: &crate::message::HandshakeResponse,
        now: Instant,
    ) -> Result<(Option<u32>, Option<u32>), WireGuardError> {
        let Some((local_index, initiator)) = self.pending.as_ref() else {
            return Err(WireGuardError::UnexpectedMessage(
                "no handshake in flight for this peer",
            ));
        };
        let local_index = *local_index;
        let keys = initiator.consume_response(local_static, response, &self.psk)?;
        Ok(self.promote_active_session(local_index, response.sender_index, keys, now))
    }

    /// Accepts an inbound Handshake Initiation. The new session is staged as
    /// `next_session` until the initiator confirms it with an authenticated
    /// transport packet, and nothing may be sent on it before (whitepaper §6.3).
    /// A handshake of our own stays in flight until then: the peer may already
    /// have answered it, and may have dropped the one it started.
    /// Returns `(response_bytes, evicted_index, discarded_pending_index)`.
    ///
    /// # Errors
    /// Returns [`WireGuardError::MalformedMessage`] on a low-order key.
    #[allow(clippy::type_complexity)]
    pub fn accept_handshake(
        &mut self,
        decrypted: &DecryptedInitiation,
        local_index: u32,
        cookie: Option<&[u8; 16]>,
    ) -> Result<
        (
            [u8; crate::constants::HANDSHAKE_RESPONSE_LEN],
            Option<u32>,
            Option<u32>,
        ),
        WireGuardError,
    > {
        self.accept_handshake_at(decrypted, local_index, cookie, Instant::now())
    }

    /// Accepts an inbound Handshake Initiation at an explicit `now` timestamp.
    ///
    /// # Errors
    /// Returns [`WireGuardError::MalformedMessage`] on a low-order key.
    #[allow(clippy::type_complexity)]
    pub fn accept_handshake_at(
        &mut self,
        decrypted: &DecryptedInitiation,
        local_index: u32,
        cookie: Option<&[u8; 16]>,
        now: Instant,
    ) -> Result<
        (
            [u8; crate::constants::HANDSHAKE_RESPONSE_LEN],
            Option<u32>,
            Option<u32>,
        ),
        WireGuardError,
    > {
        let (bytes, keys) = handshake::build_response(decrypted, &self.psk, local_index, cookie)?;
        let evicted_next = self
            .next_session
            .replace((
                local_index,
                decrypted.sender_index,
                Session::new_at(keys, now),
            ))
            .map(|(idx, _, _)| idx);
        // Gives the peer time to confirm before we initiate too.
        self.last_initiated = Some(now);
        self.note_handshake(now);
        Ok((bytes, evicted_next, None))
    }

    fn promote_active_session(
        &mut self,
        local_index: u32,
        remote_index: u32,
        keys: TransportKeys,
        now: Instant,
    ) -> (Option<u32>, Option<u32>) {
        let mut old = self.local_index.take().zip(self.session.take());
        // If both sides initiated at once, the peer sends on the session that
        // it started, so that one is kept rather than the old one.
        if let Some((next_idx, _, next)) = self.next_session.take() {
            self.retired.extend(old.map(|(old_idx, _)| old_idx));
            old = Some((next_idx, next));
        }
        let evicted = old
            .and_then(|old| self.previous_session.replace(old))
            .map(|(prev_idx, _)| prev_idx);
        let discarded_pending = self
            .pending
            .take()
            .map(|(idx, _)| idx)
            .filter(|&idx| idx != local_index);
        self.session = Some(Session::new_at(keys, now));
        self.local_index = Some(local_index);
        self.remote_index = Some(remote_index);
        self.session_started = Some(now);
        self.initiated_by_us = true;
        self.end_attempt();
        self.note_handshake(now);
        (evicted, discarded_pending)
    }

    /// This side's local session index for the active session.
    #[must_use]
    pub fn local_index(&self) -> Option<u32> {
        self.local_index
    }

    /// Encrypts `plaintext` as a Transport Data message on the active session.
    ///
    /// # Errors
    /// Returns [`WireGuardError::NoSession`] or [`WireGuardError::SessionExpired`].
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        self.encrypt_at(plaintext, Instant::now())
    }

    /// Encrypts `plaintext` using an explicit `now` timestamp.
    ///
    /// # Errors
    /// Returns [`WireGuardError::NoSession`] or [`WireGuardError::SessionExpired`].
    pub fn encrypt_at(
        &mut self,
        plaintext: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, WireGuardError> {
        if !self.session_usable_at(now) {
            self.handshake_wanted = true;
        }
        let index = self.remote_index.ok_or(WireGuardError::NoSession)?;
        let session = self.session.as_mut().ok_or(WireGuardError::NoSession)?;
        let wire = session.encrypt_at(index, plaintext, now)?;
        let sent = session.send_counter();
        // §6.2: rekey on use. Only the initiator does so by age, so that both
        // sides don't start at once.
        if sent >= REKEY_AFTER_MESSAGES
            || (self.initiated_by_us && self.session_age(now) >= REKEY_AFTER_TIME)
        {
            self.handshake_wanted = true;
        }
        self.last_traversal = Some(now);
        self.unacknowledged_since = None;
        if !plaintext.is_empty() {
            self.awaiting_reply_since.get_or_insert(now);
        }
        Ok(wire)
    }

    /// Decrypts a Transport Data message against the active session.
    ///
    /// # Errors
    /// Returns [`WireGuardError::NoSession`], [`WireGuardError::Replayed`],
    /// [`WireGuardError::AeadAuthFailed`], or [`WireGuardError::SessionExpired`].
    pub fn decrypt(&mut self, counter: u64, ciphertext: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        let session = self.session.as_mut().ok_or(WireGuardError::NoSession)?;
        let plaintext = session.decrypt(counter, ciphertext)?;
        self.note_received(!plaintext.is_empty(), Instant::now());
        Ok(plaintext)
    }

    /// Decrypts a Transport Data message addressed to `receiver_index`,
    /// supporting the active session, the retained `previous_session`, and
    /// promoting `next_session` once authenticated.
    /// Returns `(plaintext, evicted_local_index)`.
    ///
    /// # Errors
    /// Returns [`WireGuardError::UnexpectedMessage`] if `receiver_index` is unknown,
    /// or session decryption errors.
    pub fn decrypt_for_index_at(
        &mut self,
        receiver_index: u32,
        counter: u64,
        ciphertext: &[u8],
        now: Instant,
    ) -> Result<(Vec<u8>, Option<u32>), WireGuardError> {
        let (plaintext, evicted) = if self.local_index == Some(receiver_index) {
            let session = self.session.as_mut().ok_or(WireGuardError::NoSession)?;
            (session.decrypt_at(counter, ciphertext, now)?, None)
        } else if self
            .previous_session
            .as_ref()
            .is_some_and(|(idx, _)| *idx == receiver_index)
        {
            let Some((_, ref mut prev)) = self.previous_session else {
                return Err(WireGuardError::NoSession);
            };
            (prev.decrypt_at(counter, ciphertext, now)?, None)
        } else if self
            .next_session
            .as_ref()
            .is_some_and(|(idx, _, _)| *idx == receiver_index)
        {
            let Some((next_local, next_remote, mut next_sess)) = self.next_session.take() else {
                return Err(WireGuardError::NoSession);
            };
            match next_sess.decrypt_at(counter, ciphertext, now) {
                Ok(plain) => {
                    let evicted = match (self.local_index.take(), self.session.take()) {
                        (Some(old_idx), Some(old_sess)) => self
                            .previous_session
                            .replace((old_idx, old_sess))
                            .map(|(prev_idx, _)| prev_idx),
                        _ => None,
                    };
                    self.session_started = Some(next_sess.started());
                    self.session = Some(next_sess);
                    self.local_index = Some(next_local);
                    self.remote_index = Some(next_remote);
                    self.initiated_by_us = false;
                    self.retired.extend(self.pending.take().map(|(idx, _)| idx));
                    self.end_attempt();
                    (plain, evicted)
                }
                Err(e) => {
                    self.next_session = Some((next_local, next_remote, next_sess));
                    return Err(e);
                }
            }
        } else {
            return Err(WireGuardError::UnexpectedMessage(
                "transport data addressed to unknown session index",
            ));
        };

        self.note_received(!plaintext.is_empty(), now);
        Ok((plaintext, evicted))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_is_contacted_only_once_there_is_something_to_send() {
        let mut peer = Peer::new([0u8; 32], [0u8; 32], vec![]);
        let t0 = Instant::now();
        assert!(!peer.tick(t0).initiate_handshake);
        assert!(matches!(
            peer.encrypt_at(b"data", t0),
            Err(WireGuardError::NoSession)
        ));
        assert!(peer.tick(t0).initiate_handshake);

        let mut peer = Peer::new([0u8; 32], [0u8; 32], vec![]);
        peer.stage(b"data");
        assert!(peer.tick(t0).initiate_handshake);

        let mut peer = Peer::new([0u8; 32], [0u8; 32], vec![]);
        peer.set_persistent_keepalive(Some(Duration::from_secs(25)));
        assert!(peer.tick(t0).initiate_handshake);
    }

    fn connected_pair(t0: Instant) -> (Peer, Peer, KeyPair, KeyPair) {
        let a_static = KeyPair::generate();
        let b_static = KeyPair::generate();
        let mut a = Peer::new(b_static.public(), [0u8; 32], vec![]);
        let mut b = Peer::new(a_static.public(), [0u8; 32], vec![]);
        let init = a.initiate_at(&a_static, 1, None, t0).unwrap();
        let decrypted = handshake::decrypt_initiation(
            &b_static,
            &crate::message::parse_handshake_init(&init).unwrap(),
        )
        .unwrap();
        let (response, _, _) = b.accept_handshake_at(&decrypted, 2, None, t0).unwrap();
        a.complete_handshake_at(
            &a_static,
            &crate::message::parse_handshake_response(&response).unwrap(),
            t0,
        )
        .unwrap();
        deliver(&mut a, &mut b, &[], t0);
        (a, b, a_static, b_static)
    }

    fn deliver(from: &mut Peer, to: &mut Peer, plaintext: &[u8], now: Instant) {
        let wire = from.encrypt_at(plaintext, now).unwrap();
        let (h, c) = crate::message::parse_transport_header(&wire).unwrap();
        to.decrypt_for_index_at(h.receiver_index, h.counter, c, now)
            .unwrap();
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// Has `peer` answer the initiation `init`.
    fn answer(peer: &mut Peer, own: &KeyPair, init: &[u8], index: u32, now: Instant) -> Vec<u8> {
        let init = crate::message::parse_handshake_init(init).unwrap();
        let decrypted = handshake::decrypt_initiation(own, &init).unwrap();
        let (response, ..) = peer
            .accept_handshake_at(&decrypted, index, None, now)
            .unwrap();
        response.to_vec()
    }

    fn complete(peer: &mut Peer, own: &KeyPair, response: &[u8], now: Instant) {
        let response = crate::message::parse_handshake_response(response).unwrap();
        peer.complete_handshake_at(own, &response, now).unwrap();
    }

    #[test]
    fn handshakes_that_cross_leave_both_sides_connected() {
        let t0 = Instant::now();
        // With and without an old session, and with a peer that, like Linux,
        // forgets its own handshake when it answers one.
        for (connected, b_forgets) in [(false, false), (true, false), (false, true), (true, true)] {
            let (mut a, mut b, a_static, b_static) = connected_pair(t0);
            if !connected {
                a = Peer::new(b_static.public(), [0u8; 32], vec![]);
                b = Peer::new(a_static.public(), [0u8; 32], vec![]);
            }
            a.stage(b"data");
            let from_a = a.initiate_at(&a_static, 11, None, t0).unwrap();
            let from_b = b.initiate_at(&b_static, 12, None, t0).unwrap();
            let to_b = answer(&mut a, &a_static, &from_b, 21, t0);
            let to_a = answer(&mut b, &b_static, &from_a, 22, t0);
            complete(&mut a, &a_static, &to_a, t0);
            if !b_forgets {
                complete(&mut b, &b_static, &to_b, t0);
            }

            for _ in 0..3 {
                deliver(&mut a, &mut b, b"data", t0);
                deliver(&mut b, &mut a, b"data", t0);
            }
            let mut retired = a.tick(t0).retired_indices;
            retired.sort_unstable();
            assert_eq!(retired, if connected { vec![1] } else { vec![] });
            assert_eq!(a.pending_index(), None);
            assert_eq!(b.pending_index(), None);
            assert!(!a.tick(t0 + secs(10)).initiate_handshake);
            assert!(!b.tick(t0 + secs(10)).initiate_handshake);
        }
    }

    #[test]
    fn a_responder_sends_nothing_before_the_session_is_confirmed() {
        let t0 = Instant::now();
        let (a_static, b_static) = (KeyPair::generate(), KeyPair::generate());
        let mut a = Peer::new(b_static.public(), [0u8; 32], vec![]);
        let mut b = Peer::new(a_static.public(), [0u8; 32], vec![]);
        b.stage(b"data");
        let _ = b.initiate_at(&b_static, 1, None, t0).unwrap();
        let init = a.initiate_at(&a_static, 2, None, t0).unwrap();
        let response = answer(&mut b, &b_static, &init, 3, t0);
        assert!(!b.has_session());
        assert!(b.encrypt_at(b"data", t0).is_err());
        assert_eq!((b.next_index(), b.pending_index()), (Some(3), Some(1)));

        // Unless it is confirmed, the responder initiates again.
        assert!(!b.should_initiate_at(t0 + secs(4)));
        assert!(b.should_initiate_at(t0 + secs(6)));

        complete(&mut a, &a_static, &response, t0);
        deliver(&mut a, &mut b, &[], t0);
        assert_eq!(b.take_staged().len(), 1);
        deliver(&mut b, &mut a, b"data", t0);
        // Its own handshake is over.
        assert_eq!(b.tick(t0).retired_indices, vec![1]);
        assert_eq!(b.pending_index(), None);
        assert!(!b.should_initiate_at(t0 + secs(6)));
    }

    #[test]
    fn unanswered_data_starts_a_new_handshake_after_15_seconds() {
        let t0 = Instant::now();
        let (mut a, mut b, a_static, _) = connected_pair(t0);

        // A keepalive needs no answer.
        let _ = a.encrypt_at(&[], t0).unwrap();
        assert!(!a.tick(t0 + secs(60)).initiate_handshake);

        // Later packets don't push the deadline back.
        let t1 = t0 + secs(60);
        let _ = a.encrypt_at(b"one", t1).unwrap();
        let _ = a.encrypt_at(b"two", t1 + secs(10)).unwrap();
        assert!(!a.tick(t1 + secs(14)).initiate_handshake);
        assert!(
            a.tick(t1 + secs(15) + REKEY_TIMEOUT_JITTER_MAX)
                .initiate_handshake
        );

        // Any authenticated answer cancels it, a keepalive included.
        deliver(&mut b, &mut a, &[], t1 + secs(15));
        assert!(!a.tick(t1 + secs(16)).initiate_handshake);

        // Without an answer it retries, and then stops.
        let t2 = t0 + secs(80);
        let _ = a.encrypt_at(b"three", t2).unwrap();
        assert!(a.tick(t2 + secs(16)).initiate_handshake);
        let _ = a.initiate_at(&a_static, 3, None, t2 + secs(15)).unwrap();
        assert!(a.tick(t2 + secs(21)).initiate_handshake);
        let give_up = t2 + secs(15) + REKEY_ATTEMPT_TIME;
        assert!(!a.tick(give_up).initiate_handshake);
        assert!(!a.tick(give_up + secs(3600)).initiate_handshake);
    }

    #[test]
    fn an_idle_session_expires_without_a_new_handshake() {
        let t0 = Instant::now();
        let (mut a, mut b, ..) = connected_pair(t0);
        for t in (0..1000).step_by(5) {
            for peer in [&mut a, &mut b] {
                let actions = peer.tick(t0 + secs(t));
                assert!(!actions.initiate_handshake && !actions.send_keepalive);
            }
        }
        assert!(!a.has_session() && !b.has_session());

        // With a persistent keepalive the tunnel is kept up.
        let (mut a, ..) = connected_pair(t0);
        a.set_persistent_keepalive(Some(secs(25)));
        assert!(a.tick(t0 + secs(25)).send_keepalive);
        assert!(a.tick(t0 + REJECT_AFTER_TIME).initiate_handshake);
    }

    #[test]
    fn only_the_initiator_rekeys_by_age_and_only_when_the_session_is_used() {
        let t0 = Instant::now();
        let (mut a, mut b, ..) = connected_pair(t0);
        let t = t0 + REKEY_AFTER_TIME;
        assert!(!a.tick(t).initiate_handshake);
        deliver(&mut b, &mut a, b"data", t);
        assert!(!b.tick(t).initiate_handshake);
        assert!(!a.tick(t).initiate_handshake);
        deliver(&mut a, &mut b, b"data", t);
        assert!(a.tick(t).initiate_handshake);

        // Receiving counts too, shortly before the session is rejected.
        let (mut a, mut b, ..) = connected_pair(t0);
        deliver(&mut b, &mut a, b"data", t0 + secs(164));
        assert!(!a.tick(t0 + secs(164)).initiate_handshake);
        deliver(&mut b, &mut a, b"data", t0 + secs(165));
        assert!(a.tick(t0 + secs(165)).initiate_handshake);
    }

    #[test]
    fn a_one_way_stream_is_still_answered_with_keepalives() {
        let t0 = Instant::now();
        let (mut a, mut b, ..) = connected_pair(t0);
        let mut keepalives = Vec::new();
        for t in 0..=40 {
            let now = t0 + secs(t);
            deliver(&mut a, &mut b, b"data", now);
            if b.tick(now).send_keepalive {
                keepalives.push(t);
                deliver(&mut b, &mut a, &[], now);
            }
            assert!(!a.tick(now).initiate_handshake, "at {t} s");
        }
        assert_eq!(keepalives, vec![10, 21, 32]);
    }

    #[test]
    fn staged_packets_are_bounded_and_dropped_on_give_up() {
        let t0 = Instant::now();
        let local_static = KeyPair::generate();
        let mut peer = Peer::new(KeyPair::generate().public(), [0u8; 32], vec![]);
        for i in 0..=MAX_STAGED_PACKETS {
            peer.stage(&[u8::try_from(i).unwrap()]);
        }
        let staged = peer.take_staged();
        assert_eq!(staged.len(), MAX_STAGED_PACKETS);
        assert_eq!(staged.front(), Some(&vec![1u8]));

        peer.stage(b"x");
        let _ = peer.initiate_at(&local_static, 1, None, t0).unwrap();
        let _ = peer.tick(t0 + REKEY_ATTEMPT_TIME);
        assert!(peer.take_staged().is_empty());
    }

    #[test]
    fn a_peer_with_a_pending_handshake_should_not_reinitiate() {
        let mut peer = Peer::new(KeyPair::generate().public(), [0u8; 32], vec![]);
        let local_static = KeyPair::generate();
        let _ = peer.initiate(&local_static, 1, None).unwrap();
        assert!(!peer.should_initiate());
    }

    #[test]
    fn an_unanswered_handshake_retries_with_backoff_and_gives_up() {
        let mut peer = Peer::new(KeyPair::generate().public(), [0u8; 32], vec![]);
        let local_static = KeyPair::generate();
        let t0 = Instant::now();
        let _ = peer.initiate_at(&local_static, 1, None, t0).unwrap();
        assert!(!peer.should_initiate_at(t0 + Duration::from_secs(4)));
        assert!(peer.should_initiate_at(t0 + REKEY_TIMEOUT + REKEY_TIMEOUT_JITTER_MAX));

        // Second attempt doubles backoff to 2 * REKEY_TIMEOUT.
        let _ = peer
            .initiate_at(&local_static, 2, None, t0 + REKEY_TIMEOUT)
            .unwrap();
        assert!(!peer.should_initiate_at(t0 + REKEY_TIMEOUT + REKEY_TIMEOUT));
        assert!(peer.should_initiate_at(t0 + REKEY_TIMEOUT * 3 + REKEY_TIMEOUT_JITTER_MAX));

        // Past REKEY_ATTEMPT_TIME, tick gives up and retires pending index.
        let actions = peer.tick(t0 + REKEY_ATTEMPT_TIME);
        assert_eq!(actions.retired_indices, vec![2]);
        assert_eq!(peer.pending_index(), None);
        assert!(!actions.initiate_handshake, "nothing left to send");
    }

    #[test]
    fn initiate_records_the_mac1_a_cookie_reply_must_bind_to() {
        let mut peer = Peer::new(KeyPair::generate().public(), [0u8; 32], vec![]);
        let local_static = KeyPair::generate();
        let bytes = peer.initiate(&local_static, 1, None).unwrap();
        let init = crate::message::parse_handshake_init(&bytes).unwrap();
        assert_eq!(peer.init_mac1_for(2), None);
        assert_eq!(peer.init_mac1_for(1), Some(init.mac1));
        peer.store_cookie([0u8; 16]);
        assert_eq!(peer.init_mac1_for(1), None);
    }

    #[test]
    fn allows_checks_against_configured_allowed_ips() {
        let net: IpNetwork = "10.0.0.0/24".parse().unwrap();
        let peer = Peer::new([0u8; 32], [0u8; 32], vec![net]);
        assert!(peer.allows("10.0.0.5".parse().unwrap()));
        assert!(!peer.allows("10.0.1.5".parse().unwrap()));
    }

    #[test]
    fn full_handshake_and_rekey_retain_previous_session_for_inflight_packets() {
        let initiator_static = KeyPair::generate();
        let responder_static = KeyPair::generate();
        let mut initiator_peer = Peer::new(responder_static.public(), [0u8; 32], vec![]);
        let mut responder_peer = Peer::new(initiator_static.public(), [0u8; 32], vec![]);
        let t0 = Instant::now();

        // First handshake (100 <-> 200).
        let init1 = initiator_peer
            .initiate_at(&initiator_static, 100, None, t0)
            .unwrap();
        let dec1 = handshake::decrypt_initiation(
            &responder_static,
            &crate::message::parse_handshake_init(&init1).unwrap(),
        )
        .unwrap();
        let (resp1, _, _) = responder_peer
            .accept_handshake_at(&dec1, 200, None, t0)
            .unwrap();
        initiator_peer
            .complete_handshake_at(
                &initiator_static,
                &crate::message::parse_handshake_response(&resp1).unwrap(),
                t0,
            )
            .unwrap();

        deliver(&mut initiator_peer, &mut responder_peer, &[], t0);

        // Capture an in-flight packet encrypted under the FIRST session.
        let inflight_old = initiator_peer.encrypt_at(b"old-flight", t0).unwrap();

        // Second handshake (101 <-> 201) rekeys.
        let t1 = t0 + Duration::from_secs(1);
        let init2 = initiator_peer
            .initiate_at(&initiator_static, 101, None, t1)
            .unwrap();
        let dec2 = handshake::decrypt_initiation(
            &responder_static,
            &crate::message::parse_handshake_init(&init2).unwrap(),
        )
        .unwrap();
        let (resp2, evicted_next, _) = responder_peer
            .accept_handshake_at(&dec2, 201, None, t1)
            .unwrap();
        assert_eq!(evicted_next, None);
        assert_eq!(
            responder_peer.local_index(),
            Some(200),
            "responder keeps old active until confirmed"
        );
        assert_eq!(responder_peer.next_index(), Some(201));

        let (evicted_prev, _) = initiator_peer
            .complete_handshake_at(
                &initiator_static,
                &crate::message::parse_handshake_response(&resp2).unwrap(),
                t1,
            )
            .unwrap();
        assert_eq!(evicted_prev, None);
        assert_eq!(initiator_peer.previous_index(), Some(100));

        // First packet on new session (201) promotes responder's next_session -> active.
        let new_pkt = initiator_peer.encrypt_at(b"new-flight", t1).unwrap();
        let (nh, nc) = crate::message::parse_transport_header(&new_pkt).unwrap();
        assert_eq!(nh.receiver_index, 201);
        let (plain_new, _) = responder_peer
            .decrypt_for_index_at(nh.receiver_index, nh.counter, nc, t1)
            .unwrap();
        assert_eq!(plain_new.get(..10), Some(b"new-flight".as_slice()));
        assert_eq!(responder_peer.local_index(), Some(201));
        assert_eq!(responder_peer.previous_index(), Some(200));

        // Delayed packet from the OLD session (200) is STILL accepted via previous_session!
        let (oh, oc) = crate::message::parse_transport_header(&inflight_old).unwrap();
        assert_eq!(oh.receiver_index, 200);
        let (plain_old, _) = responder_peer
            .decrypt_for_index_at(oh.receiver_index, oh.counter, oc, t1)
            .unwrap();
        assert_eq!(plain_old.get(..10), Some(b"old-flight".as_slice()));
    }

    #[test]
    fn passive_keepalive_fires_after_keepalive_timeout() {
        let initiator_static = KeyPair::generate();
        let responder_static = KeyPair::generate();
        let mut initiator_peer = Peer::new(responder_static.public(), [0u8; 32], vec![]);
        let mut responder_peer = Peer::new(initiator_static.public(), [0u8; 32], vec![]);
        let t0 = Instant::now();

        let init1 = initiator_peer
            .initiate_at(&initiator_static, 1, None, t0)
            .unwrap();
        let dec1 = handshake::decrypt_initiation(
            &responder_static,
            &crate::message::parse_handshake_init(&init1).unwrap(),
        )
        .unwrap();
        let (resp1, _, _) = responder_peer
            .accept_handshake_at(&dec1, 2, None, t0)
            .unwrap();
        initiator_peer
            .complete_handshake_at(
                &initiator_static,
                &crate::message::parse_handshake_response(&resp1).unwrap(),
                t0,
            )
            .unwrap();

        let pkt = initiator_peer.encrypt_at(b"data", t0).unwrap();
        let (h, c) = crate::message::parse_transport_header(&pkt).unwrap();
        let _ = responder_peer
            .decrypt_for_index_at(h.receiver_index, h.counter, c, t0)
            .unwrap();

        assert!(
            !responder_peer
                .tick(t0 + Duration::from_secs(5))
                .send_keepalive
        );
        assert!(responder_peer.tick(t0 + KEEPALIVE_TIMEOUT).send_keepalive);
        // Cleared once signaled.
        assert!(
            !responder_peer
                .tick(t0 + KEEPALIVE_TIMEOUT + Duration::from_secs(1))
                .send_keepalive
        );
    }

    #[test]
    fn a_replayed_handshake_initiation_timestamp_is_rejected() {
        let initiator_static = KeyPair::generate();
        let responder_static = KeyPair::generate();
        let mut responder_peer = Peer::new(initiator_static.public(), [0u8; 32], vec![]);

        let (_, init_bytes) = Initiator::start(
            &initiator_static,
            &responder_static.public(),
            &[0u8; 32],
            1,
            None,
        )
        .unwrap();
        let init = crate::message::parse_handshake_init(&init_bytes).unwrap();
        let decrypted = handshake::decrypt_initiation(&responder_static, &init).unwrap();

        assert!(responder_peer.accepts_timestamp(&decrypted.timestamp));
        responder_peer.record_handshake_timestamp(decrypted.timestamp);
        assert!(!responder_peer.accepts_timestamp(&decrypted.timestamp));
    }

    #[test]
    fn forged_response_preserves_pending_handshake() {
        let initiator_static = KeyPair::generate();
        let responder_static = KeyPair::generate();
        let mut initiator_peer = Peer::new(responder_static.public(), [0u8; 32], vec![]);
        let mut responder_peer = Peer::new(initiator_static.public(), [0u8; 32], vec![]);

        let init_bytes = initiator_peer
            .initiate(&initiator_static, 100, None)
            .unwrap();
        let init = crate::message::parse_handshake_init(&init_bytes).unwrap();
        let decrypted = handshake::decrypt_initiation(&responder_static, &init).unwrap();
        let (response_bytes, _, _) = responder_peer
            .accept_handshake(&decrypted, 200, None)
            .unwrap();
        let mut forged = crate::message::parse_handshake_response(&response_bytes).unwrap();
        if let Some(b) = forged.encrypted_nothing.get_mut(0) {
            *b ^= 0xFF;
        }

        assert!(matches!(
            initiator_peer.complete_handshake(&initiator_static, &forged),
            Err(WireGuardError::AeadAuthFailed)
        ));
        assert_eq!(initiator_peer.pending_index(), Some(100));

        let valid = crate::message::parse_handshake_response(&response_bytes).unwrap();
        assert!(
            initiator_peer
                .complete_handshake(&initiator_static, &valid)
                .is_ok()
        );
    }

    #[test]
    fn responder_staggers_rekey_past_rekey_after_time() {
        let initiator_static = KeyPair::generate();
        let responder_static = KeyPair::generate();
        let mut responder_peer = Peer::new(initiator_static.public(), [0u8; 32], vec![]);
        let t0 = Instant::now();

        let (_, init_bytes) = Initiator::start(
            &initiator_static,
            &responder_static.public(),
            &[0u8; 32],
            1,
            None,
        )
        .unwrap();
        let init = crate::message::parse_handshake_init(&init_bytes).unwrap();
        let decrypted = handshake::decrypt_initiation(&responder_static, &init).unwrap();
        let _ = responder_peer
            .accept_handshake_at(&decrypted, 10, None, t0)
            .unwrap();

        assert!(
            !responder_peer.should_initiate_at(t0 + REKEY_AFTER_TIME),
            "responder must stagger rekey past REKEY_AFTER_TIME"
        );
    }

    #[test]
    fn failed_cookie_reply_does_not_clear_last_init_mac1() {
        let initiator_static = KeyPair::generate();
        let responder_static = KeyPair::generate();
        let mut peer = Peer::new(responder_static.public(), [0u8; 32], vec![]);

        let init_bytes = peer.initiate(&initiator_static, 0x1234_5678, None).unwrap();
        let init = crate::message::parse_handshake_init(&init_bytes).unwrap();

        let key = crate::mac::cookie_key(&responder_static.public());
        let forged_mac1 = peer.init_mac1_for(0x1234_5678).unwrap();
        assert!(crate::mac::decrypt_cookie(&key, &[0u8; 24], &[0u8; 32], &forged_mac1).is_err());
        assert_eq!(peer.init_mac1_for(0x1234_5678), Some(init.mac1));

        let real_mac1 = peer.init_mac1_for(0x1234_5678).unwrap();
        let nonce = [0x11u8; 24];
        let encrypted = crate::mac::encrypt_cookie(&key, &nonce, &[0xAB; 16], &real_mac1);
        let cookie = crate::mac::decrypt_cookie(&key, &nonce, &encrypted, &real_mac1).unwrap();
        peer.store_cookie(cookie);
        assert_eq!(peer.init_mac1_for(0x1234_5678), None);
    }
}
