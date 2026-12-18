//! One configured peer: its identity, `AllowedIPs`, and handshake/session
//! lifecycle. [`crate::device`] owns a table of these and drives them
//! from the UDP/TUN event loop.
//!
//! **Scope simplification** (see the crate README's "Known gaps"): a
//! [`Peer`] holds exactly one live [`Session`] at a time, replaced
//! outright on rekey — not the "current + previous" pair a full
//! implementation keeps so in-flight packets encrypted under an
//! about-to-be-replaced session don't get dropped during the brief
//! handover. Rekeying itself is opportunistic-only (past
//! [`REKEY_AFTER_TIME`]), not the whitepaper §6's full retry/keepalive
//! timer state machine.

use crate::constants::{
    HANDSHAKE_INIT_LEN, KEEPALIVE_TIMEOUT, REJECT_AFTER_TIME, REKEY_AFTER_TIME, REKEY_TIMEOUT,
};
use crate::error::WireGuardError;
use crate::handshake::{self, DecryptedInitiation, Initiator, TransportKeys};
use crate::keys::KeyPair;
use crate::session::Session;
use ipnetwork::IpNetwork;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// A configured peer and its live handshake/session state.
pub struct Peer {
    /// This peer's static public key — its permanent identity.
    pub static_public: [u8; 32],
    psk: [u8; 32],
    /// IP ranges this peer is allowed to send from / route to (WireGuard's
    /// `AllowedIPs`) — used both to pick which peer an outbound packet
    /// goes to, and to reject an inbound decrypted packet whose source
    /// doesn't belong to the peer that decrypted it.
    pub allowed_ips: Vec<IpNetwork>,
    /// Last known UDP endpoint to send handshakes/data to — `None`
    /// until either configured or learned from an inbound handshake.
    pub endpoint: Option<SocketAddr>,

    session: Option<Session>,
    /// This side's own chosen session index — what a device looks up an
    /// inbound Transport Data message's `receiver_index` against to
    /// find this peer.
    local_index: Option<u32>,
    /// The peer's own chosen session index — what *this side* must put
    /// in `receiver_index` when *sending* it a Transport Data message.
    /// Not the same value as `local_index` — each side picks its own.
    remote_index: Option<u32>,
    session_started: Option<Instant>,
    initiated_by_us: bool,
    pending: Option<(u32, Initiator)>,
    last_initiated: Option<Instant>,
    /// A cookie this peer sent us in a Cookie Reply, and when — used
    /// for `mac2` on our next handshake message to them, only while
    /// younger than [`crate::constants::COOKIE_VALID_TIME`].
    held_cookie: Option<([u8; 16], Instant)>,
    /// The newest `timestamp` field accepted from a Handshake Initiation
    /// this peer sent us — whitepaper §5.4.2's anti-replay rule for the
    /// handshake itself. See [`Self::accepts_timestamp`].
    last_handshake_timestamp: Option<[u8; 12]>,
    /// `(sender_index, mac1)` of the last Initiation we sent: the AAD a
    /// Cookie Reply answering it must authenticate under (whitepaper §5.4.7).
    last_init_mac1: Option<(u32, [u8; 16])>,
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
    /// Configures a new peer. `psk` is `[0u8; 32]` if this peer doesn't
    /// use a pre-shared key (still required by the Noise_IKpsk2
    /// construction either way — an all-zero PSK is Noise's own
    /// documented way to opt out of it).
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
            session_started: None,
            initiated_by_us: false,
            pending: None,
            last_initiated: None,
            held_cookie: None,
            last_handshake_timestamp: None,
            last_init_mac1: None,
        }
    }

    /// Returns the `mac1` of the in-flight Initiation whose `sender_index`
    /// equals `index`, if any, without consuming it (consumption happens in
    /// [`Self::store_cookie`] only after the Cookie Reply's AEAD tag verifies).
    pub(crate) fn init_mac1_for(&self, index: u32) -> Option<[u8; 16]> {
        let (stored_idx, mac1) = self.last_init_mac1?;
        (stored_idx == index).then_some(mac1)
    }

    /// Local index of an in-flight (unanswered) handshake, if any.
    #[must_use]
    pub fn pending_index(&self) -> Option<u32> {
        self.pending.as_ref().map(|(index, _)| *index)
    }

    /// Records a cookie received from this peer in a Cookie Reply,
    /// starting its `COOKIE_VALID_TIME` validity clock and consuming the
    /// initiating `mac1` so a second reply cannot be replayed.
    pub fn store_cookie(&mut self, cookie: [u8; 16]) {
        self.held_cookie = Some((cookie, Instant::now()));
        self.last_init_mac1 = None;
    }

    /// The cookie to use for `mac2` on the next handshake message to
    /// this peer, if one is held and still within `COOKIE_VALID_TIME`.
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

    /// Whether a Handshake Initiation's TAI64N `timestamp` is strictly
    /// newer than the last one accepted from this peer, per whitepaper
    /// §5.4.2: "the responder... rejects the handshake initiation
    /// message if the [...] timestamp is not greater than the largest
    /// timestamp received so far from this initiator." Without this,
    /// an attacker who captures one legitimate Initiation packet could
    /// replay it at any later time; the responder would derive a fresh
    /// (but different) session from the replay's own fresh ephemeral
    /// keys and silently retire whatever live session it had with this
    /// peer — a persistent, repeatable DoS the initiator has no way to
    /// detect, since it never sees a stray response for a handshake it
    /// isn't waiting on.
    ///
    /// TAI64N encodes seconds as a big-endian `u64` followed by
    /// nanoseconds as a big-endian `u32`, so plain byte-lexicographic
    /// comparison of the two 12-byte arrays is equivalent to numeric
    /// comparison — no need to decode either value.
    #[must_use]
    pub fn accepts_timestamp(&self, timestamp: &[u8; 12]) -> bool {
        match &self.last_handshake_timestamp {
            Some(last) => timestamp > last,
            None => true,
        }
    }

    /// Records `timestamp` as the newest Handshake Initiation timestamp
    /// accepted from this peer. Call only after
    /// [`Self::accepts_timestamp`] returned `true` for it (and after
    /// `handshake::decrypt_initiation` has verified the message is
    /// authentic) — mirrors `session::Session::decrypt`'s own
    /// check-then-commit split for the same reason: this mutates state
    /// that must not be poisoned by an unauthenticated packet.
    pub fn record_handshake_timestamp(&mut self, timestamp: [u8; 12]) {
        self.last_handshake_timestamp = Some(timestamp);
    }

    /// Whether this peer has a live session to encrypt/decrypt with.
    #[must_use]
    pub fn has_session(&self) -> bool {
        self.session.is_some()
    }

    /// Whether it's time to opportunistically start a new handshake:
    /// no session yet, or the current one is older than
    /// `REKEY_AFTER_TIME` (staggered for responders per §6.2) — and no
    /// handshake is already in flight.
    #[must_use]
    pub fn should_initiate(&self) -> bool {
        // An unanswered Initiation is retried after REKEY_TIMEOUT
        // (whitepaper §6.4); without this a single lost packet would
        // wedge the peer permanently.
        if self.pending.is_some() {
            return self
                .last_initiated
                .is_some_and(|t| t.elapsed() >= REKEY_TIMEOUT);
        }
        let Some(started) = self.session_started else {
            return true;
        };
        let threshold: Duration = if self.initiated_by_us {
            REKEY_AFTER_TIME
        } else {
            REJECT_AFTER_TIME
                .saturating_sub(KEEPALIVE_TIMEOUT)
                .saturating_sub(REKEY_TIMEOUT)
        };
        started.elapsed() >= threshold
    }

    /// Starts a new handshake, returning the Initiation message bytes
    /// to send to [`Self::endpoint`]. `local_index` must be unique
    /// among every peer on this device (`Device` allocates it).
    ///
    /// # Errors
    /// Returns [`WireGuardError::MalformedMessage`] if this peer's static
    /// public key is a low-order X25519 point.
    pub fn initiate(
        &mut self,
        local_static: &KeyPair,
        local_index: u32,
        cookie: Option<&[u8; 16]>,
    ) -> Result<[u8; crate::constants::HANDSHAKE_INIT_LEN], WireGuardError> {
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
        self.last_initiated = Some(Instant::now());
        Ok(bytes)
    }

    /// Completes a handshake this peer initiated, installing the new
    /// session (replacing any previous one — see the module docs).
    /// Returns `(retired_active_index, discarded_pending_index)` so the
    /// caller can drop stale routing entries.
    ///
    /// # Errors
    /// Returns [`WireGuardError::UnexpectedMessage`] if no handshake is
    /// in flight, or [`WireGuardError::AeadAuthFailed`] if the response
    /// doesn't verify (preserving `pending` so a forged response cannot
    /// destroy an in-flight handshake).
    pub fn complete_handshake(
        &mut self,
        local_static: &KeyPair,
        response: &crate::message::HandshakeResponse,
    ) -> Result<(Option<u32>, Option<u32>), WireGuardError> {
        let Some((local_index, initiator)) = self.pending.as_ref() else {
            return Err(WireGuardError::UnexpectedMessage(
                "no handshake in flight for this peer",
            ));
        };
        let local_index = *local_index;
        let keys = initiator.consume_response(local_static, response, &self.psk)?;
        Ok(self.install_session(local_index, response.sender_index, keys, true))
    }

    /// Accepts an inbound Handshake Initiation this peer's static key
    /// decrypted to (see `handshake::decrypt_initiation`), installing
    /// the new session and returning `(response_bytes, retired_active,
    /// discarded_pending)`.
    ///
    /// # Errors
    /// Returns [`WireGuardError::MalformedMessage`] if the peer's keys
    /// are low-order X25519 points.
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
        let (bytes, keys) = handshake::build_response(decrypted, &self.psk, local_index, cookie)?;
        let (retired, discarded_pending) =
            self.install_session(local_index, decrypted.sender_index, keys, false);
        Ok((bytes, retired, discarded_pending))
    }

    /// Installs a new session, returning `(retired_active_index,
    /// discarded_pending_index)`.
    fn install_session(
        &mut self,
        local_index: u32,
        remote_index: u32,
        keys: TransportKeys,
        initiated_by_us: bool,
    ) -> (Option<u32>, Option<u32>) {
        let retired = self.local_index;
        let discarded_pending = self
            .pending
            .take()
            .map(|(idx, _)| idx)
            .filter(|&idx| idx != local_index);
        self.session = Some(Session::new(keys));
        self.local_index = Some(local_index);
        self.remote_index = Some(remote_index);
        self.session_started = Some(Instant::now());
        self.initiated_by_us = initiated_by_us;
        self.last_init_mac1 = None;
        (retired, discarded_pending)
    }

    /// This side's own session index for the live session — what a
    /// device looks this peer up by when an inbound Transport Data
    /// message's `receiver_index` names it. `None` if there's no live session.
    #[must_use]
    pub fn local_index(&self) -> Option<u32> {
        self.local_index
    }

    /// Encrypts `plaintext` as a Transport Data message, if a session exists.
    ///
    /// # Errors
    /// Returns [`WireGuardError::NoSession`] if there's no live session
    /// yet, or see `Session::encrypt`'s own docs.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        let index = self.remote_index.ok_or(WireGuardError::NoSession)?;
        let session = self.session.as_mut().ok_or(WireGuardError::NoSession)?;
        session.encrypt(index, plaintext)
    }

    /// Decrypts a Transport Data message's already-parsed counter and
    /// ciphertext (see `message::parse_transport_header`).
    ///
    /// # Errors
    /// Returns [`WireGuardError::NoSession`] if there's no live session,
    /// or see `Session::decrypt`'s own docs.
    pub fn decrypt(&mut self, counter: u64, ciphertext: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        let session = self.session.as_mut().ok_or(WireGuardError::NoSession)?;
        session.decrypt(counter, ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_with_no_session_should_initiate() {
        let peer = Peer::new([0u8; 32], [0u8; 32], vec![]);
        assert!(peer.should_initiate());
    }

    #[test]
    fn a_peer_with_a_pending_handshake_should_not_reinitiate() {
        let mut peer = Peer::new([0u8; 32], [0u8; 32], vec![]);
        let local_static = KeyPair::generate();
        peer.static_public = KeyPair::generate().public();
        let _ = peer.initiate(&local_static, 1, None).unwrap();
        assert!(!peer.should_initiate());
    }

    #[test]
    fn an_unanswered_handshake_is_retried_after_rekey_timeout() {
        let mut peer = Peer::new(KeyPair::generate().public(), [0u8; 32], vec![]);
        let local_static = KeyPair::generate();
        let _ = peer.initiate(&local_static, 1, None).unwrap();
        assert!(!peer.should_initiate());
        assert_eq!(peer.pending_index(), Some(1));
        peer.last_initiated = Instant::now().checked_sub(REKEY_TIMEOUT);
        assert!(peer.should_initiate());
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
    fn a_full_handshake_between_two_peer_objects_yields_a_working_session() {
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
        let response = crate::message::parse_handshake_response(&response_bytes).unwrap();
        initiator_peer
            .complete_handshake(&initiator_static, &response)
            .unwrap();

        assert!(initiator_peer.has_session());
        assert!(responder_peer.has_session());

        let wire = initiator_peer.encrypt(b"hello").unwrap();
        let (header, ciphertext) = crate::message::parse_transport_header(&wire).unwrap();
        assert_eq!(header.receiver_index, 200);
        let plaintext = responder_peer.decrypt(header.counter, ciphertext).unwrap();
        assert_eq!(plaintext.len(), 16);
        assert_eq!(plaintext.get(..5), Some(b"hello".as_slice()));
    }

    #[test]
    fn a_replayed_handshake_initiation_timestamp_is_rejected() {
        // Regression test for whitepaper §5.4.2's handshake-replay rule:
        // capturing and later replaying one legitimate Initiation packet
        // must not be accepted a second time, since the responder would
        // otherwise derive a fresh session from the replay and silently
        // retire its live session with this peer (a DoS the initiator
        // can't detect). See `Peer::accepts_timestamp`'s own docs.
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

        // The exact same timestamp — an outright replay of the same
        // packet — must now be rejected.
        assert!(!responder_peer.accepts_timestamp(&decrypted.timestamp));

        // A strictly older timestamp (an even earlier captured packet)
        // must also be rejected.
        let mut older = decrypted.timestamp;
        let secs = u64::from_be_bytes(older[..8].try_into().unwrap());
        older[..8].copy_from_slice(&(secs - 1).to_be_bytes());
        assert!(!responder_peer.accepts_timestamp(&older));

        // A strictly newer timestamp (a genuinely new handshake) must
        // still be accepted.
        let mut newer = decrypted.timestamp;
        let secs = u64::from_be_bytes(newer[..8].try_into().unwrap());
        newer[..8].copy_from_slice(&(secs + 1).to_be_bytes());
        assert!(responder_peer.accepts_timestamp(&newer));
    }

    #[test]
    fn a_rekey_reports_the_superseded_sessions_index_to_retire() {
        // Regression test: a caller (`crate::device::Device`) keys a
        // routing table by local session index; if a rekey didn't
        // report the index it just replaced, that table would grow by
        // one stale entry on every rekey for the life of the tunnel.
        let initiator_static = KeyPair::generate();
        let responder_static = KeyPair::generate();
        let mut responder_peer = Peer::new(initiator_static.public(), [0u8; 32], vec![]);

        let (_, init_bytes_1) = Initiator::start(
            &initiator_static,
            &responder_static.public(),
            &[0u8; 32],
            1,
            None,
        )
        .unwrap();
        let init_1 = crate::message::parse_handshake_init(&init_bytes_1).unwrap();
        let decrypted_1 = handshake::decrypt_initiation(&responder_static, &init_1).unwrap();
        let (_, retired_1, _) = responder_peer
            .accept_handshake(&decrypted_1, 10, None)
            .unwrap();
        assert_eq!(retired_1, None, "first handshake has no prior session");

        let (_, init_bytes_2) = Initiator::start(
            &initiator_static,
            &responder_static.public(),
            &[0u8; 32],
            2,
            None,
        )
        .unwrap();
        let init_2 = crate::message::parse_handshake_init(&init_bytes_2).unwrap();
        let decrypted_2 = handshake::decrypt_initiation(&responder_static, &init_2).unwrap();
        let (_, retired_2, _) = responder_peer
            .accept_handshake(&decrypted_2, 20, None)
            .unwrap();
        assert_eq!(
            retired_2,
            Some(10),
            "rekey must report the superseded index"
        );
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
        forged.encrypted_nothing[0] ^= 0xFF;

        assert!(matches!(
            initiator_peer.complete_handshake(&initiator_static, &forged),
            Err(WireGuardError::AeadAuthFailed)
        ));
        assert_eq!(initiator_peer.pending_index(), Some(100));

        // The genuine response still succeeds afterward.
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
            .accept_handshake(&decrypted, 10, None)
            .unwrap();

        responder_peer.session_started = Instant::now().checked_sub(REKEY_AFTER_TIME);
        assert!(
            !responder_peer.should_initiate(),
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
        // Forged Cookie Reply with bad ciphertext must not clear last_init_mac1.
        let forged_mac1 = peer.init_mac1_for(0x1234_5678).unwrap();
        assert!(crate::mac::decrypt_cookie(&key, &[0u8; 24], &[0u8; 32], &forged_mac1).is_err());
        assert_eq!(peer.init_mac1_for(0x1234_5678), Some(init.mac1));

        // Genuine Cookie Reply still succeeds and then consumes last_init_mac1.
        let real_mac1 = peer.init_mac1_for(0x1234_5678).unwrap();
        let nonce = [0x11u8; 24];
        let encrypted = crate::mac::encrypt_cookie(&key, &nonce, &[0xAB; 16], &real_mac1);
        let cookie = crate::mac::decrypt_cookie(&key, &nonce, &encrypted, &real_mac1).unwrap();
        peer.store_cookie(cookie);
        assert_eq!(peer.init_mac1_for(0x1234_5678), None);
    }
}
