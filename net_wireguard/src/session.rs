//! Transport Data encryption/decryption and replay protection
//! (whitepaper §5.4.6). The replay window is `boringtun`'s own
//! implementation choice (the whitepaper only cites RFC 6479's
//! algorithm as an example, without mandating a window size) — a
//! 1024-bit sliding bitmap, `noise/session.rs`'s `N_WORDS`/`WORD_SIZE`.

use crate::constants::{REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME};
use crate::crypto;
use crate::error::WireGuardError;
use crate::handshake::TransportKeys;
use crate::message;
use std::time::Instant;

const REPLAY_WINDOW_BITS: u64 = 1024;
const REPLAY_WINDOW_WORDS: usize = 16; // 1024 / 64

/// Tracks which of the last 1024 counters (relative to the highest one
/// accepted) have already been seen, per whitepaper §5.4.6's
/// requirement to reject replayed transport messages.
struct ReplayWindow {
    /// One past the highest counter [`Self::mark_did_receive`] has accepted.
    next: u64,
    bitmap: [u64; REPLAY_WINDOW_WORDS],
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            next: 0,
            bitmap: [0; REPLAY_WINDOW_WORDS],
        }
    }

    /// Cheap pre-decryption check: rejects an obvious replay before
    /// spending CPU on AEAD verification. Must still be followed by
    /// [`Self::mark_did_receive`] after the AEAD tag verifies — this
    /// alone doesn't record anything.
    fn will_accept(&self, counter: u64) -> bool {
        if counter >= self.next {
            return true;
        }
        if self.next.saturating_sub(counter) > REPLAY_WINDOW_BITS {
            return false;
        }
        !self.bit_is_set(counter)
    }

    /// Records `counter` as received — call only after the AEAD tag
    /// has verified (whitepaper §5.4.6: replay checks happen "only
    /// after having verified the authentication tag"), since this
    /// mutates state that must not be poisoned by an unauthenticated packet.
    ///
    /// # Errors
    /// Returns [`WireGuardError::Replayed`] if `counter` was already
    /// marked, or is now too far behind `next` — both mean
    /// [`Self::will_accept`] should have been checked first and wasn't,
    /// or the state changed between the two calls.
    fn mark_did_receive(&mut self, counter: u64) -> Result<(), WireGuardError> {
        if counter >= self.next {
            let gap = counter - self.next;
            if gap >= REPLAY_WINDOW_BITS {
                self.bitmap = [0; REPLAY_WINDOW_WORDS];
            } else {
                // Bounded by REPLAY_WINDOW_BITS regardless of how large
                // the gap is, since the `gap >= REPLAY_WINDOW_BITS`
                // branch above already handled anything bigger.
                for i in 0..gap {
                    self.clear_bit(self.next + i);
                }
            }
            self.set_bit(counter);
            self.next = counter + 1;
        } else {
            if self.next.saturating_sub(counter) > REPLAY_WINDOW_BITS || self.bit_is_set(counter) {
                return Err(WireGuardError::Replayed);
            }
            self.set_bit(counter);
        }
        Ok(())
    }

    fn word_and_bit(counter: u64) -> (usize, u32) {
        let index = counter % REPLAY_WINDOW_BITS;
        (
            usize::try_from(index / 64).unwrap_or(0),
            u32::try_from(index % 64).unwrap_or(0),
        )
    }

    fn bit_is_set(&self, counter: u64) -> bool {
        let (word, bit) = Self::word_and_bit(counter);
        self.bitmap.get(word).is_some_and(|w| (w >> bit) & 1 == 1)
    }

    fn set_bit(&mut self, counter: u64) {
        let (word, bit) = Self::word_and_bit(counter);
        if let Some(w) = self.bitmap.get_mut(word) {
            *w |= 1 << bit;
        }
    }

    fn clear_bit(&mut self, counter: u64) {
        let (word, bit) = Self::word_and_bit(counter);
        if let Some(w) = self.bitmap.get_mut(word) {
            *w &= !(1 << bit);
        }
    }
}

/// One completed handshake's live transport session: the keys, the
/// send counter, and receive-side replay tracking.
pub struct Session {
    keys: TransportKeys,
    send_counter: u64,
    replay_window: ReplayWindow,
    started: Instant,
}

impl Session {
    /// Starts a new session from a handshake's derived keys, with both
    /// counters at zero and its [`REJECT_AFTER_TIME`] clock starting now.
    #[allow(dead_code)]
    #[must_use]
    pub fn new(keys: TransportKeys) -> Self {
        Self::new_at(keys, Instant::now())
    }

    /// Starts a new session with an explicit `now` timestamp.
    #[must_use]
    pub fn new_at(keys: TransportKeys, now: Instant) -> Self {
        Self {
            keys,
            send_counter: 0,
            replay_window: ReplayWindow::new(),
            started: now,
        }
    }

    /// Number of transport messages encrypted so far on this session.
    #[must_use]
    pub fn send_counter(&self) -> u64 {
        self.send_counter
    }

    /// Timestamp when this session was established.
    #[must_use]
    pub fn started(&self) -> Instant {
        self.started
    }

    /// Whether this session has exceeded [`REJECT_AFTER_MESSAGES`] or
    /// [`REJECT_AFTER_TIME`] as of `now`.
    #[must_use]
    pub fn expired_at(&self, now: Instant) -> bool {
        self.send_counter >= REJECT_AFTER_MESSAGES
            || now.saturating_duration_since(self.started) >= REJECT_AFTER_TIME
    }

    /// Encrypts `plaintext` as a complete Transport Data message
    /// (header + ciphertext, ready to send), addressed to the peer's
    /// `receiver_index` for this session.
    ///
    /// # Errors
    /// Returns [`WireGuardError::SessionExpired`] once this session has
    /// sent [`REJECT_AFTER_MESSAGES`] messages or is older than
    /// [`REJECT_AFTER_TIME`] — the whitepaper requires refusing to send
    /// more either way; the caller must establish a new session (a new
    /// handshake) first.
    #[allow(dead_code)]
    pub fn encrypt(
        &mut self,
        receiver_index: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, WireGuardError> {
        self.encrypt_at(receiver_index, plaintext, Instant::now())
    }

    /// Encrypts `plaintext` using an explicit `now` timestamp.
    ///
    /// # Errors
    /// Returns [`WireGuardError::SessionExpired`] if expired at `now`.
    pub fn encrypt_at(
        &mut self,
        receiver_index: u32,
        plaintext: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, WireGuardError> {
        if self.expired_at(now) {
            return Err(WireGuardError::SessionExpired);
        }
        let counter = self.send_counter;
        self.send_counter += 1;

        let mut out = message::build_transport_header(receiver_index, counter).to_vec();
        if plaintext.is_empty() {
            out.extend_from_slice(&crypto::aead_encrypt(
                &self.keys.send_key,
                counter,
                &[],
                &[],
            ));
        } else {
            // WireGuard §5.4.6: pad non-empty transport payloads to a multiple of 16 bytes.
            let padded_len = (plaintext.len() + 15) & !15;
            let mut padded = Vec::with_capacity(padded_len);
            padded.extend_from_slice(plaintext);
            padded.resize(padded_len, 0);
            out.extend_from_slice(&crypto::aead_encrypt(
                &self.keys.send_key,
                counter,
                &padded,
                &[],
            ));
        }
        Ok(out)
    }

    /// Decrypts one Transport Data message's already-parsed `counter`
    /// and ciphertext (see [`crate::message::parse_transport_header`]
    /// for splitting a raw message into this and its `receiver_index`,
    /// which selects *which* session's `decrypt` to call).
    ///
    /// # Errors
    /// Returns [`WireGuardError::Replayed`] if `counter` is a replay or
    /// too old, [`WireGuardError::AeadAuthFailed`] if the tag doesn't
    /// verify, or [`WireGuardError::SessionExpired`] past the message
    /// count or age limit.
    pub fn decrypt(&mut self, counter: u64, ciphertext: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        self.decrypt_at(counter, ciphertext, Instant::now())
    }

    /// Decrypts one Transport Data message using an explicit `now` timestamp.
    ///
    /// # Errors
    /// Returns [`WireGuardError::Replayed`], [`WireGuardError::AeadAuthFailed`],
    /// or [`WireGuardError::SessionExpired`].
    pub fn decrypt_at(
        &mut self,
        counter: u64,
        ciphertext: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, WireGuardError> {
        if self.expired_at(now) || counter >= REJECT_AFTER_MESSAGES {
            return Err(WireGuardError::SessionExpired);
        }
        if !self.replay_window.will_accept(counter) {
            return Err(WireGuardError::Replayed);
        }
        let plaintext = crypto::aead_decrypt(&self.keys.recv_key, counter, ciphertext, &[])?;
        self.replay_window.mark_did_receive(counter)?;
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keys() -> TransportKeys {
        TransportKeys {
            send_key: [1u8; 32],
            recv_key: [1u8; 32],
        }
    }

    #[test]
    fn encrypt_then_decrypt_round_trips() {
        let mut sender = Session::new(test_keys());
        let mut receiver = Session::new(test_keys());

        let wire = sender.encrypt(42, b"hello peer").unwrap();
        let (header, ciphertext) = message::parse_transport_header(&wire).unwrap();
        assert_eq!(header.receiver_index, 42);

        let plaintext = receiver.decrypt(header.counter, ciphertext).unwrap();
        assert_eq!(plaintext.len(), 16);
        assert_eq!(plaintext.get(..10), Some(b"hello peer".as_slice()));
    }

    #[test]
    fn empty_keepalive_is_not_padded_and_session_expiry_is_enforced() {
        let mut sender = Session::new(test_keys());
        let mut receiver = Session::new(test_keys());
        let keepalive = sender.encrypt(1, &[]).unwrap();
        let (h, c) = message::parse_transport_header(&keepalive).unwrap();
        assert!(receiver.decrypt(h.counter, c).unwrap().is_empty());

        sender.send_counter = REJECT_AFTER_MESSAGES;
        assert!(matches!(
            sender.encrypt(1, b"x"),
            Err(WireGuardError::SessionExpired)
        ));

        let mut aged = Session::new(test_keys());
        aged.started = Instant::now() - REJECT_AFTER_TIME - std::time::Duration::from_secs(1);
        assert!(matches!(
            aged.encrypt(1, b"x"),
            Err(WireGuardError::SessionExpired)
        ));
    }

    #[test]
    fn replay_window_exact_boundary_and_u64_max_safety() {
        let mut w = ReplayWindow::new();
        w.mark_did_receive(REPLAY_WINDOW_BITS + 10).unwrap();
        // next = REPLAY_WINDOW_BITS + 11.
        // Difference == REPLAY_WINDOW_BITS -> still in window.
        assert!(w.will_accept(11));
        // Difference == REPLAY_WINDOW_BITS + 1 -> too old.
        assert!(!w.will_accept(10));

        // Near u64::MAX must not overflow.
        w.next = u64::MAX;
        assert!(!w.will_accept(0));
    }

    #[test]
    fn decrypt_rejects_an_exact_replay() {
        let mut sender = Session::new(test_keys());
        let mut receiver = Session::new(test_keys());
        let wire = sender.encrypt(1, b"once").unwrap();
        let (header, ciphertext) = message::parse_transport_header(&wire).unwrap();

        assert!(receiver.decrypt(header.counter, ciphertext).is_ok());
        assert!(matches!(
            receiver.decrypt(header.counter, ciphertext),
            Err(WireGuardError::Replayed)
        ));
    }

    #[test]
    fn decrypt_accepts_reordered_packets_within_the_window() {
        let mut sender = Session::new(test_keys());
        let mut receiver = Session::new(test_keys());

        let wire0 = sender.encrypt(1, b"first").unwrap();
        let wire1 = sender.encrypt(1, b"second").unwrap();
        let (h1, c1) = message::parse_transport_header(&wire1).unwrap();
        let (h0, c0) = message::parse_transport_header(&wire0).unwrap();

        // Second packet arrives first — still a valid, in-window counter.
        assert!(receiver.decrypt(h1.counter, c1).is_ok());
        assert!(receiver.decrypt(h0.counter, c0).is_ok());
    }

    #[test]
    fn decrypt_rejects_a_counter_far_behind_the_window() {
        let mut receiver = Session::new(test_keys());
        // Slide the window forward by marking a counter far ahead.
        receiver.replay_window.next = REPLAY_WINDOW_BITS + 500;

        let ciphertext = crypto::aead_encrypt(&test_keys().send_key, 0, b"stale", &[]);
        assert!(matches!(
            receiver.decrypt(0, &ciphertext),
            Err(WireGuardError::Replayed)
        ));
    }

    #[test]
    fn replay_window_rejects_duplicate_and_accepts_new() {
        let mut window = ReplayWindow::new();
        assert!(window.will_accept(5));
        window.mark_did_receive(5).unwrap();
        assert!(!window.will_accept(5));
        assert!(window.will_accept(6));
    }

    #[test]
    fn replay_window_handles_a_gap_larger_than_the_window() {
        let mut window = ReplayWindow::new();
        window.mark_did_receive(500).unwrap();
        assert!(window.bit_is_set(500));

        // Jump far enough that the whole bitmap must be cleared, landing
        // on a different bit-index (10, not 500) so the next assertion
        // can't be a coincidental collision between the two counters'
        // `counter % REPLAY_WINDOW_BITS` indices.
        let big_counter = REPLAY_WINDOW_BITS * 3 + 10;
        window.mark_did_receive(big_counter).unwrap();

        assert!(
            !window.bit_is_set(500),
            "stale bit from before the big gap must be cleared"
        );
        assert!(window.bit_is_set(big_counter));
    }
}
