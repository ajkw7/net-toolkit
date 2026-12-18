//! Wire-format layout for the four WireGuard message types (whitepaper
//! §5.4.2/5.4.3/5.4.6/5.4.7), verified against `boringtun`'s own exact
//! byte offsets (`noise/mod.rs`'s `HANDSHAKE_INIT_SZ`/`HANDSHAKE_RESP_SZ`/
//! `COOKIE_REPLY_SZ` and field-slicing).
//!
//! `mac1`/`mac2` are included in every parsed struct so a caller can
//! verify them, but this module never computes or checks them itself —
//! that needs the peer's static key/cookie state, which lives in
//! [`crate::handshake`]. Builders leave the mac bytes zeroed; the
//! caller fills them in afterward (see [`crate::mac`]).

use crate::constants::{
    COOKIE_REPLY_LEN, HANDSHAKE_INIT_LEN, HANDSHAKE_RESPONSE_LEN, MSG_COOKIE_REPLY,
    MSG_HANDSHAKE_INIT, MSG_HANDSHAKE_RESPONSE, MSG_TRANSPORT_DATA, TRANSPORT_HEADER_LEN,
};
use crate::error::WireGuardError;

/// A parsed Handshake Initiation (whitepaper §5.4.2), type `0x1`.
#[derive(Debug, Clone)]
pub struct HandshakeInit {
    /// The initiator's chosen index for this handshake — echoed back
    /// as `receiver` in the response, and in every transport message.
    pub sender_index: u32,
    /// The initiator's fresh ephemeral public key, sent in the clear.
    pub ephemeral: [u8; 32],
    /// The initiator's static public key, `Aead`-encrypted.
    pub encrypted_static: [u8; 48],
    /// A TAI64N timestamp, `Aead`-encrypted (anti-replay for the
    /// handshake itself — see whitepaper §5.4.2).
    pub encrypted_timestamp: [u8; 28],
    /// `Mac(Hash(LABEL_MAC1 || responder_static_public), bytes[..116])`.
    pub mac1: [u8; 16],
    /// `Mac(cookie, bytes[..132])`, or all-zero if no valid cookie is held.
    /// Parsed but not enforced by [`crate::device`] — see
    /// [`crate::mac::encrypt_cookie`]'s note on why.
    #[allow(dead_code)]
    pub mac2: [u8; 16],
}

/// Builds a Handshake Initiation with `mac1`/`mac2` left zeroed — see
/// the module docs.
#[must_use]
pub fn build_handshake_init(
    sender_index: u32,
    ephemeral: [u8; 32],
    encrypted_static: [u8; 48],
    encrypted_timestamp: [u8; 28],
) -> [u8; HANDSHAKE_INIT_LEN] {
    let mut buf = [0u8; HANDSHAKE_INIT_LEN];
    buf[0] = MSG_HANDSHAKE_INIT;
    buf[4..8].copy_from_slice(&sender_index.to_le_bytes());
    buf[8..40].copy_from_slice(&ephemeral);
    buf[40..88].copy_from_slice(&encrypted_static);
    buf[88..116].copy_from_slice(&encrypted_timestamp);
    buf
}

/// Parses a Handshake Initiation.
///
/// # Errors
/// Returns [`WireGuardError::MalformedMessage`] if `raw` isn't exactly
/// [`HANDSHAKE_INIT_LEN`] bytes starting with the type byte `0x1`.
pub fn parse_handshake_init(raw: &[u8]) -> Result<HandshakeInit, WireGuardError> {
    if raw.len() != HANDSHAKE_INIT_LEN {
        return Err(WireGuardError::MalformedMessage(
            "wrong length for a handshake initiation",
        ));
    }
    if raw.first() != Some(&MSG_HANDSHAKE_INIT) {
        return Err(WireGuardError::MalformedMessage(
            "not a handshake initiation",
        ));
    }
    if raw.get(1..4) != Some(&[0, 0, 0]) {
        return Err(WireGuardError::MalformedMessage(
            "non-zero reserved bytes in handshake initiation",
        ));
    }
    Ok(HandshakeInit {
        sender_index: read_u32(raw, 4)?,
        ephemeral: read_array(raw, 8)?,
        encrypted_static: read_array(raw, 40)?,
        encrypted_timestamp: read_array(raw, 88)?,
        mac1: read_array(raw, 116)?,
        mac2: read_array(raw, 132)?,
    })
}

/// A parsed Handshake Response (whitepaper §5.4.3), type `0x2`.
#[derive(Debug, Clone)]
pub struct HandshakeResponse {
    /// The responder's chosen index for this handshake.
    pub sender_index: u32,
    /// Echoes the initiator's `sender_index` from the Initiation.
    pub receiver_index: u32,
    /// The responder's fresh ephemeral public key, sent in the clear.
    pub ephemeral: [u8; 32],
    /// `Aead` of an empty plaintext — authenticates the response and
    /// confirms the responder derived the same keys, per §5.4.3.
    pub encrypted_nothing: [u8; 16],
    /// `Mac(Hash(LABEL_MAC1 || initiator_static_public), bytes[..60])`.
    pub mac1: [u8; 16],
    /// `Mac(cookie, bytes[..76])`, or all-zero if no valid cookie is held.
    pub mac2: [u8; 16],
}

/// Builds a Handshake Response with `mac1`/`mac2` left zeroed — see the
/// module docs.
#[must_use]
pub fn build_handshake_response(
    sender_index: u32,
    receiver_index: u32,
    ephemeral: [u8; 32],
    encrypted_nothing: [u8; 16],
) -> [u8; HANDSHAKE_RESPONSE_LEN] {
    let mut buf = [0u8; HANDSHAKE_RESPONSE_LEN];
    buf[0] = MSG_HANDSHAKE_RESPONSE;
    buf[4..8].copy_from_slice(&sender_index.to_le_bytes());
    buf[8..12].copy_from_slice(&receiver_index.to_le_bytes());
    buf[12..44].copy_from_slice(&ephemeral);
    buf[44..60].copy_from_slice(&encrypted_nothing);
    buf
}

/// Parses a Handshake Response.
///
/// # Errors
/// Returns [`WireGuardError::MalformedMessage`] if `raw` isn't exactly
/// [`HANDSHAKE_RESPONSE_LEN`] bytes starting with the type byte `0x2`.
pub fn parse_handshake_response(raw: &[u8]) -> Result<HandshakeResponse, WireGuardError> {
    if raw.len() != HANDSHAKE_RESPONSE_LEN {
        return Err(WireGuardError::MalformedMessage(
            "wrong length for a handshake response",
        ));
    }
    if raw.first() != Some(&MSG_HANDSHAKE_RESPONSE) {
        return Err(WireGuardError::MalformedMessage("not a handshake response"));
    }
    if raw.get(1..4) != Some(&[0, 0, 0]) {
        return Err(WireGuardError::MalformedMessage(
            "non-zero reserved bytes in handshake response",
        ));
    }
    Ok(HandshakeResponse {
        sender_index: read_u32(raw, 4)?,
        receiver_index: read_u32(raw, 8)?,
        ephemeral: read_array(raw, 12)?,
        encrypted_nothing: read_array(raw, 44)?,
        mac1: read_array(raw, 60)?,
        mac2: read_array(raw, 76)?,
    })
}

/// A parsed Cookie Reply (whitepaper §5.4.7), type `0x3` — sent by an
/// overloaded responder instead of a real Handshake Response, so the
/// sender can prove IP/port ownership via `mac2` next attempt without
/// the responder doing any expensive crypto first.
#[derive(Debug, Clone)]
pub struct CookieReply {
    /// Echoes the initiator's `sender_index` from the message this replies to.
    pub receiver_index: u32,
    /// Random nonce for the `Xaead`-encrypted cookie.
    pub nonce: [u8; 24],
    /// `Xaead(Hash(LABEL_COOKIE || recipient_static_public), nonce, cookie, mac1)`.
    pub encrypted_cookie: [u8; 32],
}

/// Builds a Cookie Reply. Exercised by this module's own round-trip
/// test; not currently called by [`crate::device`], which never sends
/// one — see [`crate::mac::encrypt_cookie`]'s matching note.
#[allow(dead_code)]
#[must_use]
pub fn build_cookie_reply(
    receiver_index: u32,
    nonce: [u8; 24],
    encrypted_cookie: [u8; 32],
) -> [u8; COOKIE_REPLY_LEN] {
    let mut buf = [0u8; COOKIE_REPLY_LEN];
    buf[0] = MSG_COOKIE_REPLY;
    buf[4..8].copy_from_slice(&receiver_index.to_le_bytes());
    buf[8..32].copy_from_slice(&nonce);
    buf[32..64].copy_from_slice(&encrypted_cookie);
    buf
}

/// Parses a Cookie Reply.
///
/// # Errors
/// Returns [`WireGuardError::MalformedMessage`] if `raw` isn't exactly
/// [`COOKIE_REPLY_LEN`] bytes starting with the type byte `0x3`.
pub fn parse_cookie_reply(raw: &[u8]) -> Result<CookieReply, WireGuardError> {
    if raw.len() != COOKIE_REPLY_LEN {
        return Err(WireGuardError::MalformedMessage(
            "wrong length for a cookie reply",
        ));
    }
    if raw.first() != Some(&MSG_COOKIE_REPLY) {
        return Err(WireGuardError::MalformedMessage("not a cookie reply"));
    }
    if raw.get(1..4) != Some(&[0, 0, 0]) {
        return Err(WireGuardError::MalformedMessage(
            "non-zero reserved bytes in cookie reply",
        ));
    }
    Ok(CookieReply {
        receiver_index: read_u32(raw, 4)?,
        nonce: read_array(raw, 8)?,
        encrypted_cookie: read_array(raw, 32)?,
    })
}

/// A parsed Transport Data message's fixed header (whitepaper §5.4.6),
/// type `0x4` — the variable-length encrypted payload that follows is
/// handled directly as a byte slice by [`crate::session`], not modeled
/// here.
#[derive(Debug, Clone, Copy)]
pub struct TransportHeader {
    /// Which of the receiver's sessions this belongs to.
    pub receiver_index: u32,
    /// The sender's per-session message counter — also the AEAD nonce.
    pub counter: u64,
}

/// Builds a Transport Data message's fixed header. The caller appends
/// the AEAD ciphertext (`crate::crypto::aead_encrypt`'s output)
/// immediately after.
#[must_use]
pub fn build_transport_header(receiver_index: u32, counter: u64) -> [u8; TRANSPORT_HEADER_LEN] {
    let mut buf = [0u8; TRANSPORT_HEADER_LEN];
    buf[0] = MSG_TRANSPORT_DATA;
    buf[4..8].copy_from_slice(&receiver_index.to_le_bytes());
    buf[8..16].copy_from_slice(&counter.to_le_bytes());
    buf
}

/// Parses a Transport Data message's header, returning it along with
/// the remaining bytes (the AEAD ciphertext, still encrypted).
///
/// # Errors
/// Returns [`WireGuardError::MalformedMessage`] if `raw` is shorter
/// than [`TRANSPORT_HEADER_LEN`] or doesn't start with the type byte `0x4`.
pub fn parse_transport_header(raw: &[u8]) -> Result<(TransportHeader, &[u8]), WireGuardError> {
    if raw.len() < TRANSPORT_HEADER_LEN {
        return Err(WireGuardError::MalformedMessage(
            "too short for a transport data header",
        ));
    }
    if raw.first() != Some(&MSG_TRANSPORT_DATA) {
        return Err(WireGuardError::MalformedMessage(
            "not a transport data message",
        ));
    }
    if raw.get(1..4) != Some(&[0, 0, 0]) {
        return Err(WireGuardError::MalformedMessage(
            "non-zero reserved bytes in transport header",
        ));
    }
    let header = TransportHeader {
        receiver_index: read_u32(raw, 4)?,
        counter: read_u64(raw, 8)?,
    };
    let ciphertext = raw
        .get(TRANSPORT_HEADER_LEN..)
        .ok_or(WireGuardError::MalformedMessage(
            "too short for a transport data header",
        ))?;
    Ok((header, ciphertext))
}

fn read_u32(raw: &[u8], offset: usize) -> Result<u32, WireGuardError> {
    Ok(u32::from_le_bytes(read_array::<4>(raw, offset)?))
}

fn read_u64(raw: &[u8], offset: usize) -> Result<u64, WireGuardError> {
    Ok(u64::from_le_bytes(read_array::<8>(raw, offset)?))
}

fn read_array<const N: usize>(raw: &[u8], offset: usize) -> Result<[u8; N], WireGuardError> {
    raw.get(offset..offset + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(WireGuardError::MalformedMessage(
            "message too short for its own fixed layout",
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_init_round_trips() {
        let bytes = build_handshake_init(0x1234_5678, [1u8; 32], [2u8; 48], [3u8; 28]);
        assert_eq!(bytes.len(), HANDSHAKE_INIT_LEN);

        let parsed = parse_handshake_init(&bytes).unwrap();
        assert_eq!(parsed.sender_index, 0x1234_5678);
        assert_eq!(parsed.ephemeral, [1u8; 32]);
        assert_eq!(parsed.encrypted_static, [2u8; 48]);
        assert_eq!(parsed.encrypted_timestamp, [3u8; 28]);
        assert_eq!(parsed.mac1, [0u8; 16]);
    }

    #[test]
    fn handshake_response_round_trips() {
        let bytes = build_handshake_response(1, 2, [4u8; 32], [5u8; 16]);
        assert_eq!(bytes.len(), HANDSHAKE_RESPONSE_LEN);

        let parsed = parse_handshake_response(&bytes).unwrap();
        assert_eq!(parsed.sender_index, 1);
        assert_eq!(parsed.receiver_index, 2);
        assert_eq!(parsed.ephemeral, [4u8; 32]);
        assert_eq!(parsed.encrypted_nothing, [5u8; 16]);
    }

    #[test]
    fn cookie_reply_round_trips() {
        let bytes = build_cookie_reply(9, [6u8; 24], [7u8; 32]);
        assert_eq!(bytes.len(), COOKIE_REPLY_LEN);

        let parsed = parse_cookie_reply(&bytes).unwrap();
        assert_eq!(parsed.receiver_index, 9);
        assert_eq!(parsed.nonce, [6u8; 24]);
        assert_eq!(parsed.encrypted_cookie, [7u8; 32]);
    }

    #[test]
    fn transport_header_round_trips_with_a_trailing_payload() {
        let header = build_transport_header(42, 99);
        let mut raw = header.to_vec();
        raw.extend_from_slice(b"ciphertext-goes-here");

        let (parsed, rest) = parse_transport_header(&raw).unwrap();
        assert_eq!(parsed.receiver_index, 42);
        assert_eq!(parsed.counter, 99);
        assert_eq!(rest, b"ciphertext-goes-here");
    }

    #[test]
    fn every_parser_rejects_truncated_input_without_panicking() {
        for len in 0..HANDSHAKE_INIT_LEN {
            let short = vec![MSG_HANDSHAKE_INIT; len];
            let _ = parse_handshake_init(&short);
            let _ = parse_handshake_response(&short);
            let _ = parse_cookie_reply(&short);
            let _ = parse_transport_header(&short);
        }
    }

    #[test]
    fn parsers_reject_the_wrong_message_type() {
        let bytes = build_handshake_response(1, 2, [0u8; 32], [0u8; 16]);
        assert!(parse_handshake_init(&bytes).is_err());
    }
}
