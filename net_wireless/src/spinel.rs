//! Spinel: the real host-to-RCP control protocol for a Thread radio
//! co-processor (e.g. OpenThread RCP firmware over UART) — the RCP owns
//! 802.15.4/Thread mesh, MLE, and security; the host just speaks this
//! framed property-get/set protocol to it.
//!
//! Command and property IDs are Spinel's own "Packed Unsigned Integer"
//! encoding ([`pack_uint`]/[`unpack_uint`]): a base-128 varint, 7 value
//! bits per byte with the MSB as a continuation flag — every foundational
//! (<128) ID encodes as a single byte identical to a raw byte, and every
//! extended/vendor ID (128 and up, e.g. Spinel's vendor property space at
//! 0x3C00+) round-trips through the same encode/decode path instead of
//! needing special-casing.

use std::io::{Read, Write};

use crate::error::SerialDriverError;
use crate::hdlc;
use crate::serial_transport::map_io_err;

pub use crate::hdlc::read_frame as read_stuffed_frame;

/// No-op command: elicits a `PROP_VALUE_IS(LAST_STATUS)` reply with no
/// other side effect, useful as a liveness/framing check.
pub const CMD_NOOP: u32 = 0;
/// Reboots the RCP; see [`SpinelRcp::reset`].
pub const CMD_RESET: u32 = 1;
/// Requests the current value of a property by ID.
pub const CMD_PROP_VALUE_GET: u32 = 2;
/// Sets a property's value by ID.
pub const CMD_PROP_VALUE_SET: u32 = 3;
/// The RCP's reply carrying a property value — either a solicited response
/// to a GET/SET, or an unsolicited (TID 0) notification.
pub const CMD_PROP_VALUE_IS: u32 = 6;

/// Property carrying the outcome of the last operation, as a Spinel status
/// code (0 = OK).
pub const PROP_LAST_STATUS: u32 = 0;
/// Property carrying the Spinel protocol version the RCP implements.
pub const PROP_PROTOCOL_VERSION: u32 = 1;
/// Property carrying the RCP firmware's version string (e.g.
/// `OPENTHREAD/...`).
pub const PROP_NCP_VERSION: u32 = 2;
/// Property carrying the RCP's network protocol interface type (e.g.
/// Thread vs. a bare 802.15.4 radio).
pub const PROP_INTERFACE_TYPE: u32 = 3;

/// Encodes `value` as a Spinel "Packed Unsigned Integer": little-endian
/// base-128, 7 value bits per byte, MSB set on every byte but the last.
/// Values under 128 (every foundational Spinel 1.x command/property ID)
/// encode as a single byte with the same bit pattern as the value itself.
#[must_use]
pub fn pack_uint(mut value: u32) -> Vec<u8> {
    // A u32 always finishes encoding within 5 base-128 digits (5*7 = 35
    // covers the full 32-bit range) — the same bound `unpack_uint` checks
    // on the way back in.
    const MAX_BYTES: u32 = 5;
    let mut out = Vec::with_capacity(1);
    for _ in 0..MAX_BYTES {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            return out;
        }
    }
    unreachable!("a u32 always finishes encoding within MAX_BYTES digits")
}

/// Decodes a Spinel "Packed Unsigned Integer" from the start of `bytes`,
/// returning the value and how many bytes it consumed. `bytes` may
/// contain more than just the packed integer (e.g. a payload following
/// it) — only the prefix up to and including the first byte with a clear
/// MSB is consumed.
pub fn unpack_uint(bytes: &[u8]) -> Result<(u32, usize), SerialDriverError> {
    let mut value: u32 = 0;
    for (i, &byte) in bytes.iter().enumerate() {
        // 5 bytes * 7 bits covers the full u32 range; a 6th continuation
        // byte means either a corrupt frame or an ID this crate can't
        // represent, either way not a value to guess at.
        if i >= 5 {
            return Err(SerialDriverError::Malformed(
                "Spinel packed integer longer than 5 bytes".into(),
            ));
        }
        // The 5th byte only has 4 usable value bits before the result
        // would overflow u32 (4 * 7 + 4 = 32); left unchecked, `<<` would
        // silently truncate any of its top 3 value bits (mask 0x70)
        // instead of failing, decoding a corrupted/malicious byte to a
        // wrong (smaller) value rather than rejecting it.
        if i == 4 && byte & 0x70 != 0 {
            return Err(SerialDriverError::Malformed(
                "Spinel packed integer overflows a u32".into(),
            ));
        }
        value |= u32::from(byte & 0x7F) << (i * 7);
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    Err(SerialDriverError::Malformed(
        "truncated Spinel packed integer".into(),
    ))
}

/// Bounds how many unrelated (wrong-TID) frames `transact` will skip before
/// giving up, so a chatty or misbehaving RCP can't hang a caller forever.
const MAX_UNRELATED_FRAMES: u32 = 64;

/// A real Spinel driver over any `Read + Write` UART-like transport.
pub struct SpinelRcp<T> {
    io: T,
    next_tid: u8,
}

impl<T: Read + Write> SpinelRcp<T> {
    /// Wraps `io` in a Spinel driver, starting transaction IDs at 1 (0 is
    /// reserved for the RCP's unsolicited notifications).
    pub fn new(io: T) -> Self {
        Self { io, next_tid: 1 }
    }

    fn take_tid(&mut self) -> u8 {
        let tid = self.next_tid;
        self.next_tid = if self.next_tid >= 15 {
            1
        } else {
            self.next_tid + 1
        };
        tid
    }

    fn write_frame(
        &mut self,
        header: u8,
        cmd: u32,
        payload: &[u8],
    ) -> Result<(), SerialDriverError> {
        let mut frame = vec![header];
        frame.extend(pack_uint(cmd));
        frame.extend_from_slice(payload);
        let framed = hdlc::stuff_spinel(&frame);
        self.io.write_all(&framed).map_err(map_io_err)?;
        self.io.flush().map_err(map_io_err)
    }

    /// Sends a command and waits for the response carrying the same TID,
    /// discarding unrelated asynchronous notifications (TID 0) in between.
    fn transact(&mut self, cmd: u32, payload: &[u8]) -> Result<(u32, Vec<u8>), SerialDriverError> {
        let tid = self.take_tid();
        self.write_frame(0x80 | tid, cmd, payload)?;
        for _ in 0..MAX_UNRELATED_FRAMES {
            let raw = read_stuffed_frame(&mut self.io)?;
            let unstuffed = hdlc::unstuff_spinel(&raw)?;
            if unstuffed.is_empty() {
                continue;
            }
            let header = *unstuffed
                .first()
                .expect("unstuffed.is_empty() checked above");
            if (header & 0xF0) != 0x80 || (header & 0x0F) != tid {
                continue;
            }
            let rest = unstuffed
                .get(1..)
                .expect("unstuffed.is_empty() checked above");
            let Ok((cmd, consumed)) = unpack_uint(rest) else {
                // A frame whose command ID doesn't even parse as a valid
                // packed integer can't be this (or any) transaction's
                // response — skip it like any other unrelated frame.
                continue;
            };
            let payload = rest
                .get(consumed..)
                .expect("consumed <= rest.len(), returned by unpack_uint")
                .to_vec();
            return Ok((cmd, payload));
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated Spinel frames".into(),
        ))
    }

    /// Sends `CMD_RESET`. The RCP replies with an unsolicited (TID 0)
    /// `PROP_VALUE_IS(LAST_STATUS)` notification, not a matched response,
    /// so this doesn't wait for one.
    pub fn reset(&mut self) -> Result<(), SerialDriverError> {
        let tid = self.take_tid();
        self.write_frame(0x80 | tid, CMD_RESET, &[])
    }

    /// Reads `property`'s current value from the RCP via `PROP_VALUE_GET`.
    /// `property` may be any Spinel property ID, foundational (<128) or
    /// extended/vendor — both round-trip through [`pack_uint`]/[`unpack_uint`].
    pub fn get_property(&mut self, property: u32) -> Result<Vec<u8>, SerialDriverError> {
        let (cmd, payload) = self.transact(CMD_PROP_VALUE_GET, &pack_uint(property))?;
        let (echoed_property, consumed) = unpack_uint(&payload)?;
        if cmd != CMD_PROP_VALUE_IS || echoed_property != property {
            return Err(SerialDriverError::Malformed(
                "unexpected PROP_VALUE_GET response".into(),
            ));
        }
        Ok(payload
            .get(consumed..)
            .expect("consumed <= payload.len(), returned by unpack_uint")
            .to_vec())
    }

    /// Writes `value` to `property` on the RCP via `PROP_VALUE_SET`.
    /// `property` may be any Spinel property ID, foundational (<128) or
    /// extended/vendor — both round-trip through [`pack_uint`]/[`unpack_uint`].
    pub fn set_property(&mut self, property: u32, value: &[u8]) -> Result<(), SerialDriverError> {
        let mut payload = pack_uint(property);
        payload.extend_from_slice(value);
        let (cmd, resp) = self.transact(CMD_PROP_VALUE_SET, &payload)?;
        let (echoed_property, _) = unpack_uint(&resp)?;
        if cmd != CMD_PROP_VALUE_IS || echoed_property != property {
            return Err(SerialDriverError::Malformed(
                "unexpected PROP_VALUE_SET response".into(),
            ));
        }
        Ok(())
    }

    /// Reads `PROP_NCP_VERSION` and decodes it as a NUL-trimmed UTF-8
    /// version string.
    pub fn ncp_version(&mut self) -> Result<String, SerialDriverError> {
        let bytes = self.get_property(PROP_NCP_VERSION)?;
        Ok(String::from_utf8_lossy(&bytes)
            .trim_end_matches('\0')
            .to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serial_transport::mock::MockTransport;

    fn ncp_version_response_frame(tid: u8) -> Vec<u8> {
        let mut payload = vec![0x80 | tid, CMD_PROP_VALUE_IS as u8, PROP_NCP_VERSION as u8];
        payload.extend_from_slice(b"OPENTHREAD/mock\0");
        hdlc::stuff_spinel(&payload)
    }

    #[test]
    fn get_property_parses_ncp_version() {
        let response = ncp_version_response_frame(1);
        let mut rcp = SpinelRcp::new(MockTransport::new(&response));
        assert_eq!(rcp.ncp_version().unwrap(), "OPENTHREAD/mock");
    }

    #[test]
    fn get_property_skips_unrelated_tid_notifications() {
        let mut inbound =
            hdlc::stuff_spinel(&[0x80, CMD_PROP_VALUE_IS as u8, PROP_LAST_STATUS as u8, 0]); // async, tid 0
        inbound.extend_from_slice(&ncp_version_response_frame(1));
        let mut rcp = SpinelRcp::new(MockTransport::new(&inbound));
        assert_eq!(rcp.ncp_version().unwrap(), "OPENTHREAD/mock");
    }

    #[test]
    fn transact_gives_up_after_too_many_unrelated_frames() {
        let mut inbound = Vec::new();
        for _ in 0..=MAX_UNRELATED_FRAMES {
            inbound.extend_from_slice(&hdlc::stuff_spinel(&[
                0x80,
                CMD_PROP_VALUE_IS as u8,
                PROP_LAST_STATUS as u8,
                0,
            ]));
        }
        let mut rcp = SpinelRcp::new(MockTransport::new(&inbound));
        assert!(matches!(
            rcp.ncp_version(),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn write_frame_is_hdlc_stuffed_with_correct_header() {
        let mut transport = MockTransport::new(&ncp_version_response_frame(1));
        let mut rcp = SpinelRcp::new(&mut transport);
        rcp.ncp_version().unwrap();
        let sent = hdlc::unstuff_spinel(&transport.outbound).unwrap();
        assert_eq!(
            sent,
            vec![0x81, CMD_PROP_VALUE_GET as u8, PROP_NCP_VERSION as u8]
        );
    }

    #[test]
    fn pack_uint_round_trips_foundational_and_extended_ids() {
        for value in [0u32, 1, 2, 6, 127, 128, 129, 255, 300, 0x3C00, u32::MAX] {
            let packed = pack_uint(value);
            let (decoded, consumed) = unpack_uint(&packed).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(consumed, packed.len());
        }
    }

    #[test]
    fn pack_uint_of_a_foundational_id_is_a_single_byte_identical_to_the_raw_value() {
        assert_eq!(pack_uint(6), vec![6]);
        assert_eq!(pack_uint(127), vec![127]);
    }

    #[test]
    fn pack_uint_of_an_extended_id_uses_the_continuation_bit() {
        // 0x3C00 = 0b0011_1100_0000_0000: low 7 bits are 0, so byte 0 is
        // just the continuation flag (0x80); the remaining 120 (0x78)
        // fits entirely in byte 1, which ends the sequence.
        assert_eq!(pack_uint(0x3C00), vec![0x80, 0x78]);
    }

    #[test]
    fn unpack_uint_only_consumes_the_packed_prefix() {
        // A property ID followed by a value payload: unpack_uint must stop
        // at the first non-continuation byte, not consume the rest.
        let bytes = [6u8, 0xAA, 0xBB];
        let (value, consumed) = unpack_uint(&bytes).unwrap();
        assert_eq!(value, 6);
        assert_eq!(consumed, 1);
    }

    #[test]
    fn unpack_uint_rejects_a_truncated_sequence() {
        assert!(matches!(
            unpack_uint(&[0x80, 0x80]),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn unpack_uint_rejects_more_than_five_continuation_bytes() {
        assert!(matches!(
            unpack_uint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x01]),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn unpack_uint_rejects_a_fifth_byte_that_overflows_u32_instead_of_truncating_it() {
        // The 5th byte's low 4 bits fit exactly at u32's top; any of its
        // upper 3 value bits (mask 0x70) would silently fall off the end
        // of a u32 if left unchecked, decoding to a wrong, smaller value
        // instead of being rejected.
        assert!(matches!(
            unpack_uint(&[0x80, 0x80, 0x80, 0x80, 0x10]),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn unpack_uint_accepts_a_fifth_byte_using_only_its_low_four_bits() {
        // The largest legal 5-byte packed integer: u32::MAX, matching
        // pack_uint(u32::MAX)'s own output (see
        // pack_uint_round_trips_foundational_and_extended_ids).
        let (value, consumed) = unpack_uint(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]).unwrap();
        assert_eq!(value, u32::MAX);
        assert_eq!(consumed, 5);
    }

    #[test]
    fn get_property_round_trips_an_extended_property_id() {
        // A vendor/extended-space property (>127) needs multi-byte packed
        // encoding on both the request and the echoed response.
        let property = 0x3C00;
        let tid = 1u8;
        let mut response = vec![0x80 | tid];
        response.extend(pack_uint(CMD_PROP_VALUE_IS));
        response.extend(pack_uint(property));
        response.extend_from_slice(&[0xAB, 0xCD]);
        let framed = hdlc::stuff_spinel(&response);

        let mut rcp = SpinelRcp::new(MockTransport::new(&framed));
        let value = rcp.get_property(property).unwrap();
        assert_eq!(value, vec![0xAB, 0xCD]);
    }

    #[test]
    fn transact_rejects_bad_spinel_fcs() {
        let mut framed =
            hdlc::stuff_spinel(&[0x81, CMD_PROP_VALUE_IS as u8, PROP_NCP_VERSION as u8]);
        if let Some(b) = framed.get_mut(2) {
            *b ^= 0xFF;
        }
        let mut rcp = SpinelRcp::new(MockTransport::new(&framed));
        assert!(matches!(
            rcp.get_property(PROP_NCP_VERSION),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn write_frame_escapes_xon_xoff_and_vendor_bytes() {
        let mut transport = MockTransport::new(&[]);
        {
            let mut rcp = SpinelRcp::new(&mut transport);
            rcp.write_frame(1, CMD_PROP_VALUE_GET, &[0x11, 0x13, 0xF8])
                .unwrap();
        }
        let inner = transport
            .outbound
            .get(1..transport.outbound.len() - 1)
            .unwrap();
        assert!(!inner.iter().any(|b| matches!(b, 0x7E | 0x11 | 0x13 | 0xF8)));
        let decoded = hdlc::unstuff_spinel(&transport.outbound).unwrap();
        assert_eq!(decoded.get(2..), Some(&[0x11, 0x13, 0xF8][..]));
    }

    #[test]
    fn transact_skips_frame_with_non_spinel_flag_nibble() {
        let mut inbound = Vec::new();
        // Header 0x01 has matching TID 1 in low nibble, but high nibble != 0x80.
        let mut bad_hdr = vec![0x01u8];
        bad_hdr.extend_from_slice(&pack_uint(CMD_PROP_VALUE_IS));
        bad_hdr.push(0x00);
        inbound.extend_from_slice(&hdlc::stuff_spinel(&bad_hdr));

        let mut valid_body = vec![0x81u8];
        valid_body.extend_from_slice(&pack_uint(CMD_PROP_VALUE_IS));
        valid_body.extend_from_slice(&pack_uint(PROP_NCP_VERSION));
        valid_body.extend_from_slice(b"v2");
        inbound.extend_from_slice(&hdlc::stuff_spinel(&valid_body));

        let mut rcp = SpinelRcp::new(MockTransport::new(&inbound));
        assert_eq!(rcp.ncp_version().unwrap(), "v2");
    }
}
