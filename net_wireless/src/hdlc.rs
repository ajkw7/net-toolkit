//! HDLC-lite byte-stuffed framing (flag `0x7E`, escape `0x7D` XOR `0x20`),
//! shared by [`spinel`](crate::spinel) (Thread RCP) and [`ezsp`](crate::ezsp)
//! (Zigbee NCP) — both run this same byte-stuffing over a UART, just with
//! different payload formats on top. Also provides CRC-16/CCITT-FALSE,
//! which real ASH framing requires and [`ezsp`](crate::ezsp) uses; Spinel-
//! over-UART doesn't define a CRC of its own, so [`spinel`](crate::spinel)
//! doesn't call it.

use std::io::Read;

use crate::error::SerialDriverError;
use crate::serial_transport::read_byte;

const FLAG: u8 = 0x7E;
const ESCAPE: u8 = 0x7D;
const ESCAPE_XOR: u8 = 0x20;

/// Byte-stuffs `payload` and wraps it in leading/trailing flag bytes.
pub fn stuff(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(FLAG);
    for &b in payload {
        if b == FLAG || b == ESCAPE {
            out.push(ESCAPE);
            out.push(b ^ ESCAPE_XOR);
        } else {
            out.push(b);
        }
    }
    out.push(FLAG);
    out
}

/// Reverses [`stuff`]. `framed` must start and end with the flag byte.
pub fn unstuff(framed: &[u8]) -> Result<Vec<u8>, SerialDriverError> {
    if framed.len() < 2 || framed.first() != Some(&FLAG) || framed.last() != Some(&FLAG) {
        return Err(SerialDriverError::Malformed(
            "missing HDLC-lite flag bytes".into(),
        ));
    }
    let mut out = Vec::with_capacity(framed.len());
    let mut escaped = false;
    let body = framed
        .get(1..framed.len() - 1)
        .expect("framed.len() >= 2 checked above");
    for &b in body {
        if b == FLAG {
            return Err(SerialDriverError::Malformed(
                "unescaped flag byte inside frame".into(),
            ));
        }
        if escaped {
            out.push(b ^ ESCAPE_XOR);
            escaped = false;
        } else if b == ESCAPE {
            escaped = true;
        } else {
            out.push(b);
        }
    }
    if escaped {
        return Err(SerialDriverError::Malformed("frame ends mid-escape".into()));
    }
    Ok(out)
}

/// Bounds a frame so a device that never sends a closing flag byte (noise,
/// wrong baud rate, wedged firmware) can't grow `frame` without bound.
const MAX_FRAME_LEN: u32 = 8192;

/// Bounds how many consecutive leading flag bytes (inter-frame padding)
/// `read_frame` will skip, so a device stuck streaming `0x7E` can't hang it.
const MAX_LEADING_FLAGS: u32 = 1024;

/// Reads one flag-delimited frame (`[0x7E, ...bytes..., 0x7E]`) off `io`,
/// ready to pass to [`unstuff`]. Shared by [`spinel`](crate::spinel) and
/// [`ezsp`](crate::ezsp), which both frame this way.
pub fn read_frame<T: Read>(io: &mut T) -> Result<Vec<u8>, SerialDriverError> {
    let mut first = FLAG;
    let mut found_start = false;
    for _ in 0..MAX_LEADING_FLAGS {
        first = read_byte(io)?;
        if first != FLAG {
            found_start = true;
            break;
        }
    }
    if !found_start {
        return Err(SerialDriverError::Malformed(
            "too many leading flag bytes".into(),
        ));
    }

    let mut frame = vec![FLAG, first];
    for _ in 0..MAX_FRAME_LEN {
        let byte = read_byte(io)?;
        frame.push(byte);
        if byte == FLAG {
            return Ok(frame);
        }
    }
    Err(SerialDriverError::Malformed(
        "frame exceeded maximum length".into(),
    ))
}

/// CRC-16/X.25 (RFC 1662 / OpenThread Spinel HDLC-Lite): reflected
/// poly `0x8408`, init `0xFFFF`, final XOR `0xFFFF`.
pub fn crc16_x25(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x8408
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Frames `payload` for OpenThread Spinel HDLC-Lite: appends 2-byte LE
/// [`crc16_x25`], escapes `{0x7E, 0x7D, 0x11, 0x13, 0xF8}`, and wraps
/// in `0x7E` flags.
pub fn stuff_spinel(payload: &[u8]) -> Vec<u8> {
    let fcs = crc16_x25(payload).to_le_bytes();
    let mut out = Vec::with_capacity(payload.len() + 6);
    out.push(FLAG);
    for &b in payload.iter().chain(fcs.iter()) {
        if matches!(b, FLAG | ESCAPE | 0x11 | 0x13 | 0xF8) {
            out.push(ESCAPE);
            out.push(b ^ ESCAPE_XOR);
        } else {
            out.push(b);
        }
    }
    out.push(FLAG);
    out
}

/// Unstuffs a Spinel HDLC-Lite frame and verifies its trailing 2-byte
/// little-endian [`crc16_x25`] FCS, returning the unframed payload.
pub fn unstuff_spinel(raw: &[u8]) -> Result<Vec<u8>, SerialDriverError> {
    let decoded = unstuff(raw)?;
    let split = decoded.len().checked_sub(2).ok_or_else(|| {
        SerialDriverError::Malformed("Spinel HDLC frame shorter than 2-byte FCS".into())
    })?;
    let body = decoded.get(..split).ok_or_else(|| {
        SerialDriverError::Malformed("Spinel HDLC frame shorter than 2-byte FCS".into())
    })?;
    let fcs_bytes = decoded.get(split..).ok_or_else(|| {
        SerialDriverError::Malformed("Spinel HDLC frame shorter than 2-byte FCS".into())
    })?;
    let received = u16::from_le_bytes(
        fcs_bytes
            .try_into()
            .expect("range of width 2, checked above"),
    );
    let computed = crc16_x25(body);
    if computed != received {
        return Err(SerialDriverError::Malformed(format!(
            "Spinel HDLC FCS mismatch: expected {computed:#06x}, got {received:#06x}"
        )));
    }
    Ok(body.to_vec())
}

/// CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection.
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stuff_unstuff_round_trips_plain_payload() {
        let payload = vec![0x01, 0x02, 0x03, 0xFF, 0x00];
        let framed = stuff(&payload);
        assert_eq!(framed.first(), Some(&0x7E));
        assert_eq!(framed.last(), Some(&0x7E));
        assert_eq!(unstuff(&framed).unwrap(), payload);
    }

    #[test]
    fn stuff_escapes_flag_and_escape_bytes() {
        let payload = vec![0x7E, 0x7D, 0x10];
        let framed = stuff(&payload);
        // Only the wrapping flags may be a raw 0x7E; both payload occurrences are escaped.
        assert_eq!(framed.iter().filter(|&&b| b == 0x7E).count(), 2);
        assert_eq!(unstuff(&framed).unwrap(), payload);
    }

    #[test]
    fn unstuff_rejects_missing_flags() {
        assert!(unstuff(&[0x01, 0x02]).is_err());
    }

    #[test]
    fn crc16_is_deterministic_and_order_sensitive() {
        let a = crc16_ccitt(b"12345");
        let b = crc16_ccitt(b"12345");
        let c = crc16_ccitt(b"54321");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn read_frame_rejects_stream_with_no_closing_flag_instead_of_growing_unbounded() {
        let mut noise = vec![0x01u8; MAX_FRAME_LEN as usize + 10];
        noise.push(FLAG);
        let mut cursor = std::io::Cursor::new(noise);
        assert!(matches!(
            read_frame(&mut cursor),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn read_frame_rejects_endless_leading_flag_bytes() {
        let noise = vec![FLAG; MAX_LEADING_FLAGS as usize + 10];
        let mut cursor = std::io::Cursor::new(noise);
        assert!(matches!(
            read_frame(&mut cursor),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn crc16_x25_matches_standard_check_value() {
        assert_eq!(crc16_x25(b"123456789"), 0x906E);
    }

    #[test]
    fn stuff_and_unstuff_spinel_escape_special_bytes_and_verify_fcs() {
        let payload = vec![0x7E, 0x7D, 0x11, 0x13, 0xF8, 0x42];
        let stuffed = stuff_spinel(&payload);
        assert!(
            !stuffed
                .get(1..stuffed.len() - 1)
                .unwrap()
                .iter()
                .any(|b| matches!(b, 0x7E | 0x11 | 0x13 | 0xF8))
        );
        assert_eq!(unstuff_spinel(&stuffed).unwrap(), payload);

        let mut bad = stuffed;
        if let Some(b) = bad.get_mut(2) {
            *b ^= 0x01;
        }
        assert!(matches!(
            unstuff_spinel(&bad),
            Err(SerialDriverError::Malformed(_))
        ));
    }
}
