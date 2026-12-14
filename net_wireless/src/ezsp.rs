//! EZSP (EmberZNet Serial Protocol) request/response framing for a Zigbee
//! NCP dongle, transported over a real [`crate::ash`] connection — the ASH
//! `RST`/`RSTACK` handshake on connect, then each EZSP frame carried as one
//! ASH `DATA` frame's payload, reliably (ACK/NAK/retransmit) delivered by
//! that layer. EZSP's own frame layout on top of that payload is just
//! `sequence | frame_control | frame_id | parameters` — no CRC of its own,
//! since ASH's `DATA` frame CRC already covers the whole payload.

use std::io::{Read, Write};

use crate::ash::AshHost;
use crate::error::SerialDriverError;

/// The mandatory first EZSP command: negotiates the protocol version.
pub const EZSP_VERSION: u8 = 0x00;

/// Bounds how many frames `raw_command` will skip looking for the one
/// matching its sequence number, mirroring `spinel::MAX_UNRELATED_FRAMES`.
/// Without this, one unsolicited callback frame (routine on real
/// EmberZNet NCPs) between a command and its response — or a single
/// prior timeout — permanently misaligns every later `raw_command` by
/// one frame instead of resynchronizing.
const MAX_UNRELATED_FRAMES: u32 = 64;

/// A real EZSP driver over any `Read + Write` UART-like transport, riding
/// a real ASH connection for delivery.
pub struct EzspNcp<T> {
    ash: AshHost<T>,
    seq: u8,
    protocol_version: u8,
}

impl<T: Read + Write> EzspNcp<T> {
    /// Opens an EZSP NCP session over `io`: performs the ASH `RST`/`RSTACK`
    /// handshake (see [`AshHost::connect`]) before returning, since every
    /// EZSP frame after this needs a live ASH connection to ride on.
    pub fn new(io: T) -> Result<Self, SerialDriverError> {
        Ok(Self {
            ash: AshHost::connect(io)?,
            seq: 0,
            protocol_version: 0,
        })
    }

    /// Escape hatch for anything beyond [`version`](Self::version) — EZSP's
    /// command table is large and vendor/firmware-version dependent.
    ///
    /// Uses the legacy 3-byte EZSP header (`[seq, fc, frame_id]`) before
    /// [`Self::version`] negotiates EZSP v8+, and the 5-byte extended header
    /// (`[seq, fc_lo, 0x01, frame_id, 0x00]`) once `protocol_version >= 8`.
    pub fn raw_command(
        &mut self,
        frame_id: u8,
        params: &[u8],
    ) -> Result<(u8, Vec<u8>), SerialDriverError> {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);

        let extended = self.protocol_version >= 8;
        let mut frame = if extended {
            vec![seq, 0x00, 0x01, frame_id, 0x00]
        } else {
            vec![seq, 0x00, frame_id]
        };
        frame.extend_from_slice(params);
        self.ash.send_data(&frame)?;

        for _ in 0..MAX_UNRELATED_FRAMES {
            let payload = self.ash.receive_data()?;
            let min_len = if extended { 5 } else { 3 };
            if payload.len() < min_len {
                continue; // too short to be a real EZSP frame
            }
            // Not this command's response — an unsolicited callback/request
            // (bit 7 of frame control is 0, or callback type bits 4..3 != 0)
            // or a late reply to an earlier timed-out command; keep looking.
            let fc = payload.get(1).copied().unwrap_or(0);
            if payload.first() != Some(&seq) || (fc & 0x80) == 0 || (fc & 0x18) != 0 {
                continue;
            }
            let (resp_frame_id, rest_start) = if extended {
                if payload.get(4).copied().unwrap_or(0) != 0 {
                    continue;
                }
                (
                    *payload.get(3).expect("payload.len() >= 5 checked above"),
                    5,
                )
            } else {
                (
                    *payload.get(2).expect("payload.len() >= 3 checked above"),
                    3,
                )
            };
            if resp_frame_id != frame_id {
                continue;
            }
            let rest = payload
                .get(rest_start..)
                .expect("payload.len() >= min_len checked above")
                .to_vec();
            return Ok((resp_frame_id, rest));
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated EZSP frames".into(),
        ))
    }

    /// Returns `(protocolVersion, stackType, stackVersion)`.
    pub fn version(&mut self, desired_version: u8) -> Result<(u8, u8, u16), SerialDriverError> {
        let (frame_id, resp) = self.raw_command(EZSP_VERSION, &[desired_version])?;
        if frame_id != EZSP_VERSION || resp.len() < 4 {
            return Err(SerialDriverError::Malformed(
                "bad EZSP version response".into(),
            ));
        }
        let bytes: [u8; 4] = resp
            .get(..4)
            .and_then(|s| s.try_into().ok())
            .expect("resp.len() >= 4 checked above");
        let [protocol, stack_type, sv0, sv1] = bytes;
        self.protocol_version = protocol;
        Ok((protocol, stack_type, u16::from_le_bytes([sv0, sv1])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ash::{self, Frame};
    use crate::serial_transport::mock::MockTransport;

    fn rstack_bytes() -> Vec<u8> {
        Frame::RstAck {
            version: 2,
            reset_code: 2,
        }
        .encode()
    }

    fn ack_bytes(ack_num: u8) -> Vec<u8> {
        Frame::Ack { ack_num }.encode()
    }

    fn ncp_data_frame(frm_num: u8, payload: Vec<u8>) -> Vec<u8> {
        Frame::Data {
            frm_num,
            ack_num: 0,
            retransmit: false,
            payload,
        }
        .encode()
    }

    fn ezsp_version_payload(seq: u8) -> Vec<u8> {
        vec![seq, 0x80, EZSP_VERSION, 8, 2, 0x89, 0x12]
    }

    /// The inbound stream for a full happy-path `connect()` + one
    /// `raw_command` round trip: RSTACK for the handshake, an ACK for our
    /// outgoing DATA frame, then the NCP's own DATA frame carrying `resp`.
    fn happy_path_inbound(resp: Vec<u8>) -> Vec<u8> {
        let mut inbound = rstack_bytes();
        inbound.extend(ack_bytes(1));
        inbound.extend(ncp_data_frame(0, resp));
        inbound
    }

    #[test]
    fn version_parses_response() {
        let inbound = happy_path_inbound(ezsp_version_payload(0));
        let mut ncp = EzspNcp::new(MockTransport::new(&inbound)).unwrap();
        let (protocol, stack_type, stack_version) = ncp.version(8).unwrap();
        assert_eq!((protocol, stack_type, stack_version), (8, 2, 0x1289));
    }

    #[test]
    fn version_sends_correctly_framed_request() {
        let inbound = happy_path_inbound(ezsp_version_payload(0));
        let mut transport = MockTransport::new(&inbound);
        // Computed rather than read back: ncp borrows transport below.
        let offset = 1 + Frame::Rst.encode().len();
        let mut ncp = EzspNcp::new(&mut transport).unwrap();
        ncp.version(8).unwrap();

        let mut cursor = std::io::Cursor::new(transport.outbound.get(offset..).unwrap().to_vec());
        let request = ash::read_frame(&mut cursor, &mut false).unwrap();
        let decoded = Frame::decode(&request).unwrap();
        let Frame::Data {
            frm_num, payload, ..
        } = decoded
        else {
            unreachable!("expected a DATA frame, got {decoded:?}");
        };
        assert_eq!(frm_num, 0);
        assert_eq!(payload, vec![0, 0x00, EZSP_VERSION, 8]);
    }

    #[test]
    fn rejects_frame_with_bad_crc() {
        let mut inbound = rstack_bytes();
        inbound.extend(ack_bytes(1));
        let mut corrupt = ncp_data_frame(0, ezsp_version_payload(0));
        // Index 1: the frame's raw control byte (0x00, unescaped).
        if let Some(byte) = corrupt.get_mut(1) {
            *byte ^= 0xFF;
        }
        inbound.extend(corrupt);

        let mut ncp = EzspNcp::new(MockTransport::new(&inbound)).unwrap();
        let err = ncp.version(8).unwrap_err();
        assert!(matches!(err, SerialDriverError::Malformed(msg) if msg.contains("CRC")));
    }

    #[test]
    fn a_lone_mismatched_sequence_number_times_out_once_the_stream_runs_dry() {
        // Reply carries seq 5, but we sent seq 0 — skipped, then times out.
        let inbound = happy_path_inbound(ezsp_version_payload(5));
        let mut ncp = EzspNcp::new(MockTransport::new(&inbound)).unwrap();
        assert!(matches!(ncp.version(8), Err(SerialDriverError::Timeout)));
    }

    #[test]
    fn skips_an_unrelated_frame_ahead_of_the_matching_response() {
        let mut inbound = rstack_bytes();
        inbound.extend(ack_bytes(1));
        inbound.extend(ncp_data_frame(0, ezsp_version_payload(5)));
        inbound.extend(ncp_data_frame(1, ezsp_version_payload(0)));

        let mut ncp = EzspNcp::new(MockTransport::new(&inbound)).unwrap();
        let (protocol, stack_type, stack_version) = ncp.version(8).unwrap();
        assert_eq!((protocol, stack_type, stack_version), (8, 2, 0x1289));
    }

    #[test]
    fn skips_request_frame_with_matching_sequence_number() {
        let mut inbound = rstack_bytes();
        inbound.extend(ack_bytes(1));
        // Frame control 0x00 (request, not 0x80 response) even though seq == 0.
        inbound.extend(ncp_data_frame(
            0,
            vec![0, 0x00, EZSP_VERSION, 8, 2, 0x89, 0x12],
        ));
        inbound.extend(ncp_data_frame(1, ezsp_version_payload(0)));

        let mut ncp = EzspNcp::new(MockTransport::new(&inbound)).unwrap();
        let (protocol, stack_type, stack_version) = ncp.version(8).unwrap();
        assert_eq!((protocol, stack_type, stack_version), (8, 2, 0x1289));
    }

    #[test]
    fn v8_uses_extended_five_byte_header_after_version_negotiation() {
        let mut inbound = rstack_bytes();
        inbound.extend(ack_bytes(1));
        inbound.extend(ncp_data_frame(0, ezsp_version_payload(0)));
        inbound.extend(ack_bytes(2));
        // Unsolicited callback (fc bit 3 set = 0x88) with matching seq 1 must be skipped.
        inbound.extend(ncp_data_frame(1, vec![1, 0x88, 0x01, 0x05, 0x00, 0x99]));
        // Real v8 extended response for seq 1, frame_id 0x05: [seq, fc=0x80, ext=0x01, id=0x05, id_hi=0x00, payload...]
        inbound.extend(ncp_data_frame(2, vec![1, 0x80, 0x01, 0x05, 0x00, 0x42]));

        let mut transport = MockTransport::new(&inbound);
        let mut ncp = EzspNcp::new(&mut transport).unwrap();
        ncp.version(8).unwrap();
        let (fid, resp) = ncp.raw_command(0x05, &[0xAB]).unwrap();
        assert_eq!(fid, 0x05);
        assert_eq!(resp, vec![0x42]);
    }
}
