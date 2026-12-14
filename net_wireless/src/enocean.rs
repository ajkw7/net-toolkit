//! EnOcean Serial Protocol 3 (ESP3) framing: the real host-to-module
//! wire protocol a UART-attached EnOcean transceiver (e.g. TCM 300/515,
//! USB 300) speaks. A packet is `SYNC | Header(4) | CRC8H | Data |
//! OptionalData | CRC8D`, where Header is `DataLength(u16 BE) |
//! OptionalLength(u8) | PacketType(u8)` — see
//! <https://www.enocean.com/wp-content/uploads/Knowledge-Base/EnOceanSerialProtocol3-1.pdf>.
//! Scope: this framing layer plus the packet-type table, not any
//! specific radio telegram's contents — decoding an EnOcean Equipment
//! Profile (EEP) is a large, per-device-profile job this module
//! deliberately leaves to the caller, the same way `hci`/`ezsp`
//! scope down to framing plus an escape hatch.

use std::collections::VecDeque;
use std::io::{BufReader, Read, Write};

use crate::error::SerialDriverError;
use crate::serial_transport::{map_io_err, read_byte};

const SYNC_BYTE: u8 = 0x55;

/// ESP3 `PacketType` — a radio telegram (the most common inbound packet).
pub const PACKET_TYPE_RADIO_ERP1: u8 = 0x01;
/// ESP3 `PacketType` — a response to a previously sent packet.
pub const PACKET_TYPE_RESPONSE: u8 = 0x02;
/// ESP3 `PacketType` — a radio subtelegram.
pub const PACKET_TYPE_RADIO_SUB_TEL: u8 = 0x03;
/// ESP3 `PacketType` — an event message (e.g. `SA_RECLAIM_NOT_SUCCESSFUL`).
pub const PACKET_TYPE_EVENT: u8 = 0x04;
/// ESP3 `PacketType` — a common command (module reset, read version, ...).
pub const PACKET_TYPE_COMMON_COMMAND: u8 = 0x05;
/// ESP3 `PacketType` — a Smart Acknowledge command.
pub const PACKET_TYPE_SMART_ACK_COMMAND: u8 = 0x06;
/// ESP3 `PacketType` — a remote management command.
pub const PACKET_TYPE_REMOTE_MAN_COMMAND: u8 = 0x07;
/// ESP3 `PacketType` — a radio message.
pub const PACKET_TYPE_RADIO_MESSAGE: u8 = 0x09;
/// ESP3 `PacketType` — an ERP2 protocol radio telegram.
pub const PACKET_TYPE_RADIO_ERP2: u8 = 0x0A;
/// ESP3 `PacketType` — a raw 802.15.4 packet.
pub const PACKET_TYPE_RADIO_802_15_4: u8 = 0x10;
/// ESP3 `PacketType` — a 2.4 GHz command.
pub const PACKET_TYPE_COMMAND_2_4: u8 = 0x11;

/// `CO_WR_RESET` — `COMMON_COMMAND` data byte 0x02, resets the module.
pub const COMMON_COMMAND_CO_WR_RESET: u8 = 0x02;
/// `CO_RD_VERSION` — `COMMON_COMMAND` data byte 0x03, reads chip/app version info.
pub const COMMON_COMMAND_CO_RD_VERSION: u8 = 0x03;

/// Bounds how many non-matching bytes `read_packet` scans past looking
/// for a valid sync frame, so a noisy or unsynchronized line can't hang
/// a caller indefinitely.
const MAX_RESYNC_ITERATIONS: u32 = 4096;

/// CRC-8, polynomial `x^8 + x^2 + x^1 + x^0` (0x07), MSB-first, no
/// reflection, no final XOR — ESP3's own CRC8. `seed` lets a caller
/// fold two buffers (Data then OptionalData) into one CRC without
/// concatenating them first; pass `0` for a fresh computation.
fn crc8(seed: u8, data: &[u8]) -> u8 {
    let mut crc = seed;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            crc = if crc & 0x80 != 0 {
                (crc << 1) ^ 0x07
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// One ESP3 packet: a packet type plus its data and optional-data payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EspPacket {
    /// One of the `PACKET_TYPE_*` constants (or an unlisted/manufacturer-specific value).
    pub packet_type: u8,
    /// The packet's `Data` group — meaning depends on `packet_type`.
    pub data: Vec<u8>,
    /// The packet's `OptionalData` group.
    pub optional_data: Vec<u8>,
}

/// A real ESP3 driver over any `Read + Write` UART-like transport. Reads
/// go through an internal `BufReader` — `read_packet`'s resync scan and
/// its CRC-then-header dance would otherwise cost one syscall per byte.
pub struct EnOceanController<T> {
    io: BufReader<T>,
    pushback: VecDeque<u8>,
}

impl<T: Read + Write> EnOceanController<T> {
    /// Wraps an already-open transport in an ESP3 session.
    pub fn new(io: T) -> Self {
        Self {
            io: BufReader::new(io),
            pushback: VecDeque::new(),
        }
    }

    fn read_byte(&mut self) -> Result<u8, SerialDriverError> {
        if let Some(b) = self.pushback.pop_front() {
            return Ok(b);
        }
        read_byte(&mut self.io)
    }

    fn read_exact_buffered(&mut self, buf: &mut [u8]) -> Result<(), SerialDriverError> {
        let mut idx = 0;
        while idx < buf.len() {
            if let Some(b) = self.pushback.pop_front() {
                if let Some(slot) = buf.get_mut(idx) {
                    *slot = b;
                }
                idx += 1;
            } else {
                break;
            }
        }
        if idx < buf.len() {
            self.io
                .read_exact(buf.get_mut(idx..).expect("idx < buf.len()"))
                .map_err(map_io_err)?;
        }
        Ok(())
    }

    /// Sends `data`/`optional_data` as one ESP3 packet of `packet_type`.
    pub fn send_packet(
        &mut self,
        packet_type: u8,
        data: &[u8],
        optional_data: &[u8],
    ) -> Result<(), SerialDriverError> {
        if data.len() > usize::from(u16::MAX) {
            return Err(SerialDriverError::Malformed(
                "ESP3 Data field exceeds 65535 bytes".into(),
            ));
        }
        if optional_data.len() > usize::from(u8::MAX) {
            return Err(SerialDriverError::Malformed(
                "ESP3 OptionalData field exceeds 255 bytes".into(),
            ));
        }

        let mut header = Vec::with_capacity(4);
        header.extend_from_slice(&(data.len() as u16).to_be_bytes());
        header.push(optional_data.len() as u8);
        header.push(packet_type);

        let mut frame = vec![SYNC_BYTE];
        frame.extend_from_slice(&header);
        frame.push(crc8(0, &header));
        frame.extend_from_slice(data);
        frame.extend_from_slice(optional_data);
        frame.push(crc8(crc8(0, data), optional_data));

        self.io.get_mut().write_all(&frame).map_err(map_io_err)?;
        self.io.get_mut().flush().map_err(map_io_err)
    }

    /// Reads the next ESP3 packet. Bytes preceding a valid sync frame
    /// (including a `0x55` whose header fails CRC8H or has both lengths 0 —
    /// per spec, that means it wasn't really a sync byte) are silently
    /// skipped, up to `MAX_RESYNC_ITERATIONS`. Bytes consumed past a
    /// false-positive `0x55` are pushed back so a real `0x55` within them is
    /// still found.
    pub fn read_packet(&mut self) -> Result<EspPacket, SerialDriverError> {
        for _ in 0..MAX_RESYNC_ITERATIONS {
            if self.read_byte()? != SYNC_BYTE {
                continue;
            }

            let mut header = [0u8; 4];
            self.read_exact_buffered(&mut header)?;
            let received_crc8h = self.read_byte()?;

            if crc8(0, &header) != received_crc8h {
                for &b in header.iter().chain(std::iter::once(&received_crc8h)) {
                    self.pushback.push_back(b);
                }
                continue;
            }

            let data_len = usize::from(u16::from_be_bytes(
                header
                    .get(0..2)
                    .and_then(|s| s.try_into().ok())
                    .expect("header is 4 bytes"),
            ));
            let optional_len = usize::from(*header.get(2).expect("header is 4 bytes"));
            let packet_type = *header.get(3).expect("header is 4 bytes");

            if data_len == 0 && optional_len == 0 {
                return Err(SerialDriverError::Malformed(
                    "ESP3 packet has both DataLength and OptionalLength equal to 0".into(),
                ));
            }

            let mut data = vec![0u8; data_len];
            self.read_exact_buffered(&mut data)?;
            let mut optional_data = vec![0u8; optional_len];
            self.read_exact_buffered(&mut optional_data)?;
            let received_crc8d = self.read_byte()?;

            if crc8(crc8(0, &data), &optional_data) != received_crc8d {
                return Err(SerialDriverError::Malformed(
                    "ESP3 packet data CRC8 mismatch".into(),
                ));
            }

            return Ok(EspPacket {
                packet_type,
                data,
                optional_data,
            });
        }

        Err(SerialDriverError::Malformed(
            "too many bytes without finding a valid ESP3 sync frame".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serial_transport::mock::MockTransport;

    #[test]
    fn crc8_matches_the_spec_worked_table_values() {
        // From ESP3's own published CRC8 table: crc8([0x01]) = 0x07,
        // crc8([0x02]) = 0x0e.
        assert_eq!(crc8(0, &[0x01]), 0x07);
        assert_eq!(crc8(0, &[0x02]), 0x0e);
    }

    #[test]
    fn send_packet_writes_a_well_formed_frame() {
        let mut transport = MockTransport::new(&[]);
        let mut eo = EnOceanController::new(&mut transport);
        eo.send_packet(
            PACKET_TYPE_COMMON_COMMAND,
            &[COMMON_COMMAND_CO_RD_VERSION],
            &[],
        )
        .unwrap();

        // SYNC, DataLength=0x0001 (BE), OptionalLength=0, PacketType=0x05, CRC8H, Data=[0x03], CRC8D
        let header = [0x00, 0x01, 0x00, 0x05];
        let crc8h = crc8(0, &header);
        let crc8d = crc8(0, &[0x03]);
        let mut expected = vec![SYNC_BYTE];
        expected.extend_from_slice(&header);
        expected.push(crc8h);
        expected.push(0x03);
        expected.push(crc8d);

        assert_eq!(transport.outbound, expected);
    }

    #[test]
    fn read_packet_round_trips_a_sent_packet() {
        let mut transport = MockTransport::new(&[]);
        {
            let mut writer = EnOceanController::new(&mut transport);
            writer
                .send_packet(PACKET_TYPE_RADIO_ERP1, &[0xDE, 0xAD, 0xBE, 0xEF], &[0x01])
                .unwrap();
        }

        let sent = transport.outbound.clone();
        let mut reader = EnOceanController::new(MockTransport::new(&sent));
        let packet = reader.read_packet().unwrap();

        assert_eq!(
            packet,
            EspPacket {
                packet_type: PACKET_TYPE_RADIO_ERP1,
                data: vec![0xDE, 0xAD, 0xBE, 0xEF],
                optional_data: vec![0x01],
            }
        );
    }

    #[test]
    fn read_packet_skips_plain_noise_before_a_valid_sync_frame() {
        let mut transport = MockTransport::new(&[]);
        {
            let mut writer = EnOceanController::new(&mut transport);
            writer
                .send_packet(PACKET_TYPE_COMMON_COMMAND, &[0x01], &[])
                .unwrap();
        }

        let mut noisy = vec![0xAA, 0xBB, 0xCC]; // no embedded sync byte
        noisy.extend_from_slice(&transport.outbound);

        let mut reader = EnOceanController::new(MockTransport::new(&noisy));
        let packet = reader.read_packet().unwrap();

        assert_eq!(packet.packet_type, PACKET_TYPE_COMMON_COMMAND);
        assert_eq!(packet.data, vec![0x01]);
    }

    #[test]
    fn read_packet_treats_a_sync_byte_with_a_bad_crc8h_as_a_false_positive() {
        let mut transport = MockTransport::new(&[]);
        {
            let mut writer = EnOceanController::new(&mut transport);
            writer
                .send_packet(PACKET_TYPE_COMMON_COMMAND, &[0x01], &[])
                .unwrap();
        }

        let header = [0x11, 0x22, 0x33, 0x44];
        let wrong_crc8h = crc8(0, &header) ^ 0xFF; // guaranteed not to match
        let mut noisy = vec![SYNC_BYTE];
        noisy.extend_from_slice(&header);
        noisy.push(wrong_crc8h);
        // Padding (no embedded sync byte) so the real sync byte below
        // isn't within the 6 bytes this false positive consumes.
        noisy.extend_from_slice(&[0x00; 6]);
        noisy.extend_from_slice(&transport.outbound);

        let mut reader = EnOceanController::new(MockTransport::new(&noisy));
        let packet = reader.read_packet().unwrap();

        assert_eq!(packet.packet_type, PACKET_TYPE_COMMON_COMMAND);
        assert_eq!(packet.data, vec![0x01]);
    }

    #[test]
    fn read_packet_errors_on_a_data_crc_mismatch() {
        let header = [0x00, 0x01, 0x00, 0x05];
        let crc8h = crc8(0, &header);
        let mut inbound = vec![SYNC_BYTE];
        inbound.extend_from_slice(&header);
        inbound.push(crc8h);
        inbound.push(0x03); // data
        inbound.push(0x00); // wrong CRC8D

        let mut reader = EnOceanController::new(MockTransport::new(&inbound));
        assert!(matches!(
            reader.read_packet(),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn read_packet_gives_up_after_too_many_bytes_without_a_valid_frame() {
        let noise = vec![0xAAu8; (MAX_RESYNC_ITERATIONS + 1) as usize];
        let mut reader = EnOceanController::new(MockTransport::new(&noise));
        assert!(matches!(
            reader.read_packet(),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn send_packet_rejects_oversized_optional_data() {
        let mut eo = EnOceanController::new(MockTransport::new(&[]));
        let oversized = vec![0u8; 256];
        assert!(matches!(
            eo.send_packet(PACKET_TYPE_RADIO_ERP1, &[], &oversized),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn read_packet_rejects_zero_data_and_zero_optional_length() {
        let header = [0x00u8, 0x00, 0x00, PACKET_TYPE_RADIO_ERP1];
        let mut wire = vec![SYNC_BYTE];
        wire.extend_from_slice(&header);
        wire.push(crc8(0, &header));
        wire.push(crc8(0, &[]));
        let mut eo = EnOceanController::new(MockTransport::new(&wire));
        assert!(matches!(
            eo.read_packet(),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn read_packet_recovers_real_sync_inside_false_sync_header_bytes() {
        // False sync byte 0x55 followed immediately by a real valid ESP3 packet.
        let mut real_pkt = Vec::new();
        {
            let mut tx = MockTransport::new(&[]);
            let mut sender = EnOceanController::new(&mut tx);
            sender
                .send_packet(PACKET_TYPE_RADIO_ERP1, &[0xAA, 0xBB], &[])
                .unwrap();
            real_pkt.extend_from_slice(&tx.outbound);
        }
        let mut wire = vec![SYNC_BYTE];
        wire.extend_from_slice(&real_pkt);
        let mut eo = EnOceanController::new(MockTransport::new(&wire));
        let pkt = eo.read_packet().unwrap();
        assert_eq!(pkt.packet_type, PACKET_TYPE_RADIO_ERP1);
        assert_eq!(pkt.data, vec![0xAA, 0xBB]);
    }
}
