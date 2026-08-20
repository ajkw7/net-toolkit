//! Bluetooth HCI over the H4 UART transport: the real host-to-controller
//! wire protocol a UART-attached Bluetooth chip speaks (as opposed to the
//! USB/SDIO transports OS Bluetooth stacks usually use). H4 framing itself
//! is a plain length-prefixed byte stream — no byte-stuffing/CRC, unlike
//! Spinel/EZSP. Scope: the core command/event framing plus `HCI_Reset`
//! (opcode `0x0C03`); anything else goes through [`HciController::send_command`]
//! directly with your own opcode.

use std::io::{ErrorKind, Read, Write};

use crate::error::SerialDriverError;

const PACKET_COMMAND: u8 = 0x01;
const PACKET_EVENT: u8 = 0x04;

/// HCI `Command Complete` event code.
pub const EVENT_COMMAND_COMPLETE: u8 = 0x0E;

/// OGF 0x03 (Host Control) / OCF 0x0003.
pub const OPCODE_RESET: u16 = 0x0C03;

/// Bounds how many non-event packets `read_event` skips, and how many
/// unrelated events `reset` skips, so a device streaming irrelevant-but-
/// well-formed traffic forever can't hang a caller indefinitely.
const MAX_SKIPPED_PACKETS: u32 = 256;

fn map_io_err(e: std::io::Error) -> SerialDriverError {
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => SerialDriverError::Timeout,
        _ => SerialDriverError::CommandFailed(e.to_string()),
    }
}

/// A real HCI-over-H4 driver over any `Read + Write` UART-like transport.
pub struct HciController<T> {
    io: T,
}

impl<T: Read + Write> HciController<T> {
    /// Wraps an already-open transport in an HCI-over-H4 session.
    pub fn new(io: T) -> Self {
        Self { io }
    }

    fn read_byte(&mut self) -> Result<u8, SerialDriverError> {
        let mut b = [0u8; 1];
        let n = self.io.read(&mut b).map_err(map_io_err)?;
        if n == 0 {
            return Err(SerialDriverError::Timeout);
        }
        Ok(b[0])
    }

    /// Sends a raw HCI command with the given opcode and parameters.
    pub fn send_command(&mut self, opcode: u16, params: &[u8]) -> Result<(), SerialDriverError> {
        if params.len() > u8::MAX as usize {
            return Err(SerialDriverError::Malformed(
                "HCI command params exceed 255 bytes".into(),
            ));
        }
        let mut pkt = vec![PACKET_COMMAND];
        pkt.extend_from_slice(&opcode.to_le_bytes());
        pkt.push(params.len() as u8);
        pkt.extend_from_slice(params);
        self.io.write_all(&pkt).map_err(map_io_err)?;
        self.io.flush().map_err(map_io_err)
    }

    /// Reads the next HCI event, skipping any other packet types (ACL/SCO
    /// data) that arrive first.
    pub fn read_event(&mut self) -> Result<(u8, Vec<u8>), SerialDriverError> {
        for _ in 0..MAX_SKIPPED_PACKETS {
            let packet_type = self.read_byte()?;
            if packet_type != PACKET_EVENT {
                continue;
            }
            let event_code = self.read_byte()?;
            let len = self.read_byte()? as usize;
            let mut params = vec![0u8; len];
            self.io.read_exact(&mut params).map_err(map_io_err)?;
            return Ok((event_code, params));
        }
        Err(SerialDriverError::Malformed(
            "too many non-event HCI packets".into(),
        ))
    }

    /// Sends `HCI_Reset` and waits for its Command Complete event. Returns
    /// the status byte (`0x00` = success).
    pub fn reset(&mut self) -> Result<u8, SerialDriverError> {
        self.send_command(OPCODE_RESET, &[])?;
        for _ in 0..MAX_SKIPPED_PACKETS {
            let (code, params) = self.read_event()?;
            if code != EVENT_COMMAND_COMPLETE || params.len() < 4 {
                continue;
            }
            let opcode = u16::from_le_bytes([params[1], params[2]]);
            if opcode != OPCODE_RESET {
                continue;
            }
            return Ok(params[3]);
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated HCI events".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serial_transport::mock::MockTransport;

    fn command_complete(opcode: u16, status: u8) -> Vec<u8> {
        let mut params = vec![1u8]; // num_hci_command_packets
        params.extend_from_slice(&opcode.to_le_bytes());
        params.push(status);
        let mut pkt = vec![PACKET_EVENT, EVENT_COMMAND_COMPLETE, params.len() as u8];
        pkt.extend_from_slice(&params);
        pkt
    }

    #[test]
    fn reset_parses_command_complete_status() {
        let mut hci = HciController::new(MockTransport::new(&command_complete(OPCODE_RESET, 0x00)));
        assert_eq!(hci.reset().unwrap(), 0x00);
    }

    #[test]
    fn reset_reports_nonzero_status() {
        let mut hci = HciController::new(MockTransport::new(&command_complete(OPCODE_RESET, 0x01)));
        assert_eq!(hci.reset().unwrap(), 0x01);
    }

    #[test]
    fn reset_skips_unrelated_command_complete_events() {
        let mut inbound = command_complete(0x1234, 0x00); // unrelated opcode
        inbound.extend_from_slice(&command_complete(OPCODE_RESET, 0x00));
        let mut hci = HciController::new(MockTransport::new(&inbound));
        assert_eq!(hci.reset().unwrap(), 0x00);
    }

    #[test]
    fn reset_gives_up_after_too_many_unrelated_events() {
        let mut inbound = Vec::new();
        for _ in 0..=MAX_SKIPPED_PACKETS {
            inbound.extend_from_slice(&command_complete(0x1234, 0x00));
        }
        let mut hci = HciController::new(MockTransport::new(&inbound));
        assert!(matches!(hci.reset(), Err(SerialDriverError::Malformed(_))));
    }

    #[test]
    fn read_event_gives_up_after_too_many_non_event_packets() {
        let noise = vec![PACKET_COMMAND; (MAX_SKIPPED_PACKETS + 1) as usize];
        let mut hci = HciController::new(MockTransport::new(&noise));
        assert!(matches!(
            hci.read_event(),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn send_command_writes_h4_framed_packet() {
        let mut transport = MockTransport::new(&command_complete(OPCODE_RESET, 0x00));
        let mut hci = HciController::new(&mut transport);
        hci.send_command(OPCODE_RESET, &[]).unwrap();
        assert_eq!(transport.outbound, vec![PACKET_COMMAND, 0x03, 0x0C, 0x00]);
    }
}
