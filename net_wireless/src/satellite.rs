//! Satellite IoT via Iridium Short Burst Data (SBD) AT commands
//! (`AT+SBDWT`/`AT+SBDIX`/`AT+SBDRT`), the interface Iridium 9602/9603-based
//! modems (e.g. RockBLOCK) actually expose. Reuses [`atcommand`](crate::atcommand)
//! — same line-oriented transport as cellular modems, different command set.

use std::io::{Read, Write};
use std::time::Duration;

use crate::atcommand::AtCommand;
use crate::error::SerialDriverError;
use crate::serial_transport::{self, BoxedPort};

/// Maximum text length accepted by `AT+SBDWT=<text>`.
const MAX_SBDWT_TEXT_LEN: usize = 120;

/// Result of an `AT+SBDIX` SBD session attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbdSessionResult {
    /// Mobile-originated transfer status (0-4 = success; see [`Self::mo_succeeded`]).
    pub mo_status: u8,
    /// Mobile-originated message sequence number.
    pub momsn: u16,
    /// Mobile-terminated transfer status (0 = no MT message waiting, 1 = received).
    pub mt_status: u8,
    /// Mobile-terminated message sequence number.
    pub mtmsn: u16,
    /// Length in bytes of the received MT message, if any.
    pub mt_length: u16,
    /// Number of additional MT messages still queued at the gateway.
    pub mt_queued: u16,
}

impl SbdSessionResult {
    /// MO status 0-4 means the mobile-originated message transferred
    /// successfully (per the Iridium SBD AT command reference).
    pub fn mo_succeeded(&self) -> bool {
        self.mo_status <= 4
    }
}

/// An Iridium SBD satellite modem driver over any `Read + Write` UART-like transport.
pub struct SatelliteModem<T> {
    at: AtCommand<T>,
}

impl<T: Read + Write> SatelliteModem<T> {
    /// Wraps an already-open transport in a satellite modem session.
    pub fn new(io: T) -> Self {
        Self {
            at: AtCommand::new(io),
        }
    }

    /// Escape hatch for sending an arbitrary AT command.
    pub fn command(&mut self, cmd: &str) -> Result<Vec<String>, SerialDriverError> {
        self.at.send(cmd)
    }

    /// Queues a mobile-originated text message for the next session.
    pub fn queue_message(&mut self, text: &str) -> Result<(), SerialDriverError> {
        if text.len() > MAX_SBDWT_TEXT_LEN {
            return Err(SerialDriverError::Malformed(
                "SBD text message exceeds the 120-byte AT+SBDWT limit".into(),
            ));
        }
        self.at.send(&format!("AT+SBDWT={text}")).map(|_| ())
    }

    /// Initiates an SBD session: sends the queued MO message (if any) and
    /// polls for a waiting MT message.
    pub fn session(&mut self) -> Result<SbdSessionResult, SerialDriverError> {
        let lines = self.at.send("AT+SBDIX")?;
        let line = lines
            .iter()
            .find(|l| l.starts_with("+SBDIX:"))
            .ok_or_else(|| SerialDriverError::Malformed("missing +SBDIX response".into()))?;
        let fields: Vec<&str> = line
            .trim_start_matches("+SBDIX:")
            .trim()
            .split(',')
            .map(str::trim)
            .collect();
        if fields.len() != 6 {
            return Err(SerialDriverError::Malformed(format!("bad +SBDIX: {line}")));
        }
        let parse = |s: &str| {
            s.parse::<u16>()
                .map_err(|_| SerialDriverError::Malformed(format!("bad +SBDIX field: {s}")))
        };
        let parse_status = |s: &str| {
            u8::try_from(parse(s)?)
                .map_err(|_| SerialDriverError::Malformed(format!("bad +SBDIX status field: {s}")))
        };
        let field = |i: usize| *fields.get(i).expect("fields.len() == 6 checked above");
        Ok(SbdSessionResult {
            mo_status: parse_status(field(0))?,
            momsn: parse(field(1))?,
            mt_status: parse_status(field(2))?,
            mtmsn: parse(field(3))?,
            mt_length: parse(field(4))?,
            mt_queued: parse(field(5))?,
        })
    }

    /// Reads the most recently received mobile-terminated text message.
    pub fn read_message(&mut self) -> Result<String, SerialDriverError> {
        let lines = self.at.send("AT+SBDRT")?;
        let body = if let Some(idx) = lines.iter().position(|l| l == "+SBDRT:") {
            lines.get(idx + 1..).unwrap_or(&[])
        } else {
            lines.as_slice()
        };
        Ok(body.join("\n"))
    }
}

/// Opens `path` at `baud` and wraps it in a [`SatelliteModem`].
pub fn open_serial(
    path: &str,
    baud: u32,
    timeout: Duration,
) -> Result<SatelliteModem<BoxedPort>, SerialDriverError> {
    Ok(SatelliteModem::new(serial_transport::open(
        path, baud, timeout,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serial_transport::mock::MockTransport;

    #[test]
    fn parses_sbdix_session_result() {
        let mut modem = SatelliteModem::new(MockTransport::new(b"+SBDIX: 0,12,1,0,0,0\r\nOK\r\n"));
        let result = modem.session().unwrap();
        assert_eq!(
            result,
            SbdSessionResult {
                mo_status: 0,
                momsn: 12,
                mt_status: 1,
                mtmsn: 0,
                mt_length: 0,
                mt_queued: 0
            }
        );
        assert!(result.mo_succeeded());
    }

    #[test]
    fn detects_failed_mo_status() {
        let mut modem = SatelliteModem::new(MockTransport::new(b"+SBDIX: 32,1,0,0,0,0\r\nOK\r\n"));
        let result = modem.session().unwrap();
        assert!(!result.mo_succeeded());
    }

    #[test]
    fn queue_message_sends_sbdwt_command() {
        let mut transport = MockTransport::new(b"OK\r\n");
        let mut modem = SatelliteModem::new(&mut transport);
        modem.queue_message("hello").unwrap();
        assert_eq!(transport.outbound, b"AT+SBDWT=hello\r\n");
    }

    #[test]
    fn queue_message_rejects_text_over_120_bytes() {
        let mut modem = SatelliteModem::new(MockTransport::new(b"OK\r\n"));
        let too_long = "a".repeat(MAX_SBDWT_TEXT_LEN + 1);
        assert!(matches!(
            modem.queue_message(&too_long),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn reads_mt_message_text() {
        let mut modem = SatelliteModem::new(MockTransport::new(b"incoming payload\r\nOK\r\n"));
        assert_eq!(modem.read_message().unwrap(), "incoming payload");
    }

    #[test]
    fn reads_mt_message_text_stripping_sbd_header_line() {
        let mut modem =
            SatelliteModem::new(MockTransport::new(b"+SBDRT:\r\nincoming payload\r\nOK\r\n"));
        assert_eq!(modem.read_message().unwrap(), "incoming payload");
    }

    #[test]
    fn reads_mt_message_text_with_ate1_command_echo() {
        let mut modem = SatelliteModem::new(MockTransport::new(
            b"AT+SBDRT\r\n+SBDRT:\r\nincoming payload\r\nOK\r\n",
        ));
        assert_eq!(modem.read_message().unwrap(), "incoming payload");
    }
}
