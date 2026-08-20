//! Cellular IoT modem control via AT commands (3GPP TS 27.007). One driver
//! covers LTE-M, NB-IoT, and 4G/5G modules: they all expose the same
//! control-plane command set (`AT+CSQ`, `AT+CEREG?`, ...) regardless of
//! radio generation — that's the actual, real interface these modems give
//! a host, as opposed to a from-scratch baseband implementation, which
//! isn't something a hobbyist library can responsibly claim to provide.

use std::io::{Read, Write};
use std::time::Duration;

use crate::atcommand::AtCommand;
use crate::error::SerialDriverError;
use crate::serial_transport::{self, BoxedPort};

/// Result of an `AT+CSQ` signal quality query (3GPP TS 27.007 §8.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalQuality {
    /// Received signal strength in dBm, or `None` if unknown (raw value 99).
    pub rssi_dbm: Option<i32>,
    /// Bit error rate, 0-7, or `None` if unknown (raw value 99).
    pub ber: Option<u8>,
}

/// Result of an `AT+CEREG?` EPS/E-UTRAN registration query (3GPP TS 27.007 §7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrationStatus {
    /// The raw `<stat>` value reported by the modem.
    pub stat: u8,
    /// Whether the modem is registered on the network (home or roaming).
    pub registered: bool,
    /// Whether registration is on a roaming network.
    pub roaming: bool,
}

/// A cellular modem driver over any `Read + Write` UART-like transport.
pub struct CellularModem<T> {
    at: AtCommand<T>,
}

impl<T: Read + Write> CellularModem<T> {
    /// Wraps an already-open transport in a cellular modem session.
    pub fn new(io: T) -> Self {
        Self {
            at: AtCommand::new(io),
        }
    }

    /// Sends a bare `AT` and checks for `OK`.
    pub fn ping(&mut self) -> Result<(), SerialDriverError> {
        self.at.send("AT").map(|_| ())
    }

    /// Escape hatch for anything beyond the parsed commands below — exact
    /// command sets vary by vendor (Quectel/u-blox/SIMCom/...).
    pub fn command(&mut self, cmd: &str) -> Result<Vec<String>, SerialDriverError> {
        self.at.send(cmd)
    }

    /// Queries signal quality via `AT+CSQ`.
    pub fn signal_quality(&mut self) -> Result<SignalQuality, SerialDriverError> {
        let lines = self.at.send("AT+CSQ")?;
        let line = lines
            .iter()
            .find(|l| l.starts_with("+CSQ:"))
            .ok_or_else(|| SerialDriverError::Malformed("missing +CSQ response".into()))?;
        let mut parts = line.trim_start_matches("+CSQ:").trim().split(',');
        // 3GPP TS 27.007 §8.5: rssi is 0..=31 or 99 (unknown), ber is
        // 0..=7 or 99. Validating the range up front, rather than just
        // parsing as i32, keeps a malformed/misbehaving modem response
        // from truncating (`as u8`) or overflowing (`2 * rssi_raw`) below.
        let rssi_raw: i32 = parts
            .next()
            .and_then(|s| s.trim().parse().ok())
            .filter(|&v| (0..=31).contains(&v) || v == 99)
            .ok_or_else(|| SerialDriverError::Malformed(format!("bad +CSQ: {line}")))?;
        let ber_raw: u8 = parts
            .next()
            .and_then(|s| s.trim().parse().ok())
            .filter(|&v| (0..=7).contains(&v) || v == 99)
            .ok_or_else(|| SerialDriverError::Malformed(format!("bad +CSQ: {line}")))?;
        Ok(SignalQuality {
            rssi_dbm: (rssi_raw != 99).then_some(-113 + 2 * rssi_raw),
            ber: (ber_raw != 99).then_some(ber_raw),
        })
    }

    /// EPS/E-UTRAN registration status (`AT+CEREG?`) — the same query used
    /// by LTE-M, NB-IoT, and 5G NR non-standalone modems.
    pub fn registration_status(&mut self) -> Result<RegistrationStatus, SerialDriverError> {
        let lines = self.at.send("AT+CEREG?")?;
        let line = lines
            .iter()
            .find(|l| l.starts_with("+CEREG:"))
            .ok_or_else(|| SerialDriverError::Malformed("missing +CEREG response".into()))?;
        let mut parts = line.trim_start_matches("+CEREG:").trim().split(',');
        let _n = parts.next(); // echoed URC config, not needed here
        let stat: u8 = parts
            .next()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| SerialDriverError::Malformed(format!("bad +CEREG: {line}")))?;
        Ok(RegistrationStatus {
            stat,
            registered: matches!(stat, 1 | 5),
            roaming: stat == 5,
        })
    }
}

/// Opens `path` at `baud` and wraps it in a [`CellularModem`].
pub fn open_serial(
    path: &str,
    baud: u32,
    timeout: Duration,
) -> Result<CellularModem<BoxedPort>, SerialDriverError> {
    Ok(CellularModem::new(serial_transport::open(
        path, baud, timeout,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serial_transport::mock::MockTransport;

    #[test]
    fn parses_signal_quality() {
        let mut modem = CellularModem::new(MockTransport::new(b"+CSQ: 20,99\r\nOK\r\n"));
        let sq = modem.signal_quality().unwrap();
        assert_eq!(sq.rssi_dbm, Some(-113 + 40));
        assert_eq!(sq.ber, None);
    }

    #[test]
    fn parses_unknown_signal_quality() {
        let mut modem = CellularModem::new(MockTransport::new(b"+CSQ: 99,99\r\nOK\r\n"));
        let sq = modem.signal_quality().unwrap();
        assert_eq!(sq.rssi_dbm, None);
    }

    #[test]
    fn rejects_out_of_range_csq_fields_instead_of_truncating_or_overflowing() {
        let mut modem = CellularModem::new(MockTransport::new(b"+CSQ: 20,300\r\nOK\r\n"));
        assert!(modem.signal_quality().is_err());

        let mut modem = CellularModem::new(MockTransport::new(b"+CSQ: 1500000000,0\r\nOK\r\n"));
        assert!(modem.signal_quality().is_err());
    }

    #[test]
    fn parses_registration_status_registered_roaming() {
        let mut modem = CellularModem::new(MockTransport::new(b"+CEREG: 0,5\r\nOK\r\n"));
        let status = modem.registration_status().unwrap();
        assert_eq!(status.stat, 5);
        assert!(status.registered);
        assert!(status.roaming);
    }

    #[test]
    fn parses_registration_status_not_registered() {
        let mut modem = CellularModem::new(MockTransport::new(b"+CEREG: 0,0\r\nOK\r\n"));
        let status = modem.registration_status().unwrap();
        assert!(!status.registered);
    }

    #[test]
    fn ping_succeeds_on_plain_ok() {
        let mut modem = CellularModem::new(MockTransport::new(b"OK\r\n"));
        modem.ping().unwrap();
    }
}
