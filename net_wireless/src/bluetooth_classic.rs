//! Classic Bluetooth (discovery/connection setup) via a real
//! [`HciController`] over a UART-attached controller. This trait covers
//! the minimal, mockable command/event surface only (`HCI_Reset` plus
//! raw command/event passthrough) — ACL connection management,
//! [`crate::l2cap`], and [`crate::rfcomm`] build directly on the
//! concrete [`HciController`] instead, since they need its ACL
//! data-transfer methods, which sit outside this trait's scope. For
//! GATT/BLE, see [`ble`](crate::ble) instead, which uses the host OS's own
//! Bluetooth stack rather than raw HCI.

use std::io::{Read, Write};

use crate::error::SerialDriverError;
use crate::hci::HciController;

/// Classic Bluetooth HCI operations, implemented by a real [`HciController`]
/// or [`NullClassicBluetooth`].
pub trait ClassicBluetooth {
    /// Sends `HCI_Reset` and returns its status byte (`0x00` = success).
    fn reset(&mut self) -> Result<u8, SerialDriverError>;
    /// Sends a raw HCI command with the given opcode and parameters.
    fn send_command(&mut self, opcode: u16, params: &[u8]) -> Result<(), SerialDriverError>;
    /// Reads the next HCI event as `(event_code, params)`.
    fn read_event(&mut self) -> Result<(u8, Vec<u8>), SerialDriverError>;
}

impl<T: Read + Write> ClassicBluetooth for HciController<T> {
    fn reset(&mut self) -> Result<u8, SerialDriverError> {
        HciController::reset(self)
    }

    fn send_command(&mut self, opcode: u16, params: &[u8]) -> Result<(), SerialDriverError> {
        HciController::send_command(self, opcode, params)
    }

    fn read_event(&mut self) -> Result<(u8, Vec<u8>), SerialDriverError> {
        HciController::read_event(self)
    }
}

/// Always reports [`SerialDriverError::Unavailable`] — the honest default
/// until a real UART-attached controller is wired in.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullClassicBluetooth;

impl ClassicBluetooth for NullClassicBluetooth {
    fn reset(&mut self) -> Result<u8, SerialDriverError> {
        Err(SerialDriverError::Unavailable)
    }

    fn send_command(&mut self, _opcode: u16, _params: &[u8]) -> Result<(), SerialDriverError> {
        Err(SerialDriverError::Unavailable)
    }

    fn read_event(&mut self) -> Result<(u8, Vec<u8>), SerialDriverError> {
        Err(SerialDriverError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_classic_bluetooth_reports_unavailable() {
        let mut bt = NullClassicBluetooth;
        assert!(matches!(bt.reset(), Err(SerialDriverError::Unavailable)));
        assert!(matches!(
            bt.send_command(0, &[]),
            Err(SerialDriverError::Unavailable)
        ));
        assert!(matches!(
            bt.read_event(),
            Err(SerialDriverError::Unavailable)
        ));
    }
}
