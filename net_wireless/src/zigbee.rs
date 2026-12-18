//! Zigbee, via a real [`EzspNcp`] driver talking to a
//! Zigbee network co-processor dongle. The NCP firmware (`EmberZNet` or
//! equivalent) owns the Zigbee stack; this crate only speaks EZSP to it.

use std::io::{Read, Write};

use crate::error::SerialDriverError;
use crate::ezsp::EzspNcp;

/// A Zigbee-capable NCP node — either a real [`EzspNcp`] driver or a null
/// stand-in (e.g. [`NullZigbeeNode`]) when no dongle is attached.
pub trait ZigbeeNode {
    /// Negotiates the EZSP protocol version, proposing `desired_version`;
    /// returns the NCP's `(protocolVersion, stackType, stackVersion)`.
    fn version(&mut self, desired_version: u8) -> Result<(u8, u8, u16), SerialDriverError>;
    /// Sends a raw EZSP frame (`frame_id`, `params`) and returns the NCP's
    /// `(frame_id, response payload)`.
    fn raw_command(
        &mut self,
        frame_id: u8,
        params: &[u8],
    ) -> Result<(u8, Vec<u8>), SerialDriverError>;
}

impl<T: Read + Write> ZigbeeNode for EzspNcp<T> {
    fn version(&mut self, desired_version: u8) -> Result<(u8, u8, u16), SerialDriverError> {
        EzspNcp::version(self, desired_version)
    }

    fn raw_command(
        &mut self,
        frame_id: u8,
        params: &[u8],
    ) -> Result<(u8, Vec<u8>), SerialDriverError> {
        EzspNcp::raw_command(self, frame_id, params)
    }
}

/// Always reports [`SerialDriverError::Unavailable`] — the honest default
/// until a real NCP is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullZigbeeNode;

impl ZigbeeNode for NullZigbeeNode {
    fn version(&mut self, _desired_version: u8) -> Result<(u8, u8, u16), SerialDriverError> {
        Err(SerialDriverError::Unavailable)
    }

    fn raw_command(
        &mut self,
        _frame_id: u8,
        _params: &[u8],
    ) -> Result<(u8, Vec<u8>), SerialDriverError> {
        Err(SerialDriverError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_zigbee_node_reports_unavailable() {
        let mut node = NullZigbeeNode;
        assert!(matches!(
            node.version(8),
            Err(SerialDriverError::Unavailable)
        ));
        assert!(matches!(
            node.raw_command(0, &[]),
            Err(SerialDriverError::Unavailable)
        ));
    }
}
