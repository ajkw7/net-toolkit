//! Thread, via a real [`SpinelRcp`] driver talking
//! to a radio co-processor. The RCP firmware (`OpenThread` or equivalent)
//! owns mesh routing, MLE, commissioning, and network security — this
//! crate only speaks Spinel to it, not a from-scratch Thread stack.

use std::io::{Read, Write};

use crate::error::SerialDriverError;
use crate::spinel::SpinelRcp;

/// A Thread-capable RCP/NCP node — either a real [`SpinelRcp`] driver or a
/// null stand-in (e.g. [`NullThreadNode`]) when no radio is attached.
pub trait ThreadNode {
    /// Resets the underlying RCP.
    fn reset(&mut self) -> Result<(), SerialDriverError>;
    /// Returns the RCP firmware's version string.
    fn ncp_version(&mut self) -> Result<String, SerialDriverError>;
    /// Reads a Spinel property by numeric ID (see [`crate::spinel`]'s
    /// `PROP_*` constants) — foundational (<128) or extended/vendor alike.
    fn get_property(&mut self, property: u32) -> Result<Vec<u8>, SerialDriverError>;
    /// Writes a Spinel property by numeric ID (see [`crate::spinel`]'s
    /// `PROP_*` constants) — foundational (<128) or extended/vendor alike.
    fn set_property(&mut self, property: u32, value: &[u8]) -> Result<(), SerialDriverError>;
}

impl<T: Read + Write> ThreadNode for SpinelRcp<T> {
    fn reset(&mut self) -> Result<(), SerialDriverError> {
        SpinelRcp::reset(self)
    }

    fn ncp_version(&mut self) -> Result<String, SerialDriverError> {
        SpinelRcp::ncp_version(self)
    }

    fn get_property(&mut self, property: u32) -> Result<Vec<u8>, SerialDriverError> {
        SpinelRcp::get_property(self, property)
    }

    fn set_property(&mut self, property: u32, value: &[u8]) -> Result<(), SerialDriverError> {
        SpinelRcp::set_property(self, property, value)
    }
}

/// Always reports [`SerialDriverError::Unavailable`] — the honest default
/// until a real RCP is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullThreadNode;

impl ThreadNode for NullThreadNode {
    fn reset(&mut self) -> Result<(), SerialDriverError> {
        Err(SerialDriverError::Unavailable)
    }

    fn ncp_version(&mut self) -> Result<String, SerialDriverError> {
        Err(SerialDriverError::Unavailable)
    }

    fn get_property(&mut self, _property: u32) -> Result<Vec<u8>, SerialDriverError> {
        Err(SerialDriverError::Unavailable)
    }

    fn set_property(&mut self, _property: u32, _value: &[u8]) -> Result<(), SerialDriverError> {
        Err(SerialDriverError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_thread_node_reports_unavailable() {
        let mut node = NullThreadNode;
        assert!(matches!(node.reset(), Err(SerialDriverError::Unavailable)));
        assert!(matches!(
            node.ncp_version(),
            Err(SerialDriverError::Unavailable)
        ));
        assert!(matches!(
            node.get_property(0),
            Err(SerialDriverError::Unavailable)
        ));
        assert!(matches!(
            node.set_property(0, &[]),
            Err(SerialDriverError::Unavailable)
        ));
    }
}
