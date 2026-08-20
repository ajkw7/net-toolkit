//! The raw IEEE 802.15.4 MAC frame link that [`sixlowpan`](crate::sixlowpan)
//! compresses and fragments IPv6 packets on top of.

use crate::error::LinkError;

/// A source/sink of raw IEEE 802.15.4 MAC frames. This crate has no built-in
/// driver for any specific 802.15.4 radio (nRF52840, CC2652, ...); implement
/// this trait for real hardware. [`sixlowpan`](crate::sixlowpan) compresses
/// and fragments IPv6 packets on top of whatever implements it.
pub trait Ieee802154Radio {
    /// Max MAC payload size in bytes (127 for unsecured 802.15.4-2003/2006 frames).
    fn mtu(&self) -> usize {
        127
    }

    /// Transmits a raw MAC frame.
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), LinkError>;
    /// Blocks until a raw MAC frame is received.
    fn recv_frame(&mut self) -> Result<Vec<u8>, LinkError>;
}

/// Always reports [`LinkError::Unavailable`] — the honest default until a
/// real radio driver is wired in.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullIeee802154Radio;

impl Ieee802154Radio for NullIeee802154Radio {
    fn send_frame(&mut self, _frame: &[u8]) -> Result<(), LinkError> {
        Err(LinkError::Unavailable)
    }

    fn recv_frame(&mut self) -> Result<Vec<u8>, LinkError> {
        Err(LinkError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_radio_reports_unavailable() {
        let mut radio = NullIeee802154Radio;
        assert!(matches!(
            radio.send_frame(&[1, 2, 3]),
            Err(LinkError::Unavailable)
        ));
        assert!(matches!(radio.recv_frame(), Err(LinkError::Unavailable)));
    }
}
