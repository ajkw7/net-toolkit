//! Wireless communication modes, each backed by real protocol logic or a
//! real host-side driver where one exists (see per-module docs), never a
//! simulated one. No module ships a driver for a specific radio chip.

#![warn(missing_docs)]

pub mod ash;
pub mod atcommand;
pub mod ble;
pub mod bluetooth_classic;
pub mod cellular;
pub mod enocean;
pub mod error;
pub mod ezsp;
pub mod hci;
pub mod hdlc;
pub mod ieee802154;
pub mod l2cap;
pub mod lorawan;
pub mod nfc;
pub mod rfcomm;
pub mod satellite;
pub mod serial_transport;
pub mod sixlowpan;
pub mod spinel;
pub mod spp;
pub mod thread;
pub mod wifi_halow;
pub mod zigbee;

pub use error::{CodecError, LinkError, SerialDriverError, ShortRangeError};
