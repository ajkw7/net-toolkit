//! Typed error enums, one per family of failure mode (see the crate-level
//! README), so callers don't need to depend on the backing crates
//! (`btleplug`, `pcsc`, `serialport`) themselves just to match a result.

use thiserror::Error;

/// Errors from a raw radio/co-processor link (802.15.4, LoRa PHY).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LinkError {
    /// No radio is attached, e.g. the default `Null*` radio implementation.
    #[error("no radio connected")]
    Unavailable,
    /// A read from the radio link failed.
    #[error("read failed: {0}")]
    ReadFailed(String),
    /// A write to the radio link failed.
    #[error("write failed: {0}")]
    WriteFailed(String),
    /// A frame exceeded the link's maximum size.
    #[error("frame too large: {len} bytes (max {max})")]
    FrameTooLarge {
        /// The frame's actual size in bytes.
        len: usize,
        /// The link's maximum frame size in bytes.
        max: usize,
    },
}

/// Errors from encoding/decoding a protocol frame (6LoWPAN, LoRaWAN MAC).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CodecError {
    /// The frame ended before all expected fields could be read.
    #[error("truncated frame")]
    Truncated,
    /// A header field had an unsupported or invalid value.
    #[error("invalid header: {0}")]
    InvalidHeader(String),
    /// The frame's message integrity code did not match the computed value.
    #[error("MIC verification failed")]
    MicMismatch,
}

/// Errors from a short-range device backend (BLE via btleplug, NFC/RFID via PC/SC).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ShortRangeError {
    /// No BLE adapter or PC/SC reader is available on this host.
    #[error("no adapter or reader available")]
    Unavailable,
    /// The underlying backend (`btleplug`/`pcsc`) returned an error.
    #[error("backend error: {0}")]
    Backend(String),
    /// The requested device/peripheral could not be found.
    #[error("device not found")]
    DeviceNotFound,
    /// The operation did not complete before its deadline.
    #[error("operation timed out")]
    Timeout,
}

/// Errors from a serial-attached co-processor driver (AT, Spinel, EZSP, HCI-H4).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SerialDriverError {
    /// No serial port is attached, e.g. the default `Null*` driver implementation.
    #[error("no serial port available")]
    Unavailable,
    /// Opening the serial port failed.
    #[error("failed to open port: {0}")]
    PortOpenFailed(String),
    /// The operation did not complete before its deadline.
    #[error("operation timed out")]
    Timeout,
    /// The response was truncated, oversized, or otherwise ill-formed.
    #[error("malformed frame: {0}")]
    Malformed(String),
    /// The device reported command failure (e.g. AT `ERROR`/`+CME ERROR`).
    #[error("command failed: {0}")]
    CommandFailed(String),
}
