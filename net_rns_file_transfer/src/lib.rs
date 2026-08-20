//! A Reticulum (RNS) file transfer client. RNS itself is a Python
//! library with no Rust implementation, so this crate drives it as a
//! subprocess (`rns_bridge/bridge.py`) over a line-delimited JSON
//! protocol on stdin/stdout — see [`protocol`] for the message shapes
//! and [`bridge_client`] for the transport.
//!
//! [`Session`] ties a [`BridgeClient`] to a [`Sender`] and/or
//! [`Receiver`] and drives the event loop.

#![warn(missing_docs)]

/// Spawns and talks to the `rns_bridge` Python subprocess over the
/// line-delimited JSON protocol.
pub mod bridge_client;
/// Runtime configuration, e.g. where received files are saved.
pub mod config;
/// Error and result types for this crate.
pub mod error;
/// Expands file/directory arguments into a flat file list for multi-file sends.
pub mod paths;
pub mod progress;
pub mod protocol;
pub mod receiver;
pub mod sender;
pub mod session;

pub use bridge_client::BridgeClient;
pub use error::{FtError, Result};
pub use paths::expand_paths;
pub use protocol::{Event, TransferProgress};
pub use receiver::{AcceptPolicy, Receiver};
pub use sender::Sender;
pub use session::Session;
