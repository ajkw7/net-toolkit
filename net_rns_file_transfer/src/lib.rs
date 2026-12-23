//! A pure-Rust Reticulum (RNS) chunked, resumable file transfer library.
//!
//! No Python subprocess or external runtime is required: [`rns`] implements
//! the core Reticulum wire protocol, [`chunked_transfer`] manages atomic
//! staging/verification/delivery, [`node`] runs the in-process state machine,
//! and [`Session`] ties a [`BridgeClient`] to a [`Sender`] and/or [`Receiver`].

#![warn(missing_docs)]

/// In-process command/event client wrapping [`node::RnsNode`].
pub mod bridge_client;
/// Chunked, resumable file transfer staging, verification, and delivery.
pub mod chunked_transfer;
/// Runtime configuration, e.g. where received files are saved.
pub mod config;
/// Error and result types for this crate.
pub mod error;
/// In-process pure-Rust Reticulum file transfer node engine.
pub mod node;
pub mod paths;
pub mod progress;
pub mod protocol;
pub mod receiver;
/// Pure-Rust Reticulum Network Stack (RNS) protocol primitives.
pub mod rns;
pub mod sender;
pub mod session;

pub use bridge_client::{BridgeClient, PendingCall};
pub use error::{FtError, Result};
pub use node::{RnsNode, TransferConfig};
pub use paths::expand_paths;
pub use protocol::{Event, TransferProgress};
pub use receiver::{AcceptPolicy, IncomingOffer, OfferPolicy, Receiver, SenderIdentity};
pub use sender::Sender;
pub use session::Session;
