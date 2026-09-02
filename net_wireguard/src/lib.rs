//! A WireGuard-compatible VPN tunnel: a real Noise_IKpsk2 handshake, real
//! ChaCha20-Poly1305 AEAD transport with replay protection, and a real
//! cross-platform TUN device (via `tun-rs`) — [`Device`] ties them
//! together into an actual tunnel that carries IP traffic.
//!
//! Verified against the WireGuard whitepaper (Donenfeld, NDSS 2017)
//! §5.4's exact wire formats and KDF chain, cross-checked step-by-step
//! against Cloudflare's `boringtun` — see each module's own doc
//! comment for what was checked where. `constants::INITIAL_CHAIN_KEY`/
//! `INITIAL_CHAIN_HASH` match `boringtun`'s own precomputed constants
//! byte-for-byte (see `constants`'s tests), and a full simulated
//! handshake between two [`peer::Peer`]s derives matching, correctly
//! cross-assigned transport keys (see `peer`'s tests) — strong
//! evidence this is a correct implementation of the real protocol, not
//! just internally self-consistent.
//!
//! # Scope
//!
//! This is a real, working implementation, not a toy — but it isn't
//! the whitepaper's protocol in full. See the crate README's "Known
//! gaps" for the specifics; the headline ones:
//!
//! - One live session per peer, not the "current + previous" pair a
//!   full implementation keeps across a rekey.
//! - Opportunistic rekeying only, not §6's full retry/keepalive timer
//!   state machine.
//! - `mac1` is always verified; the load-triggered rate limiter that
//!   decides *when* to demand `mac2`/cookies isn't implemented (the
//!   cookie mechanism itself — computing, encrypting, sending,
//!   receiving — is, and tested).
//! - IPv4 only.
//!
//! # Quick start
//!
//! ```no_run
//! use net_wireguard::{Device, KeyPair, Peer};
//! use std::net::{Ipv4Addr, SocketAddr};
//! use std::sync::Arc;
//! use std::sync::atomic::AtomicBool;
//!
//! let local = KeyPair::generate();
//! let mut device = Device::new(
//!     local,
//!     "0.0.0.0:51820".parse::<SocketAddr>()?,
//!     "wg0",
//!     Ipv4Addr::new(10, 0, 0, 2),
//!     24,
//! )?;
//!
//! let peer_public = [0u8; 32]; // the real peer's static public key
//! let allowed = vec!["10.0.0.0/24".parse()?];
//! let mut peer = Peer::new(peer_public, [0u8; 32], allowed);
//! peer.endpoint = Some("203.0.113.1:51820".parse()?);
//! device.add_peer(peer);
//!
//! let running = Arc::new(AtomicBool::new(true));
//! // device.run(&running) blocks, forwarding real IP traffic, until
//! // `running` is cleared (e.g. from a Ctrl+C handler).
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![warn(missing_docs)]

mod constants;
mod crypto;
mod device;
pub mod error;
mod handshake;
mod keys;
mod mac;
// Private in normal builds — `message`'s parsers/types are all `pub`
// internally, but this crate's real public API is `Device`, not raw
// wire-format access. `cfg(fuzzing)` (set by `cargo fuzz`, which builds
// this crate as an external path dependency of `fuzz/`) exposes it just
// for that, without widening the API surface real callers see.
#[cfg(fuzzing)]
pub mod message;
#[cfg(not(fuzzing))]
mod message;
mod peer;
mod session;
mod tun;

pub mod cli;

pub use device::Device;
pub use error::WireGuardError;
pub use keys::KeyPair;
pub use peer::Peer;
