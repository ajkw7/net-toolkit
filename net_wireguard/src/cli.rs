//! The `clap` argument shape an embedding binary would parse, for the
//! common single-peer case (a "road warrior" tunnel to one gateway).
//! This crate ships as a library only — see the README — so nothing
//! here runs `Args::parse()` itself; a real multi-peer deployment
//! would parse its own config format (e.g. `wg-quick`-compatible) and
//! call [`crate::Device::add_peer`] per peer directly instead.

use clap::Parser;
use std::net::{Ipv4Addr, SocketAddr};

/// Bring up a point-to-point WireGuard tunnel to one peer.
#[derive(Parser, Debug)]
#[command(name = "net_wireguard", version, author)]
pub struct Args {
    /// This side's private key, 32 bytes hex-encoded.
    #[arg(long)]
    pub private_key: String,

    /// The peer's public key, 32 bytes hex-encoded.
    #[arg(long)]
    pub peer_public_key: String,

    /// The peer's pre-shared key, 32 bytes hex-encoded — omit to run
    /// Noise_IKpsk2 with an all-zero PSK (still required by the
    /// construction; all-zero is Noise's own documented way to opt out
    /// of an additional PSK).
    #[arg(long)]
    pub preshared_key: Option<String>,

    /// The peer's UDP endpoint, e.g. `203.0.113.1:51820`.
    #[arg(long)]
    pub peer_endpoint: SocketAddr,

    /// This side's local address on the tunnel, e.g. `10.0.0.2`.
    #[arg(long)]
    pub tun_address: Ipv4Addr,

    /// Tunnel address prefix length, e.g. `24`.
    #[arg(long, default_value_t = 24)]
    pub tun_prefix_len: u8,

    /// TUN interface name.
    #[cfg_attr(target_os = "macos", arg(long, default_value = "utun"))]
    #[cfg_attr(not(target_os = "macos"), arg(long, default_value = "wg0"))]
    pub tun_name: String,

    /// Local UDP port to listen on.
    #[arg(short, long, default_value_t = 51820)]
    pub listen_port: u16,
}
