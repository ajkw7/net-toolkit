//! The TUN device this tunnel's decrypted IP traffic flows through —
//! `tun-rs`'s safe, cross-platform API (Linux `/dev/net/tun`, macOS
//! `utun`, Windows `wintun.dll`). No `unsafe` here or in `tun-rs`
//! itself for the plain "create a new virtual interface" path this
//! module uses (its only `unsafe fn` is an opt-in `from_fd` this crate
//! doesn't call) — see the README for Windows' `wintun.dll`
//! provisioning note.

use crate::error::WireGuardError;
use std::net::Ipv4Addr;
use tun_rs::{DeviceBuilder, InterruptEvent, SyncDevice};

/// A real TUN network interface, ready to carry IPv4 traffic.
///
/// Reads/writes go through `tun-rs`'s `interruptible` feature
/// (`recv_intr`/`send_intr`) rather than the plain blocking
/// `recv`/`send`, so [`Tun::interrupt`] can unblock a pending
/// [`Tun::recv`] from another thread — see [`crate::device::Device::run`]'s
/// reader thread for why: without this, a TUN device that's simply
/// idle at shutdown time would block that thread (and `run`'s `join`
/// on it) forever, leaking the thread and the device's file
/// descriptor for as long as no packet happens to arrive.
pub struct Tun {
    device: SyncDevice,
    event: InterruptEvent,
}

impl Tun {
    /// Creates and brings up a TUN interface named `name`, addressed
    /// `address/prefix_len` (e.g. `10.0.0.2`, `24`), with the given `mtu`.
    ///
    /// # Errors
    /// Returns [`WireGuardError::TunSetup`] if creating or configuring
    /// the interface fails — almost always a permissions problem (needs
    /// root/Administrator) or, on Windows, a missing `wintun.dll`.
    pub fn create(
        name: &str,
        address: Ipv4Addr,
        prefix_len: u8,
        mtu: u16,
    ) -> Result<Self, WireGuardError> {
        let device = DeviceBuilder::new()
            .name(name)
            .ipv4(address, prefix_len, None)
            .mtu(mtu)
            .build_sync()
            .map_err(|e| WireGuardError::TunSetup(e.to_string()))?;
        // Required on Unix for `recv_intr`/`send_intr` to honor an
        // interrupt reliably (tun-rs's own docs: without it, the
        // poll()-then-read()/write() retry those methods do internally
        // isn't guaranteed to notice the interrupt promptly). Windows'
        // interrupt mechanism doesn't use this — `set_nonblocking`
        // isn't even defined on that platform's `SyncDevice`.
        #[cfg(unix)]
        device
            .set_nonblocking(true)
            .map_err(|e| WireGuardError::TunSetup(e.to_string()))?;
        let event = InterruptEvent::new().map_err(|e| WireGuardError::TunSetup(e.to_string()))?;
        Ok(Self { device, event })
    }

    /// Reads one packet into `buf`, blocking until one arrives or
    /// [`Tun::interrupt`] is called (in which case this returns
    /// `Err` — see [`crate::device::Device::run`]'s reader thread,
    /// which treats any error here as its cue to stop).
    ///
    /// # Errors
    /// Returns [`WireGuardError::Io`] on a device-level read failure,
    /// or after [`Tun::interrupt`] unblocks this call.
    pub fn recv(&self, buf: &mut [u8]) -> Result<usize, WireGuardError> {
        self.device
            .recv_intr(buf, &self.event)
            .map_err(WireGuardError::Io)
    }

    /// Writes one packet, blocking until it's accepted.
    ///
    /// # Errors
    /// Returns [`WireGuardError::Io`] on a device-level write failure.
    pub fn send(&self, packet: &[u8]) -> Result<usize, WireGuardError> {
        self.device
            .send_intr(packet, &self.event)
            .map_err(WireGuardError::Io)
    }

    /// Unblocks any [`Tun::recv`] currently in progress (on this or
    /// another thread), making it return early with an error instead
    /// of waiting for a real packet. One-shot: intended for shutdown,
    /// where nothing calls `recv`/`send` again afterward, so the
    /// event is never reset for reuse.
    ///
    /// # Errors
    /// Returns [`WireGuardError::Io`] if signaling the underlying
    /// interrupt mechanism fails.
    pub fn interrupt(&self) -> Result<(), WireGuardError> {
        self.event.trigger().map_err(WireGuardError::Io)
    }
}
