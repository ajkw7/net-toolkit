//! What the [`crate::arp`] and [`crate::ndp`] sweeps share on top of
//! `pnet`: choosing an interface and receiving frames with a deadline that
//! holds on every platform.

use crate::error::ScanError;
use pnet::datalink::{self, DataLinkReceiver, MacAddr, NetworkInterface};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::Duration;

/// Replies buffered between the capture thread and the scan.
const REPLY_QUEUE: usize = 1024;

/// Interfaces a sweep may pick by itself: up, not loopback, and with a MAC
/// address.
pub(crate) fn usable_interfaces() -> Vec<NetworkInterface> {
    let mut interfaces = datalink::interfaces();
    interfaces.retain(|iface| is_usable(iface, cfg!(windows)));
    interfaces
}

/// On Windows `pnet` leaves every interface's flags at 0, so "up" and
/// "loopback" cannot be asked for there.
fn is_usable(iface: &NetworkInterface, flags_missing: bool) -> bool {
    has_mac(iface) && (flags_missing || (iface.is_up() && !iface.is_loopback()))
}

fn has_mac(iface: &NetworkInterface) -> bool {
    iface.mac.is_some_and(|mac| mac != MacAddr::zero())
}

/// Finds the interface the caller asked for.
pub(crate) fn interface_named(name: &str) -> Result<NetworkInterface, ScanError> {
    let iface = datalink::interfaces()
        .into_iter()
        .find(|iface| iface.name == name)
        .ok_or_else(|| ScanError::NoInterface(name.to_string()))?;
    if !has_mac(&iface) {
        return Err(ScanError::NoInterface(format!(
            "{name} has no usable MAC address"
        )));
    }
    Ok(iface)
}

/// The interface's IPv4 networks. Leaves out the `0.0.0.0/0` that Windows
/// lists for a disconnected adapter, which would contain every target.
pub(crate) fn ipv4_networks(
    iface: &NetworkInterface,
) -> impl Iterator<Item = pnet::ipnetwork::Ipv4Network> + '_ {
    iface.ips.iter().filter_map(|net| match net {
        pnet::ipnetwork::IpNetwork::V4(v4) if v4.ip() != Ipv4Addr::UNSPECIFIED => Some(*v4),
        _ => None,
    })
}

/// The source address the OS would use to reach `target` through interface
/// `index`, if it can. Connecting a UDP socket sends nothing.
pub(crate) fn os_source_v6(target: Ipv6Addr, index: u32) -> Option<Ipv6Addr> {
    let socket = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
    socket
        .connect(SocketAddrV6::new(target, 9, 0, index))
        .ok()?;
    match socket.local_addr().ok()? {
        SocketAddr::V6(addr) if !addr.ip().is_unspecified() && !addr.ip().is_loopback() => {
            Some(*addr.ip())
        }
        _ => None,
    }
}

/// Receives frames on a thread of its own and passes on those `parse`
/// accepts.
///
/// `pnet` ignores the configured read timeout on Windows, where a read on a
/// quiet network blocks until the next frame; here that only holds up the
/// thread, which ends with the first frame after the `Capture` is dropped.
pub(crate) struct Capture<T> {
    replies: Receiver<std::io::Result<T>>,
    stop: Arc<AtomicBool>,
}

impl<T: Send + 'static> Capture<T> {
    pub(crate) fn start(
        rx: Box<dyn DataLinkReceiver>,
        parse: impl Fn(&[u8]) -> Option<T> + Send + 'static,
    ) -> Self {
        let (tx, replies) = sync_channel(REPLY_QUEUE);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        std::thread::spawn(move || receive(rx, &parse, &tx, &stopped));
        Self { replies, stop }
    }

    /// The next reply, or `None` if none arrives within `timeout`.
    pub(crate) fn next(&self, timeout: Duration) -> Result<Option<T>, ScanError> {
        match self.replies.recv_timeout(timeout) {
            Ok(reply) => reply.map(Some).map_err(ScanError::SocketIo),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(ScanError::SocketIo(std::io::Error::other(
                "the capture thread stopped",
            ))),
        }
    }
}

impl<T> Drop for Capture<T> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn receive<T>(
    mut rx: Box<dyn DataLinkReceiver>,
    parse: &dyn Fn(&[u8]) -> Option<T>,
    tx: &SyncSender<std::io::Result<T>>,
    stop: &AtomicBool,
) {
    while !stop.load(Ordering::Relaxed) {
        let reply = match rx.next() {
            Ok(frame) => match parse(frame) {
                Some(reply) => Ok(reply),
                None => continue,
            },
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => Err(e),
        };
        let failed = reply.is_err();
        if tx.send(reply).is_err() || failed {
            return;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::time::Instant;

    /// An interface as `pnet` describes it on Windows: no flags.
    pub(crate) fn windows_interface(name: &str, ip: &str) -> NetworkInterface {
        NetworkInterface {
            name: name.to_string(),
            description: String::new(),
            index: 0,
            mac: Some(MacAddr::new(2, 0, 0, 0, 0, 1)),
            ips: vec![ip.parse().unwrap()],
            flags: 0,
        }
    }

    #[test]
    fn interfaces_without_flags_are_usable_only_where_flags_are_missing() {
        let mut iface = windows_interface("a", "10.0.0.1/24");
        assert!(is_usable(&iface, true));
        assert!(!is_usable(&iface, false));
        iface.mac = Some(MacAddr::zero());
        assert!(!is_usable(&iface, true));
    }

    #[test]
    fn a_disconnected_adapter_has_no_ipv4_network() {
        let nets = |ip| ipv4_networks(&windows_interface("a", ip)).count();
        assert_eq!(nets("0.0.0.0/0"), 0);
        assert_eq!(nets("10.0.0.1/24"), 1);
    }

    struct Scripted(Vec<std::io::Result<Vec<u8>>>, Vec<u8>);

    impl DataLinkReceiver for Scripted {
        fn next(&mut self) -> std::io::Result<&[u8]> {
            if self.0.is_empty() {
                // A quiet network on Windows.
                std::thread::sleep(Duration::from_secs(30));
            }
            self.1 = self.0.remove(0)?;
            Ok(&self.1)
        }
    }

    #[test]
    fn capture_passes_on_replies_and_never_outlasts_its_timeout() {
        let frames = vec![Err(ErrorKind::TimedOut.into()), Ok(vec![0]), Ok(vec![7])];
        let capture = Capture::start(Box::new(Scripted(frames, Vec::new())), |frame| {
            frame.first().copied().filter(|&b| b != 0)
        });
        assert_eq!(capture.next(Duration::from_secs(5)).unwrap(), Some(7));

        let started = Instant::now();
        assert_eq!(capture.next(Duration::from_millis(50)).unwrap(), None);
        drop(capture);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn capture_reports_a_receive_error() {
        let frames = vec![Err(ErrorKind::BrokenPipe.into())];
        let capture = Capture::start(Box::new(Scripted(frames, Vec::new())), |_| Some(()));
        assert!(matches!(
            capture.next(Duration::from_secs(5)),
            Err(ScanError::SocketIo(_))
        ));
    }
}
