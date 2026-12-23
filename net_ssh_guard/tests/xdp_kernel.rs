//! Loads the real `net_ssh_guard_ebpf` program into the running kernel through
//! [`SshGuardBpf`], attaches it to one end of a veth pair and sends it packets
//! from the other. Unlike `ebpf.rs`, this covers the kernel verifier, the maps
//! and the XDP verdicts.
//!
//! Needs root, so the tests are ignored by default; see the README. Run without
//! it, they fail rather than skip.
//!
//! Each test moves its own thread into a new network namespace that has no
//! name. The kernel removes it together with the veth pair once the test ends,
//! also if it panics or is killed.

// XDP only exists on Linux.
#![cfg(target_os = "linux")]

use anyhow::{Context, Result, ensure};
use ipnetwork::IpNetwork;
use net_ssh_guard::bpf::{GuardSettings, SshGuardBpf};
use nix::errno::Errno;
use nix::ifaddrs::getifaddrs;
use nix::sched::{CloneFlags, unshare};
use nix::sys::socket::{
    AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType, bind, recv, send, setsockopt,
    socket, sockopt::ReceiveTimeout,
};
use nix::sys::time::TimeVal;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::process::Command;
use std::time::{Duration, Instant};

/// The end that the XDP program is attached to.
const GUARDED: &str = "guarded";
/// The end that packets are sent from.
const REMOTE: &str = "remote";

const MONITORED: u16 = 22;
const ALSO_MONITORED: u16 = 2222;
const UNMONITORED: u16 = 80;

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

const ETHERNET_LEN: usize = 14;
const TIMEOUT: Duration = Duration::from_secs(5);

/// A veth pair in a network namespace of its own, with a raw socket on each end.
struct Link {
    remote: OwnedFd,
    guarded: OwnedFd,
    next_seq: u32,
}

impl Link {
    fn new() -> Result<Self> {
        unshare(CloneFlags::CLONE_NEWNET)
            .context("creating a network namespace (these tests need root)")?;
        // One queue, so that packets arrive in the order they were sent.
        ip(&format!(
            "link add {GUARDED} numtxqueues 1 numrxqueues 1 type veth \
             peer name {REMOTE} numtxqueues 1 numrxqueues 1"
        ))?;
        ip(&format!("link set {GUARDED} up"))?;
        ip(&format!("link set {REMOTE} up"))?;
        Ok(Self {
            remote: packet_socket(REMOTE)?,
            guarded: packet_socket(GUARDED)?,
            next_seq: 1,
        })
    }

    /// Sends a TCP packet from `source` and tells whether it got past XDP.
    fn passes(&mut self, source: &str, port: u16, flags: u8) -> Result<bool> {
        let probe = self.send(source, port, flags)?;
        // Not counted. Once it has arrived, the kernel is done with the probe.
        let marker = self.send("198.51.100.254", UNMONITORED, SYN)?;

        let deadline = Instant::now() + TIMEOUT;
        let mut passed = false;
        let mut buf = [0u8; 2048];
        while Instant::now() < deadline {
            let len = match recv(self.guarded.as_raw_fd(), &mut buf, MsgFlags::empty()) {
                Ok(len) => len,
                Err(Errno::EAGAIN | Errno::EINTR) => continue,
                Err(err) => return Err(err).context("receiving"),
            };
            match buf.get(..len).and_then(tcp_seq) {
                Some(seq) if seq == probe => passed = true,
                Some(seq) if seq == marker => return Ok(passed),
                _ => {}
            }
        }
        anyhow::bail!("the marker packet did not arrive within {TIMEOUT:?}")
    }

    /// Sends one packet and returns its TCP sequence number.
    fn send(&mut self, source: &str, port: u16, flags: u8) -> Result<u32> {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.send_frame(&frame(source.parse()?, port, flags, seq))?;
        Ok(seq)
    }

    fn send_frame(&self, frame: &[u8]) -> Result<()> {
        let sent = send(self.remote.as_raw_fd(), frame, MsgFlags::empty()).context("sending")?;
        ensure!(sent == frame.len(), "sent {sent} of {} bytes", frame.len());
        Ok(())
    }
}

fn ip(args: &str) -> Result<()> {
    let output = Command::new("ip")
        .args(args.split_whitespace())
        .output()
        .context("running `ip` (package iproute2)")?;
    ensure!(
        output.status.success(),
        "`ip {args}` failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn packet_socket(interface: &str) -> Result<OwnedFd> {
    let address = getifaddrs()?
        .filter(|entry| entry.interface_name == interface)
        .find_map(|entry| entry.address?.as_link_addr().copied())
        .with_context(|| format!("no link address for {interface}"))?;
    let fd = socket(
        AddressFamily::Packet,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::EthAll,
    )?;
    bind(fd.as_raw_fd(), &address).with_context(|| format!("binding to {interface}"))?;
    setsockopt(&fd, ReceiveTimeout, &TimeVal::new(1, 0))?;
    Ok(fd)
}

/// An Ethernet frame with a TCP header. Checksums are left at zero, since only
/// XDP and the raw socket look at it.
fn frame(source: IpAddr, port: u16, flags: u8, seq: u32) -> Vec<u8> {
    let mut frame = vec![0u8; 12];
    match source {
        IpAddr::V4(source) => {
            frame.extend([0x08, 0x00]);
            frame.extend([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0]);
            frame.extend(source.octets());
            frame.extend([192, 0, 2, 1]);
        }
        IpAddr::V6(source) => {
            frame.extend([0x86, 0xdd]);
            frame.extend([0x60, 0, 0, 0, 0, 20, 6, 64]);
            frame.extend(source.octets());
            frame.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        }
    }
    frame.extend(40000u16.to_be_bytes());
    frame.extend(port.to_be_bytes());
    frame.extend(seq.to_be_bytes());
    frame.extend([0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    frame
}

/// The sequence number of a frame made by [`frame`]; `None` for others, such as
/// the kernel's own IPv6 neighbour discovery.
fn tcp_seq(frame: &[u8]) -> Option<u32> {
    let (protocol_at, tcp_at) = match frame.get(12..ETHERNET_LEN)? {
        [0x08, 0x00] => (ETHERNET_LEN + 9, ETHERNET_LEN + 20),
        [0x86, 0xdd] => (ETHERNET_LEN + 6, ETHERNET_LEN + 40),
        _ => return None,
    };
    if *frame.get(protocol_at)? != 6 {
        return None;
    }
    let seq = frame.get(tcp_at + 4..tcp_at + 8)?;
    Some(u32::from_be_bytes(seq.try_into().ok()?))
}

/// Puts IPv6 destination options of 8 and 16 bytes before the TCP header, so
/// that its position depends on the packet's contents.
fn with_extension_headers(mut frame: Vec<u8>) -> Vec<u8> {
    const DESTINATION_OPTIONS: u8 = 60;
    let tcp = frame.split_off(ETHERNET_LEN + 40);
    if let Some(next_header) = frame.get_mut(ETHERNET_LEN + 6) {
        *next_header = DESTINATION_OPTIONS;
    }
    frame.extend([DESTINATION_OPTIONS, 0, 1, 4, 0, 0, 0, 0]);
    frame.extend([6, 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    frame.extend(tcp);
    frame
}

fn guard() -> Result<SshGuardBpf> {
    let mut guard = SshGuardBpf::load_and_attach(GUARDED)?;
    guard.apply_settings(&GuardSettings {
        ports: vec![MONITORED, ALSO_MONITORED],
        // Long enough that no counter starts again during a test.
        window: Duration::from_secs(600),
    })?;
    Ok(guard)
}

/// Everything in `IP_MAP`, sorted.
fn counts(guard: &SshGuardBpf) -> Result<Vec<(String, u64)>> {
    let mut counts: Vec<_> = guard
        .poll_sources()?
        .into_iter()
        .map(|entry| (entry.source.to_string(), entry.count))
        .collect();
    counts.sort();
    Ok(counts)
}

fn expected(counts: &[(&str, u64)]) -> Vec<(String, u64)> {
    counts
        .iter()
        .map(|(source, count)| ((*source).to_owned(), *count))
        .collect()
}

fn net(text: &str) -> Result<IpNetwork> {
    Ok(text.parse()?)
}

#[test]
#[ignore = "needs root: loads an XDP program into the kernel"]
fn counts_syns_by_source() -> Result<()> {
    let mut link = Link::new()?;
    let guard = guard()?;
    assert_eq!(counts(&guard)?, []);

    // IPv4 by address, on every monitored port.
    assert!(link.passes("203.0.113.7", MONITORED, SYN)?);
    assert!(link.passes("203.0.113.7", MONITORED, SYN)?);
    assert!(link.passes("203.0.113.7", ALSO_MONITORED, SYN)?);
    assert!(link.passes("203.0.113.8", MONITORED, SYN)?);
    // IPv6 by /64: two hosts of one network, and one of the next.
    assert!(link.passes("2001:db8:1:2::5", MONITORED, SYN)?);
    assert!(link.passes("2001:db8:1:2:a:b:c:d", MONITORED, SYN)?);
    assert!(link.passes("2001:db8:1:3::5", MONITORED, SYN)?);

    let all = expected(&[
        ("2001:db8:1:2::/64", 2),
        ("2001:db8:1:3::/64", 1),
        ("203.0.113.7/32", 3),
        ("203.0.113.8/32", 1),
    ]);
    assert_eq!(counts(&guard)?, all);

    // Other ports, and packets that don't open a connection, pass uncounted.
    for source in ["203.0.113.7", "203.0.113.9", "2001:db8:1:2::5"] {
        assert!(link.passes(source, UNMONITORED, SYN)?);
        assert!(link.passes(source, MONITORED, ACK)?);
        assert!(link.passes(source, MONITORED, SYN | ACK)?);
    }
    assert_eq!(counts(&guard)?, all);

    let source = "2001:db8:1:5::5".parse()?;
    link.send_frame(&with_extension_headers(frame(source, MONITORED, SYN, 0)))?;
    // Arrives after it.
    assert!(link.passes("203.0.113.7", UNMONITORED, SYN)?);
    assert!(counts(&guard)?.contains(&("2001:db8:1:5::/64".to_owned(), 1)));
    Ok(())
}

#[test]
#[ignore = "needs root: loads an XDP program into the kernel"]
fn drops_only_banned_sources() -> Result<()> {
    let mut link = Link::new()?;
    let mut guard = guard()?;
    let banned = ["203.0.113.7", "2001:db8:1:2::5", "2001:db8:1:3::5"];
    let others = ["203.0.113.8", "2001:db8:1:3::6", "2001:db8:1:4::5"];
    let bans = [
        net("203.0.113.7/32")?,
        net("2001:db8:1:2::/64")?,
        net("2001:db8:1:3::5/128")?,
    ];

    for source in banned {
        assert!(link.passes(source, MONITORED, SYN)?, "{source} before");
    }
    for ban in &bans {
        guard.ban_network(ban)?;
    }
    let before = counts(&guard)?;
    for source in banned {
        assert!(!link.passes(source, MONITORED, SYN)?, "{source} SYN");
        assert!(!link.passes(source, MONITORED, ACK)?, "{source} ACK");
    }
    assert_eq!(counts(&guard)?, before, "dropped packets were counted");
    for source in others {
        assert!(link.passes(source, MONITORED, SYN)?, "{source} not banned");
    }

    for ban in &bans {
        guard.unban_network(ban)?;
    }
    for source in banned {
        assert!(link.passes(source, MONITORED, SYN)?, "{source} unbanned");
    }
    Ok(())
}

#[test]
#[ignore = "needs root: loads an XDP program into the kernel"]
fn detaches_on_drop() -> Result<()> {
    let mut link = Link::new()?;
    let mut guard = guard()?;
    guard.ban_network(&net("203.0.113.7/32")?)?;
    assert!(!link.passes("203.0.113.7", MONITORED, SYN)?);
    drop(guard);
    assert!(link.passes("203.0.113.7", MONITORED, SYN)?);
    Ok(())
}
