#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, atomic::AtomicBool};

use anyhow::{Result, anyhow};

#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
use anyhow::Context;
#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
use pnet::datalink::{
    self, Channel, Config, DataLinkReceiver, NetworkInterface as CaptureInterface,
};

/// Stub for `pnet::datalink::NetworkInterface` when live capture isn't
/// compiled in — Windows without the `npcap` feature, the default.
#[cfg(all(target_os = "windows", not(feature = "npcap")))]
#[derive(Clone, Debug)]
struct CaptureInterface {
    name: String,
}

#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
use crate::ethernet;
use crate::{
    cli::Args, flow::FlowTable, pcap::PcapWriter, pcapng::PcapNgWriter,
    quic::QuicConnectionTracker, stats::Stats,
};

/// Either capture-file format this crate can write, selected by
/// [`PcapOutput::create`] from the `--write` path's extension — so the
/// one `-w`/`--write` flag covers both without a second CLI option.
pub enum PcapOutput {
    /// Classic libpcap format (see [`crate::pcap`]).
    Classic(PcapWriter),
    /// pcapng format (see [`crate::pcapng`]).
    Ng(PcapNgWriter),
}

impl PcapOutput {
    /// Creates `path`, writing pcapng if its extension is `.pcapng`
    /// (case-insensitive), classic pcap otherwise — matching every
    /// existing `--write some.pcap` invocation's current behavior.
    pub fn create(path: &std::path::Path) -> Result<Self> {
        let is_pcapng = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pcapng"));

        if is_pcapng {
            Ok(Self::Ng(PcapNgWriter::create(path)?))
        } else {
            Ok(Self::Classic(PcapWriter::create(path)?))
        }
    }

    /// Appends one captured frame, in whichever format was selected at
    /// [`PcapOutput::create`] time.
    #[cfg_attr(all(target_os = "windows", not(feature = "npcap")), allow(dead_code))]
    pub fn write_frame(&mut self, frame: &[u8]) -> Result<()> {
        match self {
            Self::Classic(writer) => writer.write_frame(frame),
            Self::Ng(writer) => writer.write_frame(frame),
        }
    }

    /// Flushes buffered writes to disk.
    pub fn flush(&mut self) -> Result<()> {
        match self {
            Self::Classic(writer) => writer.flush(),
            Self::Ng(writer) => writer.flush(),
        }
    }
}

/// Owns a selected interface and drives the capture loop against it.
pub struct CaptureEngine {
    interface: CaptureInterface,
    #[cfg_attr(all(target_os = "windows", not(feature = "npcap")), allow(dead_code))]
    args: Args,
    #[cfg_attr(all(target_os = "windows", not(feature = "npcap")), allow(dead_code))]
    stats: Arc<Stats>,
    #[cfg_attr(all(target_os = "windows", not(feature = "npcap")), allow(dead_code))]
    flows: Arc<FlowTable>,
    #[cfg_attr(all(target_os = "windows", not(feature = "npcap")), allow(dead_code))]
    quic_tracker: Arc<QuicConnectionTracker>,
    // Shared so run()'s Ctrl+C handler can also flush it before exit.
    #[cfg_attr(all(target_os = "windows", not(feature = "npcap")), allow(dead_code))]
    pcap: Arc<Mutex<Option<PcapOutput>>>,
}

impl CaptureEngine {
    /// Selects an interface (or `args.interface` if set) and builds an engine for it.
    pub fn new(
        args: Args,
        stats: Arc<Stats>,
        flows: Arc<FlowTable>,
        quic_tracker: Arc<QuicConnectionTracker>,
        pcap: Arc<Mutex<Option<PcapOutput>>>,
    ) -> Result<Self> {
        let interface = select_interface(args.interface.as_deref())?;

        Ok(Self {
            interface,
            args,
            stats,
            flows,
            quic_tracker,
            pcap,
        })
    }

    pub fn interface_name(&self) -> &str {
        &self.interface.name
    }

    /// Opens the capture socket and runs until `running` is cleared or an error occurs.
    pub fn run(&mut self, running: &Arc<AtomicBool>) -> Result<()> {
        #[cfg(all(target_os = "windows", not(feature = "npcap")))]
        {
            let _ = running;
            Err(anyhow!(
                "packet capture is not supported on this platform without the \"npcap\" \
                 Cargo feature (build with `--features npcap`, which needs the Npcap SDK \
                 to link against and the Npcap runtime — installed with \"WinPcap \
                 API-compatible Mode\" — to actually run); see the README"
            ))
        }

        #[cfg(any(not(target_os = "windows"), feature = "npcap"))]
        {
            let config = Config {
                read_buffer_size: 65_536,
                // Bounds blocking per rx.next() call so capture_loop can
                // recheck `running` instead of blocking forever.
                read_timeout: Some(std::time::Duration::from_millis(200)),
                ..Default::default()
            };

            let (_, mut rx) = match datalink::channel(&self.interface, config)? {
                Channel::Ethernet(tx, rx) => (tx, rx),

                _ => {
                    return Err(anyhow!("unsupported datalink channel"));
                }
            };

            // Earliest safe point: the socket needed root, nothing after does.
            if let Some(user) = self.args.drop_privileges_to.as_deref() {
                drop_privileges(user)?;
            }

            let result = self.capture_loop(&mut *rx, running);

            // Flush even on error — partial data on disk beats none.
            flush_pcap(&self.pcap);

            result
        }
    }

    #[cfg(any(not(target_os = "windows"), feature = "npcap"))]
    fn capture_loop(
        &mut self,
        rx: &mut dyn DataLinkReceiver,
        running: &Arc<AtomicBool>,
    ) -> Result<()> {
        while running.load(Ordering::SeqCst) {
            if let Some(limit) = self.args.max_packets
                && self.stats.total() >= limit
            {
                break;
            }
            match rx.next() {
                Ok(frame) => {
                    self.stats.packet();

                    {
                        let mut pcap = self.pcap.lock().unwrap_or_else(|poisoned| {
                            log::warn!("pcap writer lock poisoned; recovering");
                            poisoned.into_inner()
                        });
                        if let Some(pcap) = pcap.as_mut()
                            && let Err(err) = pcap.write_frame(frame)
                        {
                            log::warn!("failed writing to pcap file: {err:#}");
                        }
                    }

                    ethernet::handle_frame(
                        frame,
                        &self.args,
                        &self.stats,
                        &self.flows,
                        &self.quic_tracker,
                    );

                    if let Some(limit) = self.args.max_packets
                        && self.stats.total() >= limit
                    {
                        break;
                    }
                }

                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,

                Err(e) => {
                    return Err(e.into());
                }
            }
        }

        Ok(())
    }
}

/// Flushes a shared pcap writer if configured, logging (not propagating)
/// any failure.
#[cfg_attr(all(target_os = "windows", not(feature = "npcap")), allow(dead_code))]
pub fn flush_pcap(pcap: &Mutex<Option<PcapOutput>>) {
    let mut pcap = pcap.lock().unwrap_or_else(|poisoned| {
        log::warn!("pcap writer lock poisoned; recovering");
        poisoned.into_inner()
    });
    if let Some(pcap) = pcap.as_mut()
        && let Err(err) = pcap.flush()
    {
        log::warn!("failed flushing pcap file: {err:#}");
    }
}

/// Drops from root to `user`. `initgroups`/`setgid` before `setuid`, since
/// setuid gives up the privilege needed to change group membership.
#[cfg(all(unix, not(target_os = "macos")))]
fn drop_privileges(user: &str) -> Result<()> {
    use nix::unistd::{User, initgroups, setgid, setuid};

    let account = User::from_name(user)
        .with_context(|| format!("looking up user '{user}'"))?
        .with_context(|| format!("no such user '{user}'"))?;

    let name = std::ffi::CString::new(account.name.as_str())
        .with_context(|| format!("user name '{user}' contains a NUL byte"))?;

    initgroups(&name, account.gid).with_context(|| format!("initgroups for '{user}'"))?;
    setgid(account.gid).with_context(|| format!("setgid to '{user}''s primary group"))?;
    setuid(account.uid).with_context(|| format!("setuid to '{user}'"))?;

    log::info!(
        "dropped privileges to user '{user}' (uid={}, gid={})",
        account.uid,
        account.gid
    );

    Ok(())
}

// `nix::unistd::initgroups` is compiled out entirely for Apple targets
// (upstream excludes it via `#[cfg(not(any(apple_targets, ...)))]`), so
// there's no safe wrapper to call here. Failing loudly beats silently
// dropping uid/gid but leaving root's supplementary groups attached,
// which `--drop-privileges-to` promises callers won't happen.
#[cfg(target_os = "macos")]
fn drop_privileges(_user: &str) -> Result<()> {
    Err(anyhow!(
        "--drop-privileges-to is not supported on macOS (nix has no initgroups wrapper for Apple targets)"
    ))
}

#[cfg(all(not(target_os = "windows"), not(unix)))]
fn drop_privileges(_user: &str) -> Result<()> {
    Err(anyhow!(
        "--drop-privileges-to is only supported on Unix platforms"
    ))
}

// Windows has no POSIX uid/gid model for `nix::unistd` to drop into —
// only reachable when the `npcap` feature makes `run()`'s real-capture
// block (which guards this call behind `drop_privileges_to.is_some()`)
// compile on Windows at all.
#[cfg(all(target_os = "windows", feature = "npcap"))]
fn drop_privileges(_user: &str) -> Result<()> {
    Err(anyhow!(
        "--drop-privileges-to is only supported on Unix platforms"
    ))
}

fn select_interface(requested: Option<&str>) -> Result<CaptureInterface> {
    #[cfg(all(target_os = "windows", not(feature = "npcap")))]
    {
        Ok(CaptureInterface {
            name: requested.unwrap_or("default").to_string(),
        })
    }

    #[cfg(any(not(target_os = "windows"), feature = "npcap"))]
    {
        let interfaces = datalink::interfaces();

        if let Some(name) = requested {
            return interfaces
                .into_iter()
                .find(|i| i.name == name)
                .with_context(|| format!("interface '{}' not found", name));
        }

        interfaces
            .into_iter()
            .find(default_interface)
            .context("no suitable interface found")
    }
}

#[cfg(any(not(target_os = "windows"), feature = "npcap"))]
fn default_interface(iface: &CaptureInterface) -> bool {
    if iface.is_loopback() {
        return false;
    }

    if !iface.is_up() {
        return false;
    }

    !iface.ips.is_empty()
}
