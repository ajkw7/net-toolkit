//! Extension point for live sensor input.
//!
//! This crate ships no driver for dedicated RF-scanning hardware.
//! [`Sensor`] is the trait a real driver implements so a consumer (like
//! `examples/viewer.rs`) can prefer live readings over recorded data.
//! [`NullSensor`] is the default: always "unavailable," the honest
//! answer until a real implementation is wired in. [`WifiRssiSensor`]
//! needs no special hardware — it reads the host OS's own Wi-Fi
//! signal strength for whatever network it's currently on.

use crate::error::SensorError;
use crate::voxel::{CsvHeader, Voxel, VoxelCoord, VoxelMap};

/// A source of live voxel readings, e.g. a physical RF scanner.
///
/// Implement this for your own hardware and pass it wherever a
/// `&mut dyn Sensor` is expected to have it preferred over recorded
/// (CSV/JSON) data.
pub trait Sensor {
    /// Takes one reading. Returns [`SensorError::Unavailable`] if no
    /// hardware is currently connected — callers should treat that as
    /// "fall back to the next data source," not as a hard failure.
    fn scan(&mut self) -> Result<VoxelMap, SensorError>;
}

/// The default [`Sensor`]: always reports [`SensorError::Unavailable`].
///
/// Not a placeholder to replace before the code "works" — it's a
/// correct, honest implementation for any environment with no real
/// driver wired in yet.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullSensor;

impl Sensor for NullSensor {
    fn scan(&mut self) -> Result<VoxelMap, SensorError> {
        Err(SensorError::Unavailable)
    }
}

/// A [`Sensor`] backed by a CSV file an external scanning process
/// writes/appends to, in the format
/// [`VoxelMap::load_from_csv`](crate::voxel::VoxelMap::load_from_csv) reads.
/// Every [`scan`](Sensor::scan) re-reads the file, so an appending
/// scanner produces an updating live view when polled.
///
/// Reports [`SensorError::Unavailable`] while the file doesn't exist or
/// is empty, same as [`NullSensor`]. Reads are skipped (cached parse
/// returned) when the file's mtime hasn't changed.
pub struct FileTailSensor {
    path: std::path::PathBuf,
    header: CsvHeader,
    last_modified: Option<std::time::SystemTime>,
    last_len: u64,
    cached: Option<VoxelMap>,
}

impl FileTailSensor {
    /// Watches `path`, guessing whether its first line is a header
    /// (see [`CsvHeader::Auto`]). Prefer [`FileTailSensor::with_header`]
    /// when the output format is known up front.
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self::with_header(path, CsvHeader::Auto)
    }

    /// Watches `path`, using `header` to decide how to treat its first
    /// line on every read.
    pub fn with_header(path: impl Into<std::path::PathBuf>, header: CsvHeader) -> Self {
        Self {
            path: path.into(),
            header,
            last_modified: None,
            last_len: 0,
            cached: None,
        }
    }
}

impl Sensor for FileTailSensor {
    fn scan(&mut self) -> Result<VoxelMap, SensorError> {
        let file = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.cached = None;
                self.last_modified = None;
                self.last_len = 0;
                return Err(SensorError::Unavailable);
            }
            Err(e) => return Err(SensorError::ReadFailed(e.to_string())),
        };
        let Ok(metadata) = file.metadata() else {
            self.cached = None;
            self.last_modified = None;
            self.last_len = 0;
            return Err(SensorError::Unavailable);
        };

        if !metadata.is_file() || metadata.len() == 0 {
            self.cached = None;
            self.last_modified = None;
            self.last_len = 0;
            return Err(SensorError::Unavailable);
        }

        // Length is checked alongside mtime: two writes in the same
        // mtime tick (common at 1s filesystem resolution) still differ
        // in length, so a torn read that happened to parse is retried
        // next poll instead of getting stuck cached.
        let len = metadata.len();
        let modified = metadata.modified().ok();
        if modified.is_some()
            && modified == self.last_modified
            && len == self.last_len
            && let Some(cached) = &self.cached
        {
            return Ok(cached.clone());
        }

        let map = match VoxelMap::load_from_csv_file(file, len, self.header) {
            Ok(map) => map,
            Err(err) => {
                // Torn read (mid-write append): fall back to the last
                // good reading; next poll catches up.
                return match &self.cached {
                    Some(cached) => {
                        log::warn!("falling back to cached RF map after CSV error: {err}");
                        Ok(cached.clone())
                    }
                    None => Err(SensorError::ReadFailed(err.to_string())),
                };
            }
        };

        self.last_modified = modified;
        self.last_len = len;
        self.cached = Some(map.clone());

        Ok(map)
    }
}

/// A [`Sensor`] reading the host OS's current Wi-Fi connection strength,
/// placed at a fixed coordinate — e.g. `VoxelCoord::new(0, 0, 0)` for
/// "here." Real live signal data, but narrowly scoped: a single point
/// sensor (whatever the host is associated to), not a spatial scan —
/// turning it into a map means moving with the host and polling
/// repeatedly (see [`crate::renderer::run_with_sensor`]).
///
/// Data source is platform-specific (see `net_wireless`'s `wifi_halow`
/// module for the same real-vs-honest-gap pattern applied to PHY-band
/// detection):
/// - **Windows**: `netsh wlan show interfaces`. Recent versions report
///   a real `Rssi` dBm value, preferred when present; older ones only
///   report a `Signal` percentage, converted via `percent_to_dbm` (see
///   `parse_netsh_dbm`).
/// - **Linux**: `iw dev <ifname> link` on the first interface `iw dev`
///   lists — a real dBm value straight from the driver.
/// - **macOS**: the deprecated but still-present `airport -I` tool at
///   its full framework path, reading `agrCtlRSSI` — a real dBm value.
///   Recent macOS gates this behind Location Services permission;
///   without it, `airport` exits successfully but omits `agrCtlRSSI`,
///   treated the same as "not connected".
/// - Anywhere else, or when not connected: [`SensorError::Unavailable`],
///   same as [`NullSensor`].
pub struct WifiRssiSensor {
    coord: VoxelCoord,
}

impl WifiRssiSensor {
    /// Every reading is placed at `coord`.
    #[must_use]
    pub fn new(coord: VoxelCoord) -> Self {
        Self { coord }
    }
}

impl Sensor for WifiRssiSensor {
    fn scan(&mut self) -> Result<VoxelMap, SensorError> {
        let dbm = current_wifi_dbm()?;
        let mut map = VoxelMap::new();
        map.push(Voxel::new(self.coord, dbm));
        Ok(map)
    }
}

#[cfg(target_os = "windows")]
fn current_wifi_dbm() -> Result<f32, SensorError> {
    let output = std::process::Command::new("netsh")
        .args(["wlan", "show", "interfaces"])
        .output()
        .map_err(|e| SensorError::ReadFailed(e.to_string()))?;
    if !output.status.success() {
        return Err(SensorError::Unavailable);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_netsh_dbm(&text).ok_or(SensorError::Unavailable)
}

#[cfg(target_os = "linux")]
fn current_wifi_dbm() -> Result<f32, SensorError> {
    let interfaces = all_wifi_interfaces();
    if interfaces.is_empty() {
        return Err(SensorError::Unavailable);
    }
    for ifname in interfaces {
        let output = std::process::Command::new("iw")
            .args(["dev", &ifname, "link"])
            .output()
            .map_err(|e| SensorError::ReadFailed(e.to_string()))?;
        if !output.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        if let Some(dbm) = parse_iw_link_signal(&text) {
            return Ok(dbm);
        }
    }
    Err(SensorError::Unavailable)
}

#[cfg(target_os = "macos")]
fn current_wifi_dbm() -> Result<f32, SensorError> {
    // Not on PATH since macOS Big Sur, but still shipped at this path.
    const AIRPORT: &str =
        "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport";
    let output = std::process::Command::new(AIRPORT)
        .arg("-I")
        .output()
        .map_err(|e| SensorError::ReadFailed(e.to_string()))?;
    if !output.status.success() {
        return Err(SensorError::Unavailable);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_airport_rssi(&text).ok_or(SensorError::Unavailable)
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn current_wifi_dbm() -> Result<f32, SensorError> {
    Err(SensorError::Unavailable)
}

/// Extracts a dBm reading from `netsh wlan show interfaces` output,
/// preferring the real `Rssi : NN` line when present. Not every
/// Windows version's `netsh` reports it, so this falls back to the
/// always-present `Signal : NN%` line via [`percent_to_dbm`].
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_netsh_dbm(text: &str) -> Option<f32> {
    parse_netsh_field(text, "Rssi")
        .and_then(|v| v.parse::<f32>().ok().filter(|f| f.is_finite()))
        .or_else(|| {
            parse_netsh_field(text, "Signal")
                .and_then(|v| v.trim_end_matches('%').parse::<u8>().ok())
                .map(percent_to_dbm)
        })
}

/// Finds a `key : value` line in `netsh wlan show interfaces` output
/// (case-sensitive) and returns its trimmed value.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_netsh_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (line_key, value) = line.split_once(':')?;
        (line_key.trim() == key).then(|| value.trim())
    })
}

/// Converts a Windows WLAN AutoConfig "Signal" percentage to an
/// approximate dBm: `0% -> -100 dBm`, `100% -> -50 dBm`, linear in
/// between. This is Windows' own documented signal-quality mapping
/// (`quality = 2 * (dBm + 100)`, inverted), used only as a fallback
/// when `netsh` doesn't report a real `Rssi` (see [`parse_netsh_dbm`]).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn percent_to_dbm(percent: u8) -> f32 {
    (f32::from(percent) / 2.0) - 100.0
}

/// Every wireless interface name `iw dev` lists (`Interface <name>`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_iw_interfaces(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("Interface ").map(str::to_string))
        .collect()
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn all_wifi_interfaces() -> Vec<String> {
    let Ok(output) = std::process::Command::new("iw").arg("dev").output() else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_iw_interfaces(&text)
}

/// Parses the `signal: NN dBm` line from `iw dev <ifname> link`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_iw_link_signal(text: &str) -> Option<f32> {
    text.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("signal:")?.trim();
        rest.split_whitespace()
            .next()?
            .parse::<f32>()
            .ok()
            .filter(|f| f.is_finite())
    })
}

/// Parses the `agrCtlRSSI: NN` line from `airport -I` output. Absent
/// without Location Services permission or a network connection.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_airport_rssi(text: &str) -> Option<f32> {
    text.lines()
        .find_map(|line| {
            let (key, value) = line.trim().split_once(':')?;
            (key.trim() == "agrCtlRSSI").then(|| value.trim())
        })?
        .parse::<f32>()
        .ok()
        .filter(|f| f.is_finite())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_sensor_reports_unavailable() {
        let mut sensor = NullSensor;
        assert!(matches!(sensor.scan(), Err(SensorError::Unavailable)));
    }

    fn temp_csv_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "net_rf_mapper_sensor_test_{name}_{}.csv",
            std::process::id()
        ))
    }

    #[test]
    fn file_tail_sensor_reports_unavailable_when_file_is_missing() {
        let path = temp_csv_path("missing");
        let mut sensor = FileTailSensor::new(&path);

        assert!(matches!(sensor.scan(), Err(SensorError::Unavailable)));
    }

    #[test]
    fn file_tail_sensor_reports_unavailable_when_file_is_empty() {
        let path = temp_csv_path("empty");
        std::fs::write(&path, "").unwrap();

        let mut sensor = FileTailSensor::new(&path);
        let result = sensor.scan();

        std::fs::remove_file(&path).ok();
        assert!(matches!(result, Err(SensorError::Unavailable)));
    }

    #[test]
    fn file_tail_sensor_reads_current_contents_on_scan() {
        let path = temp_csv_path("reads");
        std::fs::write(&path, "x,y,z,strength_dbm\n1,2,3,-60.0\n").unwrap();

        let mut sensor = FileTailSensor::new(&path);
        let map = sensor.scan().unwrap();

        std::fs::remove_file(&path).ok();
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn file_tail_sensor_reports_read_failed_for_malformed_csv() {
        let path = temp_csv_path("malformed");
        std::fs::write(&path, "not,a,valid,row,too,many,columns\n").unwrap();

        let mut sensor = FileTailSensor::with_header(&path, CsvHeader::Absent);
        let result = sensor.scan();

        std::fs::remove_file(&path).ok();
        assert!(matches!(result, Err(SensorError::ReadFailed(_))));
    }

    #[test]
    fn file_tail_sensor_falls_back_to_the_cached_map_on_a_torn_write() {
        let path = temp_csv_path("torn_write");
        std::fs::write(&path, "x,y,z,strength_dbm\n1,2,3,-60.0\n").unwrap();

        let mut sensor = FileTailSensor::new(&path);
        let good = sensor.scan().unwrap();
        assert_eq!(good.len(), 1);

        std::fs::write(&path, "x,y,z,strength_dbm\n1,2,3,not-a-number\n").unwrap();
        sensor.last_modified = None; // force re-parse, independent of mtime resolution

        let result = sensor.scan();

        std::fs::remove_file(&path).ok();
        let fallback = result.expect("should fall back to the cached map, not error");
        assert_eq!(fallback.len(), 1);
    }

    #[test]
    fn file_tail_sensor_still_errors_on_a_first_read_failure_with_no_cache() {
        let path = temp_csv_path("no_cache_yet");
        std::fs::write(&path, "not,a,valid,row,too,many,columns\n").unwrap();

        let mut sensor = FileTailSensor::with_header(&path, CsvHeader::Absent);
        let result = sensor.scan();

        std::fs::remove_file(&path).ok();
        assert!(matches!(result, Err(SensorError::ReadFailed(_))));
    }

    // Captured verbatim from a real Windows 11 machine, trailing spaces included.
    const SAMPLE_NETSH_OUTPUT_WITH_RSSI: &str = "There is 1 interface on the system: \r\n\
        \r\n\
        \tName                   : Wi-Fi\r\n\
        \tState                  : connected\r\n\
        \tSSID                   : ExampleNet\r\n\
        \tSignal                 : 81% \r\n\
        \tRssi                   : -61\r\n\
        \tProfile                : ExampleNet \r\n";

    // An older netsh reporting only Signal, no Rssi.
    const SAMPLE_NETSH_OUTPUT_NO_RSSI: &str = "There is 1 interface on the system:\r\n\
        \tName                   : Wi-Fi\r\n\
        \tState                  : connected\r\n\
        \tSignal                 : 74%\r\n";

    #[test]
    fn parse_netsh_dbm_prefers_the_real_rssi_field_over_the_signal_percentage() {
        assert_eq!(parse_netsh_dbm(SAMPLE_NETSH_OUTPUT_WITH_RSSI), Some(-61.0));
    }

    #[test]
    fn parse_netsh_dbm_falls_back_to_converting_signal_percent_when_rssi_is_absent() {
        assert_eq!(
            parse_netsh_dbm(SAMPLE_NETSH_OUTPUT_NO_RSSI),
            Some(percent_to_dbm(74))
        );
    }

    #[test]
    fn parse_netsh_dbm_is_none_when_disconnected() {
        assert_eq!(
            parse_netsh_dbm("Name : Wi-Fi\r\nState : disconnected\r\n"),
            None
        );
    }

    #[test]
    fn percent_to_dbm_matches_the_documented_endpoints() {
        assert_eq!(percent_to_dbm(0), -100.0);
        assert_eq!(percent_to_dbm(100), -50.0);
        assert_eq!(percent_to_dbm(50), -75.0);
    }

    const SAMPLE_IW_LINK_OUTPUT: &str = "Connected to 02:00:00:00:00:01 (on wlan0)\n\
        \tSSID: ExampleNet\n\
        \tfreq: 2437\n\
        \tsignal: -63 dBm\n\
        \ttx bitrate: 72.2 MBit/s\n";

    #[test]
    fn parses_signal_dbm_from_iw_link_output() {
        assert_eq!(parse_iw_link_signal(SAMPLE_IW_LINK_OUTPUT), Some(-63.0));
    }

    #[test]
    fn not_connected_iw_link_output_parses_to_none() {
        assert_eq!(parse_iw_link_signal("Not connected.\n"), None);
    }

    // Representative of `airport -I`'s documented, version-stable format;
    // not captured from a real machine.
    const SAMPLE_AIRPORT_OUTPUT: &str = "     agrCtlRSSI: -58\n\
        \x20    agrExtRSSI: 0\n\
        \x20   agrCtlNoise: -92\n\
        \x20   agrExtNoise: 0\n\
        \x20         state: running\n\
        \x20       op mode: station\n\
        \x20    lastTxRate: 400\n\
        \x20       maxRate: 400\n\
        lastAssocStatus: 0\n\
        \x20   802.11 auth: open\n\
        \x20     link auth: wpa2-psk\n\
        \x20         BSSID: 2:0:0:0:0:1\n\
        \x20          SSID: ExampleNet\n\
        \x20           MCS: 9\n\
        \x20       channel: 44,80\n";

    #[test]
    fn parses_rssi_from_airport_output() {
        assert_eq!(parse_airport_rssi(SAMPLE_AIRPORT_OUTPUT), Some(-58.0));
    }

    #[test]
    fn airport_output_missing_rssi_parses_to_none() {
        assert_eq!(parse_airport_rssi("     state: running\n"), None);
    }

    #[test]
    fn parses_multiple_iw_dev_interfaces() {
        let output = "phy#0\n\tInterface wlan0\n\t\tifindex 3\nphy#1\n\tInterface wlan1\n";
        assert_eq!(
            parse_iw_interfaces(output),
            vec!["wlan0".to_string(), "wlan1".to_string()]
        );
    }
}
