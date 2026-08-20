//! Extension point for live sensor input.
//!
//! This crate has no built-in driver for any particular RF scanning
//! hardware — it can't know what sensor you have or how it talks to
//! it. [`Sensor`] is the trait a real driver should implement so a
//! consumer (like `examples/viewer.rs`) can prefer live readings over
//! recorded data. [`NullSensor`] is the default: it always reports
//! "unavailable," which is the honest answer until a real
//! implementation is wired in. [`WifiRssiSensor`] is a real one, needing
//! no special hardware: it reads the host OS's own Wi-Fi signal-strength
//! reporting for whatever network it's currently connected to.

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
/// This is not a placeholder that "should" be replaced before the
/// code works — it's a correct, honest implementation for any
/// environment where no real driver has been wired in. Swap it for a
/// real `Sensor` impl once you have hardware to talk to.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullSensor;

impl Sensor for NullSensor {
    fn scan(&mut self) -> Result<VoxelMap, SensorError> {
        Err(SensorError::Unavailable)
    }
}

/// A [`Sensor`] backed by a CSV file an external scanning process
/// writes/appends to, in the same format
/// [`VoxelMap::load_from_csv`](crate::voxel::VoxelMap::load_from_csv) reads.
/// Every [`scan`](Sensor::scan) re-reads the file, so an appending scanner
/// naturally produces an updating live view when polled.
///
/// Reports [`SensorError::Unavailable`] while the file doesn't exist yet
/// or is empty, same as [`NullSensor`]. Reads are skipped (returning the
/// cached last parse) when the file's mtime hasn't changed.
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
    /// when the scanning process's output format is known up front.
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
        let metadata = std::fs::metadata(&self.path).map_err(|_| SensorError::Unavailable)?;

        if !metadata.is_file() || metadata.len() == 0 {
            return Err(SensorError::Unavailable);
        }

        // Length is checked alongside mtime: two writes landing in the
        // same mtime tick (common at 1s filesystem resolution) still
        // differ in length, so a torn read that happened to parse is
        // retried on the very next poll instead of getting stuck cached.
        let len = metadata.len();
        let modified = metadata.modified().ok();
        if modified.is_some()
            && modified == self.last_modified
            && len == self.last_len
            && let Some(cached) = &self.cached
        {
            return Ok(cached.clone());
        }

        let map = match VoxelMap::load_from_csv_with_header(&self.path, self.header) {
            Ok(map) => map,
            Err(err) => {
                // A torn read (mid-write append) falls back to the last
                // good reading; the next poll catches up.
                return match &self.cached {
                    Some(cached) => Ok(cached.clone()),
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

/// A [`Sensor`] reading the host OS's own report of its current Wi-Fi
/// connection strength, and placing that one reading at a fixed
/// coordinate — e.g. `VoxelCoord::new(0, 0, 0)` for "here." This is real
/// live signal data, not simulated, but narrowly scoped: it's a single
/// point sensor (whatever the host is currently associated to), not a
/// spatial scan — turning it into a map means moving with the host and
/// polling repeatedly (see [`crate::renderer::run_with_sensor`]), the
/// same way an external scanning process would build up
/// `data/samples.csv`.
///
/// Data source is platform-specific, following the rest of this
/// workspace's stance on real-vs-honest-gap (see `net_wireless`'s
/// `wifi_halow` module for the same pattern applied to PHY-band
/// detection):
/// - **Windows**: `netsh wlan show interfaces`. Recent Windows versions
///   report a real `Rssi` dBm value directly, which is preferred when
///   present; older ones only report a `Signal` percentage, converted
///   via `percent_to_dbm`'s documented (if approximate) mapping — see
///   `parse_netsh_dbm`.
/// - **Linux**: `iw dev <ifname> link` against the first wireless
///   interface `iw dev` lists — a real dBm value straight from the
///   driver, no conversion needed.
/// - **macOS**: the (deprecated but still present) `airport -I` tool at
///   its full framework path, reading the `agrCtlRSSI` line — a real
///   dBm value straight from the driver, no conversion needed. Recent
///   macOS versions gate this behind the calling process having
///   Location Services permission; without it `airport` still exits
///   successfully but omits `agrCtlRSSI`, which this crate treats the
///   same as "not connected" — [`SensorError::Unavailable`].
/// - Anywhere else, or when not currently connected to a network:
///   [`SensorError::Unavailable`], same as [`NullSensor`].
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
    let ifname = first_wifi_interface().ok_or(SensorError::Unavailable)?;
    let output = std::process::Command::new("iw")
        .args(["dev", &ifname, "link"])
        .output()
        .map_err(|e| SensorError::ReadFailed(e.to_string()))?;
    if !output.status.success() {
        return Err(SensorError::Unavailable);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_iw_link_signal(&text).ok_or(SensorError::Unavailable)
}

#[cfg(target_os = "macos")]
fn current_wifi_dbm() -> Result<f32, SensorError> {
    // Not on PATH by default since macOS Big Sur; the binary itself is
    // still shipped at this fixed framework path.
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
/// preferring the real `Rssi : NN` line (a raw dBm value straight from
/// the driver) when present. Not every Windows version's `netsh`
/// reports it, so this falls back to converting the `Signal : NN%`
/// line — which is always present while connected — via
/// [`percent_to_dbm`].
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_netsh_dbm(text: &str) -> Option<f32> {
    parse_netsh_field(text, "Rssi")
        .and_then(|v| v.parse::<f32>().ok())
        .or_else(|| {
            parse_netsh_field(text, "Signal")
                .and_then(|v| v.trim_end_matches('%').parse::<u8>().ok())
                .map(percent_to_dbm)
        })
}

/// Finds a `key : value` line in `netsh wlan show interfaces` output
/// (case-sensitive, matching netsh's own field names) and returns its
/// trimmed value.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_netsh_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (line_key, value) = line.split_once(':')?;
        (line_key.trim() == key).then(|| value.trim())
    })
}

/// Converts a Windows WLAN AutoConfig "Signal" percentage to an
/// approximate dBm: `0% -> -100 dBm`, `100% -> -50 dBm`, linear in
/// between — the mapping Windows' own signal-quality reporting is
/// documented to use (`quality = 2 * (dBm + 100)`, inverted here). Only
/// used as a fallback, on Windows versions whose `netsh` doesn't also
/// report a real `Rssi` value (see [`parse_netsh_dbm`]) — a real,
/// standard conversion, not one this crate invented, but still an
/// approximation next to an actual driver-reported dBm value.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn percent_to_dbm(percent: u8) -> f32 {
    (f32::from(percent) / 2.0) - 100.0
}

/// The first wireless interface `iw dev` lists (the `Interface <name>`
/// line), used as the default when the caller hasn't specified one.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn first_wifi_interface() -> Option<String> {
    let output = std::process::Command::new("iw").arg("dev").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .find_map(|line| line.trim().strip_prefix("Interface ").map(str::to_string))
}

/// Parses the `signal: NN dBm` line from `iw dev <ifname> link`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_iw_link_signal(text: &str) -> Option<f32> {
    text.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("signal:")?.trim();
        rest.split_whitespace().next()?.parse::<f32>().ok()
    })
}

/// Parses the `agrCtlRSSI: NN` line from `airport -I` output. Absent
/// when the caller lacks Location Services permission or isn't
/// connected to a network.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_airport_rssi(text: &str) -> Option<f32> {
    text.lines()
        .find_map(|line| {
            let (key, value) = line.trim().split_once(':')?;
            (key.trim() == "agrCtlRSSI").then(|| value.trim())
        })?
        .parse::<f32>()
        .ok()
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
        sensor.last_modified = None; // force a re-parse, independent of mtime resolution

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

    // Captured verbatim from `netsh wlan show interfaces` on a real
    // Windows 11 machine, trailing spaces included.
    const SAMPLE_NETSH_OUTPUT_WITH_RSSI: &str = "There is 1 interface on the system: \r\n\
        \r\n\
        \tName                   : Wi-Fi\r\n\
        \tState                  : connected\r\n\
        \tSSID                   : ExampleNet\r\n\
        \tSignal                 : 81% \r\n\
        \tRssi                   : -61\r\n\
        \tProfile                : ExampleNet \r\n";

    // An older netsh that only ever reports the Signal percentage, no Rssi.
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

    // Representative of `airport -I` output's documented format (field
    // names/layout are stable across macOS versions), not captured from
    // a real machine.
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
}
