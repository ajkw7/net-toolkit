use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read as _, Write as _};
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::VoxelMapError;

/// The dBm range the visualizer maps onto full black (`MIN_DBM`) through
/// full signal (`MAX_DBM`). Kept in sync by hand with the normalization
/// formula in `shaders/voxel.wgsl` — WGSL can't share Rust constants.
pub const MIN_DBM: f32 = -100.0;
/// The upper bound of the clamped dBm range; see [`MIN_DBM`].
pub const MAX_DBM: f32 = -30.0;

/// Sanity caps on CSV input, checked before it's allocated/parsed.
/// `load_from_csv*` is on `FileTailSensor`'s hot path (re-read on every
/// poll of an untrusted external file), so a corrupted or
/// runaway-growing file can't force unbounded allocation or parsing.
const MAX_CSV_BYTES: u64 = 32 * 1024 * 1024;
const MAX_JSON_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CSV_ROWS: usize = 1_000_000;
const MAX_VOXELS: usize = 1_000_000;

/// A signal strength in dBm, always within `[MIN_DBM, MAX_DBM]`.
///
/// Values are clamped on construction (including deserialization, via
/// `From<f32>`), so once you hold a `SignalStrength` it is guaranteed
/// valid — no separate validation step is ever needed downstream.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(from = "f32", into = "f32")]
pub struct SignalStrength(f32);

impl From<f32> for SignalStrength {
    fn from(dbm: f32) -> Self {
        // `f32::clamp` passes NaN through unchanged rather than bounding
        // it, so a malformed `dbm` (e.g. from a CSV row) would otherwise
        // defeat this type's "always valid" guarantee.
        if dbm.is_nan() {
            return Self(MIN_DBM);
        }
        Self(dbm.clamp(MIN_DBM, MAX_DBM))
    }
}

impl From<SignalStrength> for f32 {
    fn from(strength: SignalStrength) -> f32 {
        strength.0
    }
}

impl SignalStrength {
    /// The clamped dBm value.
    pub fn dbm(self) -> f32 {
        // Enforced only in `From<f32>`; re-check here at the point of use.
        debug_assert!(
            (MIN_DBM..=MAX_DBM).contains(&self.0),
            "SignalStrength invariant violated: {} outside [{MIN_DBM}, {MAX_DBM}]",
            self.0
        );
        self.0
    }

    /// Maps `MIN_DBM..=MAX_DBM` onto `0.0..=1.0`.
    pub fn normalized(self) -> Intensity {
        Intensity::new((self.0 - MIN_DBM) / (MAX_DBM - MIN_DBM))
    }
}

/// A value known to be within `[0.0, 1.0]`. Used for anything driving
/// rendering (color, opacity) so callers never need to re-clamp.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
pub struct Intensity(f32);

impl Intensity {
    /// Clamps `value` into `[0.0, 1.0]`; NaN becomes `0.0`.
    pub fn new(value: f32) -> Self {
        if value.is_nan() {
            return Self(0.0);
        }
        Self(value.clamp(0.0, 1.0))
    }

    /// The clamped `[0.0, 1.0]` value.
    pub fn value(self) -> f32 {
        // Re-verify the "never needs re-clamping" guarantee at point of use.
        debug_assert!(
            (0.0..=1.0).contains(&self.0),
            "Intensity invariant violated: {} outside [0.0, 1.0]",
            self.0
        );
        self.0
    }
}

/// An integer grid coordinate. Bundles `x`/`y`/`z` so they can't drift
/// apart or be passed in the wrong order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VoxelCoord {
    /// Grid position on the X axis.
    pub x: i32,
    /// Grid position on the Y axis.
    pub y: i32,
    /// Grid position on the Z axis.
    pub z: i32,
}

impl VoxelCoord {
    /// Builds a coordinate from its `x`/`y`/`z` components.
    pub fn new(x: i32, y: i32, z: i32) -> Self {
        Self { x, y, z }
    }

    /// The Euclidean distance from `(0, 0, 0)`.
    pub fn distance_from_origin(self) -> f32 {
        // Convert to f64 *before* squaring: coordinates can come from
        // untrusted CSV/sensor input (see `parse_csv_row`) and be near
        // `i32::MAX`, where squaring in `i32` overflows — even `i64`
        // isn't enough headroom (three `i32::MAX` squares can exceed
        // `i64::MAX`). `f64` squaring can't overflow, and the precision
        // loss is irrelevant since the result narrows to `f32` anyway.
        let x = self.x as f64;
        let y = self.y as f64;
        let z = self.z as f64;
        let distance = (x * x + y * y + z * z).sqrt() as f32;

        // Verifies the overflow-avoidance above actually worked.
        debug_assert!(
            distance.is_finite(),
            "distance_from_origin overflowed to a non-finite value for {self:?}"
        );

        distance
    }

    /// The components as `[x, y, z]`, widened to `f32`.
    pub fn as_f32(self) -> [f32; 3] {
        [self.x as f32, self.y as f32, self.z as f32]
    }
}

/// A single measurement: a grid coordinate paired with a signal strength.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Voxel {
    /// The grid coordinate this measurement was taken at.
    pub coord: VoxelCoord,
    strength: SignalStrength,
}

impl Voxel {
    /// Builds a voxel, clamping `dbm` via [`SignalStrength::from`].
    pub fn new(coord: VoxelCoord, dbm: f32) -> Self {
        Self {
            coord,
            strength: SignalStrength::from(dbm),
        }
    }

    /// This measurement's signal strength.
    pub fn strength(self) -> SignalStrength {
        self.strength
    }

    fn from_parts(coord: VoxelCoord, strength: SignalStrength) -> Self {
        Self { coord, strength }
    }
}

/// The axis-aligned bounding box of every coordinate present in a
/// [`VoxelMap`]. `None` for an empty map — there's nothing to bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundingBox {
    /// The corner with the smallest coordinate on each axis.
    pub min: VoxelCoord,
    /// The corner with the largest coordinate on each axis.
    pub max: VoxelCoord,
}

impl BoundingBox {
    /// The midpoint between [`BoundingBox::min`] and [`BoundingBox::max`].
    pub fn center(self) -> [f32; 3] {
        // Widen to i64 before adding: `min`/`max` are user-supplied
        // (e.g. from a CSV file) and can each be near `i32::MAX`/`MIN`,
        // where the sum would overflow `i32`.
        let center = [
            (self.min.x as i64 + self.max.x as i64) as f32 / 2.0,
            (self.min.y as i64 + self.max.y as i64) as f32 / 2.0,
            (self.min.z as i64 + self.max.z as i64) as f32 / 2.0,
        ];

        // Verifies the i64-widening above avoided i32 overflow.
        debug_assert!(
            center.iter().all(|c| c.is_finite()),
            "BoundingBox::center overflowed to a non-finite value for {self:?}"
        );

        center
    }

    /// Half the diagonal of the box — a sane "how far back does a
    /// camera need to be" measure for framing the whole thing.
    pub fn radius(self) -> f32 {
        let dx = (self.max.x as i64 - self.min.x as i64) as f32;
        let dy = (self.max.y as i64 - self.min.y as i64) as f32;
        let dz = (self.max.z as i64 - self.min.z as i64) as f32;

        let radius = (dx * dx + dy * dy + dz * dz).sqrt() / 2.0;

        // Verifies the i64-widening above avoided i32 overflow.
        debug_assert!(
            radius.is_finite(),
            "BoundingBox::radius overflowed to a non-finite value for {self:?}"
        );

        radius
    }
}

/// A sparse map of measured voxels, keyed by coordinate: pushing a
/// second reading at the same coordinate overwrites the first, so
/// "one voxel per location" is enforced by the structure itself.
#[derive(Clone, Debug, Default)]
pub struct VoxelMap {
    voxels: HashMap<VoxelCoord, SignalStrength>,
}

impl VoxelMap {
    /// Creates an empty map.
    pub fn new() -> Self {
        Self {
            voxels: HashMap::new(),
        }
    }

    /// Inserts `voxel`, overwriting any existing entry at the same coordinate.
    pub fn push(&mut self, voxel: Voxel) {
        self.voxels.insert(voxel.coord, voxel.strength());
    }

    /// The voxel at `coord`, if one has been pushed.
    pub fn get(&self, coord: VoxelCoord) -> Option<Voxel> {
        self.voxels
            .get(&coord)
            .map(|&strength| Voxel::from_parts(coord, strength))
    }

    /// Iterates over every voxel in the map, in arbitrary order.
    pub fn iter(&self) -> impl Iterator<Item = Voxel> + '_ {
        self.voxels
            .iter()
            .map(|(&coord, &strength)| Voxel::from_parts(coord, strength))
    }

    /// The number of voxels in the map.
    pub fn len(&self) -> usize {
        self.voxels.len()
    }

    /// Whether the map has no voxels.
    pub fn is_empty(&self) -> bool {
        self.voxels.is_empty()
    }

    /// The bounding box of all coordinates present, or `None` if the
    /// map is empty.
    pub fn bounding_box(&self) -> Option<BoundingBox> {
        let mut coords = self.voxels.keys();
        let first = *coords.next()?;
        let (mut min, mut max) = (first, first);

        for &c in coords {
            min.x = min.x.min(c.x);
            min.y = min.y.min(c.y);
            min.z = min.z.min(c.z);
            max.x = max.x.max(c.x);
            max.y = max.y.max(c.y);
            max.z = max.z.max(c.z);
        }

        Some(BoundingBox { min, max })
    }

    /// Writes this map to `path` as pretty-printed JSON.
    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), VoxelMapError> {
        let file = File::create(path)?;
        let mut writer = BufWriter::new(file);
        serde_json::to_writer_pretty(&mut writer, self).map_err(VoxelMapError::Encode)?;
        // `Ok` from `to_writer_pretty` only means the writes reached the
        // `BufWriter`, not disk. `BufWriter::drop` flushes but silently
        // discards any error (a well-known std footgun), which would
        // turn a real write failure into a false `Ok(())`. Flush
        // explicitly to surface it.
        writer.flush()?;
        Ok(())
    }

    /// Reads a map previously written by [`VoxelMap::save_to_file`].
    /// Duplicate coordinates in the file collapse to their last entry,
    /// same as calling [`VoxelMap::push`] repeatedly.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, VoxelMapError> {
        let path = path.as_ref();
        let len = std::fs::metadata(path)?.len();
        if len > MAX_JSON_BYTES {
            return Err(VoxelMapError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("JSON file too large ({len} bytes, max {MAX_JSON_BYTES})"),
            )));
        }
        let file = File::open(path)?;
        let limited = BufReader::new(file).take(MAX_JSON_BYTES + 1);
        serde_json::from_reader(limited).map_err(VoxelMapError::Decode)
    }

    /// Reads voxels from a CSV file with columns `x,y,z,strength_dbm`
    /// (one voxel per row). Equivalent to
    /// [`VoxelMap::load_from_csv_with_header`] with [`CsvHeader::Auto`]
    /// — prefer that method directly if the header's presence is known,
    /// since `Auto` can't always tell a header apart from a malformed row.
    pub fn load_from_csv(path: impl AsRef<Path>) -> Result<Self, VoxelMapError> {
        Self::load_from_csv_with_header(path, CsvHeader::Auto)
    }

    /// Reads voxels from a CSV file with columns `x,y,z,strength_dbm`
    /// (one voxel per row) — the interchange format a scanning process
    /// writes, so a scan can be replayed or inspected without that
    /// process still running. Duplicate coordinates collapse to their
    /// last occurrence, same as [`VoxelMap::push`].
    ///
    /// `header` controls how the first line is treated — see
    /// [`CsvHeader`]. Prefer [`CsvHeader::Present`]/[`CsvHeader::Absent`]
    /// over `Auto` whenever the file's shape is known, since `Auto`'s
    /// guess is inherently ambiguous.
    pub fn load_from_csv_with_header(
        path: impl AsRef<Path>,
        header: CsvHeader,
    ) -> Result<Self, VoxelMapError> {
        let file = File::open(path.as_ref())?;
        let len = file.metadata()?.len();
        Self::load_from_csv_file(file, len, header)
    }

    pub(crate) fn load_from_csv_file(
        file: File,
        len: u64,
        header: CsvHeader,
    ) -> Result<Self, VoxelMapError> {
        if len > MAX_CSV_BYTES {
            return Err(VoxelMapError::Csv(format!(
                "file too large ({len} bytes, max {MAX_CSV_BYTES})"
            )));
        }

        let mut contents = String::with_capacity(len as usize);
        file.take(MAX_CSV_BYTES + 1).read_to_string(&mut contents)?;
        if contents.len() as u64 > MAX_CSV_BYTES {
            return Err(VoxelMapError::Csv(format!(
                "file too large (>{MAX_CSV_BYTES} bytes)"
            )));
        }
        let mut map = VoxelMap::new();
        let mut seen_first_line = false;

        for (index, raw_line) in contents.lines().enumerate() {
            let line_number = index + 1;
            if line_number > MAX_CSV_ROWS {
                return Err(VoxelMapError::Csv(format!(
                    "too many rows (max {MAX_CSV_ROWS})"
                )));
            }

            let mut line = raw_line.trim();
            let is_first_line = !seen_first_line;
            if is_first_line {
                line = line.strip_prefix('\u{feff}').unwrap_or(line).trim();
            }

            if line.is_empty() {
                continue;
            }

            seen_first_line = true;

            if is_first_line && header.line_is_header(line) {
                continue;
            }

            let voxel = parse_csv_row(line)
                .map_err(|reason| VoxelMapError::Csv(format!("line {line_number}: {reason}")))?;

            map.push(voxel);
        }

        Ok(map)
    }

    /// Writes this map to `path` as CSV with an `x,y,z,strength_dbm`
    /// header — the same format [`VoxelMap::load_from_csv`] reads.
    pub fn save_to_csv(&self, path: impl AsRef<Path>) -> Result<(), VoxelMapError> {
        use std::fmt::Write as _;

        let mut contents = String::from("x,y,z,strength_dbm\n");

        for voxel in self.iter() {
            let _ = writeln!(
                contents,
                "{},{},{},{}",
                voxel.coord.x,
                voxel.coord.y,
                voxel.coord.z,
                voxel.strength().dbm()
            );
        }

        std::fs::write(path, contents)?;
        Ok(())
    }
}

/// How [`VoxelMap::load_from_csv_with_header`] should treat a CSV
/// file's first line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CsvHeader {
    /// Guess from content: if the first line's first field doesn't
    /// parse as an `i32` `x` coordinate — missing, non-numeric, or out
    /// of range — treat it as a header and skip it. Inherently
    /// ambiguous: a malformed first *data* row looks identical to a
    /// header and is silently skipped rather than reported as an
    /// error. Prefer [`CsvHeader::Present`]/[`CsvHeader::Absent`] when
    /// the file's shape is known, so a malformed row fails loudly.
    #[default]
    Auto,
    /// The first line is always a header; skip it unconditionally,
    /// without inspecting its content.
    Present,
    /// There is no header; every line, including the first, is parsed
    /// as a data row.
    Absent,
}

impl CsvHeader {
    /// Whether `line` (already known to be the file's first line)
    /// should be skipped as a header under this policy.
    fn line_is_header(self, line: &str) -> bool {
        match self {
            CsvHeader::Present => true,
            CsvHeader::Absent => false,
            CsvHeader::Auto => line
                .split(',')
                .next()
                .is_some_and(|field| field.trim().parse::<i32>().is_err()),
        }
    }
}

fn parse_csv_row(line: &str) -> Result<Voxel, String> {
    let fields: Vec<&str> = line.split(',').map(str::trim).collect();

    let [x, y, z, strength] = fields.as_slice() else {
        return Err(format!(
            "expected 4 columns (x,y,z,strength_dbm), found {}",
            fields.len()
        ));
    };

    let parse_i32 = |field: &str, name: &str| {
        field
            .parse::<i32>()
            .map_err(|_| format!("invalid {name} value {field:?}"))
    };
    let parse_f32 = |field: &str, name: &str| {
        let val = field
            .parse::<f32>()
            .map_err(|_| format!("invalid {name} value {field:?}"))?;
        if !val.is_finite() {
            return Err(format!("non-finite {name} value {field:?}"));
        }
        Ok(val)
    };

    let x = parse_i32(x, "x")?;
    let y = parse_i32(y, "y")?;
    let z = parse_i32(z, "z")?;
    let strength = parse_f32(strength, "strength_dbm")?;

    Ok(Voxel::new(VoxelCoord::new(x, y, z), strength))
}

// `VoxelMap` (de)serializes as a flat JSON array of `Voxel`s, not the
// internal `HashMap` directly: serde_json can't serialize a struct-keyed
// map, and a plain array lets internal storage change without breaking
// saved files.
impl Serialize for VoxelMap {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let voxels: Vec<Voxel> = self.iter().collect();
        voxels.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for VoxelMap {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct VoxelMapVisitor;

        impl<'de> serde::de::Visitor<'de> for VoxelMapVisitor {
            type Value = VoxelMap;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON array of Voxel entries")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut map = VoxelMap::new();
                let mut count = 0usize;
                while let Some(voxel) = seq.next_element::<Voxel>()? {
                    count += 1;
                    if count > MAX_VOXELS {
                        return Err(serde::de::Error::custom(format!(
                            "too many voxels in JSON map (max {MAX_VOXELS})"
                        )));
                    }
                    map.push(voxel);
                }
                Ok(map)
            }
        }

        deserializer.deserialize_seq(VoxelMapVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_strength_clamps_out_of_range_values() {
        assert_eq!(SignalStrength::from(0.0).dbm(), MAX_DBM);
        assert_eq!(SignalStrength::from(-1_000.0).dbm(), MIN_DBM);
        assert_eq!(SignalStrength::from(-50.0).dbm(), -50.0);
    }

    #[test]
    fn normalized_intensity_is_bounded_at_the_extremes() {
        assert_eq!(SignalStrength::from(MIN_DBM).normalized().value(), 0.0);
        assert_eq!(SignalStrength::from(MAX_DBM).normalized().value(), 1.0);
    }

    #[test]
    fn deserializing_out_of_range_dbm_still_clamps() {
        let strength: SignalStrength = serde_json::from_str("12.0").unwrap();
        assert_eq!(strength.dbm(), MAX_DBM);
    }

    #[test]
    fn distance_from_origin_does_not_overflow_on_extreme_coordinates() {
        let coord = VoxelCoord::new(i32::MAX, i32::MAX, i32::MAX);
        let distance = coord.distance_from_origin();

        assert!(distance.is_finite());
        assert!(distance > 0.0);
    }

    #[test]
    fn voxel_map_tracks_length_and_emptiness() {
        let mut map = VoxelMap::new();
        assert!(map.is_empty());

        map.push(Voxel::new(VoxelCoord::new(0, 0, 0), -50.0));

        assert_eq!(map.len(), 1);
        assert!(!map.is_empty());
    }

    #[test]
    fn pushing_the_same_coordinate_twice_overwrites_not_duplicates() {
        let mut map = VoxelMap::new();
        let coord = VoxelCoord::new(1, 2, 3);

        map.push(Voxel::new(coord, -80.0));
        map.push(Voxel::new(coord, -40.0));

        assert_eq!(map.len(), 1);
        assert_eq!(map.get(coord).unwrap().strength().dbm(), -40.0);
    }

    #[test]
    fn bounding_box_covers_all_pushed_coordinates() {
        let mut map = VoxelMap::new();
        map.push(Voxel::new(VoxelCoord::new(-3, 5, 0), -50.0));
        map.push(Voxel::new(VoxelCoord::new(2, -1, 7), -50.0));

        let bbox = map.bounding_box().unwrap();
        assert_eq!(bbox.min, VoxelCoord::new(-3, -1, 0));
        assert_eq!(bbox.max, VoxelCoord::new(2, 5, 7));
    }

    #[test]
    fn bounding_box_is_none_for_empty_map() {
        assert!(VoxelMap::new().bounding_box().is_none());
    }

    #[test]
    fn save_and_load_round_trips_through_json() {
        let mut map = VoxelMap::new();
        map.push(Voxel::new(VoxelCoord::new(1, 2, 3), -55.0));
        map.push(Voxel::new(VoxelCoord::new(-1, -2, -3), -80.0));

        let path =
            std::env::temp_dir().join(format!("net_rf_mapper_test_{}.json", std::process::id()));

        map.save_to_file(&path).unwrap();
        let loaded = VoxelMap::load_from_file(&path).unwrap();
        std::fs::remove_file(&path).ok();

        assert_eq!(loaded.len(), map.len());
        assert_eq!(
            loaded
                .get(VoxelCoord::new(1, 2, 3))
                .unwrap()
                .strength()
                .dbm(),
            -55.0
        );
    }

    #[test]
    fn load_from_file_reports_decode_not_encode_on_malformed_json() {
        let path = std::env::temp_dir().join(format!(
            "net_rf_mapper_test_bad_json_{}.json",
            std::process::id()
        ));
        std::fs::write(&path, "not valid json").unwrap();

        let result = VoxelMap::load_from_file(&path);
        std::fs::remove_file(&path).ok();

        assert!(matches!(result, Err(VoxelMapError::Decode(_))));
    }

    #[test]
    fn save_and_load_round_trips_through_csv() {
        let mut map = VoxelMap::new();
        map.push(Voxel::new(VoxelCoord::new(1, 2, 3), -55.0));
        map.push(Voxel::new(VoxelCoord::new(-1, -2, -3), -80.0));

        let path =
            std::env::temp_dir().join(format!("net_rf_mapper_test_{}.csv", std::process::id()));

        map.save_to_csv(&path).unwrap();
        let loaded = VoxelMap::load_from_csv(&path).unwrap();
        std::fs::remove_file(&path).ok();

        assert_eq!(loaded.len(), map.len());
        assert_eq!(
            loaded
                .get(VoxelCoord::new(1, 2, 3))
                .unwrap()
                .strength()
                .dbm(),
            -55.0
        );
    }

    #[test]
    fn load_from_csv_skips_a_header_row() {
        let path = std::env::temp_dir().join(format!(
            "net_rf_mapper_test_header_{}.csv",
            std::process::id()
        ));

        std::fs::write(&path, "x,y,z,strength_dbm\n1,2,3,-60.0\n").unwrap();
        let loaded = VoxelMap::load_from_csv(&path).unwrap();
        std::fs::remove_file(&path).ok();

        assert_eq!(loaded.len(), 1);
    }

    #[test]
    fn csv_header_absent_reports_a_malformed_first_row_instead_of_skipping_it() {
        let path = std::env::temp_dir().join(format!(
            "net_rf_mapper_test_absent_{}.csv",
            std::process::id()
        ));

        std::fs::write(&path, "not,a,number,here\n").unwrap(); // looks like a header to Auto
        let result = VoxelMap::load_from_csv_with_header(&path, CsvHeader::Absent);
        std::fs::remove_file(&path).ok();

        assert!(matches!(result, Err(VoxelMapError::Csv(_))));
    }

    #[test]
    fn csv_header_present_skips_the_first_line_unconditionally() {
        let path = std::env::temp_dir().join(format!(
            "net_rf_mapper_test_present_{}.csv",
            std::process::id()
        ));

        std::fs::write(&path, "1,2,3,-60.0\n4,5,6,-70.0\n").unwrap(); // first line looks like data
        let loaded = VoxelMap::load_from_csv_with_header(&path, CsvHeader::Present).unwrap();
        std::fs::remove_file(&path).ok();

        assert_eq!(loaded.len(), 1);
        assert!(loaded.get(VoxelCoord::new(1, 2, 3)).is_none());
        assert!(loaded.get(VoxelCoord::new(4, 5, 6)).is_some());
    }

    #[test]
    fn load_from_csv_reports_malformed_rows() {
        let path =
            std::env::temp_dir().join(format!("net_rf_mapper_test_bad_{}.csv", std::process::id()));

        std::fs::write(&path, "1,2,3\n").unwrap(); // missing strength column
        let result = VoxelMap::load_from_csv(&path);
        std::fs::remove_file(&path).ok();

        assert!(matches!(result, Err(VoxelMapError::Csv(_))));
    }

    #[test]
    fn load_from_csv_rejects_a_file_over_the_byte_cap_without_parsing_it() {
        let path = std::env::temp_dir().join(format!(
            "net_rf_mapper_test_oversized_{}.csv",
            std::process::id()
        ));

        std::fs::write(&path, vec![b'0'; MAX_CSV_BYTES as usize + 1]).unwrap();
        let result = VoxelMap::load_from_csv(&path);
        std::fs::remove_file(&path).ok();

        assert!(matches!(result, Err(VoxelMapError::Csv(_))));
    }

    #[test]
    fn load_from_csv_rejects_a_file_with_more_rows_than_the_cap() {
        let path = std::env::temp_dir().join(format!(
            "net_rf_mapper_test_too_many_rows_{}.csv",
            std::process::id()
        ));

        std::fs::write(&path, "0,0,0,0\n".repeat(MAX_CSV_ROWS + 1)).unwrap();
        let result = VoxelMap::load_from_csv_with_header(&path, CsvHeader::Absent);
        std::fs::remove_file(&path).ok();

        assert!(matches!(result, Err(VoxelMapError::Csv(_))));
    }

    #[test]
    fn load_from_csv_rejects_non_finite_strength_and_strips_utf8_bom() {
        let path_nan =
            std::env::temp_dir().join(format!("net_rf_mapper_test_nan_{}.csv", std::process::id()));
        std::fs::write(&path_nan, "0,0,0,NaN\n").unwrap();
        assert!(matches!(
            VoxelMap::load_from_csv(&path_nan),
            Err(VoxelMapError::Csv(_))
        ));
        std::fs::remove_file(&path_nan).ok();

        let path_bom =
            std::env::temp_dir().join(format!("net_rf_mapper_test_bom_{}.csv", std::process::id()));
        std::fs::write(&path_bom, "\u{feff}1,2,3,-55\n").unwrap();
        let map = VoxelMap::load_from_csv_with_header(&path_bom, CsvHeader::Auto).unwrap();
        std::fs::remove_file(&path_bom).ok();
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn streaming_json_deserializer_round_trips_and_handles_empty() {
        let map: VoxelMap = serde_json::from_str("[]").unwrap();
        assert!(map.is_empty());

        let mut src = VoxelMap::new();
        src.push(Voxel::new(VoxelCoord::new(1, 2, 3), -60.0));
        let json = serde_json::to_string(&src).unwrap();
        let decoded: VoxelMap = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(
            decoded
                .get(VoxelCoord::new(1, 2, 3))
                .unwrap()
                .strength()
                .dbm(),
            -60.0
        );
    }
}
