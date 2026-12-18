use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Parser;
use net_rf_mapper::{
    CsvHeader, FileTailSensor, NullSensor, RenderConfig, Sensor, SensorError, Voxel, VoxelCoord,
    VoxelMap,
    renderer::{self, LiveSensorConfig},
};

/// How often to re-poll the sensor once the renderer is running. Only
/// matters once [`NullSensor`] is swapped for a real driver — against
/// `NullSensor` itself, every poll is a harmless no-op.
const SENSOR_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Demo viewer for `net_rf_mapper`. Shows a live sensor reading if one's
/// wired in, otherwise falls back to recorded samples, otherwise a
/// synthetic demo sphere — see `load_map` for the full priority order.
#[derive(Parser, Debug)]
#[command(name = "viewer", version, author)]
struct Args {
    /// CSV file of recorded samples to load if no live sensor is
    /// available. Must have a header row (matching what
    /// `VoxelMap::save_to_csv` writes).
    #[arg(long, default_value = "data/samples.csv")]
    samples: PathBuf,

    /// Treat this CSV file as a live sensor: an external scanning
    /// process is expected to append/rewrite rows to it, and this
    /// viewer re-reads it every `SENSOR_POLL_INTERVAL` — see
    /// `net_rf_mapper::FileTailSensor`. Without this flag, the viewer
    /// falls back to `--samples` or synthetic demo data.
    #[arg(long, value_name = "FILE")]
    sensor_file: Option<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();

    let args = Args::parse();

    let mut sensor: Box<dyn Sensor> = match &args.sensor_file {
        Some(path) => Box::new(FileTailSensor::new(path)),
        None => Box::new(NullSensor),
    };

    let samples_path = if args.samples.exists() {
        args.samples.clone()
    } else {
        let fallback = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/samples.csv");
        if args.samples == Path::new("data/samples.csv") && fallback.exists() {
            fallback
        } else {
            args.samples.clone()
        }
    };
    let (map, window_title) = load_map(sensor.as_mut(), &samples_path)?;

    println!("starting renderer with {} voxels", map.len());

    renderer::run_with_sensor(
        map,
        &window_title,
        RenderConfig::default(),
        Some(LiveSensorConfig {
            sensor,
            poll_interval: SENSOR_POLL_INTERVAL,
        }),
    )?;

    println!("renderer exited");

    Ok(())
}

/// Chooses what data to show first: a live sensor reading, else recorded
/// samples, else a synthetic demo sphere. Returns the map alongside a
/// window title that keeps demo mode visibly obvious.
fn load_map(sensor: &mut dyn Sensor, samples_path: &Path) -> anyhow::Result<(VoxelMap, String)> {
    match sensor.scan() {
        Ok(map) => {
            println!("loaded {} voxels live from sensor", map.len());
            return Ok((map, "Net RF Mapper — Live".to_owned()));
        }
        Err(SensorError::Unavailable) => {} // fall through to the next data source
        Err(err) => return Err(err.into()),
    }

    if file_is_non_empty(samples_path) {
        println!("loading recorded samples: {}", samples_path.display());
        // `--samples` follows save_to_csv's convention of always writing
        // a header, so it's known present, not guessed.
        let map = VoxelMap::load_from_csv_with_header(samples_path, CsvHeader::Present)?;
        return Ok((map, "Net RF Mapper — Recorded Data".to_owned()));
    }

    print_demo_banner();
    Ok((
        synthetic_demo_map(),
        "Net RF Mapper — DEMO DATA (not a real scan)".to_owned(),
    ))
}

fn file_is_non_empty(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|metadata| metadata.is_file() && metadata.len() > 0)
        .unwrap_or(false)
}

fn print_demo_banner() {
    println!("================================================================");
    println!("  NO SENSOR CONNECTED AND NO RECORDED SAMPLES FOUND");
    println!("  Showing SYNTHETIC DEMO DATA — this is not a real RF scan.");
    println!("================================================================");
}

/// A sphere of synthetic readings falling off with distance from the
/// origin, used when there's no sensor and no recorded data.
fn synthetic_demo_map() -> VoxelMap {
    let mut map = VoxelMap::new();

    for x in -5..=5 {
        for y in -5..=5 {
            for z in -5..=5 {
                let coord = VoxelCoord::new(x, y, z);
                let dbm = -30.0 - coord.distance_from_origin() * 5.0;

                map.push(Voxel::new(coord, dbm));
            }
        }
    }

    map
}
