//! `net_rf_mapper` renders a sparse 3D grid of RF signal-strength
//! readings as a colored voxel cube, using `wgpu` for GPU rendering
//! and `winit` for windowing.
//!
//! # Quick start
//!
//! ```no_run
//! use net_rf_mapper::{RenderConfig, Voxel, VoxelCoord, VoxelMap, renderer};
//!
//! fn main() -> Result<(), net_rf_mapper::RendererError> {
//!     // Coordinates are integer grid cells; strength (dBm) is clamped on construction.
//!     let mut map = VoxelMap::new();
//!     map.push(Voxel::new(VoxelCoord::new(0, 0, 0), -40.0));
//!     map.push(Voxel::new(VoxelCoord::new(1, 0, 0), -65.0));
//!
//!     renderer::run(map, "My RF Map", RenderConfig::default())?;
//!     Ok(())
//! }
//! ```
//!
//! # How the pieces fit together
//!
//! - [`voxel::VoxelMap`] is the data: a sparse, coordinate-deduplicated
//!   set of [`voxel::Voxel`] readings, persisted via
//!   [`voxel::VoxelMap::save_to_file`]/[`voxel::VoxelMap::load_from_file`]
//!   (JSON, exact round-trip) or
//!   [`voxel::VoxelMap::save_to_csv`]/[`voxel::VoxelMap::load_from_csv`]
//!   (plain `x,y,z,strength_dbm` rows — the format an external scanner
//!   would write).
//! - [`sensor::Sensor`] is the extension point for live hardware: this
//!   crate ships no dedicated-scanner driver, only [`sensor::NullSensor`]
//!   ("no sensor connected") and [`sensor::WifiRssiSensor`] (the host
//!   OS's own Wi-Fi signal strength, at one fixed coordinate). Implement
//!   `Sensor` for real hardware to prefer live readings over recorded data.
//! - [`renderer::run`] opens a window and renders a [`voxel::VoxelMap`]
//!   until closed, auto-framing the camera to the data on load;
//!   [`renderer::run_with_sensor`] also re-polls a live [`sensor::Sensor`]
//!   at a fixed interval, pushing fresh readings to the GPU as they
//!   arrive. Camera defaults to orbit (left-drag, scroll to zoom); `F`
//!   toggles free-fly (mouse-look with cursor grabbed, WASD + Space /
//!   Left-Shift to move, scroll to adjust fly speed).
//!   [`renderer::RenderConfig`] controls clear color and antialiasing.
//! - Errors are centralized in [`error`]: [`RendererError`] for
//!   windowing/GPU failures, [`VoxelMapError`] for save/load failures,
//!   [`SensorError`] for sensor reads — none require callers to depend
//!   on `anyhow`.
//!
//! See `examples/viewer.rs` for a runnable program, including a
//! sensor → recorded-CSV → synthetic-demo fallback chain.

#![warn(missing_docs)]

pub mod error;
pub mod renderer;
pub mod sensor;
pub mod voxel;

pub use error::{RendererError, SensorError, VoxelMapError};
pub use renderer::{Antialiasing, RenderConfig};
pub use sensor::{FileTailSensor, NullSensor, Sensor, WifiRssiSensor};
pub use voxel::{BoundingBox, CsvHeader, Intensity, SignalStrength, Voxel, VoxelCoord, VoxelMap};
