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
//!     // Build a map of readings. Coordinates are integer grid cells;
//!     // strength is in dBm and is clamped into a valid range on
//!     // construction.
//!     let mut map = VoxelMap::new();
//!     map.push(Voxel::new(VoxelCoord::new(0, 0, 0), -40.0));
//!     map.push(Voxel::new(VoxelCoord::new(1, 0, 0), -65.0));
//!
//!     // Opens a window and runs until the user closes it.
//!     renderer::run(map, "My RF Map", RenderConfig::default())?;
//!     Ok(())
//! }
//! ```
//!
//! # How the pieces fit together
//!
//! - [`voxel::VoxelMap`] is the data: a sparse, coordinate-deduplicated
//!   set of [`voxel::Voxel`] readings. It can be built up in memory,
//!   or persisted with [`voxel::VoxelMap::save_to_file`] /
//!   [`voxel::VoxelMap::load_from_file`] (JSON, exact round-trip) and
//!   [`voxel::VoxelMap::save_to_csv`] / [`voxel::VoxelMap::load_from_csv`]
//!   (plain `x,y,z,strength_dbm` rows — the format an external
//!   scanning process would write).
//! - [`sensor::Sensor`] is the extension point for live hardware: this
//!   crate ships no driver for dedicated RF-scanning hardware, only
//!   [`sensor::NullSensor`] (honestly reports "no sensor connected")
//!   and [`sensor::WifiRssiSensor`] (a real one needing no special
//!   hardware — the host OS's own Wi-Fi signal-strength reporting,
//!   placed at one fixed coordinate). Implement `Sensor` yourself for
//!   anything else to prefer live readings over recorded data.
//! - [`renderer::run`] opens a window and renders a [`voxel::VoxelMap`]
//!   until closed, auto-framing the camera to the data on load;
//!   [`renderer::run_with_sensor`] does the same but also re-polls a
//!   live [`sensor::Sensor`] at a fixed interval, pushing fresh
//!   readings to the GPU as they arrive. Camera controls default to
//!   orbit (left-click-drag, scroll to zoom); pressing `F` switches to
//!   free-fly (mouse-look with the cursor grabbed, WASD + Space /
//!   Left-Shift to move, scroll to adjust fly speed) and back.
//!   [`renderer::RenderConfig`] controls the clear color and
//!   antialiasing.
//! - Errors are centralized in [`error`]: [`RendererError`] for
//!   windowing/GPU failures, [`VoxelMapError`] for save/load failures,
//!   [`SensorError`] for sensor reads. None of them require callers to
//!   depend on `anyhow`.
//!
//! See `examples/viewer.rs` for a complete runnable program, including
//! a sensor → recorded-CSV → synthetic-demo data source fallback
//! chain.

#![warn(missing_docs)]

pub mod error;
pub mod renderer;
pub mod sensor;
pub mod voxel;

pub use error::{RendererError, SensorError, VoxelMapError};
pub use renderer::{Antialiasing, RenderConfig};
pub use sensor::{FileTailSensor, NullSensor, Sensor, WifiRssiSensor};
pub use voxel::{BoundingBox, CsvHeader, Intensity, SignalStrength, Voxel, VoxelCoord, VoxelMap};
