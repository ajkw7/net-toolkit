//! Voxel data types: coordinates, clamped signal strength, and the
//! sparse [`VoxelMap`] with JSON/CSV persistence.

/// Voxel coordinates, signal strength, and the [`VoxelMap`] container.
pub mod map;

pub use map::{BoundingBox, CsvHeader, Intensity, SignalStrength, Voxel, VoxelCoord, VoxelMap};
