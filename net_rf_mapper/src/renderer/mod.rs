//! Windowing, camera, and GPU rendering for displaying a
//! [`VoxelMap`](crate::voxel::VoxelMap).

pub mod app;
pub mod camera;
pub mod config;
pub mod geometry;
mod legend;
pub mod pipeline;
pub mod state;

pub use app::{LiveSensorConfig, run, run_with_sensor};
pub use camera::Camera;
pub use config::{Antialiasing, RenderConfig};
pub use state::State;
