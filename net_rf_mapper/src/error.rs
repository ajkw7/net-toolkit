//! Centralized error types for the crate's public API, so callers
//! don't need to depend on `anyhow` themselves to handle failures.

use thiserror::Error;

/// Errors from saving or loading a [`VoxelMap`](crate::voxel::VoxelMap).
///
/// Marked `#[non_exhaustive]`: new failure modes (e.g. a future binary
/// format) can be added later without that being a breaking change
/// for anyone matching on this type.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VoxelMapError {
    /// The underlying file couldn't be read or written.
    #[error("failed to read or write the voxel map file")]
    Io(#[from] std::io::Error),

    /// The voxel map couldn't be serialized to its on-disk format.
    #[error("failed to serialize the voxel map: {0}")]
    Encode(serde_json::Error),

    /// The on-disk data isn't a valid voxel map.
    #[error("failed to deserialize the voxel map: {0}")]
    Decode(serde_json::Error),

    /// The CSV content didn't match the expected `x,y,z,strength_dbm`
    /// shape.
    #[error("malformed CSV: {0}")]
    Csv(String),
}

/// Errors from initializing or running the GPU renderer.
///
/// Marked `#[non_exhaustive]` for the same reason as [`VoxelMapError`]
/// — GPU failure modes vary by backend/driver and this list isn't
/// meant to be exhaustively matched by downstream code. The GPU-setup
/// variants below carry a rendered message rather than a `wgpu` or
/// `anyhow` type, so callers can distinguish and log them without
/// depending on either crate themselves.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RendererError {
    /// The OS windowing system rejected window creation.
    #[error("failed to create window")]
    WindowCreation(#[from] winit::error::OsError),

    /// The `winit` event loop couldn't be started or exited abnormally.
    #[error("failed to start or run the event loop")]
    EventLoop(#[from] winit::error::EventLoopError),

    /// The GPU surface couldn't be created for the window.
    #[error("failed to create rendering surface: {0}")]
    SurfaceCreation(String),

    /// No GPU adapter met the renderer's requirements.
    #[error("no compatible GPU adapter found: {0}")]
    AdapterNotFound(String),

    /// The adapter was found but device/queue creation failed.
    #[error("failed to acquire GPU device: {0}")]
    DeviceRequestFailed(String),

    /// The surface reported no usable format/present-mode
    /// capabilities.
    #[error("surface reported no supported capabilities: {0}")]
    SurfaceCapabilitiesUnavailable(String),

    /// The acquired surface texture failed validation and was
    /// discarded.
    #[error("surface texture validation failed")]
    SurfaceValidationFailed,
}

/// Errors from reading a live [`Sensor`](crate::sensor::Sensor).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SensorError {
    /// No sensor hardware is connected/configured. This is the
    /// expected, non-exceptional result of [`NullSensor`](crate::sensor::NullSensor)
    /// — callers should treat it as "fall back to the next data
    /// source," not as a failure to log or alarm on.
    #[error("no sensor connected")]
    Unavailable,

    /// The sensor was connected but a read from it failed.
    #[error("sensor read failed: {0}")]
    ReadFailed(String),
}
