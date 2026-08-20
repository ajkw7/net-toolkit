# net_rf_mapper

Renders a sparse 3D grid of RF signal-strength readings as a colored
voxel cube — strong signal reads warm/red, weak signal reads
cool/blue, using GPU rendering (`wgpu`) and windowing (`winit`).

## Quick start

```rust
use net_rf_mapper::{RenderConfig, Voxel, VoxelCoord, VoxelMap, renderer};

let mut map = VoxelMap::new();
map.push(Voxel::new(VoxelCoord::new(0, 0, 0), -40.0));
map.push(Voxel::new(VoxelCoord::new(1, 0, 0), -65.0));

renderer::run(map, "My RF Map", RenderConfig::default())?;
```

Or run the bundled example, which loads real data if it can find any
and falls back to a synthetic demo sphere if not:

```sh
cargo run --example viewer
```

**Controls:** left-click-drag to orbit, scroll to zoom. Press `F` to
switch to free-fly mode — the cursor locks and hides, mouse motion
looks around, `WASD` plus `Space`/`Left Shift` fly up/down, and scroll
adjusts fly speed instead of zooming. Press `F` again to go back to
orbit. Press `R` at any time to reframe the camera on the loaded data
— free-fly has no bounds, so this is the way back if you've flown off
into the void. The camera auto-frames to whatever data is loaded on
startup, in either mode.

## Data model

- **`VoxelCoord`** — an integer `(x, y, z)` grid cell.
- **`SignalStrength`** — a dBm reading, always clamped into a valid
  range (`MIN_DBM..=MAX_DBM` in `src/voxel/map.rs`) at construction —
  invalid values can't exist once you hold one.
- **`VoxelMap`** — a sparse map keyed by coordinate. Pushing a second
  reading at an already-used coordinate overwrites it rather than
  creating a duplicate.

## Data sources

`VoxelMap` can be built up in memory, or loaded/saved two ways:

| Format | Methods | Use case |
|---|---|---|
| JSON | `save_to_file` / `load_from_file` | The app's own native format — exact round-trip, prefer this for saved sessions. |
| CSV | `save_to_csv` / `load_from_csv` / `load_from_csv_with_header` | Plain `x,y,z,strength_dbm` rows — the interchange format an external scanning process writes. `load_from_csv` guesses whether the first line is a header; `load_from_csv_with_header` takes an explicit [`CsvHeader`](src/voxel/map.rs) instead of guessing. |

`examples/viewer.rs` demonstrates a full priority chain: live
[`Sensor`](src/sensor.rs) reading, then `data/samples.csv` if present
and non-empty, then a clearly-labeled synthetic demo (visible both on
the console and in the window title, so it's never mistaken for real
data).

## Live sensor hardware

This crate has no built-in driver for any specific RF scanning
hardware — it can't know what you have. `Sensor` is the trait a real
driver implements:

```rust
use net_rf_mapper::{Sensor, SensorError, VoxelMap};

struct MyScanner { /* device handle, port, etc. */ }

impl Sensor for MyScanner {
    fn scan(&mut self) -> Result<VoxelMap, SensorError> {
        // talk to hardware, build a VoxelMap
        todo!()
    }
}
```

`NullSensor` (the shipped default) always returns
`SensorError::Unavailable` — that's the correct, honest behavior for
an environment with no driver wired in, not a placeholder to silence.

Swap in a real driver and pass it to
[`renderer::run_with_sensor`](src/renderer/app.rs) to have the
renderer re-poll it at a fixed interval and push fresh readings to the
GPU as they arrive, instead of showing one static snapshot —
`examples/viewer.rs` is wired up this way already, so a real `Sensor`
implementation there starts updating live with no further changes.

## Rendering configuration

`RenderConfig` controls the clear color and antialiasing:

```rust
use net_rf_mapper::{Antialiasing, RenderConfig};

let config = RenderConfig {
    antialiasing: Antialiasing::Msaa4x,
    ..RenderConfig::default()
};
```

## Errors

All fallible public APIs return crate-specific, `#[non_exhaustive]`
error types rather than `anyhow::Error`, so consuming code isn't
forced to depend on `anyhow` itself:

- `RendererError` — window/event-loop/GPU setup and render-time
  failures, as separate variants (surface creation, adapter, device,
  capabilities, validation) so callers can distinguish which step
  failed
- `VoxelMapError` — file I/O / (de)serialization / malformed CSV
- `SensorError` — sensor read failures (including "no sensor
  connected")

## Project layout

```
Cargo.toml
data/samples.csv       recorded sensor data (empty by default)
examples/viewer.rs      runnable example with the sensor→CSV→demo fallback chain
shaders/voxel.wgsl      vertex/fragment shader
src/
  lib.rs                 crate docs and public re-exports
  error.rs                RendererError / VoxelMapError / SensorError
  sensor.rs               Sensor trait + NullSensor
  voxel/
    map.rs                 VoxelMap, Voxel, SignalStrength, BoundingBox
  renderer/
    app.rs                  winit ApplicationHandler, input handling,
                              live-sensor polling, orbit/free-fly toggle
    camera.rs                Camera: orbit/zoom, free-fly look/fly, auto-framing
    config.rs                 RenderConfig, Antialiasing
    geometry.rs                cube mesh, per-voxel instance data
    pipeline.rs                 wgpu render pipeline, depth/MSAA targets
    state.rs                     GPU resource ownership, per-frame render
```

## Testing

```sh
cargo test
```

Unit tests live alongside the code they cover (`#[cfg(test)] mod
tests` in each file) rather than in a separate integration-test tree,
since most of what's tested here is single-module invariants (clamping
ranges, camera math, CSV parsing) rather than cross-module behavior.