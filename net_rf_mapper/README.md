# net_rf_mapper

Renders a sparse 3D grid of RF signal-strength readings as a colored
voxel cube — strong signal reads warm/red, weak reads cool/blue — using
GPU rendering (`wgpu`) and windowing (`winit`).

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

**Controls:** left-drag to orbit, scroll to zoom. `F` toggles free-fly
(cursor grabbed, mouse-look, `WASD` + `Space`/`Left Shift` to move,
scroll adjusts fly speed). `R` reframes the camera on the loaded data at
any time — useful since free-fly has no bounds.

## Data model

- **`VoxelCoord`** — an integer `(x, y, z)` grid cell.
- **`SignalStrength`** — a dBm reading, clamped into a valid range at
  construction.
- **`VoxelMap`** — a sparse map keyed by coordinate; pushing a second
  reading at an already-used coordinate overwrites it.

## Data sources

| Format | Methods | Use case |
| --- | --- | --- |
| JSON | `save_to_file` / `load_from_file` | Exact round-trip, this crate's own format. |
| CSV | `save_to_csv` / `load_from_csv` / `load_from_csv_with_header` | Plain `x,y,z,strength_dbm` rows, the interchange format an external scanner writes. |

`examples/viewer.rs` demonstrates the full priority chain: live
[`Sensor`](src/sensor.rs) reading, then `data/samples.csv` if present,
then a synthetic demo (labeled as such in both the console and the
window title).

## Live sensor hardware

No built-in driver for any specific RF scanning hardware ships here —
implement [`Sensor`](src/sensor.rs) for real hardware:

```rust
use net_rf_mapper::{Sensor, SensorError, VoxelMap};

struct MyScanner { /* device handle, port, etc. */ }

impl Sensor for MyScanner {
    fn scan(&mut self) -> Result<VoxelMap, SensorError> {
        todo!() // talk to hardware, build a VoxelMap
    }
}
```

`NullSensor` (the shipped default) always returns
`SensorError::Unavailable` rather than faking a connection. Pass a real
`Sensor` to [`renderer::run_with_sensor`](src/renderer/app.rs) to
re-poll it at a fixed interval and push fresh readings to the GPU.

## Errors

`RendererError` (window/GPU setup and render-time failures),
`VoxelMapError` (file I/O / malformed CSV), `SensorError` (sensor read
failures) — crate-specific types so callers don't need `anyhow`.

## Testing

```sh
cargo test
```

Unit tests live inline (`#[cfg(test)] mod tests` per file).
