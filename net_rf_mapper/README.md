# net_rf_mapper

Renders a sparse 3D grid of RF signal-strength readings as colored voxels (warm/red = strong, cool/blue = weak) using `wgpu` and `winit`.

## Quick start

```rust
use net_rf_mapper::{RenderConfig, Voxel, VoxelCoord, VoxelMap, renderer};

let mut map = VoxelMap::new();
map.push(Voxel::new(VoxelCoord::new(0, 0, 0), -40.0));
map.push(Voxel::new(VoxelCoord::new(1, 0, 0), -65.0));

renderer::run(map, "My RF Map", RenderConfig::default())?;
```

Run the example viewer (`Sensor` -> `data/samples.csv` -> synthetic demo sphere):

```sh
cargo run --example viewer
```

**Controls**: left-drag orbits, scroll zooms/adjusts fly speed, `F` toggles free-fly (`WASD` + `Space`/`Left Shift`, captures cursor), `R` reframes loaded data.

## Data model and hardware

- `VoxelCoord`: integer `(x, y, z)` cell.
- `SignalStrength`: dBm value clamped to valid range on construction.
- `VoxelMap`: sparse coordinate-keyed map (later pushes overwrite earlier readings at the same cell), with JSON (`save_to_file` / `load_from_file`) and CSV (`save_to_csv` / `load_from_csv` / `load_from_csv_with_header`, columns `x,y,z,strength_dbm`) persistence.
- **Hardware integration**: implement [`Sensor`](src/sensor.rs) and pass it to [`renderer::run_with_sensor`](src/renderer/app.rs) to stream live updates (`NullSensor` returns `SensorError::Unavailable`). Typed errors: `RendererError`, `VoxelMapError`, `SensorError`.

## Testing

```sh
cargo test -p net_rf_mapper
```
