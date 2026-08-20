//! GPU vertex/instance types and the cube mesh voxels are rendered as.

use bytemuck::{Pod, Zeroable};

use crate::voxel::VoxelMap;

/// A single cube-mesh vertex, shared by every voxel instance.
#[repr(C)]
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
pub struct Vertex {
    /// Position in model space.
    pub position: [f32; 3],
}

impl Vertex {
    pub(crate) fn layout() -> wgpu::VertexBufferLayout<'static> {
        wgpu::VertexBufferLayout {
            array_stride: std::mem::size_of::<Vertex>() as wgpu::BufferAddress,

            step_mode: wgpu::VertexStepMode::Vertex,

            attributes: &[wgpu::VertexAttribute {
                offset: 0,
                shader_location: 0,
                format: wgpu::VertexFormat::Float32x3,
            }],
        }
    }
}

/// The 8 corner vertices of a unit cube centered on the origin.
pub const CUBE_VERTICES: [Vertex; 8] = [
    Vertex {
        position: [-0.5, -0.5, 0.5],
    },
    Vertex {
        position: [0.5, -0.5, 0.5],
    },
    Vertex {
        position: [0.5, 0.5, 0.5],
    },
    Vertex {
        position: [-0.5, 0.5, 0.5],
    },
    Vertex {
        position: [-0.5, -0.5, -0.5],
    },
    Vertex {
        position: [0.5, -0.5, -0.5],
    },
    Vertex {
        position: [0.5, 0.5, -0.5],
    },
    Vertex {
        position: [-0.5, 0.5, -0.5],
    },
];

/// Triangle indices into [`CUBE_VERTICES`] forming the cube's 12
/// triangles.
pub const CUBE_INDICES: [u16; 36] = [
    0, 1, 2, 0, 2, 3, 1, 5, 6, 1, 6, 2, 5, 4, 7, 5, 7, 6, 4, 0, 3, 4, 3, 7, 3, 2, 6, 3, 6, 7, 4, 5,
    1, 4, 1, 0,
];

/// Per-voxel instance data: grid position and normalized signal
/// strength.
#[repr(C)]
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
pub struct Instance {
    /// The voxel's world-space position.
    pub position: [f32; 3],

    /// Normalized signal value for GPU rendering. Always in `[0, 1]`
    /// because it's produced from `Intensity`, which enforces that
    /// range at construction.
    pub strength: f32,
}

impl Instance {
    pub(crate) fn layout() -> wgpu::VertexBufferLayout<'static> {
        wgpu::VertexBufferLayout {
            array_stride: std::mem::size_of::<Instance>() as wgpu::BufferAddress,

            step_mode: wgpu::VertexStepMode::Instance,

            attributes: &[
                wgpu::VertexAttribute {
                    offset: 0,
                    shader_location: 1,
                    format: wgpu::VertexFormat::Float32x3,
                },
                wgpu::VertexAttribute {
                    offset: 12,
                    shader_location: 2,
                    format: wgpu::VertexFormat::Float32,
                },
            ],
        }
    }
}

/// Builds one GPU instance per voxel in the map, including
/// zero-intensity ("dead zone") voxels. Those are deliberately not
/// filtered out: a coverage map's whole purpose is to show where
/// signal is *absent*, and culling them would make "confirmed no
/// signal" visually indistinguishable from "never measured" — a real
/// loss of information, not just an optimization.
pub fn build_instances(map: &VoxelMap) -> Vec<Instance> {
    map.iter()
        .map(|voxel| Instance {
            position: voxel.coord.as_f32(),
            strength: voxel.strength().normalized().value(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::voxel::{Voxel, VoxelCoord};

    #[test]
    fn zero_intensity_voxels_are_still_rendered() {
        let mut map = VoxelMap::new();
        // MIN_DBM normalizes to exactly 0.0 intensity — still expected
        // to produce an instance, just with strength 0.0.
        map.push(Voxel::new(
            VoxelCoord::new(0, 0, 0),
            crate::voxel::map::MIN_DBM,
        ));
        map.push(Voxel::new(
            VoxelCoord::new(1, 1, 1),
            crate::voxel::map::MAX_DBM,
        ));

        let instances = build_instances(&map);

        // `VoxelMap` iterates a `HashMap` internally, so instance
        // order isn't guaranteed to match insertion order — check by
        // value instead of by index.
        assert_eq!(instances.len(), 2);
        assert!(instances.iter().any(|i| i.strength == 0.0));
        assert!(instances.iter().any(|i| i.strength == 1.0));
    }

    #[test]
    fn instance_count_matches_voxel_count() {
        let mut map = VoxelMap::new();
        for i in 0..5 {
            map.push(Voxel::new(VoxelCoord::new(i, 0, 0), -50.0));
        }

        assert_eq!(build_instances(&map).len(), map.len());
    }
}
