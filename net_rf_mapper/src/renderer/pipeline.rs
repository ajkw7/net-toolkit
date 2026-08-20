//! Depth/MSAA render targets and the wgpu render pipeline for drawing
//! voxels.

use super::geometry::{Instance, Vertex};

pub(crate) struct DepthTexture {
    /// View onto the depth texture, bound as the pipeline's depth
    /// attachment.
    pub view: wgpu::TextureView,
    sample_count: u32,
}

impl DepthTexture {
    /// Single source of truth for the depth format, so the texture and
    /// the pipeline's `DepthStencilState` can never disagree about it.
    pub const FORMAT: wgpu::TextureFormat = wgpu::TextureFormat::Depth24Plus;

    pub fn new(
        device: &wgpu::Device,
        config: &wgpu::SurfaceConfiguration,
        sample_count: u32,
    ) -> Self {
        let texture = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("Depth Texture"),

            size: wgpu::Extent3d {
                width: config.width,

                height: config.height,

                depth_or_array_layers: 1,
            },

            mip_level_count: 1,

            sample_count,

            dimension: wgpu::TextureDimension::D2,

            format: Self::FORMAT,

            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,

            view_formats: &[],
        });

        Self {
            view: texture.create_view(&wgpu::TextureViewDescriptor::default()),
            sample_count,
        }
    }

    /// Recreates the depth texture at `config`'s new size, keeping the
    /// same sample count.
    pub fn resize(&mut self, device: &wgpu::Device, config: &wgpu::SurfaceConfiguration) {
        *self = Self::new(device, config, self.sample_count);
    }
}

/// An offscreen multisampled color target. `view` is `None` when
/// antialiasing is off, so render code checks this instead of
/// separately tracking and comparing a sample count.
pub(crate) struct MsaaTarget {
    pub view: Option<wgpu::TextureView>,
    sample_count: u32,
}

impl MsaaTarget {
    /// Creates an MSAA color target sized to `config`; `view` is
    /// `None` if `sample_count` is `1`.
    pub fn new(
        device: &wgpu::Device,
        config: &wgpu::SurfaceConfiguration,
        sample_count: u32,
    ) -> Self {
        let view = (sample_count > 1).then(|| {
            let texture = device.create_texture(&wgpu::TextureDescriptor {
                label: Some("MSAA Color Target"),

                size: wgpu::Extent3d {
                    width: config.width,

                    height: config.height,

                    depth_or_array_layers: 1,
                },

                mip_level_count: 1,

                sample_count,

                dimension: wgpu::TextureDimension::D2,

                format: config.format,

                usage: wgpu::TextureUsages::RENDER_ATTACHMENT,

                view_formats: &[],
            });

            texture.create_view(&wgpu::TextureViewDescriptor::default())
        });

        Self { view, sample_count }
    }

    /// Recreates the target at `config`'s new size, keeping the same
    /// sample count.
    pub fn resize(&mut self, device: &wgpu::Device, config: &wgpu::SurfaceConfiguration) {
        *self = Self::new(device, config, self.sample_count);
    }
}

pub(crate) fn create(
    device: &wgpu::Device,

    shader: &wgpu::ShaderModule,

    camera_layout: &wgpu::BindGroupLayout,

    format: wgpu::TextureFormat,

    sample_count: u32,
) -> wgpu::RenderPipeline {
    let layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
        label: Some("Voxel Pipeline Layout"),

        bind_group_layouts: &[Some(camera_layout)],

        immediate_size: 0,
    });

    device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
        label: Some("Voxel Pipeline"),

        layout: Some(&layout),

        vertex: wgpu::VertexState {
            module: shader,

            entry_point: Some("vs_main"),

            buffers: &[Some(Vertex::layout()), Some(Instance::layout())],

            compilation_options: Default::default(),
        },

        fragment: Some(wgpu::FragmentState {
            module: shader,

            entry_point: Some("fs_main"),

            targets: &[Some(wgpu::ColorTargetState {
                format,

                blend: Some(wgpu::BlendState::REPLACE),

                write_mask: wgpu::ColorWrites::ALL,
            })],

            compilation_options: Default::default(),
        }),

        primitive: wgpu::PrimitiveState::default(),

        depth_stencil: Some(wgpu::DepthStencilState {
            format: DepthTexture::FORMAT,

            depth_write_enabled: Some(true),

            depth_compare: Some(wgpu::CompareFunction::Less),

            stencil: Default::default(),

            bias: Default::default(),
        }),

        multisample: wgpu::MultisampleState {
            count: sample_count,

            mask: !0,

            alpha_to_coverage_enabled: false,
        },

        multiview_mask: None,

        cache: None,
    })
}
