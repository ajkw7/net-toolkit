//! GPU state: device, surface, buffers, and the per-frame render loop.

use std::sync::Arc;

use anyhow::Context;
use wgpu::util::DeviceExt;
use winit::{dpi::PhysicalSize, event::WindowEvent, window::Window};

use crate::error::RendererError;
use crate::voxel::VoxelMap;

use super::{
    camera::{AspectRatio, Camera},
    config::RenderConfig,
    geometry::{CUBE_INDICES, CUBE_VERTICES, Instance, build_instances},
    legend,
    pipeline::{self, DepthTexture, MsaaTarget},
};

/// Builds the instance buffer from `instances`, padding with one zeroed
/// dummy instance when empty (a zero-length buffer is invalid on some
/// wgpu backends). The dummy is never drawn: `instance_count` uses the
/// real (possibly zero) length, not the padded buffer size. `COPY_DST`
/// lets [`State::update_voxels`] reuse this buffer via `write_buffer`
/// instead of reallocating every update. Returns capacity in elements.
fn create_instance_buffer(device: &wgpu::Device, instances: &[Instance]) -> (wgpu::Buffer, usize) {
    let dummy = Instance {
        position: [0.0; 3],
        strength: 0.0,
    };
    let max_instances =
        (device.limits().max_buffer_size as usize) / std::mem::size_of::<Instance>();
    let clamped = if instances.len() > max_instances {
        log::warn!(
            "clamping {} voxel instances to device max_buffer_size capacity ({max_instances})",
            instances.len()
        );
        instances.get(..max_instances).unwrap_or(&[])
    } else {
        instances
    };
    let contents: &[Instance] = if clamped.is_empty() {
        std::slice::from_ref(&dummy)
    } else {
        clamped
    };

    let buffer = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
        label: Some("Voxel Instance Buffer"),
        contents: bytemuck::cast_slice(contents),
        usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
    });

    (buffer, contents.len())
}

/// Picks a present mode by preference rather than trusting the driver's
/// `caps.present_modes` order, which carries no "best first" guarantee
/// and varies by GPU/OS/backend.
///
/// `Fifo` (standard vsync) is preferred: the only mode every wgpu
/// backend must support, caps GPU/CPU work to refresh rate, no tearing.
/// Opting into `Immediate`/`Mailbox` should be an explicit future
/// choice, not a side effect of enumeration order.
fn select_present_mode(supported: &[wgpu::PresentMode]) -> Option<wgpu::PresentMode> {
    const PREFERENCE: [wgpu::PresentMode; 4] = [
        wgpu::PresentMode::Fifo,
        wgpu::PresentMode::FifoRelaxed,
        wgpu::PresentMode::Mailbox,
        wgpu::PresentMode::Immediate,
    ];

    PREFERENCE
        .into_iter()
        .find(|mode| supported.contains(mode))
        .or_else(|| supported.first().copied())
}

/// Converts a setup step's failure into a [`RendererError`] variant,
/// rendering its full `anyhow` context chain into the message. `anyhow`
/// is only an internal formatting convenience — it never appears in
/// the resulting type, so callers don't need it as a dependency.
fn gpu_step<T>(
    result: anyhow::Result<T>,
    variant: impl FnOnce(String) -> RendererError,
) -> Result<T, RendererError> {
    result.map_err(|err| variant(format!("{err:#}")))
}

async fn create_gpu(
    window: &Arc<Window>,
) -> Result<
    (
        wgpu::Surface<'static>,
        wgpu::Adapter,
        wgpu::Device,
        wgpu::Queue,
    ),
    RendererError,
> {
    let instance = wgpu::Instance::default();

    let surface = gpu_step(
        instance
            .create_surface(window.clone())
            .context("failed to create surface for window"),
        RendererError::SurfaceCreation,
    )?;

    let adapter = gpu_step(
        instance
            .request_adapter(&wgpu::RequestAdapterOptions {
                compatible_surface: Some(&surface),

                ..Default::default()
            })
            .await
            .context("no compatible GPU adapter found"),
        RendererError::AdapterNotFound,
    )?;

    let (device, queue) = gpu_step(
        adapter
            .request_device(&wgpu::DeviceDescriptor {
                label: Some("RF Mapper Device"),

                required_features: wgpu::Features::empty(),

                required_limits: wgpu::Limits::default(),

                experimental_features: wgpu::ExperimentalFeatures::disabled(),

                memory_hints: wgpu::MemoryHints::Performance,

                trace: wgpu::Trace::Off,
            })
            .await
            .context("failed to acquire GPU device"),
        RendererError::DeviceRequestFailed,
    )?;

    Ok((surface, adapter, device, queue))
}

fn select_surface_format(formats: &[wgpu::TextureFormat]) -> Option<wgpu::TextureFormat> {
    formats
        .iter()
        .copied()
        .find(|f| f.is_srgb())
        .or_else(|| formats.first().copied())
}

fn configure_surface(
    surface: &wgpu::Surface<'_>,
    adapter: &wgpu::Adapter,
    device: &wgpu::Device,
    size: PhysicalSize<u32>,
) -> Result<wgpu::SurfaceConfiguration, RendererError> {
    let caps = surface.get_capabilities(adapter);

    let format = gpu_step(
        select_surface_format(&caps.formats)
            .context("surface reported no supported texture formats"),
        RendererError::SurfaceCapabilitiesUnavailable,
    )?;

    let present_mode = gpu_step(
        select_present_mode(&caps.present_modes)
            .context("surface reported no supported present modes"),
        RendererError::SurfaceCapabilitiesUnavailable,
    )?;

    let alpha_mode = *gpu_step(
        caps.alpha_modes
            .first()
            .context("surface reported no supported alpha modes"),
        RendererError::SurfaceCapabilitiesUnavailable,
    )?;

    let config = wgpu::SurfaceConfiguration {
        usage: wgpu::TextureUsages::RENDER_ATTACHMENT,

        format,

        width: size.width.max(1),

        height: size.height.max(1),

        present_mode,

        alpha_mode,

        view_formats: vec![],

        desired_maximum_frame_latency: 2,

        color_space: wgpu::SurfaceColorSpace::Srgb,
    };

    surface.configure(device, &config);

    Ok(config)
}

/// Frames the camera to `map`'s actual data on load, not a fixed
/// distance, so it fits whatever's loaded.
fn frame_camera(config: &wgpu::SurfaceConfiguration, map: &VoxelMap) -> Camera {
    let aspect = AspectRatio::new(config.width as f32, config.height as f32);
    match map.bounding_box() {
        Some(bbox) => Camera::framing(aspect, bbox),
        None => Camera::new(aspect),
    }
}

fn create_camera_binding(
    device: &wgpu::Device,
    camera: &Camera,
) -> (wgpu::Buffer, wgpu::BindGroupLayout, wgpu::BindGroup) {
    let camera_buffer = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
        label: Some("Camera Buffer"),

        contents: bytemuck::bytes_of(&camera.uniform()),

        usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
    });

    let camera_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
        label: Some("Camera Layout"),

        entries: &[wgpu::BindGroupLayoutEntry {
            binding: 0,

            visibility: wgpu::ShaderStages::VERTEX,

            ty: wgpu::BindingType::Buffer {
                ty: wgpu::BufferBindingType::Uniform,

                has_dynamic_offset: false,

                min_binding_size: None,
            },

            count: None,
        }],
    });

    let camera_bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("Camera Bind Group"),

        layout: &camera_layout,

        entries: &[wgpu::BindGroupEntry {
            binding: 0,

            resource: camera_buffer.as_entire_binding(),
        }],
    });

    (camera_buffer, camera_layout, camera_bind_group)
}

fn create_geometry_buffers(device: &wgpu::Device) -> (wgpu::Buffer, wgpu::Buffer) {
    let vertex_buffer = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
        label: Some("Voxel Vertex Buffer"),

        contents: bytemuck::cast_slice(&CUBE_VERTICES),

        usage: wgpu::BufferUsages::VERTEX,
    });

    let index_buffer = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
        label: Some("Voxel Index Buffer"),

        contents: bytemuck::cast_slice(&CUBE_INDICES),

        usage: wgpu::BufferUsages::INDEX,
    });

    (vertex_buffer, index_buffer)
}

fn create_egui(
    device: &wgpu::Device,
    format: wgpu::TextureFormat,
    window: &Window,
) -> (egui::Context, egui_winit::State, egui_wgpu::Renderer) {
    let egui_ctx = egui::Context::default();
    let egui_winit = egui_winit::State::new(
        egui_ctx.clone(),
        egui::ViewportId::ROOT,
        window,
        Some(window.scale_factor() as f32),
        None,
        None,
    );
    let egui_renderer =
        egui_wgpu::Renderer::new(device, format, egui_wgpu::RendererOptions::default());

    (egui_ctx, egui_winit, egui_renderer)
}

/// Owns the GPU device, surface, buffers, and pipeline for one
/// rendering window.
pub struct State {
    window: Arc<Window>,

    surface: wgpu::Surface<'static>,

    device: wgpu::Device,

    queue: wgpu::Queue,

    config: wgpu::SurfaceConfiguration,

    size: PhysicalSize<u32>,

    camera: Camera,

    camera_buffer: wgpu::Buffer,

    camera_bind_group: wgpu::BindGroup,

    vertex_buffer: wgpu::Buffer,

    index_buffer: wgpu::Buffer,

    instance_buffer: wgpu::Buffer,
    instance_capacity: usize, // capacity of instance_buffer, in elements

    index_count: u32,

    instance_count: u32,

    pipeline: wgpu::RenderPipeline,

    depth: DepthTexture,

    msaa: MsaaTarget,

    clear_color: wgpu::Color,

    egui_ctx: egui::Context,
    egui_winit: egui_winit::State,
    egui_renderer: egui_wgpu::Renderer,
}

impl State {
    /// Initializes GPU resources with default rendering settings. See
    /// [`State::with_config`] to customize the clear color or enable
    /// antialiasing.
    pub async fn new(window: Arc<Window>, map: &VoxelMap) -> Result<Self, RendererError> {
        Self::with_config(window, map, RenderConfig::default()).await
    }

    /// Initializes GPU resources. Returns an error rather than panicking
    /// on adapter/device acquisition failure, since "no compatible GPU"
    /// is expected and recoverable, not a violated invariant.
    pub async fn with_config(
        window: Arc<Window>,
        map: &VoxelMap,
        render_config: RenderConfig,
    ) -> Result<Self, RendererError> {
        let size = window.inner_size();

        let (surface, adapter, device, queue) = create_gpu(&window).await?;
        let config = configure_surface(&surface, &adapter, &device, size)?;

        let camera = frame_camera(&config, map);
        let (camera_buffer, camera_layout, camera_bind_group) =
            create_camera_binding(&device, &camera);

        let shader = device.create_shader_module(wgpu::include_wgsl!("../../shaders/voxel.wgsl"));
        let (vertex_buffer, index_buffer) = create_geometry_buffers(&device);

        let instances = build_instances(map);
        let (instance_buffer, instance_capacity) = create_instance_buffer(&device, &instances);

        let requested_samples = render_config.antialiasing.sample_count();
        let sample_count = if requested_samples > 1 {
            let features = adapter.get_texture_format_features(config.format);
            if features
                .flags
                .contains(wgpu::TextureFormatFeatureFlags::MULTISAMPLE_X4)
            {
                requested_samples
            } else {
                log::warn!(
                    "adapter does not support {}x MSAA for {:?}; falling back to 1x",
                    requested_samples,
                    config.format
                );
                1
            }
        } else {
            1
        };

        let pipeline = pipeline::create(
            &device,
            &shader,
            &camera_layout,
            config.format,
            sample_count,
        );

        let depth = DepthTexture::new(&device, &config, sample_count);

        let msaa = MsaaTarget::new(&device, &config, sample_count);

        let (egui_ctx, egui_winit, egui_renderer) = create_egui(&device, config.format, &window);

        Ok(Self {
            window,

            surface,

            device,

            queue,

            config,

            size,

            camera,

            camera_buffer,

            camera_bind_group,

            vertex_buffer,

            index_buffer,

            instance_buffer,
            instance_capacity,

            index_count: CUBE_INDICES.len() as u32,

            instance_count: instances.len() as u32,

            pipeline,

            depth,

            msaa,

            clear_color: render_config.clear_color,

            egui_ctx,
            egui_winit,
            egui_renderer,
        })
    }

    /// Reconfigures the surface and camera aspect ratio for a new
    /// window size; ignored while minimized (`0x0`).
    pub fn resize(&mut self, size: PhysicalSize<u32>) {
        if size.width == 0 || size.height == 0 {
            return;
        }

        self.size = size;

        self.config.width = size.width;

        self.config.height = size.height;

        self.surface.configure(&self.device, &self.config);

        self.depth.resize(&self.device, &self.config);

        self.msaa.resize(&self.device, &self.config);

        self.camera.resize(AspectRatio::new(
            self.config.width as f32,
            self.config.height as f32,
        ));
    }

    /// Re-uploads the GPU instance buffer from an updated voxel map.
    /// Call whenever new samples arrive — the buffer otherwise only
    /// ever reflects the construction-time snapshot. Reuses the
    /// existing buffer via `write_buffer` when already big enough (the
    /// common case for live-sensor polls), reallocating only when the
    /// voxel count grows past capacity.
    pub fn update_voxels(&mut self, map: &VoxelMap) {
        let instances = build_instances(map);
        let max_instances =
            (self.device.limits().max_buffer_size as usize) / std::mem::size_of::<Instance>();
        let clamped = if instances.len() > max_instances {
            log::warn!(
                "clamping {} voxel instances to device max_buffer_size capacity ({max_instances})",
                instances.len()
            );
            instances.get(..max_instances).unwrap_or(&[])
        } else {
            &instances
        };

        if clamped.len() <= self.instance_capacity {
            self.queue
                .write_buffer(&self.instance_buffer, 0, bytemuck::cast_slice(clamped));
        } else {
            let (buffer, capacity) = create_instance_buffer(&self.device, clamped);
            self.instance_buffer = buffer;
            self.instance_capacity = capacity;
        }

        self.instance_count = clamped.len() as u32;
    }

    /// Re-uploads the camera's view-projection matrix to the GPU.
    pub fn update(&mut self) {
        self.queue.write_buffer(
            &self.camera_buffer,
            0,
            bytemuck::bytes_of(&self.camera.uniform()),
        );
    }

    /// The OS window this state is rendering into.
    pub fn window(&self) -> &Window {
        &self.window
    }

    /// Feeds `event` to egui so it tracks window/input state (DPI,
    /// focus, modifiers) correctly, even though the current UI (the
    /// signal legend) has nothing interactive to click. Returns whether
    /// egui claimed the event, so callers can skip acting on it further.
    pub fn handle_egui_event(&mut self, event: &WindowEvent) -> bool {
        self.egui_winit
            .on_window_event(&self.window, event)
            .consumed
    }

    /// Rotates the camera around its current look-at target. See
    /// [`Camera::orbit`].
    pub fn orbit_camera(&mut self, delta_yaw_deg: f32, delta_pitch_deg: f32) {
        self.camera.orbit(delta_yaw_deg, delta_pitch_deg);
    }

    /// Zooms the camera toward/away from its target. See
    /// [`Camera::zoom`].
    pub fn zoom_camera(&mut self, factor: f32) {
        self.camera.zoom(factor);
    }

    /// Rotates the free-fly view direction in place. See
    /// [`Camera::look`].
    pub fn look_camera(&mut self, delta_yaw_deg: f32, delta_pitch_deg: f32) {
        self.camera.look(delta_yaw_deg, delta_pitch_deg);
    }

    /// Moves the free-fly eye along its current facing. See
    /// [`Camera::fly`].
    pub fn fly_camera(&mut self, forward: f32, right: f32, up: f32) {
        self.camera.fly(forward, right, up);
    }

    /// Rebuilds the camera framed on `map`'s data, at the current
    /// viewport aspect ratio. Free-fly has no bounds on how far the
    /// eye can wander, so this is the way back — the same framing
    /// logic from initial load, re-run on demand.
    pub fn reset_camera(&mut self, map: &VoxelMap) {
        let aspect = self.camera.aspect();

        self.camera = match map.bounding_box() {
            Some(bbox) => Camera::framing(aspect, bbox),
            None => Camera::new(aspect),
        };
    }

    /// Acquires the next surface texture to render into, handling every
    /// transient/non-drawable outcome inline. `Ok(None)` means the frame
    /// was already fully handled (reconfigured, or a benign transient
    /// condition) — [`State::render`] should return `Ok(())` without
    /// drawing.
    fn acquire_frame(&mut self) -> Result<Option<wgpu::SurfaceTexture>, RendererError> {
        match self.surface.get_current_texture() {
            wgpu::CurrentSurfaceTexture::Success(frame) => Ok(Some(frame)),

            wgpu::CurrentSurfaceTexture::Suboptimal(frame) => {
                self.surface.configure(&self.device, &self.config);
                Ok(Some(frame))
            }

            wgpu::CurrentSurfaceTexture::Lost | wgpu::CurrentSurfaceTexture::Outdated => {
                self.surface.configure(&self.device, &self.config);
                self.window.request_redraw();
                Ok(None)
            }

            wgpu::CurrentSurfaceTexture::Timeout => {
                self.window.request_redraw();
                Ok(None)
            }

            wgpu::CurrentSurfaceTexture::Occluded => Ok(None),

            wgpu::CurrentSurfaceTexture::Validation => Err(RendererError::SurfaceValidationFailed),
        }
    }

    /// Records the 3D voxel draw call as its own render pass, clearing
    /// the color/depth targets first. Split out of [`State::render`] to
    /// mirror [`State::render_egui`] — one method per render pass.
    fn render_voxels(
        &self,
        color_view: &wgpu::TextureView,
        resolve_target: Option<&wgpu::TextureView>,
        encoder: &mut wgpu::CommandEncoder,
    ) {
        let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
            label: Some("Voxel Pass"),

            color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                view: color_view,

                depth_slice: None,

                resolve_target,

                ops: wgpu::Operations {
                    load: wgpu::LoadOp::Clear(self.clear_color),

                    store: wgpu::StoreOp::Store,
                },
            })],

            depth_stencil_attachment: Some(wgpu::RenderPassDepthStencilAttachment {
                view: &self.depth.view,

                depth_ops: Some(wgpu::Operations {
                    load: wgpu::LoadOp::Clear(1.0),

                    store: wgpu::StoreOp::Store,
                }),

                stencil_ops: None,
            }),

            occlusion_query_set: None,

            timestamp_writes: None,

            multiview_mask: None,
        });

        pass.set_pipeline(&self.pipeline);

        pass.set_bind_group(0, &self.camera_bind_group, &[]);

        pass.set_vertex_buffer(0, self.vertex_buffer.slice(..));

        pass.set_vertex_buffer(1, self.instance_buffer.slice(..));

        pass.set_index_buffer(self.index_buffer.slice(..), wgpu::IndexFormat::Uint16);

        pass.draw_indexed(0..self.index_count, 0, 0..self.instance_count);
    }

    /// Renders a frame. Returns `Ok(())` on success or on a transient
    /// surface condition (lost/outdated/timeout/occluded) — those
    /// request their own redraw so a dropped frame is retried instead
    /// of silently vanishing.
    pub fn render(&mut self) -> Result<(), RendererError> {
        let Some(frame) = self.acquire_frame()? else {
            return Ok(());
        };

        let surface_view = frame
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());

        // With MSAA, render into the offscreen target and resolve into
        // the swap chain texture; otherwise render straight to it.
        let (color_view, resolve_target) = match &self.msaa.view {
            Some(msaa_view) => (msaa_view, Some(&surface_view)),
            None => (&surface_view, None),
        };

        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("Render Encoder"),
            });

        self.render_voxels(color_view, resolve_target, &mut encoder);

        let (user_cmd_bufs, free_textures) = self.render_egui(&surface_view, &mut encoder);

        self.queue.submit(
            user_cmd_bufs
                .into_iter()
                .chain(std::iter::once(encoder.finish())),
        );

        for id in &free_textures {
            self.egui_renderer.free_texture(id);
        }

        // Presenting is `Queue::present` in this wgpu version, not a
        // method on `SurfaceTexture`. Just dropping `frame` (as this
        // used to) hits `SurfaceTexture::drop`, which discards the
        // texture instead of presenting it — every frame rendered then
        // thrown away, and repeated acquire-without-present exhausts
        // the swapchain's image pool, after which `get_current_texture`
        // times out (handled above) and rendering stalls.
        self.queue.present(frame);

        Ok(())
    }

    /// Runs one egui frame (currently just the signal legend) and draws
    /// it into `view` over whatever's already there — a separate pass
    /// with `LoadOp::Load`, after the 3D scene, so the overlay stays on
    /// top regardless of voxel depth.
    fn render_egui(
        &mut self,
        view: &wgpu::TextureView,
        encoder: &mut wgpu::CommandEncoder,
    ) -> (Vec<wgpu::CommandBuffer>, Vec<egui::TextureId>) {
        let raw_input = self.egui_winit.take_egui_input(&self.window);
        self.egui_ctx.begin_pass(raw_input);
        legend::draw(&self.egui_ctx);
        let mut full_output = self.egui_ctx.end_pass();

        self.egui_winit
            .handle_platform_output(&self.window, full_output.platform_output);

        let paint_jobs = self
            .egui_ctx
            .tessellate(full_output.shapes, full_output.pixels_per_point);

        for (id, deltas) in &full_output.textures_delta.set {
            for image_delta in deltas {
                self.egui_renderer
                    .update_texture(&self.device, &self.queue, *id, image_delta);
            }
        }

        let screen_descriptor = egui_wgpu::ScreenDescriptor {
            size_in_pixels: [self.config.width, self.config.height],
            pixels_per_point: full_output.pixels_per_point,
        };

        let user_cmd_bufs = self.egui_renderer.update_buffers(
            &self.device,
            &self.queue,
            encoder,
            &paint_jobs,
            &screen_descriptor,
        );

        {
            let pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("Egui Pass"),

                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view,

                    depth_slice: None,

                    resolve_target: None,

                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Load,

                        store: wgpu::StoreOp::Store,
                    },
                })],

                depth_stencil_attachment: None,

                occlusion_query_set: None,

                timestamp_writes: None,

                multiview_mask: None,
            });

            // `Renderer::render` requires a `'static` pass; sound here
            // since this pass is scoped to this call and never outlives
            // `encoder`.
            let mut pass = pass.forget_lifetime();
            self.egui_renderer
                .render(&mut pass, &paint_jobs, &screen_descriptor);
        }

        let free_textures: Vec<egui::TextureId> =
            std::mem::take(&mut full_output.textures_delta.free)
                .into_iter()
                .collect();
        // `TexturesDelta::drop` asserts it was fully handled; the loops
        // above only borrowed it, so it needs telling explicitly.
        full_output.textures_delta.clear();

        (user_cmd_bufs, free_textures)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_fifo_when_available() {
        let supported = [wgpu::PresentMode::Immediate, wgpu::PresentMode::Fifo];
        assert_eq!(
            select_present_mode(&supported),
            Some(wgpu::PresentMode::Fifo)
        );
    }

    #[test]
    fn falls_back_through_preference_order() {
        let supported = [wgpu::PresentMode::Mailbox, wgpu::PresentMode::Immediate];
        assert_eq!(
            select_present_mode(&supported),
            Some(wgpu::PresentMode::Mailbox)
        );
    }

    #[test]
    fn falls_back_to_whatever_is_reported_if_nothing_preferred_matches() {
        // Not in our preference list, but shouldn't fail outright if
        // it's all a backend reports.
        let supported = [wgpu::PresentMode::AutoVsync];
        assert_eq!(
            select_present_mode(&supported),
            Some(wgpu::PresentMode::AutoVsync)
        );
    }

    #[test]
    fn returns_none_for_empty_input() {
        assert_eq!(select_present_mode(&[]), None);
    }

    #[test]
    fn gpu_step_renders_the_anyhow_context_chain_without_leaking_the_type() {
        let result: anyhow::Result<()> =
            Err(anyhow::anyhow!("root cause").context("setting up the surface"));

        let err = gpu_step(result, RendererError::SurfaceCreation).unwrap_err();

        assert!(matches!(err, RendererError::SurfaceCreation(_)));
        let message = err.to_string();
        assert!(message.contains("setting up the surface"));
        assert!(message.contains("root cause"));
    }

    #[test]
    fn gpu_step_lets_callers_distinguish_which_setup_step_failed() {
        let adapter_err = gpu_step::<()>(
            Err(anyhow::anyhow!("no adapter")),
            RendererError::AdapterNotFound,
        )
        .unwrap_err();
        let device_err = gpu_step::<()>(
            Err(anyhow::anyhow!("no device")),
            RendererError::DeviceRequestFailed,
        )
        .unwrap_err();

        assert!(matches!(adapter_err, RendererError::AdapterNotFound(_)));
        assert!(matches!(device_err, RendererError::DeviceRequestFailed(_)));
    }

    #[test]
    fn select_surface_format_prefers_srgb_over_linear() {
        let formats = [
            wgpu::TextureFormat::Bgra8Unorm,
            wgpu::TextureFormat::Bgra8UnormSrgb,
        ];
        assert_eq!(
            select_surface_format(&formats),
            Some(wgpu::TextureFormat::Bgra8UnormSrgb)
        );
        assert_eq!(
            select_surface_format(&[wgpu::TextureFormat::Rgba8Unorm]),
            Some(wgpu::TextureFormat::Rgba8Unorm)
        );
    }
}
