//! Camera state, projection, and the orbit/free-fly movement math.

use bytemuck::{Pod, Zeroable};
use glam::{Mat4, Vec3};

use crate::voxel::BoundingBox;

/// GPU-uniform-buffer layout of the camera's combined view-projection
/// matrix.
#[repr(C)]
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
pub struct CameraUniform {
    /// Column-major combined view-projection matrix.
    pub view_proj: [[f32; 4]; 4],
}

/// A `width / height` ratio that is always positive and finite; degenerate
/// inputs fall back to `1.0` rather than propagating NaN/infinity.
#[derive(Clone, Copy, Debug)]
pub struct AspectRatio(f32);

impl AspectRatio {
    const MIN_RATIO: f32 = 0.01;
    const MAX_RATIO: f32 = 100.0;

    /// Builds an aspect ratio from a viewport's width and height,
    /// falling back to `1.0` for degenerate input.
    pub fn new(width: f32, height: f32) -> Self {
        if width <= 0.0 || height <= 0.0 || !width.is_finite() || !height.is_finite() {
            return Self(1.0);
        }

        Self((width / height).clamp(Self::MIN_RATIO, Self::MAX_RATIO))
    }

    /// The clamped `width / height` ratio.
    pub fn value(self) -> f32 {
        // Re-verify the "always positive and finite" guarantee at point of use.
        debug_assert!(
            self.0.is_finite() && self.0 > 0.0,
            "AspectRatio invariant violated: {} is not positive and finite",
            self.0
        );
        self.0
    }
}

/// A camera eye position and look target that are guaranteed not to
/// coincide, since `Mat4::look_at_rh` produces a degenerate
/// (NaN-filled) matrix when they do.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LookAt {
    position: Vec3,
    target: Vec3,
}

impl LookAt {
    const MIN_DISTANCE: f32 = 1e-3;

    /// Builds a look-at pair, nudging `position` away from `target`
    /// if they coincide and sanitizing non-finite inputs.
    pub fn new(position: Vec3, target: Vec3) -> Self {
        let target = if target.is_finite() {
            target
        } else {
            Vec3::ZERO
        };
        let position = if position.is_finite() {
            position
        } else {
            target + Vec3::new(0.0, 0.0, Self::MIN_DISTANCE * 2.0)
        };
        let offset = position - target;

        if !offset.is_finite() || offset.length() < Self::MIN_DISTANCE {
            // Scale the nudge with `target`'s magnitude so f32 precision at
            // large coordinates (>= 65_536) doesn't round the offset to zero.
            let step = (Self::MIN_DISTANCE * 2.0).max(target.abs().max_element() * 1e-5);
            let nudged = target + Vec3::new(0.0, 0.0, step);
            if nudged.is_finite() && (nudged - target).is_finite() {
                return Self {
                    position: nudged,
                    target,
                };
            }
            return Self {
                position: Vec3::new(0.0, 0.0, Self::MIN_DISTANCE * 2.0),
                target: Vec3::ZERO,
            };
        }

        Self { position, target }
    }

    pub fn position(self) -> Vec3 {
        self.position
    }

    pub fn target(self) -> Vec3 {
        self.target
    }

    /// The right-handed view matrix for this eye/target pair.
    pub fn view_matrix(self, up: Vec3) -> Mat4 {
        // `LookAt::new` always nudges a coincident position/target apart
        // (see struct doc); re-check right before the one place it
        // matters — a coincident pair produces a NaN-filled matrix below.
        let offset = self.position - self.target;
        debug_assert!(
            offset.length() >= Self::MIN_DISTANCE,
            "LookAt invariant violated: position and target have collapsed to the same point"
        );
        // If `offset` is collinear with `up` (e.g. a top-down view along Y),
        // `look_at_mat4` divides by zero in `offset.cross(up).normalize()`
        // and produces NaNs. Fall back to an orthogonal axis.
        let effective_up = if offset.cross(up).length_squared() >= 1e-6 {
            up
        } else if offset.cross(Vec3::Z).length_squared() >= 1e-6 {
            Vec3::Z
        } else {
            Vec3::X
        };
        let mat = glam::camera::rh::view::look_at_mat4(self.position, self.target, effective_up);
        debug_assert!(mat.is_finite(), "view matrix must be finite");
        mat
    }
}

/// Tunable camera parameters. Override only what you need — the
/// defaults are a sane starting camera.
#[derive(Clone, Copy, Debug)]
pub struct CameraConfig {
    /// Starting eye position, world space.
    pub initial_position: Vec3,
    /// Starting look-at point, world space.
    pub initial_target: Vec3,
    /// Vertical field of view, in degrees.
    pub fovy: f32,
    /// Near clip plane distance.
    pub znear: f32,
    /// Far clip plane distance.
    pub zfar: f32,
}

impl Default for CameraConfig {
    fn default() -> Self {
        Self {
            initial_position: Vec3::new(10.0, 10.0, 10.0),
            initial_target: Vec3::new(0.0, 0.0, 0.0),
            fovy: 45.0,
            znear: 0.1,
            // Margin over MAX_ORBIT_RADIUS so zooming to the orbit limit
            // doesn't clip the scene past the far plane.
            zfar: Camera::MAX_ORBIT_RADIUS * 1.1,
        }
    }
}

/// The unit vector from `target` to `position` for a given `yaw`/`pitch`
/// (radians).
fn spherical_unit(yaw_rad: f32, pitch_rad: f32) -> Vec3 {
    Vec3::new(
        pitch_rad.cos() * yaw_rad.cos(),
        pitch_rad.sin(),
        pitch_rad.cos() * yaw_rad.sin(),
    )
}

/// Decomposes a look-at's eye→target offset into `(yaw, pitch, radius)`,
/// the inverse of [`spherical_unit`] scaled by radius.
fn yaw_pitch_radius(look_at: LookAt) -> (f32, f32, f32) {
    let offset = look_at.position() - look_at.target();
    let radius = offset.length().max(LookAt::MIN_DISTANCE);

    let yaw = offset.z.atan2(offset.x);
    let pitch = (offset.y / radius).clamp(-1.0, 1.0).asin();

    (yaw, pitch, radius)
}

/// An orbit/free-fly camera and its projection state, kept in sync
/// with a ready-to-upload [`CameraUniform`].
pub struct Camera {
    look_at: LookAt,

    up: Vec3,

    aspect: AspectRatio,

    fovy: f32,

    znear: f32,

    zfar: f32,

    max_orbit_radius: f32,

    uniform: CameraUniform,
}

impl Camera {
    /// Builds a camera with default framing/projection parameters.
    pub fn new(aspect: AspectRatio) -> Self {
        Self::with_config(aspect, CameraConfig::default())
    }

    /// Builds a camera with custom framing/projection parameters.
    /// `znear`/`zfar` are guarded into a valid, non-empty clip range.
    pub fn with_config(aspect: AspectRatio, config: CameraConfig) -> Self {
        let fovy = if config.fovy.is_finite() {
            config.fovy.clamp(1.0, 179.0)
        } else {
            45.0
        };
        let znear = if config.znear.is_finite() {
            config.znear.clamp(1e-3, 1e6)
        } else {
            0.1
        };
        let min_zfar = (znear * (1.0 + 1e-3)).max(znear + 1e-3);
        let zfar = if config.zfar.is_finite() {
            config.zfar.max(min_zfar)
        } else {
            (min_zfar + 1000.0).max(Self::MAX_ORBIT_RADIUS * 1.1)
        };

        let max_orbit_radius = Self::MAX_ORBIT_RADIUS.max(zfar * 0.9);
        let mut camera = Self {
            look_at: LookAt::new(config.initial_position, config.initial_target),

            up: Vec3::Y,

            aspect,

            fovy,

            znear,

            zfar,

            max_orbit_radius,

            uniform: CameraUniform {
                view_proj: [[0.0; 4]; 4],
            },
        };

        camera.update();

        camera
    }

    /// Builds a camera framing `bbox`, at a distance proportional to its
    /// size so data of any scale is visible on load.
    pub fn framing(aspect: AspectRatio, bbox: BoundingBox) -> Self {
        let center = bbox.center();
        let target = Vec3::new(center[0], center[1], center[2]);

        let radius = bbox.radius();
        let distance = (radius * 2.5).max(2.0);
        let direction = Vec3::new(1.0, 1.0, 1.0).normalize();

        // Fixed defaults don't scale with the data: a large-radius bbox
        // could push `distance` past CameraConfig::default's zfar and
        // clip the scene instead of framing it.
        let zfar = (distance + radius * 2.0).max(Self::MAX_ORBIT_RADIUS) * 1.1;
        let znear = (distance * 1e-4).clamp(1e-3, 100.0);

        Self::with_config(
            aspect,
            CameraConfig {
                initial_position: target + direction * distance,
                initial_target: target,
                znear,
                zfar,
                ..CameraConfig::default()
            },
        )
    }

    fn update(&mut self) {
        // `with_config` guards znear/zfar into a valid clip range;
        // re-check here since `perspective` below silently produces a
        // degenerate matrix if it doesn't hold.
        debug_assert!(
            self.znear > 0.0 && self.zfar > self.znear,
            "Camera invariant violated: znear/zfar is not a valid clip range ({}, {})",
            self.znear,
            self.zfar
        );

        let view = self.look_at.view_matrix(self.up);

        // wgpu's clip volume is 0 <= z <= w (the DirectX/WebGPU NDC
        // convention, Z in [0, 1]) — `rh::proj::opengl` produces OpenGL's
        // [-1, 1] instead, which clips away geometry within roughly
        // [znear, 2*znear] of the camera (the hardware depth-clip test
        // rejects `clip.z < 0` before the vertex ever reaches the
        // rasterizer). `rh::proj::directx` is glam's own `#[doc(alias =
        // "webgpu")]` variant for exactly this target.
        let projection = glam::camera::rh::proj::directx::perspective(
            self.fovy.to_radians(),
            self.aspect.value(),
            self.znear,
            self.zfar,
        );

        self.uniform.view_proj = (projection * view).to_cols_array_2d();
    }

    /// The current view-projection matrix, ready to upload to the GPU.
    pub fn uniform(&self) -> CameraUniform {
        self.uniform
    }

    /// Updates the projection for a new viewport aspect ratio, e.g.
    /// after a window resize.
    pub fn resize(&mut self, aspect: AspectRatio) {
        self.aspect = aspect;

        self.update();
    }

    /// The aspect ratio currently in use.
    pub fn aspect(&self) -> AspectRatio {
        self.aspect
    }

    /// The current eye position.
    pub fn position(&self) -> Vec3 {
        self.look_at.position()
    }

    /// Moves the eye to `position`, keeping the current look-at target.
    pub fn set_position(&mut self, position: Vec3) {
        self.look_at = LookAt::new(position, self.look_at.target());

        self.update();
    }

    /// Repoints the look-at target, keeping the current eye position.
    pub fn set_target(&mut self, target: Vec3) {
        self.look_at = LookAt::new(self.look_at.position(), target);

        self.update();
    }

    const MIN_PITCH_DEG: f32 = -89.0;
    const MAX_PITCH_DEG: f32 = 89.0;
    const MIN_ORBIT_RADIUS: f32 = 0.5;
    const MAX_ORBIT_RADIUS: f32 = 10_000.0;

    /// Orbits the camera around its current look-at target, in degrees.
    /// Pitch is clamped short of the poles so it can never flip upside down.
    pub fn orbit(&mut self, delta_yaw_deg: f32, delta_pitch_deg: f32) {
        if !delta_yaw_deg.is_finite() || !delta_pitch_deg.is_finite() {
            return;
        }
        let target = self.look_at.target();
        let (yaw, pitch, radius) = yaw_pitch_radius(self.look_at);

        let yaw = yaw + delta_yaw_deg.to_radians();
        let pitch = (pitch + delta_pitch_deg.to_radians()).clamp(
            Self::MIN_PITCH_DEG.to_radians(),
            Self::MAX_PITCH_DEG.to_radians(),
        );

        self.set_position(target + spherical_unit(yaw, pitch) * radius);
    }

    /// Moves toward/away from the target by a multiplicative factor
    /// (`0.9` zooms in 10%), clamped to a sane distance range.
    pub fn zoom(&mut self, factor: f32) {
        if !factor.is_finite() || factor <= 0.0 {
            return;
        }
        let target = self.look_at.target();
        let offset = self.look_at.position() - target;
        let radius = offset.length().max(LookAt::MIN_DISTANCE);

        let new_radius = (radius * factor).clamp(Self::MIN_ORBIT_RADIUS, self.max_orbit_radius);
        let direction = offset.normalize();

        self.set_position(target + direction * new_radius);
    }

    /// Rotates the view direction in place — free-fly "mouse look". Unlike
    /// [`Camera::orbit`], the eye doesn't move, only the facing direction.
    pub fn look(&mut self, delta_yaw_deg: f32, delta_pitch_deg: f32) {
        if !delta_yaw_deg.is_finite() || !delta_pitch_deg.is_finite() {
            return;
        }
        let eye = self.look_at.position();
        let (yaw, pitch, _) = yaw_pitch_radius(self.look_at);

        let yaw = yaw + delta_yaw_deg.to_radians();
        let pitch = (pitch + delta_pitch_deg.to_radians()).clamp(
            Self::MIN_PITCH_DEG.to_radians(),
            Self::MAX_PITCH_DEG.to_radians(),
        );

        // spherical_unit gives eye→target; the facing direction is its
        // opposite. Scale by eye magnitude so large coordinates don't
        // round `eye - dir` back onto `eye`.
        let step = 1.0f32.max(eye.abs().max_element() * 1e-4);
        self.set_target(eye - spherical_unit(yaw, pitch) * step);
    }

    /// Moves the eye along its current facing — free-fly "WASD". The
    /// facing direction itself is unchanged.
    pub fn fly(&mut self, forward: f32, right: f32, up: f32) {
        if !forward.is_finite() || !right.is_finite() || !up.is_finite() {
            return;
        }
        let eye = self.look_at.position();
        let (yaw, pitch, _) = yaw_pitch_radius(self.look_at);

        let forward_dir = -spherical_unit(yaw, pitch);

        // Falls back to world-X rather than a NaN cross product when
        // looking straight up/down (possible via a caller-supplied
        // initial config; `look`'s clamp prevents it otherwise).
        let horizontal_cross = forward_dir.cross(self.up);
        let right_dir = if horizontal_cross.length() < 1e-4 {
            Vec3::X
        } else {
            horizontal_cross.normalize()
        };

        let new_eye = eye + forward_dir * forward + right_dir * right + self.up * up;
        let step = 1.0f32.max(new_eye.abs().max_element() * 1e-4);

        // One LookAt/update(), not set_position + set_target, which
        // would rebuild the view/projection matrix twice.
        self.look_at = LookAt::new(new_eye, new_eye + forward_dir * step);
        self.update();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::voxel::VoxelCoord;

    #[test]
    fn camera_projection_uses_the_wgpu_zero_to_one_ndc_convention() {
        let znear = 0.5;
        let camera = Camera::with_config(
            AspectRatio::new(16.0, 9.0),
            CameraConfig {
                initial_position: Vec3::new(0.0, 0.0, 5.0),
                initial_target: Vec3::new(0.0, 0.0, 0.0),
                fovy: 45.0,
                znear,
                zfar: 100.0,
            },
        );

        // A world-space point exactly on the near plane, directly ahead
        // of the eye along this axis-aligned sightline — its view-space
        // coordinates are exactly (0, 0, -znear).
        let near_point_world = glam::Vec4::new(0.0, 0.0, 5.0 - znear, 1.0);
        let view_proj = Mat4::from_cols_array_2d(&camera.uniform().view_proj);
        let clip = view_proj * near_point_world;
        let ndc_z = clip.z / clip.w;

        assert!(
            ndc_z.abs() < 1e-4,
            "wgpu's clip volume requires near-plane NDC Z == 0, got {ndc_z} — using \
             glam's OpenGL projection convention (Z in [-1, 1]) instead of its \
             DirectX/WebGPU one (Z in [0, 1]) clips geometry near the camera",
        );
    }

    #[test]
    fn look_at_rejects_coincident_position_and_target() {
        let point = Vec3::new(1.0, 2.0, 3.0);

        let look_at = LookAt::new(point, point);

        assert_ne!(look_at.position(), look_at.target());
    }

    #[test]
    fn look_at_nudge_never_undershoots_min_distance() {
        let target = Vec3::new(5.0, -2.0, 1.0);
        let position = target + Vec3::new(0.0, 0.0, -0.0009);
        assert!((position - target).length() < LookAt::MIN_DISTANCE);

        let look_at = LookAt::new(position, target);

        assert!((look_at.position() - look_at.target()).length() >= LookAt::MIN_DISTANCE);
    }

    #[test]
    fn look_at_nudge_is_correct_for_any_degenerate_offset_direction() {
        let target = Vec3::new(0.0, 0.0, 0.0);

        for offset in [
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(1e-5, 0.0, 0.0),
            Vec3::new(0.0, 1e-5, 0.0),
            Vec3::new(0.0, 0.0, -1e-4),
            Vec3::new(-2e-4, 3e-4, -1e-4),
        ] {
            let look_at = LookAt::new(target + offset, target);
            assert!(
                (look_at.position() - look_at.target()).length() >= LookAt::MIN_DISTANCE,
                "offset {offset:?} produced a distance under MIN_DISTANCE"
            );
        }
    }

    #[test]
    fn aspect_ratio_handles_zero_height_without_producing_nan_or_infinity() {
        let aspect = AspectRatio::new(800.0, 0.0);

        assert!(aspect.value().is_finite());
        assert!(aspect.value() > 0.0);
    }

    #[test]
    fn aspect_ratio_matches_width_over_height_for_sane_inputs() {
        let aspect = AspectRatio::new(1920.0, 1080.0);

        assert!((aspect.value() - 1920.0 / 1080.0).abs() < 1e-6);
    }

    #[test]
    fn with_config_guards_degenerate_near_far_planes() {
        let camera = Camera::with_config(
            AspectRatio::new(1.0, 1.0),
            CameraConfig {
                znear: -5.0,
                zfar: -1.0,
                ..CameraConfig::default()
            },
        );

        assert!(camera.znear > 0.0);
        assert!(camera.zfar > camera.znear);
    }

    #[test]
    fn framing_targets_the_bounding_box_center() {
        let bbox = BoundingBox {
            min: VoxelCoord::new(-2, -2, -2),
            max: VoxelCoord::new(2, 2, 2),
        };

        let camera = Camera::framing(AspectRatio::new(1.0, 1.0), bbox);

        assert_eq!(camera.look_at.target(), Vec3::new(0.0, 0.0, 0.0));
    }

    #[test]
    fn framing_a_large_bounding_box_keeps_it_inside_the_far_plane() {
        let bbox = BoundingBox {
            min: VoxelCoord::new(-400, -400, -400),
            max: VoxelCoord::new(400, 400, 400),
        };

        let camera = Camera::framing(AspectRatio::new(1.0, 1.0), bbox);
        let eye_to_far_corner =
            (camera.look_at.position() - Vec3::new(400.0, 400.0, 400.0)).length();

        assert!(eye_to_far_corner < camera.zfar);
    }

    #[test]
    fn orbit_with_positive_yaw_moves_screen_content_toward_the_right() {
        // Regression test for an app.rs sign bug where drag-right moved
        // the model left instead of right (the standard trackball
        // convention). `orbit_delta_deg` passes positive `dx` straight
        // through as positive `delta_yaw_deg`, so this locks in that
        // positive yaw must move content rightward.
        let target = Vec3::new(0.0, 0.0, 0.0);
        let mut camera = Camera::with_config(
            AspectRatio::new(1.0, 1.0),
            CameraConfig {
                initial_position: Vec3::new(5.0, 0.0, 0.0),
                initial_target: target,
                ..CameraConfig::default()
            },
        );

        let marker = Vec3::new(0.3, 0.2, 0.5);
        let view_space_x = |camera: &Camera| {
            let view = LookAt::new(camera.position(), target).view_matrix(Vec3::Y);
            (view * marker.extend(1.0)).x
        };

        let x_before = view_space_x(&camera);
        camera.orbit(10.0, 0.0);
        let x_after = view_space_x(&camera);

        assert!(
            x_after > x_before,
            "positive yaw (right-drag) should move content right: {x_before} -> {x_after}"
        );
    }

    #[test]
    fn orbit_preserves_distance_from_target() {
        let mut camera = Camera::new(AspectRatio::new(1.0, 1.0));
        let target = camera.look_at.target();
        let radius_before = (camera.position() - target).length();

        camera.orbit(30.0, 10.0);

        let radius_after = (camera.position() - target).length();
        assert!((radius_before - radius_after).abs() < 1e-3);
    }

    #[test]
    fn orbit_clamps_pitch_short_of_the_poles() {
        let mut camera = Camera::new(AspectRatio::new(1.0, 1.0));

        // Huge pitch delta should clamp, not flip past vertical.
        camera.orbit(0.0, 10_000.0);

        let target = camera.look_at.target();
        let offset = camera.position() - target;
        let radius = offset.length();
        let pitch_deg = (offset.y / radius).clamp(-1.0, 1.0).asin().to_degrees();

        assert!(pitch_deg <= Camera::MAX_PITCH_DEG + 0.1);
    }

    #[test]
    fn zoom_moves_toward_target_without_crossing_it() {
        let mut camera = Camera::new(AspectRatio::new(1.0, 1.0));
        let target = camera.look_at.target();
        let radius_before = (camera.position() - target).length();

        camera.zoom(0.5);

        let radius_after = (camera.position() - target).length();
        assert!(radius_after < radius_before);
        assert!(radius_after >= Camera::MIN_ORBIT_RADIUS);
    }

    #[test]
    fn zoom_out_is_clamped_to_a_maximum_distance() {
        let mut camera = Camera::new(AspectRatio::new(1.0, 1.0));

        for _ in 0..100 {
            camera.zoom(10.0);
        }

        let target = camera.look_at.target();
        let radius = (camera.position() - target).length();
        assert!(radius <= Camera::MAX_ORBIT_RADIUS);
    }

    #[test]
    fn look_rotates_the_view_without_moving_the_eye() {
        let mut camera = Camera::new(AspectRatio::new(1.0, 1.0));
        let eye_before = camera.position();

        camera.look(30.0, 15.0);

        assert_eq!(camera.position(), eye_before);
        assert_ne!(camera.look_at.target(), Vec3::new(0.0, 0.0, 0.0));
    }

    #[test]
    fn look_clamps_pitch_short_of_the_poles() {
        let mut camera = Camera::new(AspectRatio::new(1.0, 1.0));

        camera.look(0.0, 10_000.0);

        let (_, pitch, _) = yaw_pitch_radius(camera.look_at);
        assert!(pitch.to_degrees() <= Camera::MAX_PITCH_DEG + 0.1);
    }

    #[test]
    fn fly_moves_the_eye_without_changing_the_facing_direction() {
        let mut camera = Camera::new(AspectRatio::new(1.0, 1.0));
        camera.look(45.0, 20.0);

        let (yaw_before, pitch_before, _) = yaw_pitch_radius(camera.look_at);
        let eye_before = camera.position();

        camera.fly(2.0, 1.0, 0.5);

        assert_ne!(camera.position(), eye_before);

        let (yaw_after, pitch_after, _) = yaw_pitch_radius(camera.look_at);
        assert!((yaw_before - yaw_after).abs() < 1e-4);
        assert!((pitch_before - pitch_after).abs() < 1e-4);
    }

    #[test]
    fn fly_with_no_input_leaves_the_eye_in_place() {
        let mut camera = Camera::new(AspectRatio::new(1.0, 1.0));
        let eye_before = camera.position();

        camera.fly(0.0, 0.0, 0.0);

        assert_eq!(camera.position(), eye_before);
    }

    #[test]
    fn fly_falls_back_to_a_defined_right_axis_when_looking_straight_up() {
        let mut camera = Camera::new(AspectRatio::new(1.0, 1.0));
        camera.set_target(camera.position() + Vec3::Y);

        camera.fly(0.0, 1.0, 0.0);

        let position = camera.position();
        assert!(position.x.is_finite() && position.y.is_finite() && position.z.is_finite());
    }

    #[test]
    fn top_down_camera_produces_finite_view_proj() {
        let camera = Camera::with_config(
            AspectRatio::new(16.0, 9.0),
            CameraConfig {
                initial_position: Vec3::new(0.0, 10.0, 0.0),
                initial_target: Vec3::ZERO,
                ..CameraConfig::default()
            },
        );
        assert!(
            camera
                .uniform()
                .view_proj
                .iter()
                .flatten()
                .all(|v| v.is_finite())
        );
    }

    #[test]
    fn non_finite_camera_config_produces_finite_view_proj() {
        for fovy in [f32::NAN, 0.0, 180.0] {
            let camera = Camera::with_config(
                AspectRatio::new(16.0, 9.0),
                CameraConfig {
                    fovy,
                    znear: f32::NAN,
                    zfar: f32::INFINITY,
                    ..CameraConfig::default()
                },
            );
            assert!(
                camera
                    .uniform()
                    .view_proj
                    .iter()
                    .flatten()
                    .all(|v| v.is_finite())
            );
        }
    }

    #[test]
    fn look_at_and_framing_handle_large_coordinates_and_non_finite_inputs() {
        let look = LookAt::new(Vec3::splat(1e8), Vec3::splat(1e8));
        let view = look.view_matrix(Vec3::Y);
        assert!(view.is_finite());

        let bbox = BoundingBox {
            min: VoxelCoord::new(0, 0, 0),
            max: VoxelCoord::new(50_000, 50_000, 50_000),
        };
        let mut cam = Camera::framing(AspectRatio::new(16.0, 9.0), bbox);
        let before = (cam.position() - cam.look_at.target()).length();
        cam.zoom(1.0);
        let after = (cam.position() - cam.look_at.target()).length();
        assert!((before - after).abs() < 1.0);

        cam.orbit(f32::NAN, 1.0);
        cam.zoom(f32::NAN);
        cam.look(f32::INFINITY, 0.0);
        cam.fly(f32::NEG_INFINITY, 0.0, 0.0);
        assert!(
            cam.uniform()
                .view_proj
                .iter()
                .flatten()
                .all(|v| v.is_finite())
        );
    }

    #[test]
    fn large_coordinate_look_fly_and_extreme_znear_remain_finite() {
        let mut cam = Camera::with_config(
            AspectRatio::new(16.0, 9.0),
            CameraConfig {
                initial_position: Vec3::new(1e7, 0.0, 0.0),
                initial_target: Vec3::new(1e7, 0.0, -10.0),
                fovy: 45.0,
                znear: 1e6,
                zfar: 1e6,
            },
        );
        cam.look(15.0, 5.0);
        cam.fly(2.0, -1.0, 0.5);
        assert!(
            cam.uniform()
                .view_proj
                .iter()
                .flatten()
                .all(|v| v.is_finite())
        );

        let fallback = LookAt::new(Vec3::splat(f32::MAX), Vec3::splat(-f32::MAX));
        assert!(fallback.position().is_finite());
        assert!(fallback.target().is_finite());
    }
}
