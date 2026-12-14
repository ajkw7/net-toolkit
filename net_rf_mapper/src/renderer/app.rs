//! The winit application: window/event loop, orbit and free-fly camera
//! input, and optional live-sensor polling.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use winit::{
    application::ApplicationHandler,
    dpi::PhysicalPosition,
    event::{
        DeviceEvent, DeviceId, ElementState, KeyEvent, MouseButton, MouseScrollDelta, WindowEvent,
    },
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop},
    keyboard::{KeyCode, PhysicalKey},
    window::{CursorGrabMode, Window, WindowId},
};

use crate::error::{RendererError, SensorError};
use crate::sensor::Sensor;
use crate::voxel::VoxelMap;

use super::config::RenderConfig;
use super::state::State;

/// Degrees the camera turns per pixel of raw mouse motion — shared by
/// orbit drag and free-fly look so switching modes doesn't change feel.
const LOOK_SENSITIVITY_DEG_PER_PX: f32 = 0.3;

/// Fraction the camera zooms per "line" of scroll input, in orbit mode.
const ZOOM_SENSITIVITY: f32 = 0.1;

/// Default free-fly movement speed, in world units per second.
const DEFAULT_FLY_SPEED: f32 = 5.0;

/// Free-fly speed is clamped to this range so scroll can't zero it out
/// (movement keys would have no visible effect) or make it uncontrollable.
const MIN_FLY_SPEED: f32 = 0.25;
const MAX_FLY_SPEED: f32 = 200.0;

/// Multiplicative factor scroll applies to free-fly speed per "line",
/// mirroring how `ZOOM_SENSITIVITY` scales orbit zoom.
const FLY_SPEED_SCROLL_FACTOR: f32 = 1.1;

/// Configuration for polling a live [`Sensor`] while the renderer runs,
/// passed to [`run_with_sensor`]. Only the poll interval is exposed —
/// the last-poll timestamp is tracked internally, so callers can't
/// construct one with a stale starting time.
pub struct LiveSensorConfig {
    /// The sensor to poll for new readings.
    pub sensor: Box<dyn Sensor>,
    /// How often to poll `sensor`.
    pub poll_interval: Duration,
}

/// Opens a window and runs the renderer until it's closed. Equivalent
/// to [`run_with_sensor`] with `live_sensor: None` — no live updates.
///
/// `render_config` controls clear color and antialiasing; pass
/// [`RenderConfig::default`] for sane defaults.
pub fn run(
    map: VoxelMap,
    window_title: &str,
    render_config: RenderConfig,
) -> Result<(), RendererError> {
    run_with_sensor(map, window_title, render_config, None)
}

/// Opens a window and runs the renderer until it's closed, optionally
/// re-polling a live [`Sensor`] at a fixed interval and pushing fresh
/// readings to the GPU. `map` shows immediately; `live_sensor` (if
/// given) starts polling once the window is up.
///
/// A [`SensorError::Unavailable`] poll result is silently skipped, same
/// as [`NullSensor`](crate::sensor::NullSensor) elsewhere in this
/// crate. Other sensor errors are logged and polling continues.
pub fn run_with_sensor(
    map: VoxelMap,
    window_title: &str,
    render_config: RenderConfig,
    live_sensor: Option<LiveSensorConfig>,
) -> Result<(), RendererError> {
    let event_loop = EventLoop::new()?;

    let mut app = App {
        map,
        window_title: window_title.to_owned(),
        render_config,
        running: None,
        exit_error: None,
        focused: true,
        dragging: false,
        cursor_confined: false,
        last_cursor: None,
        live_sensor: live_sensor.map(LiveSensorPoll::new),
        camera_mode: CameraMode::default(),
        pressed_keys: HashSet::new(),
        fly_speed: DEFAULT_FLY_SPEED,
        last_frame: Instant::now(),
    };

    event_loop.run_app(&mut app)?;

    app.exit_error.map_or(Ok(()), Err)
}

/// A window paired with its renderer state, as one `Option` since
/// neither is meaningful without the other.
struct Running {
    window: Arc<Window>,
    state: State,
}

/// [`LiveSensorConfig`] plus a "last polled" timestamp, initialized to
/// "now" by `LiveSensorPoll::new`.
struct LiveSensorPoll {
    sensor: Box<dyn Sensor>,
    poll_interval: Duration,
    last_poll: Instant,
}

impl LiveSensorPoll {
    fn new(config: LiveSensorConfig) -> Self {
        Self {
            sensor: config.sensor,
            poll_interval: config.poll_interval,
            last_poll: Instant::now(),
        }
    }
}

/// Which control scheme camera input is currently routed through.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CameraMode {
    /// Left-click-drag orbits around the loaded data; scroll zooms.
    #[default]
    Orbit,
    /// The cursor is grabbed; raw mouse motion looks around and
    /// WASD/Space/Left-Shift fly through the scene; scroll adjusts
    /// fly speed instead of zooming.
    FreeFly,
}

/// Maps held movement keys to free-fly axes.
fn fly_input_axes(pressed_keys: &HashSet<KeyCode>) -> (f32, f32, f32) {
    let axis = |negative: KeyCode, positive: KeyCode| -> f32 {
        let mut value = 0.0;
        if pressed_keys.contains(&positive) {
            value += 1.0;
        }
        if pressed_keys.contains(&negative) {
            value -= 1.0;
        }
        value
    };

    (
        axis(KeyCode::KeyS, KeyCode::KeyW),       // forward
        axis(KeyCode::KeyA, KeyCode::KeyD),       // right
        axis(KeyCode::ShiftLeft, KeyCode::Space), // up
    )
}

/// Whether a live-sensor poll scheduled for `last_poll + interval` is due.
fn poll_is_due(last_poll: Instant, interval: Duration, now: Instant) -> bool {
    now.duration_since(last_poll) >= interval
}

/// Converts an orbit drag's raw cursor delta into `Camera::orbit`'s
/// `(delta_yaw_deg, delta_pitch_deg)`. Both axes keep `dx`/`dy`'s own
/// sign (no negation) so content tracks the cursor — drag right, the
/// model turns right — the standard trackball feel. Free-fly mouse-look
/// deliberately uses the opposite convention (see `device_event`); the
/// two controls aren't expected to share a sign.
fn orbit_delta_deg(dx: f32, dy: f32) -> (f32, f32) {
    (
        dx * LOOK_SENSITIVITY_DEG_PER_PX,
        dy * LOOK_SENSITIVITY_DEG_PER_PX,
    )
}

/// Clears input that would otherwise get stuck on focus loss (e.g.
/// Alt-Tab) mid-drag or mid-flight. `pressed_keys` always clears, since
/// a free-fly key's eventual key-up goes to whichever window regains
/// focus, not this one. Orbit's drag state clears only in `Orbit` mode.
fn clear_stuck_input_on_focus_loss(
    pressed_keys: &mut HashSet<KeyCode>,
    camera_mode: CameraMode,
    dragging: &mut bool,
    last_cursor: &mut Option<PhysicalPosition<f64>>,
) {
    pressed_keys.clear();

    if camera_mode == CameraMode::Orbit {
        *dragging = false;
        *last_cursor = None;
    }
}

/// Snaps the cursor back to center — for the `Confined` grab-mode
/// fallback, which (unlike `Locked`) can still hit the window edge.
fn recenter_cursor(window: &Window) {
    let size = window.inner_size();
    let center = PhysicalPosition::new(size.width as f64 / 2.0, size.height as f64 / 2.0);
    let _ = window.set_cursor_position(center);
}

struct App {
    map: VoxelMap,

    window_title: String,

    render_config: RenderConfig,

    running: Option<Running>,

    exit_error: Option<RendererError>,

    focused: bool,

    /// Left mouse button held over the window; only meaningful in Orbit.
    dragging: bool,

    /// Whether the FreeFly cursor grab fell back to `Confined` (no true
    /// `Locked` support), meaning it needs recentering after each motion.
    cursor_confined: bool,

    last_cursor: Option<PhysicalPosition<f64>>,

    live_sensor: Option<LiveSensorPoll>,

    camera_mode: CameraMode,

    /// Movement keys held, for continuous per-frame free-fly movement.
    pressed_keys: HashSet<KeyCode>,

    /// Free-fly speed in world units/second; adjustable via scroll.
    fly_speed: f32,

    last_frame: Instant,
}

impl App {
    /// Switches [`CameraMode`] and grabs/releases the cursor to match.
    fn toggle_camera_mode(&mut self, window: &Window) {
        self.camera_mode = match self.camera_mode {
            CameraMode::Orbit => CameraMode::FreeFly,
            CameraMode::FreeFly => CameraMode::Orbit,
        };

        match self.camera_mode {
            CameraMode::FreeFly => {
                // Locked gives unbounded relative motion; fall back to
                // Confined (needs recentering) if unsupported.
                let locked = window.set_cursor_grab(CursorGrabMode::Locked).is_ok();
                self.cursor_confined =
                    !locked && window.set_cursor_grab(CursorGrabMode::Confined).is_ok();
                if locked || self.cursor_confined {
                    window.set_cursor_visible(false);
                }

                if self.cursor_confined {
                    recenter_cursor(window);
                }

                self.dragging = false;
                self.last_cursor = None;
                self.pressed_keys.clear();
            }
            CameraMode::Orbit => {
                let _ = window.set_cursor_grab(CursorGrabMode::None);
                window.set_cursor_visible(true);
                self.cursor_confined = false;
                self.pressed_keys.clear();
            }
        }
    }

    /// Polls the live sensor if due, pushing any new reading to the GPU,
    /// and reschedules the event loop's wake-up for the next poll.
    fn poll_live_sensor(&mut self, event_loop: &ActiveEventLoop) {
        let Some(live) = &mut self.live_sensor else {
            event_loop.set_control_flow(ControlFlow::Wait);
            return;
        };

        let now = Instant::now();
        if !poll_is_due(live.last_poll, live.poll_interval, now) {
            if let Some(next) = live.last_poll.checked_add(live.poll_interval) {
                event_loop.set_control_flow(ControlFlow::WaitUntil(next));
            } else {
                event_loop.set_control_flow(ControlFlow::Wait);
            }
            return;
        }

        match live.sensor.scan() {
            Ok(new_map) => {
                self.map = new_map;

                if let Some(running) = &mut self.running {
                    running.state.update_voxels(&self.map);
                    running.window.request_redraw();
                }
            }
            Err(SensorError::Unavailable) => {}
            Err(err) => log::warn!("live sensor read failed: {err}"),
        }

        // Measured from completion, not the pre-scan `now`: a scan
        // longer than `poll_interval` would otherwise schedule an
        // already-past wake-up and rescan back-to-back instead of waiting.
        let finished = Instant::now();
        live.last_poll = finished;
        if let Some(next) = finished.checked_add(live.poll_interval) {
            event_loop.set_control_flow(ControlFlow::WaitUntil(next));
        } else {
            event_loop.set_control_flow(ControlFlow::Wait);
        }
    }

    fn handle_mouse_wheel(&mut self, delta: MouseScrollDelta) {
        let scroll_lines = match delta {
            MouseScrollDelta::LineDelta(_, y) => y,
            MouseScrollDelta::PixelDelta(pos) => (pos.y / 100.0) as f32,
        };
        if !scroll_lines.is_finite() {
            return;
        }

        match self.camera_mode {
            CameraMode::Orbit => {
                let factor = (1.0 - scroll_lines * ZOOM_SENSITIVITY).max(0.1);
                let Some(running) = &mut self.running else {
                    return;
                };
                running.state.zoom_camera(factor);
                running.window.request_redraw();
            }
            CameraMode::FreeFly => {
                self.fly_speed = (self.fly_speed * FLY_SPEED_SCROLL_FACTOR.powf(scroll_lines))
                    .clamp(MIN_FLY_SPEED, MAX_FLY_SPEED);
            }
        }
    }

    fn handle_keyboard_input(&mut self, event: KeyEvent) {
        if event.state == ElementState::Pressed
            && !event.repeat
            && event.physical_key == PhysicalKey::Code(KeyCode::KeyF)
        {
            // Clone releases the borrow of self.running before a
            // call needing &mut self as a whole.
            let Some(window) = self.running.as_ref().map(|r| r.window.clone()) else {
                return;
            };
            self.toggle_camera_mode(&window);
            return;
        }

        if event.state == ElementState::Pressed
            && !event.repeat
            && event.physical_key == PhysicalKey::Code(KeyCode::KeyR)
        {
            // Free-fly has no bounds; reframes on the data
            // (same as initial load) without changing mode.
            let Some(running) = &mut self.running else {
                return;
            };
            running.state.reset_camera(&self.map);
            running.window.request_redraw();
            return;
        }

        if let PhysicalKey::Code(code) = event.physical_key {
            match event.state {
                ElementState::Pressed => {
                    self.pressed_keys.insert(code);
                }
                ElementState::Released => {
                    self.pressed_keys.remove(&code);
                }
            }

            // Kicks off the per-frame redraw loop; RedrawRequested
            // re-requests while a key stays held.
            if self.camera_mode == CameraMode::FreeFly
                && let Some(running) = &mut self.running
            {
                running.window.request_redraw();
            }
        }
    }

    fn handle_redraw(&mut self) {
        let now = Instant::now();
        // Redraws are event-driven, not fixed-rate: after any idle
        // stretch this would otherwise be one huge dt, teleporting
        // the free-fly camera on the first frame back.
        let dt = now.duration_since(self.last_frame).as_secs_f32().min(0.1);
        self.last_frame = now;

        // Every other change requests its own redraw when it
        // happens; only continuous movement re-requests here.
        let mut moving = false;

        let Some(running) = &mut self.running else {
            return;
        };

        if self.camera_mode == CameraMode::FreeFly {
            let (forward, right, up) = fly_input_axes(&self.pressed_keys);
            if forward != 0.0 || right != 0.0 || up != 0.0 {
                let distance = self.fly_speed * dt;
                running
                    .state
                    .fly_camera(forward * distance, right * distance, up * distance);
                moving = true;
            }
        }

        let size = running.window.inner_size();
        if size.width == 0 || size.height == 0 {
            return;
        }

        running.state.update();

        if let Err(err) = running.state.render() {
            log::error!("render failed: {err:?}");
        }

        if moving {
            running.window.request_redraw();
        }
    }
}

impl ApplicationHandler for App {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.running.is_some() {
            return;
        }

        let window = match event_loop
            .create_window(Window::default_attributes().with_title(self.window_title.as_str()))
        {
            Ok(window) => Arc::new(window),
            Err(err) => {
                log::error!("window creation failed: {err}");
                self.exit_error = Some(err.into());
                event_loop.exit();
                return;
            }
        };

        match pollster::block_on(State::with_config(
            window.clone(),
            &self.map,
            self.render_config,
        )) {
            Ok(state) => {
                window.request_redraw();
                self.running = Some(Running { window, state });
            }
            Err(err) => {
                log::error!("renderer initialization failed: {err:?}");
                self.exit_error = Some(err);
                event_loop.exit();
            }
        }
    }

    fn window_event(&mut self, event_loop: &ActiveEventLoop, id: WindowId, event: WindowEvent) {
        let Some(running) = &mut self.running else {
            return;
        };

        if running.window.id() != id {
            return;
        }

        // The legend has nothing interactive, so `consumed` is unused —
        // but egui still needs every event for DPI/focus/modifier state.
        let _ = running.state.handle_egui_event(&event);

        match event {
            WindowEvent::CloseRequested => {
                event_loop.exit();
            }

            WindowEvent::Resized(size) => {
                running.state.resize(size);
                if size.width > 0 && size.height > 0 {
                    running.window.request_redraw();
                }
            }

            WindowEvent::Focused(focused) => {
                self.focused = focused;
                if !focused {
                    let window = running.window.clone();
                    if self.camera_mode == CameraMode::FreeFly {
                        self.toggle_camera_mode(&window);
                    }
                    clear_stuck_input_on_focus_loss(
                        &mut self.pressed_keys,
                        self.camera_mode,
                        &mut self.dragging,
                        &mut self.last_cursor,
                    );
                }
            }

            WindowEvent::CursorLeft { .. } if self.camera_mode == CameraMode::Orbit => {
                // No MouseInput release is guaranteed once the cursor
                // leaves mid-drag; without this, the camera would snap
                // on return against a stale `last_cursor`.
                self.dragging = false;
                self.last_cursor = None;
            }

            WindowEvent::MouseInput {
                state,
                button: MouseButton::Left,
                ..
            } if self.camera_mode == CameraMode::Orbit => {
                self.dragging = state == ElementState::Pressed;

                if !self.dragging {
                    self.last_cursor = None;
                }
            }

            WindowEvent::CursorMoved { position, .. } if self.camera_mode == CameraMode::Orbit => {
                if self.dragging
                    && let Some(last) = self.last_cursor
                {
                    let dx = (position.x - last.x) as f32;
                    let dy = (position.y - last.y) as f32;
                    let (delta_yaw, delta_pitch) = orbit_delta_deg(dx, dy);

                    running.state.orbit_camera(delta_yaw, delta_pitch);
                    running.window.request_redraw();
                }

                self.last_cursor = Some(position);
            }

            WindowEvent::MouseWheel { delta, .. } => {
                self.handle_mouse_wheel(delta);
            }

            WindowEvent::KeyboardInput { event, .. } => {
                self.handle_keyboard_input(event);
            }

            WindowEvent::RedrawRequested => {
                self.handle_redraw();
            }

            _ => {}
        }
    }

    fn device_event(
        &mut self,
        _event_loop: &ActiveEventLoop,
        _device_id: DeviceId,
        event: DeviceEvent,
    ) {
        let DeviceEvent::MouseMotion { delta: (dx, dy) } = event else {
            return;
        };

        if !self.focused || self.camera_mode != CameraMode::FreeFly {
            return;
        }

        let Some(running) = &mut self.running else {
            return;
        };

        // No extra negation on dy: Camera::look's pitch is inverted from
        // the usual "positive looks up" convention, cancelling
        // screen-space dy's own sign (+y down).
        running.state.look_camera(
            dx as f32 * LOOK_SENSITIVITY_DEG_PER_PX,
            dy as f32 * LOOK_SENSITIVITY_DEG_PER_PX,
        );
        running.window.request_redraw();

        if self.cursor_confined {
            recenter_cursor(&running.window);
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        self.poll_live_sensor(event_loop);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fly_input_axes_are_zero_with_nothing_held() {
        let pressed = HashSet::new();

        assert_eq!(fly_input_axes(&pressed), (0.0, 0.0, 0.0));
    }

    #[test]
    fn fly_input_axes_map_w_to_forward_and_d_to_right() {
        let mut pressed = HashSet::new();
        pressed.insert(KeyCode::KeyW);
        pressed.insert(KeyCode::KeyD);

        let (forward, right, up) = fly_input_axes(&pressed);
        assert_eq!(forward, 1.0);
        assert_eq!(right, 1.0);
        assert_eq!(up, 0.0);
    }

    #[test]
    fn fly_input_axes_map_s_and_a_to_negative_forward_and_right() {
        let mut pressed = HashSet::new();
        pressed.insert(KeyCode::KeyS);
        pressed.insert(KeyCode::KeyA);

        let (forward, right, _) = fly_input_axes(&pressed);
        assert_eq!(forward, -1.0);
        assert_eq!(right, -1.0);
    }

    #[test]
    fn fly_input_axes_map_space_and_shift_to_vertical() {
        let mut pressed = HashSet::new();
        pressed.insert(KeyCode::Space);
        let (_, _, up_only_space) = fly_input_axes(&pressed);
        assert_eq!(up_only_space, 1.0);

        let mut pressed = HashSet::new();
        pressed.insert(KeyCode::ShiftLeft);
        let (_, _, up_only_shift) = fly_input_axes(&pressed);
        assert_eq!(up_only_shift, -1.0);
    }

    #[test]
    fn fly_input_axes_cancel_when_opposite_keys_are_both_held() {
        let mut pressed = HashSet::new();
        pressed.insert(KeyCode::KeyW);
        pressed.insert(KeyCode::KeyS);
        pressed.insert(KeyCode::KeyA);
        pressed.insert(KeyCode::KeyD);
        pressed.insert(KeyCode::Space);
        pressed.insert(KeyCode::ShiftLeft);

        assert_eq!(fly_input_axes(&pressed), (0.0, 0.0, 0.0));
    }

    #[test]
    fn orbit_delta_deg_keeps_dx_dy_sign_unnegated() {
        // Regression test: drag-right (dx > 0) must produce positive
        // delta_yaw, matching drag-down (dy > 0) producing positive
        // delta_pitch. A prior bug negated dx, flipping left/right.
        let (delta_yaw, delta_pitch) = orbit_delta_deg(3.0, 3.0);
        assert!(delta_yaw > 0.0);
        assert!(delta_pitch > 0.0);

        let (delta_yaw, delta_pitch) = orbit_delta_deg(-3.0, -3.0);
        assert!(delta_yaw < 0.0);
        assert!(delta_pitch < 0.0);
    }

    #[test]
    fn focus_loss_in_free_fly_clears_stuck_movement_keys() {
        // Regression test: pressed_keys used to clear only in Orbit
        // mode, so a key held during a FreeFly Alt-Tab stuck forever.
        let mut pressed = HashSet::new();
        pressed.insert(KeyCode::KeyW);
        let mut dragging = false;
        let mut last_cursor = None;

        clear_stuck_input_on_focus_loss(
            &mut pressed,
            CameraMode::FreeFly,
            &mut dragging,
            &mut last_cursor,
        );

        assert!(pressed.is_empty());
    }

    #[test]
    fn focus_loss_in_orbit_clears_both_keys_and_drag_state() {
        let mut pressed = HashSet::new();
        pressed.insert(KeyCode::KeyW);
        let mut dragging = true;
        let mut last_cursor = Some(PhysicalPosition::new(12.0, 34.0));

        clear_stuck_input_on_focus_loss(
            &mut pressed,
            CameraMode::Orbit,
            &mut dragging,
            &mut last_cursor,
        );

        assert!(pressed.is_empty());
        assert!(!dragging);
        assert!(last_cursor.is_none());
    }

    #[test]
    fn focus_loss_in_free_fly_leaves_drag_state_untouched() {
        // Pins down that the helper doesn't touch dragging/last_cursor
        // in FreeFly mode, even though it never sets them either.
        let mut pressed = HashSet::new();
        let mut dragging = true;
        let mut last_cursor = Some(PhysicalPosition::new(1.0, 2.0));

        clear_stuck_input_on_focus_loss(
            &mut pressed,
            CameraMode::FreeFly,
            &mut dragging,
            &mut last_cursor,
        );

        assert!(dragging);
        assert!(last_cursor.is_some());
    }

    #[test]
    fn poll_is_due_when_the_interval_has_fully_elapsed() {
        let last_poll = Instant::now() - Duration::from_secs(10);
        let interval = Duration::from_secs(5);

        assert!(poll_is_due(last_poll, interval, Instant::now()));
    }

    #[test]
    fn poll_is_not_due_before_the_interval_elapses() {
        let now = Instant::now();
        let last_poll = now - Duration::from_secs(1);
        let interval = Duration::from_secs(5);

        assert!(!poll_is_due(last_poll, interval, now));
    }

    #[test]
    fn poll_is_due_exactly_at_the_interval_boundary() {
        let now = Instant::now();
        let last_poll = now - Duration::from_secs(5);
        let interval = Duration::from_secs(5);

        assert!(poll_is_due(last_poll, interval, now));
    }
}
