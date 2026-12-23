//! The time packets are dissected at: the wall clock for a live capture, or
//! each record's own timestamp when reading a capture file.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Where a replayed capture currently is, as a point on the [`Instant`] line.
struct Replay {
    /// Stands for the first record's timestamp.
    base: Instant,
    /// The first record's timestamp, in microseconds since the Unix epoch.
    first_micros: u64,
    /// The current record's timestamp.
    now: Instant,
}

/// Source of "now" for everything that times packets. Clones share one clock.
///
/// Follows the wall clock until [`Self::set_capture_time`] is called; from
/// then on, only moves when that is called again.
#[derive(Clone, Default)]
pub struct CaptureClock {
    replay: Arc<Mutex<Option<Replay>>>,
}

impl CaptureClock {
    /// Creates a clock that follows the wall clock.
    pub fn new() -> Self {
        Self::default()
    }

    /// Moves the clock to a capture-file record's timestamp.
    pub fn set_capture_time(&self, secs: u32, micros: u32) {
        let at = u64::from(secs) * 1_000_000 + u64::from(micros);
        let mut replay = self.lock();
        let replay = replay.get_or_insert_with(|| {
            let base = Instant::now();
            Replay {
                base,
                first_micros: at,
                now: base,
            }
        });
        // Records may be out of order, so `at` can be before the first one.
        // An `Instant` can't go arbitrarily far back; stop at `base` then.
        let moved = match at.checked_sub(replay.first_micros) {
            Some(ahead) => replay.base.checked_add(Duration::from_micros(ahead)),
            None => replay
                .base
                .checked_sub(Duration::from_micros(replay.first_micros - at)),
        };
        replay.now = moved.unwrap_or(replay.base);
    }

    /// The time of the packet being dissected.
    pub fn now(&self) -> Instant {
        self.lock()
            .as_ref()
            .map_or_else(Instant::now, |replay| replay.now)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Replay>> {
        self.replay.lock().unwrap_or_else(|poisoned| {
            log::warn!("capture clock lock poisoned; recovering");
            poisoned.into_inner()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_record_timestamps_in_both_directions_once_set() {
        let clock = CaptureClock::new();
        let shared = clock.clone();
        clock.set_capture_time(1000, 900_000);
        let first = shared.now();
        assert_eq!(shared.now(), first, "stands still between records");
        clock.set_capture_time(1001, 100_000);
        assert_eq!(shared.now() - first, Duration::from_millis(200));
        clock.set_capture_time(1000, 899_000);
        assert_eq!(first - shared.now(), Duration::from_millis(1));
        clock.set_capture_time(0, 0);
        clock.set_capture_time(u32::MAX, u32::MAX);
        assert!(shared.now() > first);
    }
}
