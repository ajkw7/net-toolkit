//! Minimal terminal progress reporting. Deliberately dependency-free
//! (no indicatif) since transfers over LoRa can take minutes and a
//! simple re-printed line is enough.

use std::io::{self, Write};

/// Strips control characters (including ANSI ESC `\x1b`, `\r`, `\n`) and
/// Unicode BiDi override/isolate controls so an untrusted peer-supplied
/// filename cannot spoof terminal prompt/progress lines.
pub(crate) fn sanitize_for_terminal(input: &str) -> String {
    input
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{061C}'
                )
        })
        .collect()
}

/// A redrawn single-line terminal progress bar for one transfer.
pub struct ProgressBar {
    label: String,
    total: u32,
    last_printed: u32,
}

impl ProgressBar {
    /// Creates a bar labeled `label`, tracking progress out of `total` (a percentage: pass 100).
    pub fn new(label: impl Into<String>, total: u32) -> Self {
        Self {
            label: sanitize_for_terminal(&label.into()),
            total,
            last_printed: u32::MAX,
        }
    }

    /// Redraws only when the percentage actually changes, to avoid
    /// flooding slow/serial terminals with redundant writes.
    ///
    /// `done` isn't trusted to stay within `0..=total` — it's derived
    /// from a `progress: f64` the bridge reports over its own wire
    /// format (see `protocol.rs`), and nothing upstream clamps that to
    /// `0.0..=1.0`. `done` is clamped to `total` first so an
    /// out-of-range `pct` can't underflow `20 - filled` below and panic
    /// (or, in release, allocate a near-`usize::MAX` string).
    pub fn update(&mut self, done: u32) {
        if self.total == 0 {
            return;
        }
        let done = done.min(self.total);
        let pct = ((done as u64 * 100) / self.total as u64) as u32;
        if pct == self.last_printed {
            return;
        }
        self.last_printed = pct;

        let filled = (pct / 5) as usize;
        // The clamp above is what actually keeps `pct`/`filled` in range;
        // this just double-checks it, right where the underflow it
        // prevents would otherwise happen.
        debug_assert!(filled <= 20, "pct {pct} out of 0..=100 despite done clamp");
        let bar: String = "#".repeat(filled) + &"-".repeat(20 - filled);
        print!(
            "\r{}: [{}] {:>3}% ({}/{})",
            self.label, bar, pct, done, self.total
        );
        let _ = io::stdout().flush();

        if done >= self.total {
            println!();
        }
    }

    /// Prints a final message on its own line, below the (now-static) progress line.
    pub fn finish_with_message(&self, msg: &str) {
        println!("\n{}", msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_does_not_panic_when_done_exceeds_total() {
        // A malformed/out-of-range `progress` value from the bridge
        // (see the doc comment on `update`) used to underflow the
        // bar-width math here and panic.
        let mut bar = ProgressBar::new("test", 100);
        bar.update(150);
    }

    #[test]
    fn update_clamps_percentage_at_100() {
        let mut bar = ProgressBar::new("test", 100);
        bar.update(150);
        assert_eq!(bar.last_printed, 100);
    }

    #[test]
    fn sanitize_for_terminal_strips_control_and_escape_bytes() {
        assert_eq!(
            sanitize_for_terminal("evil\x1b[2J\r\nname.bin\x07"),
            "evil[2Jname.bin"
        );
        let bar = ProgressBar::new("a\x1b[31mb", 100);
        assert_eq!(bar.label, "a[31mb");
    }

    #[test]
    fn sanitize_for_terminal_strips_bidi_controls() {
        assert_eq!(
            sanitize_for_terminal("safe\u{202E}gpj.exe\u{202C}"),
            "safegpj.exe"
        );
    }
}
