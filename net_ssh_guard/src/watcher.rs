use anyhow::Result;
use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::channel,
    },
    time::{Duration, Instant},
};

const DEFAULT_TICK_INTERVAL: Duration = Duration::from_secs(1);

/// Watches `path` and invokes `callback` on every change, until
/// `running` is cleared (e.g. by Ctrl+C) — then returns `Ok(())` instead
/// of blocking forever. Also fires `callback` on every 1-second idle
/// tick, not just on file changes, so time-based housekeeping (e.g.
/// sweeping expired bans) keeps running while the file is quiet;
/// content-driven callbacks should no-op cheaply when nothing was
/// appended.
pub fn watch_file<F>(path: &str, running: Arc<AtomicBool>, callback: F) -> Result<()>
where
    F: FnMut(),
{
    watch_file_with_tick(path, running, DEFAULT_TICK_INTERVAL, callback)
}

fn watch_file_with_tick<F>(
    path: &str,
    running: Arc<AtomicBool>,
    tick_interval: Duration,
    mut callback: F,
) -> Result<()>
where
    F: FnMut(),
{
    let (tx, rx) = channel();

    let mut watcher = RecommendedWatcher::new(tx, Config::default())?;

    let file_path = Path::new(path).to_path_buf();
    let target_name = file_path.file_name().map(std::ffi::OsStr::to_os_string);

    let watch_dir = watch_dir_for(&file_path);

    watcher.watch(watch_dir, RecursiveMode::NonRecursive)?;

    let mut next_tick = Instant::now() + tick_interval;

    while running.load(Ordering::SeqCst) {
        let wait = next_tick.saturating_duration_since(Instant::now());
        match rx.recv_timeout(wait) {
            Ok(Ok(Event { paths, .. })) => {
                let matches_target = paths.iter().any(|p| {
                    p == &file_path
                        || (target_name.is_some()
                            && p.file_name().map(std::ffi::OsStr::to_os_string) == target_name)
                });
                if matches_target {
                    callback();
                } else if Instant::now() >= next_tick {
                    callback();
                    next_tick = Instant::now() + tick_interval;
                }
            }

            Ok(Err(err)) => {
                log::warn!("watch error: {err:?}");
                if Instant::now() >= next_tick {
                    callback();
                    next_tick = Instant::now() + tick_interval;
                }
            }

            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                callback();
                next_tick = Instant::now() + tick_interval;
            }

            Err(err) => {
                return Err(err.into());
            }
        }
    }

    Ok(())
}

/// The directory to watch for `file_path`. `Path::parent()` on a bare
/// filename like "auth.log" returns `Some("")`, not `None` — an empty
/// path isn't a valid watch target, so that case falls back to "." too.
fn watch_dir_for(file_path: &Path) -> &Path {
    match file_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn bare_filename_watches_the_current_directory() {
        assert_eq!(watch_dir_for(Path::new("auth.log")), Path::new("."));
    }

    #[test]
    fn path_with_a_directory_watches_that_directory() {
        assert_eq!(
            watch_dir_for(Path::new("/var/log/auth.log")),
            Path::new("/var/log")
        );
    }

    #[test]
    fn periodic_tick_fires_despite_rapid_sibling_file_writes() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("auth.log");
        let sibling = dir.path().join("syslog");
        std::fs::write(&target, "").unwrap();
        std::fs::write(&sibling, "").unwrap();

        let running = Arc::new(AtomicBool::new(true));
        let running_writer = Arc::clone(&running);
        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ticks_cb = Arc::clone(&ticks);

        let writer = std::thread::spawn(move || {
            for i in 0..10 {
                if !running_writer.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(&sibling) {
                    let _ = writeln!(f, "sibling line {i}");
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            running_writer.store(false, Ordering::SeqCst);
        });

        watch_file_with_tick(
            target.to_str().unwrap(),
            Arc::clone(&running),
            Duration::from_millis(60),
            || {
                ticks_cb.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();

        writer.join().unwrap();
        assert!(
            ticks.load(Ordering::SeqCst) >= 2,
            "periodic ticks should not be starved by sibling writes"
        );
    }
}
