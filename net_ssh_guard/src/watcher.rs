use anyhow::Result;
use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::channel,
    },
    time::Duration,
};

/// Watches `path` and invokes `callback` on every change, until
/// `running` is cleared (e.g. by a Ctrl+C handler) — at which point
/// this returns `Ok(())` instead of blocking forever. `callback` is
/// also invoked on every 1-second idle tick (not just on file
/// changes), so time-based housekeeping a caller folds into it (e.g.
/// sweeping expired bans) keeps running even while the file is quiet;
/// callbacks driven purely by new file content should be cheap no-ops
/// when nothing new has been appended.
pub fn watch_file<F>(path: &str, running: Arc<AtomicBool>, mut callback: F) -> Result<()>
where
    F: FnMut(),
{
    let (tx, rx) = channel();

    let mut watcher = RecommendedWatcher::new(tx, Config::default())?;

    let file_path = Path::new(path).to_path_buf();

    let watch_dir = watch_dir_for(&file_path);

    watcher.watch(watch_dir, RecursiveMode::NonRecursive)?;

    while running.load(Ordering::SeqCst) {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(Ok(Event { paths, .. })) => {
                if paths.iter().any(|p| p == &file_path) {
                    callback();
                }
            }

            Ok(Err(err)) => {
                log::warn!("watch error: {err:?}");
            }

            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                callback();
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
}
