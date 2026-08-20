//! Expands file/directory arguments into the flat file list
//! [`crate::Session::start_next_file`] sends one at a time.

use crate::error::Result;
use std::path::{Path, PathBuf};

/// Expands `paths` into a flat list of regular files: a file is kept
/// as-is, a directory is walked recursively (symlinks are not
/// followed, to avoid an accidental cycle turning this into an
/// infinite walk). Order is deterministic (each directory's entries
/// sorted by name) so repeated runs send files in the same sequence.
/// Returns `Ok(vec![])`, not an error, if nothing in `paths` resolves
/// to a regular file — callers that want that treated as a failure
/// must check for it themselves.
pub fn expand_paths(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for path in paths {
        expand_one_path(path, &mut files)?;
    }
    Ok(files)
}

// Iterative (not recursive) so a pathologically deep directory tree can't
// blow the stack — depth here is bounded only by available heap, not by
// the process's fixed-size call stack.
fn expand_one_path(path: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut stack: Vec<PathBuf> = vec![path.to_path_buf()];

    while let Some(current) = stack.pop() {
        let metadata = std::fs::symlink_metadata(&current)?;

        if metadata.is_dir() {
            let mut entries: Vec<PathBuf> = std::fs::read_dir(&current)?
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .collect();
            // Sorted descending so popping the stack (LIFO) visits and
            // emits entries in ascending order, same as before.
            entries.sort_by(|a, b| b.cmp(a));
            stack.extend(entries);
        } else if metadata.is_file() {
            out.push(current);
        }
        // Symlinks and other special file types are silently skipped
        // rather than erroring the whole batch over one odd entry.
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "net_file_transfer_test_{name}_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn expand_paths_keeps_a_plain_file_as_is() {
        let dir = temp_dir("plain_file");
        let file = dir.join("a.txt");
        std::fs::write(&file, b"hi").unwrap();

        let files = expand_paths(std::slice::from_ref(&file)).unwrap();

        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(files, vec![file]);
    }

    #[test]
    fn expand_paths_walks_a_directory_recursively_in_sorted_order() {
        let dir = temp_dir("recursive");
        std::fs::write(dir.join("b.txt"), b"b").unwrap();
        std::fs::write(dir.join("a.txt"), b"a").unwrap();
        std::fs::create_dir(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub").join("c.txt"), b"c").unwrap();

        let files = expand_paths(std::slice::from_ref(&dir)).unwrap();

        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(
            files,
            vec![
                dir.join("a.txt"),
                dir.join("b.txt"),
                dir.join("sub").join("c.txt"),
            ]
        );
    }

    #[test]
    fn expand_paths_combines_multiple_inputs() {
        let dir = temp_dir("combined");
        let file1 = dir.join("one.txt");
        let file2 = dir.join("two.txt");
        std::fs::write(&file1, b"1").unwrap();
        std::fs::write(&file2, b"2").unwrap();

        let files = expand_paths(&[file1.clone(), file2.clone()]).unwrap();

        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(files, vec![file1, file2]);
    }
}
