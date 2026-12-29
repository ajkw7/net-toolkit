//! Chunked, resumable file transfer staging, verification, and delivery.
//!
//! Each slice of a file is transferred as an independent Reticulum `Resource`
//! and staged atomically under `<out_dir>/.partial/<file_id>/chunk_XXXXXXXX`.
//! On resume, the receiver reports which chunk indices already exist on disk
//! so the sender skips them. Once all chunks are present, the receiver
//! concatenates them, verifies size and SHA-256 against `file_id`, and
//! atomically delivers the file without overwriting existing unrelated files.

use crate::rns::crypto::hex_encode;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Upper bound on a peer-declared `chunk_count`.
pub const MAX_CHUNK_COUNT: u64 = 1 << 20;

const MAX_FILENAME_BYTES: usize = 200;
const MAX_NAME_ATTEMPTS: usize = 10_000;
const IO_BUF_SIZE: usize = 64 * 1024;
const TRASH_PREFIX: &str = ".trash_";

static DELIVER_LOCK: Mutex<()> = Mutex::new(());

/// Errors returned by [`try_finalize`].
#[derive(Debug, thiserror::Error)]
pub enum FinalizeError {
    /// Concatenated chunks failed size, hash, or path-confinement validation.
    /// Staging is discarded so the transfer can restart cleanly.
    #[error("reassembly error: {0}")]
    Reassembly(String),

    /// Transient filesystem error. Staging is preserved so finalize can retry.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Returns `true` iff `file_id` is a safe single path component (`[A-Za-z0-9_-]{1,128}`).
pub fn is_safe_file_id(file_id: &str) -> bool {
    !file_id.is_empty()
        && file_id.len() <= 128
        && file_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Returns `true` iff `chunk_count` is within `1..=MAX_CHUNK_COUNT`.
pub fn is_sane_chunk_count(chunk_count: u64) -> bool {
    (1..=MAX_CHUNK_COUNT).contains(&chunk_count)
}

/// Returns `true` iff both peer-supplied offer identifiers are valid.
pub fn is_valid_offer_ids(file_id: &str, chunk_count: u64) -> bool {
    is_safe_file_id(file_id) && is_sane_chunk_count(chunk_count)
}

/// Sanitizes an untrusted peer-supplied filename into a safe basename confined
/// to `out_dir`, stripping separators, control/BiDi chars, Windows-invalid
/// characters, leading/trailing dots/spaces, and reserved Windows device names.
pub fn sanitize_filename(file_name: &str, file_id: &str) -> String {
    let normalized = file_name.replace('\\', "/");
    let base = normalized.rsplit('/').next().unwrap_or("");
    let mut cleaned: String = base
        .chars()
        .filter(|&ch| {
            let code = ch as u32;
            code >= 0x20
                && !(0x7F..=0x9F).contains(&code)
                && !matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*')
                && !matches!(
                    ch,
                    '\u{200E}'
                        | '\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
        .collect();
    cleaned = cleaned.trim_matches([' ', '.']).to_string();
    if cleaned.len() > MAX_FILENAME_BYTES {
        let mut end = MAX_FILENAME_BYTES;
        while !cleaned.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        cleaned.truncate(end);
        cleaned = cleaned.trim_matches([' ', '.']).to_string();
    }
    let stem = cleaned
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." || is_windows_reserved(&stem) {
        let prefix: String = file_id.chars().take(8).collect();
        return format!("resource_{prefix}");
    }
    cleaned
}

fn is_windows_reserved(upper_stem: &str) -> bool {
    matches!(upper_stem, "CON" | "PRN" | "AUX" | "NUL")
        || matches!(
            upper_stem,
            "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
}

/// Computes the streaming lowercase-hex SHA-256 digest of `file_path`.
pub fn file_id_for(file_path: &Path) -> std::io::Result<String> {
    let mut file = File::open(file_path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_BUF_SIZE];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(slice) = buf.get(..n) {
            hasher.update(slice);
        }
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(hex_encode(&digest))
}

/// Returns how many chunks `file_size` splits into at `chunk_size` each
/// (always at least 1, so a 0-byte file transfers one empty chunk).
pub fn chunk_count_for(file_size: u64, chunk_size: u64) -> Result<u64, String> {
    if chunk_size < 1 {
        return Err(format!("chunk_size must be >= 1, got {chunk_size}"));
    }
    if file_size == 0 {
        return Ok(1);
    }
    Ok(file_size.div_ceil(chunk_size))
}

/// Reads chunk `chunk_index`'s bytes (0-based, up to `chunk_size`) from `file_path`.
pub fn chunk_bytes(
    file_path: &Path,
    chunk_index: u64,
    chunk_size: u64,
) -> std::io::Result<Vec<u8>> {
    let mut file = File::open(file_path)?;
    let offset = chunk_index.checked_mul(chunk_size).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "chunk offset overflow")
    })?;
    file.seek(SeekFrom::Start(offset))?;
    let mut out = Vec::new();
    file.take(chunk_size).read_to_end(&mut out)?;
    Ok(out)
}

/// Returns the staging directory path `<out_dir>/.partial/<file_id>` after
/// validating `file_id`.
pub fn staging_dir(out_dir: &Path, file_id: &str) -> std::io::Result<PathBuf> {
    if !is_safe_file_id(file_id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("unsafe file_id: {file_id:?}"),
        ));
    }
    Ok(out_dir.join(".partial").join(file_id))
}

/// Returns the full path for chunk `chunk_index` under `out_dir/.partial/<file_id>`.
pub fn chunk_path(out_dir: &Path, file_id: &str, chunk_index: u64) -> std::io::Result<PathBuf> {
    Ok(staging_dir(out_dir, file_id)?.join(format!("chunk_{chunk_index:08}")))
}

/// Lists all chunk indices in `0..chunk_count` already present on disk.
pub fn existing_chunks(out_dir: &Path, file_id: &str, chunk_count: u64) -> Vec<u64> {
    let Ok(dir) = staging_dir(out_dir, file_id) else {
        return Vec::new();
    };
    let capped = chunk_count.min(MAX_CHUNK_COUNT);
    let mut out = Vec::new();
    for i in 0..capped {
        if dir.join(format!("chunk_{i:08}")).is_file() {
            out.push(i);
        }
    }
    out
}

/// Lists the staged chunks that a transfer of `file_size` bytes in `chunk_count`
/// chunks can keep. The sender may have used another chunk size when they were
/// staged; they are deleted if their lengths show that.
pub(crate) fn resumable_chunks(
    out_dir: &Path,
    file_id: &str,
    chunk_count: u64,
    file_size: u64,
) -> Vec<u64> {
    let have = existing_chunks(out_dir, file_id, chunk_count);
    let lengths = have.iter().map(|&i| {
        let path = chunk_path(out_dir, file_id, i).ok()?;
        Some((i, fs::metadata(path).ok()?.len()))
    });
    let fits = lengths
        .collect::<Option<Vec<_>>>()
        .is_some_and(|lengths| lengths_fit(&lengths, chunk_count, file_size));
    if fits {
        return have;
    }
    discard_staging(out_dir, file_id);
    Vec::new()
}

/// Returns `true` iff some chunk size splits `file_size` bytes into `chunk_count`
/// chunks with these `(index, length)` pairs among them.
fn lengths_fit(lengths: &[(u64, u64)], chunk_count: u64, file_size: u64) -> bool {
    let Some(&(index, len)) = lengths.first() else {
        return true;
    };
    let before_last = chunk_count.saturating_sub(1);
    // The first chunk listed gives away the chunk size.
    let chunk_size = if index < before_last || before_last == 0 {
        len
    } else {
        file_size.saturating_sub(len) / before_last
    };
    let Some(last_len) = before_last
        .checked_mul(chunk_size)
        .and_then(|start| file_size.checked_sub(start))
    else {
        return false;
    };
    // Only an empty file has an empty chunk.
    last_len <= chunk_size
        && (last_len > 0 || file_size == 0)
        && lengths.iter().all(|&(i, len)| {
            len == if i == before_last {
                last_len
            } else {
                chunk_size
            }
        })
}

/// Deletes everything staged for `file_id`.
pub(crate) fn discard_staging(out_dir: &Path, file_id: &str) {
    if let Ok(dir) = staging_dir(out_dir, file_id) {
        let _ = fs::remove_dir_all(dir);
    }
}

/// Atomically writes one chunk to staging via a temp file + rename.
pub fn write_chunk(
    out_dir: &Path,
    file_id: &str,
    chunk_index: u64,
    data: &[u8],
) -> std::io::Result<()> {
    let dir = staging_dir(out_dir, file_id)?;
    fs::create_dir_all(&dir)?;
    let final_path = dir.join(format!("chunk_{chunk_index:08}"));
    let tmp_name = format!(
        ".chunk_{chunk_index:08}_{}_{}.tmp",
        std::process::id(),
        now_nanos()
    );
    let tmp_path = dir.join(tmp_name);
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Best-effort marker refreshing the modification time of `file_id`'s staging directory.
pub fn touch_partial(out_dir: &Path, file_id: &str) {
    if let Ok(dir) = staging_dir(out_dir, file_id)
        && dir.is_dir()
    {
        let marker = dir.join(".active");
        let _ = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&marker);
        let _ = fs::remove_file(&marker);
    }
}

/// Deletes abandoned partial transfer directories older than `max_age_secs`
/// and stale reassembly `.part` files. Returns names removed.
pub fn sweep_partials(
    out_dir: &Path,
    max_age_secs: u64,
    active_file_ids: &dyn Fn() -> HashSet<String>,
    now_secs: u64,
) -> Vec<String> {
    let partial_dir = out_dir.join(".partial");
    let mut deleted = Vec::new();
    let active_lower: HashSet<String> = active_file_ids()
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    if let Ok(entries) = fs::read_dir(&partial_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(TRASH_PREFIX) {
                let _ = fs::remove_dir_all(&path);
                continue;
            }
            if !is_safe_file_id(&name) {
                continue;
            }
            if active_lower.contains(&name.to_ascii_lowercase()) {
                continue;
            }
            let newest = newest_mtime_secs(&path);
            if now_secs.saturating_sub(newest) <= max_age_secs {
                continue;
            }
            let trash = partial_dir.join(format!("{TRASH_PREFIX}{}", now_nanos()));
            if fs::rename(&path, &trash).is_ok() {
                let _ = fs::remove_dir_all(&trash);
                deleted.push(name);
            }
        }
    }

    if let Ok(entries) = fs::read_dir(out_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !is_part_filename(&name) {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let mtime = meta_mtime_secs(&meta);
            if now_secs.saturating_sub(mtime) <= max_age_secs {
                continue;
            }
            if let Some(prefix) = name.strip_prefix('.').and_then(|s| s.split('_').next())
                && active_lower.iter().any(|id| id.starts_with(prefix))
            {
                continue;
            }
            if fs::remove_file(&path).is_ok() {
                deleted.push(name);
            }
        }
    }

    deleted
}

/// If all `chunk_count` chunks are present, concatenates them, verifies
/// `expected_size` and SHA-256 against `file_id`, and delivers atomically to
/// `out_dir/<sanitized_name>` (or a numbered variant if taken).
///
/// Returns `Ok(None)` if any chunk is still missing.
/// Deletes staging on [`FinalizeError::Reassembly`] and preserves staging on
/// [`FinalizeError::Io`].
pub fn try_finalize(
    out_dir: &Path,
    file_id: &str,
    chunk_count: u64,
    file_name: &str,
    expected_size: Option<u64>,
) -> Result<Option<PathBuf>, FinalizeError> {
    if !is_valid_offer_ids(file_id, chunk_count) {
        return Err(FinalizeError::Reassembly(
            "invalid file_id or chunk_count".into(),
        ));
    }
    let stage = staging_dir(out_dir, file_id)?;
    for i in 0..chunk_count {
        if !stage.join(format!("chunk_{i:08}")).is_file() {
            return Ok(None);
        }
    }

    fs::create_dir_all(out_dir)?;
    let safe_name = sanitize_filename(file_name, file_id);
    let out_path = out_dir.join(&safe_name);
    let prefix: String = file_id.chars().take(16).collect();
    let tmp_path = out_dir.join(format!(".{prefix}_{}.part", now_nanos() % 1_000_000_000));

    let assemble = assemble_chunks(&stage, chunk_count, &tmp_path);
    let (total_written, digest_hex) = match assemble {
        Ok(res) => res,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(FinalizeError::Io(err));
        }
    };

    if let Some(exp) = expected_size
        && total_written != exp
    {
        let _ = fs::remove_file(&tmp_path);
        let _ = fs::remove_dir_all(&stage);
        return Err(FinalizeError::Reassembly(format!(
            "reassembled {file_id} size {total_written} != expected {exp}"
        )));
    }
    if digest_hex != file_id {
        let _ = fs::remove_file(&tmp_path);
        let _ = fs::remove_dir_all(&stage);
        return Err(FinalizeError::Reassembly(format!(
            "reassembled {file_id} did not match expected SHA-256"
        )));
    }

    let delivered = {
        let _guard = DELIVER_LOCK
            .lock()
            .map_err(|_| std::io::Error::other("deliver lock poisoned"))?;
        deliver(&tmp_path, &out_path, file_id, total_written)
    };
    match delivered {
        Ok(final_path) => {
            let _ = fs::remove_dir_all(&stage);
            Ok(Some(final_path))
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(FinalizeError::Io(err))
        }
    }
}

fn assemble_chunks(
    stage: &Path,
    chunk_count: u64,
    tmp_path: &Path,
) -> std::io::Result<(u64, String)> {
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_BUF_SIZE];
    let mut total: u64 = 0;

    for i in 0..chunk_count {
        let mut chunk_f = File::open(stage.join(format!("chunk_{i:08}")))?;
        loop {
            let n = chunk_f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(slice) = buf.get(..n) {
                hasher.update(slice);
                out.write_all(slice)?;
                total += n as u64;
            }
        }
    }
    out.sync_all()?;
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((total, hex_encode(&digest)))
}

fn deliver(tmp_path: &Path, out_path: &Path, file_id: &str, size: u64) -> std::io::Result<PathBuf> {
    let parent = out_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = out_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = out_path.extension().and_then(|s| s.to_str());

    for n in 0..MAX_NAME_ATTEMPTS {
        let candidate_name = match (n, ext) {
            (0, Some(e)) => format!("{stem}.{e}"),
            (0, None) => stem.to_string(),
            (k, Some(e)) => format!("{stem} ({k}).{e}"),
            (k, None) => format!("{stem} ({k})"),
        };
        let candidate = parent.join(candidate_name);
        if !candidate.exists() && fs::symlink_metadata(&candidate).is_err() {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&candidate) {
                Ok(_reserved) => {
                    drop(_reserved);
                    if let Err(err) = fs::rename(tmp_path, &candidate) {
                        let _ = fs::remove_file(&candidate);
                        return Err(err);
                    }
                    return Ok(candidate);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        if is_same_file(&candidate, file_id, size) {
            let _ = fs::remove_file(tmp_path);
            return Ok(candidate);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!("no free name for {}", out_path.display()),
    ))
}

fn is_same_file(path: &Path, file_id: &str, size: u64) -> bool {
    if size == 0 {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() != size {
        return false;
    }
    file_id_for(path).is_ok_and(|h| h == file_id)
}

fn is_part_filename(name: &str) -> bool {
    name.starts_with('.') && name.ends_with(".part") && name.len() > 8
}

fn newest_mtime_secs(dir: &Path) -> u64 {
    let mut newest = fs::symlink_metadata(dir)
        .map(|m| meta_mtime_secs(&m))
        .unwrap_or(0);
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(m) = fs::symlink_metadata(entry.path()) {
                newest = newest.max(meta_mtime_secs(&m));
            }
        }
    }
    newest
}

fn meta_mtime_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_chunks(out_dir: &Path, file_id: &str, data: &[u8], chunk_size: usize) -> u64 {
        let count = chunk_count_for(data.len() as u64, chunk_size as u64).unwrap();
        for i in 0..count {
            let start = (i as usize) * chunk_size;
            let end = (start + chunk_size).min(data.len());
            let slice = data.get(start..end).unwrap_or(&[]);
            write_chunk(out_dir, file_id, i, slice).unwrap();
        }
        count
    }

    #[test]
    fn file_id_for_and_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.bin");
        fs::write(&f, b"hello world").unwrap();
        let mut h = Sha256::new();
        h.update(b"hello world");
        let exp = hex_encode(&h.finalize());
        assert_eq!(file_id_for(&f).unwrap(), exp);

        let empty = dir.path().join("empty.bin");
        fs::write(&empty, b"").unwrap();
        let mut eh = Sha256::new();
        eh.update(b"");
        assert_eq!(file_id_for(&empty).unwrap(), hex_encode(&eh.finalize()));
    }

    #[test]
    fn chunk_count_and_slice_boundaries() {
        assert_eq!(chunk_count_for(0, 100).unwrap(), 1);
        assert_eq!(chunk_count_for(1, 100).unwrap(), 1);
        assert_eq!(chunk_count_for(100, 100).unwrap(), 1);
        assert_eq!(chunk_count_for(101, 100).unwrap(), 2);
        assert_eq!(chunk_count_for(250, 100).unwrap(), 3);

        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("data.bin");
        let content: Vec<u8> = (0..2560).map(|i| (i % 256) as u8).collect();
        fs::write(&f, &content).unwrap();
        assert_eq!(chunk_bytes(&f, 0, 1000).unwrap().len(), 1000);
        assert_eq!(chunk_bytes(&f, 2, 1000).unwrap().len(), 560);
    }

    #[test]
    fn finalize_reassembles_dedups_and_avoids_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("report.pdf"), b"mine").unwrap();

        let data = b"theirs payload";
        let mut h = Sha256::new();
        h.update(data);
        let fid = hex_encode(&h.finalize());
        let count = write_chunks(dir.path(), &fid, data, 5);
        let second = try_finalize(
            dir.path(),
            &fid,
            count,
            "report.pdf",
            Some(data.len() as u64),
        )
        .unwrap()
        .unwrap();
        assert_eq!(second, dir.path().join("report (1).pdf"));
        assert_eq!(fs::read(&second).unwrap(), data);
        assert_eq!(fs::read(dir.path().join("report.pdf")).unwrap(), b"mine");

        // Resending the exact same non-empty file deduplicates.
        let count2 = write_chunks(dir.path(), &fid, data, 5);
        let dedup = try_finalize(
            dir.path(),
            &fid,
            count2,
            "report.pdf",
            Some(data.len() as u64),
        )
        .unwrap()
        .unwrap();
        assert_eq!(dedup, second);
    }

    #[test]
    fn finalize_rejects_corrupt_chunks_and_clears_staging() {
        let dir = tempfile::tempdir().unwrap();
        let real = b"authentic data";
        let mut h = Sha256::new();
        h.update(real);
        let fid = hex_encode(&h.finalize());
        write_chunk(dir.path(), &fid, 0, b"corrupted data").unwrap();

        let err = try_finalize(dir.path(), &fid, 1, "bad.bin", Some(real.len() as u64));
        assert!(matches!(err, Err(FinalizeError::Reassembly(_))));
        assert!(!dir.path().join(".partial").join(&fid).exists());
    }

    #[test]
    fn sanitize_filename_handles_traversal_reserved_and_bidi() {
        assert_eq!(sanitize_filename("../../etc/passwd", "deadbeef"), "passwd");
        assert_eq!(
            sanitize_filename("CON.txt", "deadbeef1234"),
            "resource_deadbeef"
        );
        assert_eq!(
            sanitize_filename("nul", "deadbeef1234"),
            "resource_deadbeef"
        );
        assert_eq!(
            sanitize_filename("bad<>:\"|?*\u{202E}name.txt", "deadbeef"),
            "badname.txt"
        );
        assert_eq!(
            sanitize_filename("...", "deadbeef1234"),
            "resource_deadbeef"
        );
    }

    #[test]
    fn unsafe_file_ids_are_rejected() {
        for bad in ["..", "../..", "a/b", "a\\b", "", ".", "id with space"] {
            assert!(!is_safe_file_id(bad), "{bad:?}");
        }
        assert!(is_safe_file_id(&"a".repeat(64)));
    }

    #[test]
    fn only_chunks_of_a_matching_size_are_resumable() {
        let dir = tempfile::tempdir().unwrap();
        // 5000 bytes in 3 chunks: any chunk size from 1667 to 2499.
        for (staged, resumable) in [
            (&[][..], true),
            (&[(0, 2048)][..], true),
            (&[(0, 2048), (1, 2048), (2, 904)][..], true),
            (&[(2, 904)][..], true),
            (&[(1, 1667), (2, 1666)][..], true),
            (&[(0, 4096)][..], false),
            (&[(0, 1024), (1, 1024)][..], false),
            (&[(0, 2500)][..], false),
            (&[(0, 2048), (1, 2100)][..], false),
            (&[(0, 2048), (2, 900)][..], false),
            (&[(2, 905)][..], false),
            (&[(2, 0)][..], false),
        ] {
            for &(i, len) in staged {
                write_chunk(dir.path(), "fid", i, &vec![0; len]).unwrap();
            }
            let expected: Vec<u64> = if resumable {
                staged.iter().map(|&(i, _)| i).collect()
            } else {
                Vec::new()
            };
            let got = resumable_chunks(dir.path(), "fid", 3, 5000);
            assert_eq!(got, expected, "{staged:?}");
            assert_eq!(existing_chunks(dir.path(), "fid", 3), expected);
            discard_staging(dir.path(), "fid");
        }

        write_chunk(dir.path(), "one", 0, b"abc").unwrap();
        assert_eq!(resumable_chunks(dir.path(), "one", 1, 3), [0]);
        assert!(resumable_chunks(dir.path(), "one", 1, 4).is_empty());
        write_chunk(dir.path(), "empty", 0, b"").unwrap();
        assert_eq!(resumable_chunks(dir.path(), "empty", 1, 0), [0]);
    }

    #[test]
    fn existing_chunks_and_sweep_partials() {
        let dir = tempfile::tempdir().unwrap();
        write_chunk(dir.path(), "fid1", 0, b"a").unwrap();
        write_chunk(dir.path(), "fid1", 2, b"c").unwrap();
        assert_eq!(existing_chunks(dir.path(), "fid1", 4), vec![0, 2]);
        assert!(
            try_finalize(dir.path(), "fid1", 4, "x.bin", None)
                .unwrap()
                .is_none()
        );

        let active = HashSet::from(["fid1".to_string()]);
        let far_future = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 10_000;
        let swept = sweep_partials(dir.path(), 100, &|| active.clone(), far_future);
        assert!(swept.is_empty());
        assert!(dir.path().join(".partial").join("fid1").is_dir());
    }
}
