"""Chunked, resumable file transfer built on top of `RNS.Resource` and
`RNS.Link.request`/`register_request_handler`.

Why: `RNS.Resource` already handles reliability *within* one transfer
(retries, acks, RNS's own internal segmentation above
`Resource.MAX_EFFICIENT_SIZE`), but none of that survives losing the
`Resource` object itself — which is exactly what happens if the bridge
process carrying it dies mid-transfer (see `net_rns_file_transfer`'s
README, "Known gaps": a Link/Resource only exists inside the process
that created it). Here, one "chunk" is a whole separate `RNS.Resource`
per slice of the file, each independently acknowledged — so losing one
mid-flight costs only that slice, and a later attempt (even from a
freshly restarted bridge) can tell which slices already landed just by
looking at what's on disk.

Protocol, one file:
1. Sender issues `link.request("file_offer", data={...})` with the real
   file name/size/id/chunk count, before any `RNS.Resource` exists for
   the transfer — unlike a chunk's own bare advertisement, this carries
   application data the accept/reject policy can actually see (see
   `bridge.py`'s `_on_file_offer`). Reply carries the decision plus
   which chunk indices the receiver already has on disk from an earlier
   interrupted attempt at the same `file_id`.
2. If accepted, sender sends every chunk index the response didn't
   already list, each as its own small `RNS.Resource`, in order. The
   receiver auto-accepts anything advertised on a link it just armed in
   step 1 — no per-chunk prompt, that decision was already made.
3. Once every chunk index is on disk, the receiver concatenates them in
   order and verifies the result hashes to `file_id` before delivering
   — the same integrity guarantee one `RNS.Resource` gives, re-derived
   across several.
4. The sender reports success only once every chunk it sent has itself
   concluded *and* an explicit `file_check` request (see `bridge.py`'s
   `_on_file_check`) confirms the receiver's reassembly (step 3) is
   actually done — a chunk concluding only proves the bytes were
   delivered, not that reassembly finished. Retries a few times to
   absorb ordinary propagation delay.

`file_id` (a SHA-256 digest of the whole file) is what makes step 1's
"already have" possible: it's content-derived, so resending the same
file after a crash — from either side — computes the same id and finds
the same partial chunks still on disk.
"""

import hashlib
import os
import re
import shutil
import tempfile

# `file_id` is a SHA-256 hex digest when computed by a real sender, but on
# the *receiving* side it arrives from the remote peer and is joined into
# a filesystem path (`_staging_dir`) that is later `rmtree`d. Accept only a
# plain token so a peer can't smuggle `..`/separators into that path.
_SAFE_FILE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")

# Upper bound on a peer-declared chunk_count; bounds the per-chunk loops
# (`existing_chunks`, `try_finalize`) a peer can otherwise make arbitrarily
# long.
MAX_CHUNK_COUNT = 1 << 20


def is_safe_file_id(file_id):
    return isinstance(file_id, str) and _SAFE_FILE_ID.fullmatch(file_id) is not None


_WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def is_sane_chunk_count(chunk_count):
    return (
        not isinstance(chunk_count, bool)
        and isinstance(chunk_count, int)
        and 1 <= chunk_count <= MAX_CHUNK_COUNT
    )


_WINDOWS_INVALID = frozenset('<>:"|?*')
_BIDI_CONTROLS = frozenset(
    {
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)
_MAX_FILENAME_BYTES = 200


def sanitize_filename(file_name, file_id):
    """Extracts a safe basename for `out_dir`, stripping separators,
    control/BiDi characters, Windows-invalid characters, leading/trailing
    dots/spaces, and Windows reserved device names, capped to 200 UTF-8 bytes."""
    base = str(file_name).replace("\\", "/").split("/")[-1]
    cleaned = "".join(
        ch
        for ch in base
        if ord(ch) >= 0x20
        and not (0x7F <= ord(ch) <= 0x9F)
        and ch not in _WINDOWS_INVALID
        and ch not in _BIDI_CONTROLS
    )
    cleaned = cleaned.strip(" .")
    encoded = cleaned.encode("utf-8")
    if len(encoded) > _MAX_FILENAME_BYTES:
        cleaned = encoded[:_MAX_FILENAME_BYTES].decode("utf-8", errors="ignore").strip(" .")
    stem = cleaned.split(".")[0].rstrip(" .").upper()
    if not cleaned or cleaned in (".", "..") or stem in _WINDOWS_RESERVED:
        return f"resource_{file_id[:8]}"
    return cleaned


def is_valid_offer_ids(file_id, chunk_count):
    """Both peer-supplied identifiers of an offer/check request are safe."""
    return is_safe_file_id(file_id) and is_sane_chunk_count(chunk_count)


def file_id_for(file_path):
    """SHA-256 hex digest of `file_path`, streamed rather than loaded
    whole into memory — avoids doubling peak memory for a multi-gigabyte
    file on top of RNS's own buffering.
    """
    digest = hashlib.sha256()
    with open(file_path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def chunk_count_for(file_size, chunk_size):
    """How many chunks `file_size` splits into at `chunk_size` each —
    always at least 1, so a zero-byte file still gets one (empty) chunk
    to transfer/verify instead of trivially "completing" with nothing
    sent.
    """
    if file_size < 0:
        raise ValueError(f"file_size must be >= 0, got {file_size}")
    if chunk_size < 1:
        raise ValueError(f"chunk_size must be >= 1, got {chunk_size}")
    if file_size == 0:
        return 1
    return (file_size + chunk_size - 1) // chunk_size


def chunk_bytes(file_path, chunk_index, chunk_size):
    """Reads chunk `chunk_index`'s bytes (0-based, `chunk_size` each,
    the last one possibly shorter) out of `file_path`."""
    with open(file_path, "rb") as f:
        f.seek(chunk_index * chunk_size)
        return f.read(chunk_size)


def _staging_dir(out_dir, file_id):
    # `file_id` is peer-supplied on the receiving side, so it is validated
    # here as well as at the request handlers (defense in depth).
    if not is_safe_file_id(file_id):
        raise ValueError(f"unsafe file_id: {file_id!r}")
    return os.path.join(out_dir, ".partial", file_id)


def _chunk_path(out_dir, file_id, chunk_index):
    return os.path.join(_staging_dir(out_dir, file_id), f"chunk_{chunk_index:08d}")


def existing_chunks(out_dir, file_id, chunk_count):
    """Which of `file_id`'s `chunk_count` indices already have a
    complete chunk on disk from an earlier attempt — reported back via
    `_on_file_offer` so a resuming sender doesn't resend them.
    """
    return sorted(
        i
        for i in range(chunk_count)
        if os.path.isfile(_chunk_path(out_dir, file_id, chunk_index=i))
    )


def write_chunk(out_dir, file_id, chunk_index, data):
    """Durably writes one chunk's bytes to staging: written to a temp
    name and renamed into place (same pattern as `try_finalize`'s own
    tmp_path/out_path split), so a write interrupted partway — the
    bridge itself dying mid-write, the failure this module exists to
    survive — never leaves a chunk file that *looks* complete but isn't.
    `existing_chunks`/`try_finalize` only check a chunk file's presence,
    not its contents.
    """
    staging_dir = _staging_dir(out_dir, file_id)
    os.makedirs(staging_dir, exist_ok=True)
    final_path = _chunk_path(out_dir, file_id, chunk_index)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=staging_dir, prefix=f".chunk_{chunk_index:08d}_", suffix=".tmp", delete=False
        ) as f:
            tmp_path = f.name
            f.write(data)
        os.replace(tmp_path, final_path)
    except Exception:
        if tmp_path is not None:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


class ReassemblyError(Exception):
    """Raised by `try_finalize` when every expected chunk was present but
    the concatenation didn't hash to `file_id` — see its docstring for
    why staging is discarded rather than delivering a possibly-wrong
    file.
    """


def try_finalize(out_dir, file_id, chunk_count, file_name, expected_size=None):
    """If all of `file_id`'s `chunk_count` chunks are present, verifies
    their concatenation against `file_id` (and `expected_size` if given)
    and delivers it to `out_dir/file_name` (basename-only, so a
    peer-supplied name can't escape `out_dir`); returns the final path,
    or `None` if a chunk is still missing.

    Raises `ReassemblyError` on a hash or size mismatch, discarding
    staging so the peer can retry from scratch. Transient `OSError`s
    preserve staging so an interrupted finalize can be retried.
    """
    staging_dir = _staging_dir(out_dir, file_id)
    if not all(
        os.path.isfile(_chunk_path(out_dir, file_id, i)) for i in range(chunk_count)
    ):
        return None

    os.makedirs(out_dir, exist_ok=True)
    safe_name = sanitize_filename(file_name, file_id)
    out_dir_abs = os.path.abspath(out_dir)
    out_path = os.path.abspath(os.path.join(out_dir_abs, safe_name))
    if os.path.commonpath([out_dir_abs, out_path]) != out_dir_abs or out_path == out_dir_abs:
        raise ReassemblyError("sanitized output path escapes out_dir")

    digest = hashlib.sha256()
    tmp_path = None
    total_written = 0
    try:
        with tempfile.NamedTemporaryFile(
            dir=out_dir_abs, prefix=f".{file_id[:16]}_", suffix=".part", delete=False
        ) as out_f:
            tmp_path = out_f.name
            for i in range(chunk_count):
                with open(_chunk_path(out_dir, file_id, i), "rb") as chunk_f:
                    for block in iter(lambda: chunk_f.read(1024 * 1024), b""):
                        digest.update(block)
                        out_f.write(block)
                        total_written += len(block)

        if expected_size is not None and total_written != expected_size:
            raise ReassemblyError(
                f"reassembled {file_id} size {total_written} != expected {expected_size}"
            )
        if digest.hexdigest() != file_id:
            raise ReassemblyError(
                f"reassembled {file_id} did not match its expected hash"
            )

        os.replace(tmp_path, out_path)
    except ReassemblyError:
        if tmp_path is not None:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise
    except Exception:
        if tmp_path is not None:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise

    shutil.rmtree(staging_dir, ignore_errors=True)
    return out_path
