"""Chunked, resumable file transfer built on top of `RNS.Resource` and
`RNS.Link.request`/`register_request_handler`.

Why this exists, given `resource.py`'s own docstring already says "the
Rust side no longer needs its own chunk/ack/hash logic" — this isn't
that logic coming back. `RNS.Resource` already handles reliability
*within* one transfer: retries, acks, and (for anything over
`Resource.MAX_EFFICIENT_SIZE`) RNS's own internal segmentation. None of
that survives losing the `Resource` object itself, though — and that's
exactly what happens if the bridge process carrying it dies mid-transfer
(see `net_rns_file_transfer`'s README, "Known gaps": an RNS Link/Resource
only ever exists inside the process that created it). This module's
"chunk" is a whole separate `RNS.Resource` per slice of the file, each
one a complete, independently-acknowledged transfer in its own right —
so losing one mid-flight only ever costs that one slice, not the whole
file, and a later attempt (even from a freshly restarted bridge process)
can tell which slices already landed just by looking at what's on disk.

Protocol, one file:
1. The sender issues a `link.request("file_offer", data={...})` carrying
   the real file name/size/id/chunk count — *before* any `RNS.Resource`
   exists for this transfer, so the accept/reject policy (unlike a
   chunk's own bare advertisement, which carries no application data)
   gets to see the real thing being offered. The handler applies the
   existing accept/reject flow (see `bridge.py`'s `_on_file_offer`) and
   replies with the decision plus which chunk indices the receiver
   already has on disk from an earlier, interrupted attempt at the same
   `file_id`.
2. If accepted, the sender sends every chunk index the response didn't
   already list, each as its own small `RNS.Resource`, in order. The
   receiver auto-accepts anything advertised on a link it just armed via
   step 1 — no per-chunk prompt, that decision was already made for the
   whole file.
3. Once every chunk index is present on disk, the receiver concatenates
   them in order and verifies the result hashes to `file_id` before
   delivering it — the same integrity guarantee a single `RNS.Resource`
   would have given, just re-derived across several.
4. Only once every chunk the sender sent has itself individually
   concluded does the sender report success — and even then, not
   immediately: a chunk's own `RNS.Resource` concluding only proves RNS's
   transport delivered and acknowledged *that chunk's* bytes, nothing
   about whether the receiver's own reassembly (step 3, running
   independently as its own callback) has actually finished, or would
   even succeed. So the sender asks explicitly first — `link.request(
   "file_check", data={...})`, see `bridge.py`'s `_on_file_check` — and
   only reports success once that comes back true, retrying a few times
   first to absorb ordinary propagation delay.

`file_id` (a SHA-256 hex digest of the whole file) is what makes step 1
able to report "already have" at all: it's content-derived, so resending
the same file after a crash — from either side — computes the same id
and finds the same partially-received chunks still sitting on disk,
without either side having to remember anything from before the crash.
"""

import hashlib
import os
import shutil


def file_id_for(file_path):
    """SHA-256 hex digest of `file_path`'s contents, streamed rather
    than loaded whole into memory — this runs once per send, ahead of
    the actual transfer, so it's worth not doubling peak memory use for
    a multi-gigabyte file on top of RNS's own buffering.
    """
    digest = hashlib.sha256()
    with open(file_path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def chunk_count_for(file_size, chunk_size):
    """How many chunks `file_size` bytes splits into at `chunk_size`
    each — always at least 1, so a zero-byte file still gets exactly one
    (empty) chunk to actually transfer and verify, rather than
    "completing" with nothing ever having crossed the link.
    """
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
    # Hidden (leading-dot) and namespaced under out_dir specifically so
    # it never shows up alongside real received files, or collides with
    # one — see write_received's own out_path/tmp_path convention for
    # the same "attacker/peer-controlled name shouldn't escape out_dir"
    # concern; file_id here is locally computed (a hex digest this
    # process derived itself, in _on_file_offer), not peer-supplied, so
    # there's no equivalent traversal risk to guard against.
    return os.path.join(out_dir, ".partial", file_id)


def _chunk_path(out_dir, file_id, chunk_index):
    return os.path.join(_staging_dir(out_dir, file_id), f"chunk_{chunk_index:08d}")


def existing_chunks(out_dir, file_id, chunk_count):
    """Which of `file_id`'s `chunk_count` chunk indices already have a
    complete file on disk from an earlier, interrupted attempt — the
    answer `_on_file_offer` reports back to a resuming sender so it
    doesn't resend them.
    """
    return sorted(
        i
        for i in range(chunk_count)
        if os.path.isfile(_chunk_path(out_dir, file_id, chunk_index=i))
    )


def write_chunk(out_dir, file_id, chunk_index, data):
    """Durably writes one chunk's bytes to staging. Written to a temp
    name and renamed into place, same reasoning as `write_received`'s
    own tmp_path/out_path split — a write that's interrupted partway
    (the bridge itself dying mid-write, same failure this whole module
    exists to survive) must not leave a chunk file that *looks* complete
    but isn't, since `existing_chunks`/`try_finalize` only ever check for
    a chunk file's *presence*, not its contents.
    """
    staging_dir = _staging_dir(out_dir, file_id)
    os.makedirs(staging_dir, exist_ok=True)
    final_path = _chunk_path(out_dir, file_id, chunk_index)
    tmp_path = final_path + ".tmp"
    with open(tmp_path, "wb") as f:
        f.write(data)
    os.replace(tmp_path, final_path)


class ReassemblyError(Exception):
    """Raised by `try_finalize` when every expected chunk was present but
    the concatenated result didn't hash to `file_id` — see its own doc
    comment for what this actually means and why it's handled by
    discarding staging rather than delivering a file that might be
    subtly wrong.
    """


def try_finalize(out_dir, file_id, chunk_count, file_name):
    """If all of `file_id`'s `chunk_count` chunks are present, verifies
    their concatenation against `file_id` and delivers it to
    `out_dir/file_name` (path-confined the same way `write_received`
    confines a peer-supplied name); returns the final path. Returns
    `None` if some chunk is still missing — not every call after a
    chunk lands is expected to finalize anything.

    Raises `ReassemblyError` on a hash mismatch — this is expected to be
    rare and not a sign of a subtly-corrupted chunk (`RNS.Resource`
    already integrity-checks each one individually before it's ever
    written to staging), but of the *set* of on-disk chunks not actually
    being one consistent attempt: e.g. a stale chunk from a previous,
    different file that happened to land on the same file_id's staging
    slot after that directory was manually tampered with, or bytes
    changing out from under a chunk file between being written and being
    read back here. Either way, the caller should discard staging (this
    function does so itself before raising, since the mismatched data
    can never usefully finalize on a later retry either) and let the
    peer retry the whole file from scratch.
    """
    staging_dir = _staging_dir(out_dir, file_id)
    if not all(
        os.path.isfile(_chunk_path(out_dir, file_id, i)) for i in range(chunk_count)
    ):
        return None

    os.makedirs(out_dir, exist_ok=True)
    safe_name = os.path.basename(file_name).strip()
    if not safe_name or safe_name in (".", ".."):
        safe_name = f"resource_{file_id[:8]}"
    out_path = os.path.join(out_dir, safe_name)
    tmp_path = out_path + ".part"

    digest = hashlib.sha256()
    try:
        with open(tmp_path, "wb") as out_f:
            for i in range(chunk_count):
                with open(_chunk_path(out_dir, file_id, i), "rb") as chunk_f:
                    for block in iter(lambda: chunk_f.read(1024 * 1024), b""):
                        digest.update(block)
                        out_f.write(block)

        if digest.hexdigest() != file_id:
            raise ReassemblyError(
                f"reassembled {file_id} did not match its expected hash"
            )

        os.replace(tmp_path, out_path)
    except Exception:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise

    shutil.rmtree(staging_dir, ignore_errors=True)
    return out_path
