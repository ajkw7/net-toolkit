"""Tests for chunked_transfer.py's hashing, chunk staging, and
reassembly: the on-disk state that lets a resumed transfer recognize
what it already has, and the content hash that gives it a stable
identity to resume by."""

import hashlib
import os

import pytest

from rns_bridge import chunked_transfer


def test_file_id_for_matches_a_plain_sha256_digest(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"hello world" * 1000)

    assert chunked_transfer.file_id_for(str(f)) == hashlib.sha256(f.read_bytes()).hexdigest()


def test_file_id_for_handles_an_empty_file(tmp_path):
    f = tmp_path / "empty.bin"
    f.write_bytes(b"")

    assert chunked_transfer.file_id_for(str(f)) == hashlib.sha256(b"").hexdigest()


@pytest.mark.parametrize(
    "size,chunk_size,expected",
    [
        (0, 100, 1),  # a zero-byte file is still one (empty) chunk to transfer
        (1, 100, 1),
        (100, 100, 1),
        (101, 100, 2),
        (250, 100, 3),
    ],
)
def test_chunk_count_for(size, chunk_size, expected):
    assert chunked_transfer.chunk_count_for(size, chunk_size) == expected


def test_chunk_bytes_reads_the_right_slice(tmp_path):
    f = tmp_path / "data.bin"
    f.write_bytes(bytes(range(256)) * 10)  # 2560 bytes

    assert chunked_transfer.chunk_bytes(str(f), 0, 1000) == f.read_bytes()[0:1000]
    assert chunked_transfer.chunk_bytes(str(f), 1, 1000) == f.read_bytes()[1000:2000]
    # Last chunk is short: 2560 - 2000 = 560 bytes, not a full 1000.
    assert chunked_transfer.chunk_bytes(str(f), 2, 1000) == f.read_bytes()[2000:2560]
    assert len(chunked_transfer.chunk_bytes(str(f), 2, 1000)) == 560


def test_existing_chunks_reports_only_what_is_actually_on_disk(tmp_path):
    out_dir = str(tmp_path / "out")
    chunked_transfer.write_chunk(out_dir, "fileid1", 0, b"a")
    chunked_transfer.write_chunk(out_dir, "fileid1", 2, b"c")

    assert chunked_transfer.existing_chunks(out_dir, "fileid1", chunk_count=4) == [0, 2]


def test_existing_chunks_is_empty_for_an_unknown_file_id(tmp_path):
    assert chunked_transfer.existing_chunks(str(tmp_path / "out"), "nope", chunk_count=3) == []


def test_write_chunk_is_durable_and_overwritable(tmp_path):
    out_dir = str(tmp_path / "out")
    chunked_transfer.write_chunk(out_dir, "fid", 0, b"first")
    chunked_transfer.write_chunk(out_dir, "fid", 0, b"second")  # a resend overwrites cleanly

    assert chunked_transfer.existing_chunks(out_dir, "fid", chunk_count=1) == [0]


def _write_file_in_chunks(out_dir, file_id, data, chunk_size):
    count = chunked_transfer.chunk_count_for(len(data), chunk_size)
    for i in range(count):
        start, end = i * chunk_size, (i + 1) * chunk_size
        chunked_transfer.write_chunk(out_dir, file_id, i, data[start:end])
    return count


def test_try_finalize_reassembles_chunks_in_order_and_verifies_the_hash(tmp_path):
    out_dir = str(tmp_path / "out")
    data = os.urandom(10_000)
    file_id = hashlib.sha256(data).hexdigest()
    count = _write_file_in_chunks(out_dir, file_id, data, chunk_size=3_000)

    out_path = chunked_transfer.try_finalize(out_dir, file_id, count, "result.bin")

    assert out_path == os.path.join(out_dir, "result.bin")
    assert open(out_path, "rb").read() == data
    # Staging is cleaned up once the file is delivered.
    assert not os.path.exists(os.path.join(out_dir, ".partial", file_id))


def test_try_finalize_returns_none_while_a_chunk_is_still_missing(tmp_path):
    out_dir = str(tmp_path / "out")
    data = os.urandom(5_000)
    file_id = hashlib.sha256(data).hexdigest()
    count = _write_file_in_chunks(out_dir, file_id, data, chunk_size=2_000)
    assert count == 3

    # Remove the last chunk to simulate an interrupted transfer.
    os.remove(os.path.join(out_dir, ".partial", file_id, f"chunk_{count - 1:08d}"))

    assert chunked_transfer.try_finalize(out_dir, file_id, count, "result.bin") is None


def test_try_finalize_rejects_a_hash_mismatch_and_discards_staging(tmp_path):
    out_dir = str(tmp_path / "out")
    real_data = os.urandom(4_000)
    claimed_file_id = hashlib.sha256(real_data).hexdigest()
    # Corrupt one chunk after the fact, so the claimed file_id no longer
    # matches what's actually staged.
    count = _write_file_in_chunks(out_dir, claimed_file_id, real_data, chunk_size=2_000)
    chunked_transfer.write_chunk(out_dir, claimed_file_id, 0, b"corrupted" * 200)

    with pytest.raises(chunked_transfer.ReassemblyError):
        chunked_transfer.try_finalize(out_dir, claimed_file_id, count, "result.bin")

    assert not os.path.exists(os.path.join(out_dir, ".partial", claimed_file_id))
    assert not os.path.exists(os.path.join(out_dir, "result.bin"))


@pytest.mark.parametrize(
    "malicious_name",
    [
        "../../.ssh/authorized_keys",
        "../../../etc/passwd",
        "/etc/passwd",
        "..",
        ".",
        "",
    ],
)
def test_try_finalize_confines_output_to_out_dir(tmp_path, malicious_name):
    out_dir = str(tmp_path / "out")
    data = b"payload"
    file_id = hashlib.sha256(data).hexdigest()
    count = _write_file_in_chunks(out_dir, file_id, data, chunk_size=100)

    out_path = chunked_transfer.try_finalize(out_dir, file_id, count, malicious_name)

    assert out_path.startswith(out_dir)


@pytest.mark.parametrize(
    "bad", ["..", "../..", "a/b", "a\\b", "", ".", "x" * 129, "id with space", None, 5]
)
def test_unsafe_file_ids_are_rejected(bad):
    assert not chunked_transfer.is_safe_file_id(bad)


def test_real_sha256_file_ids_are_accepted():
    assert chunked_transfer.is_safe_file_id(hashlib.sha256(b"x").hexdigest())


def test_a_traversing_file_id_never_reaches_the_filesystem(tmp_path):
    out_dir = str(tmp_path / "out")
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep.txt").write_text("precious")

    with pytest.raises(ValueError):
        chunked_transfer.write_chunk(out_dir, "../../victim", 0, b"x")
    with pytest.raises(ValueError):
        chunked_transfer.try_finalize(out_dir, "../../victim", 1, "a.bin")

    assert (victim / "keep.txt").read_text() == "precious"


@pytest.mark.parametrize(
    "bad", [0, -1, chunked_transfer.MAX_CHUNK_COUNT + 1, "3", None, 1.5, True, False]
)
def test_out_of_range_chunk_counts_are_rejected(bad):
    assert not chunked_transfer.is_sane_chunk_count(bad)


@pytest.mark.parametrize(
    "raw_name,expected",
    [
        ("../../etc/passwd", "passwd"),
        ("CON.txt", "resource_deadbeef"),
        ("nul", "resource_deadbeef"),
        ("..\\.\\bad\x00name.bin ", "badname.bin"),
        ("...", "resource_deadbeef"),
    ],
)
def test_sanitize_filename_strips_traversal_control_chars_and_reserved_names(raw_name, expected):
    assert chunked_transfer.sanitize_filename(raw_name, "deadbeef1234") == expected


def test_sanitize_filename_strips_windows_invalid_bidi_and_caps_bytes():
    assert (
        chunked_transfer.sanitize_filename('bad<>:"|?*\u202ename.txt', "deadbeef1234")
        == "badname.txt"
    )
    assert chunked_transfer.sanitize_filename("CON .txt", "deadbeef1234") == "resource_deadbeef"
    long_name = "a" * 300 + ".bin"
    sanitized = chunked_transfer.sanitize_filename(long_name, "deadbeef1234")
    assert len(sanitized.encode("utf-8")) <= 200


def test_try_finalize_checks_expected_size_and_preserves_staging_on_oserror(tmp_path, monkeypatch):
    payload = b"hello world"
    fid = hashlib.sha256(payload).hexdigest()
    chunked_transfer.write_chunk(str(tmp_path), fid, 0, payload)

    with pytest.raises(chunked_transfer.ReassemblyError):
        chunked_transfer.try_finalize(str(tmp_path), fid, 1, "out.bin", expected_size=999)
    # ReassemblyError clears staging
    assert not os.path.exists(chunked_transfer._staging_dir(str(tmp_path), fid))

    chunked_transfer.write_chunk(str(tmp_path), fid, 0, payload)

    def fail_replace(_src, _dst):
        raise OSError("transient disk error")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError):
        chunked_transfer.try_finalize(str(tmp_path), fid, 1, "out.bin", expected_size=len(payload))
    # Transient OSError preserves staging so transfer can resume
    assert os.path.exists(chunked_transfer._staging_dir(str(tmp_path), fid))
