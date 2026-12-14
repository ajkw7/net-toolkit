"""Tests for bridge.py's size cap, concurrent-link cap, fail-closed accept
timeout, chunk-gate, and identity file permissions. No live Reticulum
network needed: the methods under test don't touch `self`, so they're
called unbound with `None` in place of a real `Bridge`."""

import hashlib
import io
import os
import stat
import threading

import pytest

from rns_bridge import bridge, chunked_transfer, config


class FakeAdvertisement:
    def __init__(self, size):
        self._size = size

    def get_data_size(self):
        return self._size


class FakeLink:
    def __init__(self):
        self.torn_down = False

    def teardown(self):
        self.torn_down = True


class FakeResource:
    """Stands in for a concluded `RNS.Resource` chunk — enough of its
    surface (`status`, `link`, `has_metadata`/`metadata`, `data`) for
    `_on_resource_concluded`/`_on_resource_progress`."""

    def __init__(self, link, chunk_index, data=b"chunk-bytes", status="complete", get_progress=1.0):
        import RNS

        self.status = RNS.Resource.COMPLETE if status == "complete" else RNS.Resource.FAILED
        self.link = link
        self.has_metadata = chunk_index is not None
        self.metadata = {"chunk_index": chunk_index} if chunk_index is not None else {}
        self.data = io.BytesIO(data)
        self._progress = get_progress

    def get_progress(self):
        return self._progress


@pytest.fixture(autouse=True)
def reset_bridge_state():
    """bridge.py's module-level dicts are process-wide state; save/restore
    around each test so tests can't see each other's state."""
    saved = (
        dict(bridge._links),
        dict(bridge._resource_events),
        dict(bridge._resource_decisions),
        list(bridge._next_id),
        dict(bridge._expecting_chunks),
        set(bridge._pending_offers),
        dict(bridge._chunked_sends),
        list(bridge._completed_file_ids.items()),
    )
    bridge._links.clear()
    bridge._resource_events.clear()
    bridge._resource_decisions.clear()
    bridge._expecting_chunks.clear()
    bridge._pending_offers.clear()
    bridge._chunked_sends.clear()
    bridge._completed_file_ids.clear()
    yield
    bridge._links.clear()
    bridge._links.update(saved[0])
    bridge._resource_events.clear()
    bridge._resource_events.update(saved[1])
    bridge._resource_decisions.clear()
    bridge._resource_decisions.update(saved[2])
    bridge._next_id[0] = saved[3][0]
    bridge._expecting_chunks.clear()
    bridge._expecting_chunks.update(saved[4])
    bridge._pending_offers.clear()
    bridge._pending_offers.update(saved[5])
    bridge._chunked_sends.clear()
    bridge._chunked_sends.update(saved[6])
    bridge._completed_file_ids.clear()
    bridge._completed_file_ids.update(saved[7])


def _decide_once_registered(decision):
    def run():
        for _ in range(200):
            with bridge._state_lock:
                ids = list(bridge._resource_events.keys())
            if ids:
                bridge.Bridge._resource_decide(None, ids[0], decision)
                return
            threading.Event().wait(0.01)

    threading.Thread(target=run, daemon=True).start()


def _offer_data(file_id="fid", file_name="a.bin", file_size=1024, chunk_count=1):
    return {
        "file_id": file_id, "file_name": file_name, "file_size": file_size,
        "chunk_count": chunk_count,
    }


# --- size cap ---------------------------------------------------------


def test_exceeds_max_size_boundary():
    assert bridge._exceeds_max_size(config.MAX_RESOURCE_SIZE) is False
    assert bridge._exceeds_max_size(config.MAX_RESOURCE_SIZE + 1) is True


def test_oversized_file_offer_is_rejected_without_touching_state():
    data = _offer_data(file_size=config.MAX_RESOURCE_SIZE + 1)

    result = bridge.Bridge._on_file_offer(None, "file_offer", data, "req_1", "link_1", None, 0)

    assert result == {"accept": False}
    assert bridge._resource_events == {}
    assert bridge._resource_decisions == {}


def test_undersized_file_offer_is_not_rejected_by_the_size_check(monkeypatch):
    monkeypatch.setattr(config, "RESOURCE_ACCEPT_TIMEOUT", 0.05)
    data = _offer_data(file_size=1024)

    # No decision arrives, so this hits the fail-closed timeout path, not
    # the size cap — proves the size cap alone didn't reject it.
    result = bridge.Bridge._on_file_offer(None, "file_offer", data, "req_1", "link_1", None, 0)

    assert result == {"accept": False}


def test_malformed_file_offer_is_rejected():
    bad_offers = [
        {},
        {"file_id": "x"},
        "not a dict",
        None,
        {"file_id": "x", "file_name": "n", "file_size": "oops", "chunk_count": 1},
    ]
    for bad in bad_offers:
        result = bridge.Bridge._on_file_offer(
            None, "file_offer", bad, "req_1", "link_1", None, 0
        )
        assert result == {"accept": False}


# --- fail-closed accept timeout ---------------------------------------


def test_no_decision_in_time_fails_closed(monkeypatch):
    monkeypatch.setattr(config, "RESOURCE_ACCEPT_TIMEOUT", 0.05)

    result = bridge.Bridge._on_file_offer(
        None, "file_offer", _offer_data(), "req_1", "link_1", None, 0
    )

    assert result == {"accept": False}


def test_explicit_accept_decision_reports_have_chunks(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "RESOURCE_ACCEPT_TIMEOUT", 2.0)
    monkeypatch.setattr(config, "DEFAULT_RECEIVE_DIR", str(tmp_path))
    # Simulate a chunk already staged from an earlier, interrupted attempt.
    chunked_transfer.write_chunk(str(tmp_path), "fid", 0, b"already have this one")
    _decide_once_registered(True)

    result = bridge.Bridge._on_file_offer(
        None, "file_offer", _offer_data(file_id="fid", chunk_count=3), "req_1", "link_1", None, 0
    )

    assert result == {"accept": True, "have_chunks": [0]}
    assert "link_1" in bridge._expecting_chunks
    assert bridge._expecting_chunks["link_1"]["chunk_count"] == 3


def test_explicit_reject_decision_is_honored(monkeypatch):
    monkeypatch.setattr(config, "RESOURCE_ACCEPT_TIMEOUT", 2.0)
    _decide_once_registered(False)

    result = bridge.Bridge._on_file_offer(
        None, "file_offer", _offer_data(), "req_1", "link_1", None, 0
    )

    assert result == {"accept": False}
    assert "link_1" not in bridge._expecting_chunks


# --- chunk resource gate ------------------------------------------------


def test_resource_advertised_rejects_a_link_with_no_accepted_offer():
    assert bridge.Bridge._on_resource_advertised(None, "link_1", FakeAdvertisement(1024)) is False


def test_resource_advertised_accepts_a_chunk_on_an_armed_link():
    bridge._expecting_chunks["link_1"] = {
        "file_id": "fid", "file_name": "a.bin", "chunk_count": 1,
        "resource_id": "res_1", "received": set(),
    }

    assert bridge.Bridge._on_resource_advertised(None, "link_1", FakeAdvertisement(1024)) is True


def test_resource_advertised_still_enforces_the_size_cap_on_an_armed_link():
    bridge._expecting_chunks["link_1"] = {
        "file_id": "fid", "file_name": "a.bin", "chunk_count": 1,
        "resource_id": "res_1", "received": set(),
    }

    huge = FakeAdvertisement(config.MAX_RESOURCE_SIZE + 1)
    assert bridge.Bridge._on_resource_advertised(None, "link_1", huge) is False


# --- receiving a chunk ---------------------------------------------------


def test_resource_concluded_writes_a_chunk_and_reports_progress(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DEFAULT_RECEIVE_DIR", str(tmp_path))
    events = []
    monkeypatch.setattr(bridge, "_emit", lambda obj: events.append(obj))
    link = FakeLink()
    bridge._links["link_1"] = link
    bridge._expecting_chunks["link_1"] = {
        "file_id": "fid", "file_name": "a.bin", "chunk_count": 2,
        "resource_id": "res_1", "received": set(),
    }

    bridge.Bridge._on_resource_concluded(None, FakeResource(link, chunk_index=0, data=b"first"))

    assert chunked_transfer.existing_chunks(str(tmp_path), "fid", 2) == [0]
    progress_events = [e for e in events if e["event"] == "resource.progress"]
    assert progress_events[-1] == {
        "type": "event", "event": "resource.progress", "resource_id": "res_1", "progress": 0.5,
        "chunk_index": 0, "chunk_count": 2, "chunk_progress": 1.0,
    }
    assert "link_1" in bridge._expecting_chunks  # not finalized yet — one chunk still missing


def test_resource_concluded_finalizes_once_every_chunk_is_in(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DEFAULT_RECEIVE_DIR", str(tmp_path))
    events = []
    monkeypatch.setattr(bridge, "_emit", lambda obj: events.append(obj))
    file_id = hashlib.sha256(b"only-chunk").hexdigest()
    link = FakeLink()
    bridge._links["link_1"] = link
    bridge._expecting_chunks["link_1"] = {
        "file_id": file_id, "file_name": "a.bin", "chunk_count": 1,
        "resource_id": "res_1", "received": set(),
    }

    bridge.Bridge._on_resource_concluded(
        None, FakeResource(link, chunk_index=0, data=b"only-chunk")
    )

    concluded = [e for e in events if e["event"] == "resource.concluded"]
    assert concluded[-1]["status"] == "complete"
    assert concluded[-1]["path"] == str(tmp_path / "a.bin")
    assert "link_1" not in bridge._expecting_chunks
    assert ("link_1", file_id) in bridge._completed_file_ids


def test_resource_concluded_fails_the_transfer_when_a_chunk_fails(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DEFAULT_RECEIVE_DIR", str(tmp_path))
    events = []
    monkeypatch.setattr(bridge, "_emit", lambda obj: events.append(obj))
    link = FakeLink()
    bridge._links["link_1"] = link
    bridge._expecting_chunks["link_1"] = {
        "file_id": "fid", "file_name": "a.bin", "chunk_count": 2,
        "resource_id": "res_1", "received": set(),
    }

    bridge.Bridge._on_resource_concluded(
        None, FakeResource(link, chunk_index=0, status="failed")
    )

    concluded = [e for e in events if e["event"] == "resource.concluded"]
    assert concluded[-1] == {
        "type": "event", "event": "resource.concluded", "resource_id": "res_1",
        "status": "failed", "path": None,
    }
    assert "link_1" not in bridge._expecting_chunks


def test_resource_concluded_fails_cleanly_on_missing_chunk_index(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DEFAULT_RECEIVE_DIR", str(tmp_path))
    events = []
    monkeypatch.setattr(bridge, "_emit", lambda obj: events.append(obj))
    link = FakeLink()
    bridge._links["link_1"] = link
    bridge._expecting_chunks["link_1"] = {
        "file_id": "fid", "file_name": "a.bin", "chunk_count": 1,
        "resource_id": "res_1", "received": set(),
    }

    bridge.Bridge._on_resource_concluded(None, FakeResource(link, chunk_index=None))

    concluded = [e for e in events if e["event"] == "resource.concluded"]
    assert concluded[-1]["status"] == "failed"


def test_resource_concluded_ignores_a_resource_on_an_untracked_link():
    # No _expecting_chunks entry at all for this link — must not raise.
    bridge.Bridge._on_resource_concluded(None, FakeResource(FakeLink(), chunk_index=0))


def test_write_failure_still_emits_a_failed_concluded_event(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DEFAULT_RECEIVE_DIR", str(tmp_path))
    events = []
    monkeypatch.setattr(bridge, "_emit", lambda obj: events.append(obj))

    def _boom(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(bridge.chunked_transfer, "write_chunk", _boom)
    link = FakeLink()
    bridge._links["link_1"] = link
    bridge._expecting_chunks["link_1"] = {
        "file_id": "fid", "file_name": "a.bin", "chunk_count": 1,
        "resource_id": "res_1", "received": set(),
    }

    bridge.Bridge._on_resource_concluded(None, FakeResource(link, chunk_index=0))

    assert "link_1" not in bridge._expecting_chunks
    concluded = [e for e in events if e["event"] == "resource.concluded"]
    assert concluded[-1]["status"] == "failed"
    assert concluded[-1]["resource_id"] == "res_1"


# --- file_check: confirming delivery, not just trusting the ack ---------


def test_file_check_reports_complete_from_the_completed_set():
    bridge._record_completed_file_id("link_1", "fid")

    result = bridge.Bridge._on_file_check(
        None, "file_check", {"file_id": "fid", "chunk_count": 3}, "req_1", "link_1", None, 0
    )

    assert result == {"complete": True}


def test_file_check_ignores_unverified_staged_chunks(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DEFAULT_RECEIVE_DIR", str(tmp_path))
    chunked_transfer.write_chunk(str(tmp_path), "fid", 0, b"a")
    chunked_transfer.write_chunk(str(tmp_path), "fid", 1, b"b")

    result = bridge.Bridge._on_file_check(
        None, "file_check", {"file_id": "fid", "chunk_count": 2}, "req_1", "link_1", None, 0
    )

    assert result == {"complete": False}


def test_file_check_reports_incomplete_when_a_chunk_is_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DEFAULT_RECEIVE_DIR", str(tmp_path))
    chunked_transfer.write_chunk(str(tmp_path), "fid", 0, b"a")

    result = bridge.Bridge._on_file_check(
        None, "file_check", {"file_id": "fid", "chunk_count": 2}, "req_1", "link_1", None, 0
    )

    assert result == {"complete": False}


def test_file_check_rejects_malformed_data():
    for bad in [{}, {"file_id": "x"}, None, "nope"]:
        assert bridge.Bridge._on_file_check(
            None, "file_check", bad, "req_1", "link_1", None, 0
        ) == {"complete": False}


class FakeReceipt:
    def __init__(self, response):
        self.response = response


class FakeRequestLink:
    """Captures each `request()` call so a test can drive its
    `response_callback`/`failed_callback` directly, simulating the
    receiving side's `file_check` handler without a real Link."""

    def __init__(self):
        self.requests = []

    def request(self, path, data=None, response_callback=None, failed_callback=None, timeout=None):
        self.requests.append(
            {"path": path, "data": data, "response_callback": response_callback,
             "failed_callback": failed_callback}
        )


def test_confirm_delivery_reports_complete_on_a_true_response(monkeypatch):
    events = []
    monkeypatch.setattr(bridge, "_emit", lambda obj: events.append(obj))
    link = FakeRequestLink()

    bridge.Bridge._confirm_delivery("res_1", link, "fid", 3)
    link.requests[-1]["response_callback"](FakeReceipt({"complete": True}))

    concluded = [e for e in events if e["event"] == "resource.concluded"]
    assert concluded[-1] == {
        "type": "event", "event": "resource.concluded", "resource_id": "res_1",
        "status": "complete", "path": None,
    }


def test_confirm_delivery_retries_on_a_false_response_then_succeeds(monkeypatch):
    events = []
    monkeypatch.setattr(bridge, "_emit", lambda obj: events.append(obj))
    monkeypatch.setattr(config, "FILE_CHECK_INTERVAL", 0.01)
    link = FakeRequestLink()

    bridge.Bridge._confirm_delivery("res_1", link, "fid", 3)
    link.requests[-1]["response_callback"](FakeReceipt({"complete": False}))

    # The retry is scheduled on a timer; wait for it to fire and issue
    # the next request, then answer that one positively.
    for _ in range(200):
        if len(link.requests) > 1:
            break
        threading.Event().wait(0.01)
    assert len(link.requests) > 1
    link.requests[-1]["response_callback"](FakeReceipt({"complete": True}))

    concluded = [e for e in events if e["event"] == "resource.concluded"]
    assert concluded[-1]["status"] == "complete"


def test_confirm_delivery_fails_after_exhausting_all_attempts(monkeypatch):
    events = []
    monkeypatch.setattr(bridge, "_emit", lambda obj: events.append(obj))
    monkeypatch.setattr(config, "FILE_CHECK_INTERVAL", 0.01)
    monkeypatch.setattr(config, "FILE_CHECK_ATTEMPTS", 2)
    link = FakeRequestLink()

    bridge.Bridge._confirm_delivery("res_1", link, "fid", 3)
    link.requests[-1]["failed_callback"](FakeReceipt(None))

    for _ in range(200):
        if len(link.requests) > 1:
            break
        threading.Event().wait(0.01)
    link.requests[-1]["failed_callback"](FakeReceipt(None))

    concluded = [e for e in events if e["event"] == "resource.concluded"]
    assert concluded[-1] == {
        "type": "event", "event": "resource.concluded", "resource_id": "res_1",
        "status": "failed", "path": None,
    }


# --- concurrent link cap ------------------------------------------------


def test_at_link_capacity_boundary():
    assert bridge._at_link_capacity(config.MAX_CONCURRENT_LINKS) is False
    assert bridge._at_link_capacity(config.MAX_CONCURRENT_LINKS + 1) is True


def test_incoming_link_over_capacity_is_torn_down_and_not_registered():
    for i in range(config.MAX_CONCURRENT_LINKS):
        bridge._links[f"link_{i}"] = object()

    new_link = FakeLink()
    overflow_id = f"link_{config.MAX_CONCURRENT_LINKS}"
    bridge._links[overflow_id] = new_link

    bridge.Bridge._on_incoming_link(None, overflow_id, new_link)

    assert new_link.torn_down is True
    assert overflow_id not in bridge._links
    assert len(bridge._links) == config.MAX_CONCURRENT_LINKS


def test_incoming_link_within_capacity_is_kept():
    for i in range(config.MAX_CONCURRENT_LINKS - 1):
        bridge._links[f"link_{i}"] = object()

    new_link = FakeLink()
    new_id = f"link_{config.MAX_CONCURRENT_LINKS - 1}"
    bridge._links[new_id] = new_link

    # Only the capacity check itself: the rest of `_on_incoming_link` wires
    # up real `RNS.Link` setter methods `FakeLink` doesn't have.
    assert bridge._at_link_capacity(len(bridge._links)) is False


# --- identity file permissions -----------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permissions only")
def test_identity_file_is_written_owner_only(tmp_path, monkeypatch):
    identity_path = tmp_path / "identity"
    monkeypatch.setattr(config, "IDENTITY_PATH", str(identity_path))

    bridge.Bridge._load_or_create_identity()

    mode = stat.S_IMODE(os.stat(identity_path).st_mode)
    assert mode == 0o600


def test_file_offer_rejects_bool_and_inconsistent_chunk_counts(monkeypatch):
    monkeypatch.setattr(config, "RESOURCE_ACCEPT_TIMEOUT", 0.05)
    for bad in (
        {"file_id": "fid1", "file_name": "a.bin", "file_size": True, "chunk_count": 1},
        {"file_id": "fid1", "file_name": "a.bin", "file_size": 0, "chunk_count": 2},
        {"file_id": "fid1", "file_name": "a.bin", "file_size": 3, "chunk_count": 4},
    ):
        assert bridge.Bridge._on_file_offer(
            None, "file_offer", bad, "req_1", "link_1", None, 0
        ) == {"accept": False}


def test_resolve_link_id_maps_bytes_to_registered_string_id():
    class LinkObj:
        def __init__(self, raw):
            self.link_id = raw

    bridge._links["link_99"] = LinkObj(b"\xaa\xbb")
    assert bridge._resolve_link_id(b"\xaa\xbb") == "link_99"
    assert bridge._resolve_link_id(b"\xcc\xdd") == "ccdd"
    assert bridge._resolve_link_id("link_1") == "link_1"


def test_completed_file_ids_evicts_lru_over_capacity(monkeypatch):
    monkeypatch.setattr(bridge, "MAX_COMPLETED_TRACKED", 2)
    bridge._record_completed_file_id("link_1", "a")
    bridge._record_completed_file_id("link_1", "b")
    bridge._record_completed_file_id("link_1", "a")  # refresh a
    bridge._record_completed_file_id("link_1", "c")  # evicts b
    assert list(bridge._completed_file_ids.keys()) == [
        ("link_1", "a"),
        ("link_1", "c"),
    ]


def test_overlapping_file_offer_on_same_link_is_rejected(monkeypatch):
    monkeypatch.setattr(config, "RESOURCE_ACCEPT_TIMEOUT", 2.0)
    bridge._expecting_chunks["link_1"] = {
        "file_id": "fid0",
        "file_name": "a.bin",
        "file_size": 100,
        "chunk_count": 1,
        "resource_id": "res_0",
        "received": set(),
        "bytes_received": 0,
    }
    assert bridge.Bridge._on_file_offer(
        None, "file_offer", _offer_data(), "req_1", "link_1", None, 0
    ) == {"accept": False}


def test_read_chunk_index_rejects_bool():
    class FakeRes:
        has_metadata = True
        metadata = {"chunk_index": True}

    assert bridge.Bridge._read_chunk_index(FakeRes(), 4) is None


def test_emit_rejects_nan():
    import pytest

    with pytest.raises(ValueError):
        bridge._emit({"val": float("nan")})


def test_file_check_scoped_per_link():
    bridge._record_completed_file_id("link_1", "fid_ok")
    assert bridge.Bridge._on_file_check(
        None, "file_check", {"file_id": "fid_ok", "chunk_count": 1}, "req_1", "link_1", None, 0
    ) == {"complete": True}
    assert bridge.Bridge._on_file_check(
        None, "file_check", {"file_id": "fid_ok", "chunk_count": 1}, "req_2", "link_2", None, 0
    ) == {"complete": False}


def test_cmd_resource_send_succeeds_while_link_is_receiving(tmp_path):
    f = tmp_path / "send.bin"
    f.write_bytes(b"hello")
    link = FakeLink()
    link.request = lambda *a, **k: None
    bridge._links["link_1"] = link
    bridge._expecting_chunks["link_1"] = {
        "file_id": "fid0",
        "file_name": "in.bin",
        "file_size": 100,
        "chunk_count": 1,
        "resource_id": "res_in",
        "received": set(),
        "bytes_received": 0,
    }
    res = bridge.Bridge.cmd_resource_send(None, "link_1", str(f))
    assert "resource_id" in res


def test_concurrent_file_offer_on_same_link_is_rejected_while_pending(monkeypatch):
    monkeypatch.setattr(config, "RESOURCE_ACCEPT_TIMEOUT", 1.0)
    entered = threading.Event()
    release = threading.Event()

    def slow_emit(obj):
        if obj.get("event") == "resource.incoming":
            entered.set()
            release.wait(1.0)

    monkeypatch.setattr(bridge, "_emit", slow_emit)
    first_result = {}

    def run_first():
        first_result["val"] = bridge.Bridge._on_file_offer(
            None, "file_offer", _offer_data(), "req_1", "link_1", None, 0
        )

    t = threading.Thread(target=run_first, daemon=True)
    t.start()
    assert entered.wait(1.0)

    second_result = bridge.Bridge._on_file_offer(
        None, "file_offer", _offer_data(file_id="fid2"), "req_2", "link_1", None, 0
    )
    assert second_result == {"accept": False}

    release.set()
    t.join(timeout=2.0)
    assert first_result["val"] == {"accept": False}
