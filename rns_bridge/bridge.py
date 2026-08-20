"""Entrypoint: `python3 -m rns_bridge.bridge`

Speaks line-delimited JSON over stdin/stdout to the Rust side. This is
the entire IPC surface — no sockets, no ports, no unsafe FFI on the
Rust side. Requests come in on stdin as `{"id", "cmd", ...}`; every
request gets exactly one `{"type":"response", "id", "ok", ...}` reply.
Anything unprompted (announces, link/resource lifecycle) goes out as
`{"type":"event", "event", ...}`.

A file send is, from the Rust side's perspective, still exactly one
`resource.send` call and one `resource_id`'s worth of
`resource.incoming`/`resource.progress`/`resource.concluded` events —
`chunked_transfer.py` is what actually carries it, as several small
`RNS.Resource`s instead of one, so a bridge-process crash mid-transfer
only costs whichever slice was in flight; see that module's doc comment
for the full protocol. `_on_file_offer` (the `RNS.Link.request` handler
a peer's `cmd_resource_send` calls into) is the accept/reject gate now,
not a resource's own advertisement — the whole reason for the offer
step is that a bare `ResourceAdvertisement` never carries the real file
name/size, only whichever `RNS.Resource` slice it happens to be.

See net_rns_file_transfer/src/bridge_client.rs for the Rust-side client
and the full schema this implements.
"""

import json
import os
import sys
import threading

import RNS

from . import announce, chunked_transfer, config
from . import link as link_mod
from . import resource as resource_mod

_out_lock = threading.Lock()

# Mutated from both the stdin-reading main thread and RNS's own callback
# threads; all access goes through `_state_lock`.
_state_lock = threading.Lock()
_links: dict[str, RNS.Link] = {}
_next_id = [0]

# resource_id -> threading.Event / bool decision, set by cmd_resource_accept
# / cmd_resource_reject. Guarded by `_state_lock`.
_resource_events: dict[str, threading.Event] = {}
_resource_decisions: dict[str, bool] = {}

# link_id -> {"file_id", "file_name", "chunk_count", "resource_id",
# "received": set[int]} for a file offer this bridge accepted and is now
# receiving chunks for. See chunked_transfer.py's module doc — armed by
# _on_file_offer, consumed by _on_resource_advertised/_on_resource_concluded.
_expecting_chunks: dict[str, dict] = {}

# resource_id -> {"link", "file_path", "chunk_size", "chunk_count",
# "to_send": list[int]} for a file this bridge is currently sending
# chunks of. Armed once cmd_resource_send's file_offer request comes
# back accepted; consumed by _send_next_chunk.
_chunked_sends: dict[str, dict] = {}

# file_id of every file this bridge has fully reassembled and delivered
# — see _on_file_check's doc comment for why a sender needs to be able
# to ask this, not just infer it from every chunk it sent having been
# individually acknowledged. Capped the same way receiver.rs's own
# `declined` set is, so a long-lived receiver fielding many transfers
# doesn't grow this without bound.
_completed_file_ids: set[str] = set()
MAX_COMPLETED_TRACKED = 1024


def _emit(obj):
    with _out_lock:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()


def _event(name, **fields):
    _emit({"type": "event", "event": name, **fields})


def _respond(req_id, ok, result=None, error=None):
    msg = {"type": "response", "id": req_id, "ok": ok}
    msg["result" if ok else "error"] = result if ok else error
    _emit(msg)


def _new_id(prefix):
    with _state_lock:
        _next_id[0] += 1
        n = _next_id[0]
    return f"{prefix}_{n}"


def _exceeds_max_size(size):
    return size > config.MAX_RESOURCE_SIZE


def _at_link_capacity(current_link_count):
    return current_link_count > config.MAX_CONCURRENT_LINKS


def _link_id_for(link):
    with _state_lock:
        return next((k for k, v in _links.items() if v is link), None)


class Bridge:
    def __init__(self):
        RNS.Reticulum(config.RETICULUM_CONFIG_DIR)
        self.identity = self._load_or_create_identity()
        self.destination = RNS.Destination(
            self.identity, RNS.Destination.IN, RNS.Destination.SINGLE,
            config.APP_NAME, config.ASPECT,
        )
        # Must hold this reference or the handler gets garbage-collected.
        self._announce_handler = announce.register(self._on_announce)
        link_mod.listen(
            self.destination,
            self._on_incoming_link,
            self._on_link_closed,
            register=self._register_link,
        )
        # One handler for every link to this destination — RNS.Link.request
        # doesn't need per-link wiring the way resource_strategy does.
        self.destination.register_request_handler(
            "file_offer", response_generator=self._on_file_offer,
            allow=RNS.Destination.ALLOW_ALL,
        )
        self.destination.register_request_handler(
            "file_check", response_generator=self._on_file_check,
            allow=RNS.Destination.ALLOW_ALL,
        )

    @staticmethod
    def _load_or_create_identity():
        path = config.IDENTITY_PATH
        if os.path.exists(path):
            return RNS.Identity.from_file(path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        identity = RNS.Identity()
        identity.to_file(path)
        if os.name == "posix":  # restrict a private key from the process umask
            os.chmod(path, 0o600)
        return identity

    def ready_event(self):
        _event("ready", identity_hash=self.identity.hash.hex(),
               destination_hash=self.destination.hash.hex())

    # --- RNS callbacks -> events -------------------------------------

    def _on_announce(self, dest_hash_hex, app_data):
        _event("announce.received", dest_hash=dest_hash_hex,
               app_data=app_data.hex() if app_data else None)

    def _register_link(self, link):
        link_id = _new_id("link")
        with _state_lock:
            _links[link_id] = link
        return link_id

    def _on_incoming_link(self, link_id, link):
        # `link` is already registered into `_links`, so len() includes it.
        with _state_lock:
            over_capacity = _at_link_capacity(len(_links))
            if over_capacity:
                _links.pop(link_id, None)
        if over_capacity:
            RNS.log(
                f"rejecting link {link_id}: at MAX_CONCURRENT_LINKS "
                f"({config.MAX_CONCURRENT_LINKS})",
                RNS.LOG_WARNING,
            )
            link.teardown()
            return

        resource_mod.listen_for_incoming(
            link,
            on_advertised=lambda adv: self._on_resource_advertised(link_id, adv),
            on_started=lambda r: None,
            on_progress=self._on_resource_progress,
            on_concluded=self._on_resource_concluded,
        )
        _event("link.established", link_id=link_id, direction="in")

    def _on_link_closed(self, link):
        with _state_lock:
            link_id = next((k for k, v in _links.items() if v is link), None)
            if link_id:
                _links.pop(link_id, None)
                _expecting_chunks.pop(link_id, None)
        if link_id:
            _event("link.closed", link_id=link_id)

    def _on_file_offer(self, path, data, request_id, link_id, remote_identity, requested_at):
        """`RNS.Link.request` handler for `"file_offer"`: the accept/reject
        gate for a whole file, called with the real file_name/file_size a
        bare `ResourceAdvertisement` never carries (see the module doc).
        Returns the decision plus (if accepted) which chunk indices this
        side already has on disk from an earlier attempt, so the sender
        doesn't resend them. Always returns an explicit dict — a bare
        `None` here means RNS sends the requester no response at all,
        which would just look like a timeout instead of a clean reject.
        """
        try:
            file_id = str(data["file_id"])
            file_name = str(data["file_name"])
            file_size = int(data["file_size"])
            chunk_count = int(data["chunk_count"])
        except (TypeError, KeyError, ValueError):
            RNS.log(f"[bridge] malformed file_offer on link {link_id}", RNS.LOG_WARNING)
            return {"accept": False}

        if _exceeds_max_size(file_size):
            RNS.log(
                f"rejecting file offer on link {link_id}: {file_size} bytes "
                f"exceeds MAX_RESOURCE_SIZE ({config.MAX_RESOURCE_SIZE})",
                RNS.LOG_WARNING,
            )
            return {"accept": False}

        resource_id = _new_id("res")
        event = threading.Event()
        with _state_lock:
            _resource_events[resource_id] = event
        _event(
            "resource.incoming", resource_id=resource_id, link_id=link_id,
            file_name=file_name, size=file_size,
        )
        # Fail closed: no decision in time means reject, not accept — same
        # policy _on_resource_advertised used before this offer step existed.
        event.wait(config.RESOURCE_ACCEPT_TIMEOUT)
        with _state_lock:
            decision = _resource_decisions.pop(resource_id, None)
            _resource_events.pop(resource_id, None)
        accepted = False if decision is None else decision
        if not accepted:
            return {"accept": False}

        have_chunks = chunked_transfer.existing_chunks(
            config.DEFAULT_RECEIVE_DIR, file_id, chunk_count
        )
        with _state_lock:
            if link_id in _expecting_chunks:
                RNS.log(
                    f"[bridge] link {link_id} already has a pending file "
                    "offer; overwriting (progress/conclusion tracking for "
                    "the earlier one will be lost)",
                    RNS.LOG_WARNING,
                )
            _expecting_chunks[link_id] = {
                "file_id": file_id,
                "file_name": file_name,
                "chunk_count": chunk_count,
                "resource_id": resource_id,
                "received": set(have_chunks),
            }
        return {"accept": True, "have_chunks": have_chunks}

    def _on_file_check(self, path, data, request_id, link_id, remote_identity, requested_at):
        """`RNS.Link.request` handler for `"file_check"`: "have you
        actually finished reassembling file_id?" A chunk's own
        `RNS.Resource` concluding COMPLETE on the *sending* side only
        proves RNS's transport delivered and acknowledged those bytes —
        it says nothing about whether this side's own reassembly
        (`_on_resource_concluded`, running independently on whatever
        thread RNS's acknowledgment processing happens on) has actually
        run, or would even succeed, by the time the sender's last chunk
        concludes. Without this check, a receiver whose belief about
        `have_chunks` (from `_on_file_offer`) went stale relative to what
        it actually ends up with — its own bridge process restarting
        mid-transfer, in particular — could leave the sender reporting
        "complete" while this side never finishes at all. See
        `_confirm_delivery`, which is what actually calls this.
        """
        try:
            file_id = str(data["file_id"])
            chunk_count = int(data["chunk_count"])
        except (TypeError, KeyError, ValueError):
            return {"complete": False}
        with _state_lock:
            if file_id in _completed_file_ids:
                return {"complete": True}
        have = chunked_transfer.existing_chunks(config.DEFAULT_RECEIVE_DIR, file_id, chunk_count)
        return {"complete": len(have) == chunk_count}

    def _on_resource_advertised(self, link_id, advertisement):
        """The only resources this bridge's app-level strategy ever sees
        are chunks of a file offer it already accepted (request/response
        traffic, including the offer itself, is routed by RNS before it
        ever reaches here — see Link.py's own is_response branch). A
        chunk is bounded by config.CHUNK_SIZE by construction on the
        sending side, but the size cap is re-checked here anyway since
        this is also the layer RNS's own internal segmentation (anything
        over Resource.MAX_EFFICIENT_SIZE) surfaces additional
        advertisements through, all for a link already armed below.
        """
        with _state_lock:
            expecting = _expecting_chunks.get(link_id)
        if expecting is None:
            RNS.log(
                f"[bridge] rejecting resource advertised on link {link_id} "
                "outside an accepted file offer",
                RNS.LOG_WARNING,
            )
            return False
        if _exceeds_max_size(advertisement.get_data_size()):
            return False
        return True

    def _on_resource_progress(self, resource, fraction):
        link_id = _link_id_for(resource.link)
        with _state_lock:
            expecting = _expecting_chunks.get(link_id) if link_id else None
        if not expecting:
            return
        chunk_count = expecting["chunk_count"]
        overall = (len(expecting["received"]) + fraction) / chunk_count
        _event(
            "resource.progress",
            resource_id=expecting["resource_id"],
            progress=overall,
            chunk_index=Bridge._read_chunk_index(resource, chunk_count),
            chunk_count=chunk_count,
            chunk_progress=fraction,
        )

    def _on_resource_concluded(self, resource):
        link_id = _link_id_for(resource.link)
        with _state_lock:
            expecting = _expecting_chunks.get(link_id) if link_id else None
        if not expecting:
            return  # not a chunk this bridge is tracking (e.g. link already gone)

        resource_id = expecting["resource_id"]
        if resource.status != RNS.Resource.COMPLETE:
            with _state_lock:
                _expecting_chunks.pop(link_id, None)
            _event("resource.concluded", resource_id=resource_id, status="failed", path=None)
            return

        chunk_index = Bridge._read_chunk_index(resource, expecting["chunk_count"])
        if chunk_index is None:
            RNS.log(
                f"[bridge] chunk resource concluded with a missing/invalid "
                f"chunk_index on link {link_id}",
                RNS.LOG_ERROR,
            )
            with _state_lock:
                _expecting_chunks.pop(link_id, None)
            _event("resource.concluded", resource_id=resource_id, status="failed", path=None)
            return

        try:
            chunked_transfer.write_chunk(
                config.DEFAULT_RECEIVE_DIR, expecting["file_id"], chunk_index, resource.data.read()
            )
        except Exception as e:  # noqa: BLE001 - must still resolve the transfer below
            RNS.log(f"[bridge] failed writing chunk {chunk_index}: {e}", RNS.LOG_ERROR)
            with _state_lock:
                _expecting_chunks.pop(link_id, None)
            _event("resource.concluded", resource_id=resource_id, status="failed", path=None)
            return

        with _state_lock:
            expecting["received"].add(chunk_index)
            received, chunk_count = len(expecting["received"]), expecting["chunk_count"]
        _event(
            "resource.progress",
            resource_id=resource_id,
            progress=received / chunk_count,
            chunk_index=chunk_index,
            chunk_count=chunk_count,
            chunk_progress=1.0,
        )
        if received < chunk_count:
            return

        with _state_lock:
            _expecting_chunks.pop(link_id, None)
        try:
            path = chunked_transfer.try_finalize(
                config.DEFAULT_RECEIVE_DIR, expecting["file_id"], chunk_count,
                expecting["file_name"],
            )
        except Exception as e:  # noqa: BLE001 - covers chunked_transfer.ReassemblyError too
            RNS.log(f"[bridge] failed finalizing {expecting['file_id']}: {e}", RNS.LOG_ERROR)
            _event("resource.concluded", resource_id=resource_id, status="failed", path=None)
            return
        with _state_lock:
            _completed_file_ids.add(expecting["file_id"])
            if len(_completed_file_ids) > MAX_COMPLETED_TRACKED:
                _completed_file_ids.clear()
        _event("resource.concluded", resource_id=resource_id, status="complete", path=path)

    @staticmethod
    def _read_chunk_index(resource, chunk_count):
        if not getattr(resource, "has_metadata", False) or not isinstance(resource.metadata, dict):
            return None
        chunk_index = resource.metadata.get("chunk_index")
        if not isinstance(chunk_index, int) or not (0 <= chunk_index < chunk_count):
            return None
        return chunk_index

    # --- Command handlers ---------------------------------------------

    def cmd_link_open(self, dest_hash):
        link_id, _link = link_mod.open_link(
            dest_hash,
            on_established=self._register_outgoing,
            on_closed=self._on_link_closed,
            register=self._register_link,
        )
        return {"link_id": link_id}

    def _register_outgoing(self, link):
        link_id = _link_id_for(link)
        if link_id:
            _event("link.established", link_id=link_id, direction="out")

    def cmd_resource_send(self, link_id, file_path):
        with _state_lock:
            link = _links.get(link_id)
        if link is None:
            raise KeyError(f"unknown link_id {link_id}")

        resource_id = _new_id("res")
        file_id = chunked_transfer.file_id_for(file_path)
        file_size = os.path.getsize(file_path)
        chunk_size = config.CHUNK_SIZE
        chunk_count = chunked_transfer.chunk_count_for(file_size, chunk_size)

        link.request(
            "file_offer",
            data={
                "file_id": file_id,
                "file_name": os.path.basename(file_path),
                "file_size": file_size,
                "chunk_count": chunk_count,
            },
            response_callback=lambda receipt: self._on_offer_response(
                resource_id, link, file_path, file_id, chunk_size, chunk_count, receipt
            ),
            failed_callback=lambda _receipt: _event(
                "resource.concluded", resource_id=resource_id, status="failed", path=None
            ),
            timeout=config.FILE_OFFER_TIMEOUT,
        )
        return {"resource_id": resource_id}

    def _on_offer_response(
        self, resource_id, link, file_path, file_id, chunk_size, chunk_count, receipt
    ):
        response = receipt.response
        if not isinstance(response, dict) or not response.get("accept"):
            _event("resource.concluded", resource_id=resource_id, status="failed", path=None)
            return

        have = set(response.get("have_chunks") or [])
        to_send = [i for i in range(chunk_count) if i not in have]
        if not to_send:
            # The offer response already claims every chunk is present —
            # still confirmed, not just trusted, the same as after
            # actually sending the rest (see _confirm_delivery).
            self._confirm_delivery(resource_id, link, file_id, chunk_count)
            return

        with _state_lock:
            _chunked_sends[resource_id] = {
                "link": link,
                "file_path": file_path,
                "file_id": file_id,
                "chunk_size": chunk_size,
                "chunk_count": chunk_count,
                "to_send": to_send,
            }
        self._send_next_chunk(resource_id)

    def _send_next_chunk(self, resource_id):
        with _state_lock:
            state = _chunked_sends.get(resource_id)
        if state is None:
            return
        chunk_index = state["to_send"][0]
        data = chunked_transfer.chunk_bytes(state["file_path"], chunk_index, state["chunk_size"])

        def _progress(resource):
            with _state_lock:
                st = _chunked_sends.get(resource_id)
            if st is None:
                return
            sent = st["chunk_count"] - len(st["to_send"])
            chunk_progress = resource.get_progress()
            overall = (sent + chunk_progress) / st["chunk_count"]
            _event(
                "resource.progress",
                resource_id=resource_id,
                progress=overall,
                chunk_index=chunk_index,
                chunk_count=st["chunk_count"],
                chunk_progress=chunk_progress,
            )

        def _concluded(resource):
            with _state_lock:
                st = _chunked_sends.get(resource_id)
            if st is None:
                return
            if resource.status != RNS.Resource.COMPLETE:
                with _state_lock:
                    _chunked_sends.pop(resource_id, None)
                _event("resource.concluded", resource_id=resource_id, status="failed", path=None)
                return
            with _state_lock:
                st["to_send"].pop(0)
                done = not st["to_send"]
                if done:
                    _chunked_sends.pop(resource_id, None)
            if done:
                self._confirm_delivery(resource_id, st["link"], st["file_id"], st["chunk_count"])
            else:
                self._send_next_chunk(resource_id)

        try:
            RNS.Resource(
                data, state["link"],
                metadata={"chunk_index": chunk_index},
                callback=_concluded,
                progress_callback=_progress,
            )
        except Exception as e:  # noqa: BLE001 - must still resolve the transfer below
            with _state_lock:
                _chunked_sends.pop(resource_id, None)
            RNS.log(f"[bridge] failed sending chunk {chunk_index}: {e}", RNS.LOG_ERROR)
            _event("resource.concluded", resource_id=resource_id, status="failed", path=None)

    @staticmethod
    def _confirm_delivery(resource_id, link, file_id, chunk_count, attempt=1):
        """Every chunk this side sent was individually acknowledged by
        RNS — but that only proves the *bytes* were delivered, not that
        the receiver's own reassembly (`_on_resource_concluded`, running
        independently as its own callback) has actually finished, or
        would even succeed, by this point. Asks explicitly instead of
        assuming, retrying a few times (`config.FILE_CHECK_ATTEMPTS`,
        `config.FILE_CHECK_INTERVAL` apart) to absorb ordinary
        propagation delay before giving up and reporting failure —
        which, on a caller's retry, self-heals: a fresh `file_offer`
        re-derives `have_chunks` from whatever the receiver actually
        has by then, not from what this attempt assumed.
        """

        def _respond(receipt):
            if isinstance(receipt.response, dict) and receipt.response.get("complete"):
                _event("resource.concluded", resource_id=resource_id, status="complete", path=None)
            else:
                Bridge._retry_or_fail_confirmation(resource_id, link, file_id, chunk_count, attempt)

        def _failed(_receipt):
            Bridge._retry_or_fail_confirmation(resource_id, link, file_id, chunk_count, attempt)

        link.request(
            "file_check",
            data={"file_id": file_id, "chunk_count": chunk_count},
            response_callback=_respond,
            failed_callback=_failed,
            timeout=config.FILE_CHECK_TIMEOUT,
        )

    @staticmethod
    def _retry_or_fail_confirmation(resource_id, link, file_id, chunk_count, attempt):
        if attempt >= config.FILE_CHECK_ATTEMPTS:
            _event("resource.concluded", resource_id=resource_id, status="failed", path=None)
            return
        timer = threading.Timer(
            config.FILE_CHECK_INTERVAL,
            lambda: Bridge._confirm_delivery(resource_id, link, file_id, chunk_count, attempt + 1),
        )
        timer.daemon = True
        timer.start()

    def cmd_resource_accept(self, resource_id):
        return self._resource_decide(resource_id, True)

    def cmd_resource_reject(self, resource_id):
        return self._resource_decide(resource_id, False)

    def _resource_decide(self, resource_id, decision):
        with _state_lock:
            event = _resource_events.get(resource_id)
            if event is None:
                raise KeyError(
                    f"unknown or already-decided resource_id {resource_id}"
                )
            _resource_decisions[resource_id] = decision
        event.set()
        return {}

    def cmd_announce(self):
        announce.send(self.destination)
        return {}


def _handle_line(bridge, line):
    try:
        req = json.loads(line)
    except json.JSONDecodeError as e:
        # No request id to reply to; must not kill the stdin loop over one bad line.
        _respond(None, False, error=f"invalid request JSON: {e}")
        return

    if not isinstance(req, dict):
        # Valid JSON (e.g. `42`, `"x"`, `[1,2]`, `null`) but not an object:
        # `.get`/`.items` below would raise AttributeError and kill the loop.
        _respond(None, False, error="invalid request: expected a JSON object")
        return

    req_id = req.get("id")
    cmd = req.get("cmd")
    params = {k: v for k, v in req.items() if k not in ("id", "cmd")}
    try:
        fn = {
            "link.open": lambda: bridge.cmd_link_open(**params),
            "resource.send": lambda: bridge.cmd_resource_send(**params),
            "resource.accept": lambda: bridge.cmd_resource_accept(**params),
            "resource.reject": lambda: bridge.cmd_resource_reject(**params),
            "announce": lambda: bridge.cmd_announce(),
            "ping": lambda: {},
        }[cmd]
        _respond(req_id, True, result=fn())
    except Exception as e:  # noqa: BLE001
        _respond(req_id, False, error=str(e))


def main():
    bridge = Bridge()
    bridge.ready_event()
    for line in sys.stdin:
        line = line.strip()
        if line:
            _handle_line(bridge, line)


if __name__ == "__main__":
    main()
