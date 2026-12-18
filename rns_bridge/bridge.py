"""Entrypoint: `python3 -m rns_bridge.bridge`

Speaks line-delimited JSON over stdin/stdout — the entire IPC surface,
no sockets/ports/unsafe FFI. Stdin requests are `{"id", "cmd", ...}`;
each gets exactly one `{"type":"response", "id", "ok", ...}` reply.
Unprompted events (announces, link/resource lifecycle) go out as
`{"type":"event", "event", ...}`.

A file send is still one `resource.send` call and one `resource_id`'s
worth of `resource.incoming`/`resource.progress`/`resource.concluded`
events from the Rust side's perspective — `chunked_transfer.py` carries
it underneath as several small `RNS.Resource`s instead of one, so a
bridge-process crash mid-transfer only costs whichever slice was in
flight (see that module's docstring for the full protocol).
`_on_file_offer` — the `RNS.Link.request` handler `cmd_resource_send`
calls into — is the real accept/reject gate, since a bare
`ResourceAdvertisement` never carries the real file name/size.

See net_rns_file_transfer/src/bridge_client.rs for the Rust-side client
and full schema.
"""

import json
import math
import os
import sys
import threading
from collections import OrderedDict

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
# receiving chunks for (see chunked_transfer.py's module doc). Armed by
# _on_file_offer, consumed by _on_resource_advertised/_on_resource_concluded.
_expecting_chunks: dict[str, dict] = {}
_pending_offers: set[str] = set()

# resource_id -> {"link", "file_path", "chunk_size", "chunk_count",
# "to_send": list[int]} for a file this bridge is currently sending
# chunks of. Armed once cmd_resource_send's file_offer request comes
# back accepted; consumed by _send_next_chunk.
_chunked_sends: dict[str, dict] = {}

# file_id of every file this bridge has fully reassembled and delivered
# — see _on_file_check for why a sender needs to ask this rather than
# infer it from every chunk it sent being acknowledged. Capped the same
# way receiver.rs's own `declined` set is, so a long-lived receiver
# fielding many transfers doesn't grow this without bound.
_completed_file_ids: OrderedDict[tuple[str, str], None] = OrderedDict()
MAX_COMPLETED_TRACKED = 1024
_confirm_timers: dict[str, threading.Timer] = {}


def _record_completed_file_id(link_id: str, file_id: str) -> None:
    key = (link_id, file_id)
    with _state_lock:
        _completed_file_ids[key] = None
        _completed_file_ids.move_to_end(key)
        while len(_completed_file_ids) > MAX_COMPLETED_TRACKED:
            _completed_file_ids.popitem(last=False)


def _emit(obj):
    with _out_lock:
        sys.stdout.write(json.dumps(obj, allow_nan=False) + "\n")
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


def _resolve_link_id(raw_link_id):
    if isinstance(raw_link_id, str):
        return raw_link_id
    if isinstance(raw_link_id, (bytes, bytearray)):
        raw_bytes = bytes(raw_link_id)
        with _state_lock:
            for k, v in _links.items():
                if getattr(v, "link_id", None) == raw_bytes:
                    return k
        return raw_bytes.hex()
    return str(raw_link_id)


class Bridge:
    def __init__(self):
        # Route RNS logging to stderr before initializing Reticulum so log
        # output never corrupts the JSON-RPC stream on stdout.
        if hasattr(RNS, "LOG_CALLBACK"):
            RNS.logdest = RNS.LOG_CALLBACK
            RNS.logcall = lambda msg: sys.stderr.write(f"{msg}\n")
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
        # needs no per-link wiring, unlike resource_strategy.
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
        parent = os.path.dirname(path) or "."
        os.makedirs(parent, exist_ok=True)
        identity = RNS.Identity()
        if os.name == "posix" and hasattr(identity, "get_private_key"):
            tmp_path = f"{path}.{os.getpid()}.tmp"
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(identity.get_private_key())
                os.replace(tmp_path, path)
            except Exception:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
                raise
        else:
            identity.to_file(path)
            if os.name == "posix":  # tighten beyond whatever the process umask gives
                os.chmod(path, 0o600)
        return identity

    def ready_event(self):
        _event("ready", identity_hash=self.identity.hash.hex(),
               destination_hash=self.destination.hash.hex())

    # --- RNS callbacks -> events -------------------------------------

    def _on_announce(self, dest_hash_hex, app_data):
        try:
            _event("announce.received", dest_hash=dest_hash_hex,
                   app_data=app_data.hex() if app_data else None)
        except Exception as e:  # noqa: BLE001
            RNS.log(f"[bridge] _on_announce error: {e}", RNS.LOG_ERROR)

    def _register_link(self, link):
        link_id = _new_id("link")
        with _state_lock:
            _links[link_id] = link
        return link_id

    def _on_incoming_link(self, link_id, link):
        try:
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
        except Exception as e:  # noqa: BLE001
            RNS.log(f"[bridge] _on_incoming_link error: {e}", RNS.LOG_ERROR)

    def _on_link_closed(self, link):
        try:
            aborted_ids = []
            timers_to_cancel = []
            with _state_lock:
                link_id = next((k for k, v in _links.items() if v is link), None)
                if link_id:
                    _links.pop(link_id, None)
                    exp = _expecting_chunks.pop(link_id, None)
                    if exp is not None:
                        aborted_ids.append(exp["resource_id"])
                for res_id in [k for k, st in _chunked_sends.items() if st.get("link") is link]:
                    _chunked_sends.pop(res_id, None)
                    aborted_ids.append(res_id)
                    timer = _confirm_timers.pop(res_id, None)
                    if timer is not None:
                        timers_to_cancel.append(timer)
            for timer in timers_to_cancel:
                timer.cancel()
            for res_id in aborted_ids:
                _event("resource.concluded", resource_id=res_id, status="failed", path=None)
            if link_id:
                _event("link.closed", link_id=link_id)
        except Exception as e:  # noqa: BLE001
            RNS.log(f"[bridge] _on_link_closed error: {e}", RNS.LOG_ERROR)

    def _on_file_offer(self, path, data, request_id, link_id, remote_identity, requested_at):
        """`RNS.Link.request` handler for `"file_offer"`: the accept/reject
        gate for a whole file, called with the real file_name/file_size a
        bare `ResourceAdvertisement` never carries (see the module doc).
        Returns the decision plus, if accepted, which chunk indices this
        side already has on disk so the sender doesn't resend them.
        Always returns an explicit dict — a bare `None` here means RNS
        sends the requester no response at all, which looks like a
        timeout rather than a clean reject.
        """
        link_id = _resolve_link_id(link_id)
        try:
            file_id = str(data["file_id"])
            file_name = str(data["file_name"])
            raw_size = data["file_size"]
            raw_chunks = data["chunk_count"]
            if isinstance(raw_size, bool) or isinstance(raw_chunks, bool):
                raise TypeError("bool is not a valid size or chunk_count")
            file_size = int(raw_size)
            chunk_count = int(raw_chunks)
        except (TypeError, KeyError, ValueError):
            RNS.log(f"[bridge] malformed file_offer on link {link_id}", RNS.LOG_WARNING)
            return {"accept": False}

        if len(file_name) > 1024:
            RNS.log(
                f"[bridge] rejecting file_offer on link {link_id}: file_name too long",
                RNS.LOG_WARNING,
            )
            return {"accept": False}

        if (
            file_size < 0
            or (file_size == 0 and chunk_count != 1)
            or (file_size > 0 and chunk_count > file_size)
        ):
            RNS.log(
                f"[bridge] inconsistent file_size/chunk_count on link {link_id}",
                RNS.LOG_WARNING,
            )
            return {"accept": False}

        if not chunked_transfer.is_valid_offer_ids(file_id, chunk_count):
            RNS.log(
                f"[bridge] rejecting file_offer on link {link_id}: unsafe file_id "
                "or out-of-range chunk_count",
                RNS.LOG_WARNING,
            )
            return {"accept": False}

        if _exceeds_max_size(file_size):
            RNS.log(
                f"rejecting file offer on link {link_id}: {file_size} bytes "
                f"exceeds MAX_RESOURCE_SIZE ({config.MAX_RESOURCE_SIZE})",
                RNS.LOG_WARNING,
            )
            return {"accept": False}

        with _state_lock:
            if link_id in _expecting_chunks or link_id in _pending_offers:
                RNS.log(
                    f"[bridge] rejecting overlapping file_offer on link {link_id}",
                    RNS.LOG_WARNING,
                )
                return {"accept": False}
            _pending_offers.add(link_id)

        try:
            resource_id = _new_id("res")
            event = threading.Event()
            with _state_lock:
                _resource_events[resource_id] = event
            try:
                _event(
                    "resource.incoming", resource_id=resource_id, link_id=link_id,
                    file_name=file_name, size=file_size,
                )
                # Fail closed: no decision in time means reject, not accept.
                event.wait(config.RESOURCE_ACCEPT_TIMEOUT)
            finally:
                with _state_lock:
                    decision = _resource_decisions.pop(resource_id, None)
                    _resource_events.pop(resource_id, None)
            accepted = False if decision is None else decision
            if not accepted:
                return {"accept": False}

            have_chunks = chunked_transfer.existing_chunks(
                config.DEFAULT_RECEIVE_DIR, file_id, chunk_count
            )
            if len(have_chunks) == chunk_count:
                try:
                    final_path = chunked_transfer.try_finalize(
                        config.DEFAULT_RECEIVE_DIR, file_id, chunk_count, file_name,
                        expected_size=file_size,
                    )
                except chunked_transfer.ReassemblyError:
                    have_chunks = []
                else:
                    if final_path is not None:
                        _record_completed_file_id(link_id, file_id)
                        _event(
                            "resource.concluded",
                            resource_id=resource_id,
                            status="complete",
                            path=final_path,
                        )
                        return {"accept": True, "have_chunks": have_chunks}

            bytes_received = 0
            for i in have_chunks:
                try:
                    bytes_received += os.path.getsize(
                        chunked_transfer._chunk_path(config.DEFAULT_RECEIVE_DIR, file_id, i)
                    )
                except OSError:
                    pass

            with _state_lock:
                if link_id in _expecting_chunks:
                    RNS.log(
                        f"[bridge] rejecting raced file_offer on link {link_id}",
                        RNS.LOG_WARNING,
                    )
                    _event(
                        "resource.concluded",
                        resource_id=resource_id,
                        status="failed",
                        path=None,
                    )
                    return {"accept": False}
                _expecting_chunks[link_id] = {
                    "file_id": file_id,
                    "file_name": file_name,
                    "file_size": file_size,
                    "chunk_count": chunk_count,
                    "resource_id": resource_id,
                    "received": set(have_chunks),
                    "bytes_received": bytes_received,
                }
            return {"accept": True, "have_chunks": have_chunks}
        finally:
            with _state_lock:
                _pending_offers.discard(link_id)

    def _on_file_check(self, path, data, request_id, link_id, remote_identity, requested_at):
        """`RNS.Link.request` handler for `"file_check"`: "have you
        actually finished reassembling file_id?" A chunk's `RNS.Resource`
        concluding COMPLETE on the *sending* side only proves the bytes
        were delivered — not that this side's own reassembly
        (`_on_resource_concluded`, running independently) has run yet,
        or would even succeed, by the time the sender's last chunk
        concludes. Without this check, a receiver whose `have_chunks`
        belief (from `_on_file_offer`) went stale — e.g. its own bridge
        process restarting mid-transfer — could leave the sender
        believing "complete" while this side never finishes. Called by
        `_confirm_delivery`.
        """
        link_id = _resolve_link_id(link_id)
        try:
            file_id = str(data["file_id"])
            raw_chunks = data["chunk_count"]
            if isinstance(raw_chunks, bool):
                raise TypeError("bool is not a valid chunk_count")
            chunk_count = int(raw_chunks)
        except (TypeError, KeyError, ValueError):
            return {"complete": False}
        if not chunked_transfer.is_valid_offer_ids(file_id, chunk_count):
            return {"complete": False}
        with _state_lock:
            return {"complete": (link_id, file_id) in _completed_file_ids}

    def _on_resource_advertised(self, link_id, advertisement):
        """The only resources this app-level strategy ever sees are
        chunks of an already-accepted file offer (request/response
        traffic, including the offer itself, is routed by RNS before
        reaching here — see Link.py's is_response branch). Chunks are
        bounded by config.CHUNK_SIZE on the sending side, but the size
        cap is re-checked here anyway: RNS's own internal segmentation
        (anything over Resource.MAX_EFFICIENT_SIZE) also surfaces
        advertisements through this layer.
        """
        adv_size = advertisement.get_data_size()
        with _state_lock:
            expecting = _expecting_chunks.get(link_id)
            if expecting is None:
                RNS.log(
                    f"[bridge] rejecting resource advertised on link {link_id} "
                    "outside an accepted file offer",
                    RNS.LOG_WARNING,
                )
                return False
            max_allowed = min(
                config.CHUNK_SIZE,
                expecting.get("file_size", config.MAX_RESOURCE_SIZE),
            )
        if _exceeds_max_size(adv_size) or adv_size > max_allowed:
            return False
        return True

    def _on_resource_progress(self, resource, fraction):
        try:
            if (
                isinstance(fraction, bool)
                or not isinstance(fraction, (int, float))
                or not math.isfinite(fraction)
            ):
                return
            link_id = _link_id_for(resource.link)
            with _state_lock:
                expecting = _expecting_chunks.get(link_id) if link_id else None
                if not expecting:
                    return
                resource_id = expecting["resource_id"]
                chunk_count = expecting["chunk_count"]
                received_count = len(expecting["received"])
            overall = (received_count + fraction) / chunk_count
            _event(
                "resource.progress",
                resource_id=resource_id,
                progress=overall,
                chunk_index=Bridge._read_chunk_index(resource, chunk_count),
                chunk_count=chunk_count,
                chunk_progress=float(fraction),
            )
        except Exception as e:  # noqa: BLE001
            RNS.log(f"[bridge] _on_resource_progress error: {e}", RNS.LOG_ERROR)

    def _on_resource_concluded(self, resource):
        try:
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

            if getattr(resource, "has_metadata", False) and isinstance(resource.metadata, dict):
                meta_fid = resource.metadata.get("file_id")
                if meta_fid is not None and meta_fid != expecting["file_id"]:
                    RNS.log(
                        f"[bridge] chunk resource file_id {meta_fid!r} mismatches expected "
                        f"{expecting['file_id']!r} on link {link_id}",
                        RNS.LOG_ERROR,
                    )
                    with _state_lock:
                        _expecting_chunks.pop(link_id, None)
                    _event(
                        "resource.concluded", resource_id=resource_id, status="failed", path=None
                    )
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

            with _state_lock:
                if chunk_index in expecting["received"]:
                    RNS.log(
                        f"[bridge] rejecting duplicate chunk {chunk_index} on link {link_id}",
                        RNS.LOG_WARNING,
                    )
                    _expecting_chunks.pop(link_id, None)
                    _event(
                        "resource.concluded", resource_id=resource_id, status="failed", path=None
                    )
                    return

            data = resource.data.read()
            max_file_size = expecting.get("file_size")
            prev_bytes = expecting.get("bytes_received", 0)
            if len(data) > config.CHUNK_SIZE or (
                max_file_size is not None and prev_bytes + len(data) > max_file_size
            ):
                RNS.log(
                    f"[bridge] chunk {chunk_index} size {len(data)} exceeds limits "
                    f"on link {link_id}",
                    RNS.LOG_ERROR,
                )
                with _state_lock:
                    _expecting_chunks.pop(link_id, None)
                _event("resource.concluded", resource_id=resource_id, status="failed", path=None)
                return

            try:
                chunked_transfer.write_chunk(
                    config.DEFAULT_RECEIVE_DIR,
                    expecting["file_id"],
                    chunk_index,
                    data,
                )
            except Exception as e:  # noqa: BLE001 - must still resolve the transfer below
                RNS.log(f"[bridge] failed writing chunk {chunk_index}: {e}", RNS.LOG_ERROR)
                with _state_lock:
                    _expecting_chunks.pop(link_id, None)
                _event("resource.concluded", resource_id=resource_id, status="failed", path=None)
                return

            with _state_lock:
                expecting["received"].add(chunk_index)
                expecting["bytes_received"] = prev_bytes + len(data)
                received, chunk_count = len(expecting["received"]), expecting["chunk_count"]
                done = received >= chunk_count
                if done:
                    _expecting_chunks.pop(link_id, None)
            _event(
                "resource.progress",
                resource_id=resource_id,
                progress=received / chunk_count,
                chunk_index=chunk_index,
                chunk_count=chunk_count,
                chunk_progress=1.0,
            )
            if not done:
                return

            try:
                path = chunked_transfer.try_finalize(
                    config.DEFAULT_RECEIVE_DIR, expecting["file_id"], chunk_count,
                    expecting["file_name"], expected_size=expecting.get("file_size"),
                )
            except Exception as e:  # noqa: BLE001 - covers chunked_transfer.ReassemblyError too
                RNS.log(f"[bridge] failed finalizing {expecting['file_id']}: {e}", RNS.LOG_ERROR)
                _event("resource.concluded", resource_id=resource_id, status="failed", path=None)
                return
            if path is None:
                RNS.log(
                    f"[bridge] try_finalize returned None for {expecting['file_id']}",
                    RNS.LOG_ERROR,
                )
                _event("resource.concluded", resource_id=resource_id, status="failed", path=None)
                return
            _record_completed_file_id(link_id, expecting["file_id"])
            _event("resource.concluded", resource_id=resource_id, status="complete", path=path)
        finally:
            data_handle = getattr(resource, "data", None)
            if data_handle is not None and hasattr(data_handle, "close"):
                try:
                    data_handle.close()
                except Exception:  # noqa: BLE001
                    pass

    @staticmethod
    def _read_chunk_index(resource, chunk_count):
        if not getattr(resource, "has_metadata", False) or not isinstance(resource.metadata, dict):
            return None
        chunk_index = resource.metadata.get("chunk_index")
        if (
            isinstance(chunk_index, bool)
            or not isinstance(chunk_index, int)
            or not (0 <= chunk_index < chunk_count)
        ):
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
        if not os.path.isfile(file_path):
            raise FileNotFoundError(f"file not found: {file_path}")

        resource_id = _new_id("res")
        chunk_size = config.CHUNK_SIZE

        def _prepare_and_offer():
            try:
                file_id = chunked_transfer.file_id_for(file_path)
                file_size = os.path.getsize(file_path)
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
            except Exception as e:  # noqa: BLE001 - must still emit concluded on worker failure
                RNS.log(f"[bridge] failed starting send {resource_id}: {e}", RNS.LOG_ERROR)
                _event("resource.concluded", resource_id=resource_id, status="failed", path=None)

        worker = threading.Thread(target=_prepare_and_offer, daemon=True)
        worker.start()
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
            # Already claims every chunk present — still confirmed via
            # _confirm_delivery, not just trusted.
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
            data = chunked_transfer.chunk_bytes(
                state["file_path"], chunk_index, state["chunk_size"]
            )
            RNS.Resource(
                data, state["link"],
                metadata={"chunk_index": chunk_index, "file_id": state["file_id"]},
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
        """Confirms the receiver actually finished reassembling — an
        individually-acknowledged chunk only proves RNS delivered the
        bytes, not that the receiver's own reassembly
        (`_on_resource_concluded`) has run yet (see `_on_file_check`).
        Retries `config.FILE_CHECK_ATTEMPTS` times,
        `config.FILE_CHECK_INTERVAL` apart, to absorb ordinary
        propagation delay before reporting failure; a caller's retry
        self-heals since a fresh `file_offer` re-derives `have_chunks`
        from whatever's actually on disk by then.
        """

        def _respond(receipt):
            with _state_lock:
                _confirm_timers.pop(resource_id, None)
            if isinstance(receipt.response, dict) and receipt.response.get("complete"):
                _event("resource.concluded", resource_id=resource_id, status="complete", path=None)
            else:
                Bridge._retry_or_fail_confirmation(resource_id, link, file_id, chunk_count, attempt)

        def _failed(_receipt):
            with _state_lock:
                _confirm_timers.pop(resource_id, None)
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
            with _state_lock:
                _confirm_timers.pop(resource_id, None)
            _event("resource.concluded", resource_id=resource_id, status="failed", path=None)
            return
        timer = threading.Timer(
            config.FILE_CHECK_INTERVAL,
            lambda: Bridge._confirm_delivery(resource_id, link, file_id, chunk_count, attempt + 1),
        )
        timer.daemon = True
        with _state_lock:
            _confirm_timers[resource_id] = timer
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
