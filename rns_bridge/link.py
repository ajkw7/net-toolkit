"""Wraps `RNS.Link` establishment — RNS's encrypted, reliable channel
between two destinations, which `resource.py` sends Resources over,
replacing the hand-rolled chunk/ack protocol from this tool's earlier
Rust-only draft.
"""

import threading

import RNS

from . import config


def open_link(dest_hash_hex, on_established, on_closed, register, timeout=None):
    """Recalls the peer's identity (must already have announced) and
    opens a Link to it. `on_established(link)`/`on_closed(link)` are
    invoked from RNS's own thread.

    `register(link)` is called with the freshly-constructed `Link`
    *before* `on_closed` is wired up, and must return the id `bridge.py`
    tracks it under. This ordering matters: if `on_closed` were wired
    first and the link closed before the caller recorded it, the close
    event would find nothing to remove and the later recording would
    insert an already-dead, orphaned entry. Registering first closes
    that window. Returns `(link_id, link)`.

    If the link hasn't reached RNS.Link.ACTIVE within `timeout` seconds
    (default config.LINK_ESTABLISH_TIMEOUT), it's torn down here so the
    caller gets `on_closed` instead of waiting forever on an unreachable
    peer — RNS.Link has no such recovery of its own; without this
    watchdog a link to a dead peer sits in PENDING indefinitely.
    """
    dest_hash = bytes.fromhex(dest_hash_hex)

    identity = RNS.Identity.recall(dest_hash)
    if identity is None:
        raise LookupError(
            f"no known identity for {dest_hash_hex}; peer must announce first"
        )

    destination = RNS.Destination(
        identity,
        RNS.Destination.OUT,
        RNS.Destination.SINGLE,
        config.APP_NAME,
        config.ASPECT,
    )

    link = RNS.Link(destination)
    link_id = register(link)

    # Guards the establish-vs-timeout race below. `RNS.Link` mutates
    # `link.status` from its own networking thread with no lock of its
    # own (see `Link.validate_proof`), so a watchdog that reads
    # `link.status` and then calls `link.teardown()` has a window between
    # the two where the link can become ACTIVE — tearing down a link that
    # just finished establishing. `_state_lock`/`_established` are ours,
    # so "did establishment happen" and "should the watchdog tear down"
    # are decided under one lock we fully control, instead of racing
    # against RNS's own unsynchronized status transition.
    _state_lock = threading.Lock()
    _established = [False]
    _timer_ref = [None]

    def _on_established(established_link):
        with _state_lock:
            _established[0] = True
            timer = _timer_ref[0]
            _timer_ref[0] = None
        if timer is not None and hasattr(timer, "cancel"):
            timer.cancel()
        on_established(established_link)

    def _on_closed(closed_link):
        with _state_lock:
            _established[0] = True
            timer = _timer_ref[0]
            _timer_ref[0] = None
        if timer is not None and hasattr(timer, "cancel"):
            timer.cancel()
        on_closed(closed_link)

    link.set_link_established_callback(_on_established)
    link.set_link_closed_callback(_on_closed)

    active_status = getattr(RNS.Link, "ACTIVE", None)
    closed_status = getattr(RNS.Link, "CLOSED", None)
    current_status = getattr(link, "status", None)
    if active_status is not None and current_status == active_status:
        _on_established(link)
    elif closed_status is not None and current_status == closed_status:
        _on_closed(link)

    effective_timeout = config.LINK_ESTABLISH_TIMEOUT if timeout is None else timeout
    if effective_timeout:
        def _establish_watchdog():
            with _state_lock:
                if _established[0]:
                    return
            link.teardown()  # no-op if already CLOSED for some other reason

        timer = threading.Timer(effective_timeout, _establish_watchdog)
        timer.daemon = True
        with _state_lock:
            if not _established[0]:
                _timer_ref[0] = timer
                timer.start()

    return link_id, link


def listen(server_destination, on_incoming_link, on_closed, register):
    """Registers callbacks on our inbound server destination so incoming
    Links are accepted automatically (RNS handles the handshake; we just
    get notified). `register(link) -> link_id` — see `open_link`'s
    docstring for why this must happen before `on_closed` is wired up.
    `on_incoming_link(link_id, link)` fires once per accepted link, for
    the life of this bridge process, not just at startup.
    """
    server_destination.set_link_established_callback(
        lambda link: _on_incoming(link, on_incoming_link, on_closed, register)
    )


def _on_incoming(link, on_incoming_link, on_closed, register):
    link_id = register(link)
    link.set_link_closed_callback(on_closed)
    on_incoming_link(link_id, link)
    closed_status = getattr(RNS.Link, "CLOSED", None)
    if closed_status is not None and getattr(link, "status", None) == closed_status:
        on_closed(link)
