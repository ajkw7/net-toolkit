"""Wraps `RNS.Link` establishment. A Link is RNS's encrypted, reliable
channel between two destinations — this is what `resource.py` sends
Resources over, replacing the hand-rolled chunk/ack protocol from the
earlier Rust-only draft of this tool.
"""

import threading

import RNS

from . import config


def open_link(dest_hash_hex, on_established, on_closed, register, timeout=None):
    """Recalls the peer's identity (must have been seen via an announce
    already) and opens a Link to it. `on_established(link)` and
    `on_closed(link)` are invoked from RNS's own thread.

    `register(link)` is called with the freshly-constructed `Link`
    *before* `on_closed` is wired up to it, and must return the id the
    caller (`bridge.py`) chose to track it under (having just recorded
    `link` in `_links` under that id). This ordering matters: if
    `on_closed` were wired first and the link somehow closed in the gap
    before the caller got around to recording it, the close event would
    find nothing to remove and the eventual recording would then insert
    an already-dead, permanently orphaned entry. Registering first
    closes that window. Returns `(link_id, link)`.

    If the link hasn't reached RNS.Link.ACTIVE within `timeout` seconds
    (defaults to config.LINK_ESTABLISH_TIMEOUT), it is torn down here so
    the caller gets an `on_closed` callback instead of waiting forever on
    a peer that's unreachable or gone. RNS.Link itself has no bridge-side
    recovery for this — without the watchdog below, a link to a dead peer
    just sits in PENDING indefinitely.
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
    link.set_link_established_callback(on_established)
    link.set_link_closed_callback(on_closed)

    effective_timeout = config.LINK_ESTABLISH_TIMEOUT if timeout is None else timeout
    if effective_timeout:
        def _establish_watchdog():
            if link.status == RNS.Link.PENDING:  # no-op if already ACTIVE/CLOSED
                link.teardown()

        timer = threading.Timer(effective_timeout, _establish_watchdog)
        timer.daemon = True
        timer.start()

    return link_id, link


def listen(server_destination, on_incoming_link, on_closed, register):
    """Registers callbacks on our inbound server destination so incoming
    Links from peers are accepted automatically (RNS handles the
    handshake; we just get notified). `register(link) -> link_id` — see
    `open_link`'s doc comment for why this has to happen before
    `on_closed` is wired up. `on_incoming_link(link_id, link)` fires
    once per accepted incoming link, for the life of this bridge
    process — not just once at startup.
    """
    server_destination.set_link_established_callback(
        lambda link: _on_incoming(link, on_incoming_link, on_closed, register)
    )


def _on_incoming(link, on_incoming_link, on_closed, register):
    link_id = register(link)
    link.set_link_closed_callback(on_closed)
    on_incoming_link(link_id, link)
