"""Wraps RNS's announce handler mechanism so `bridge.py` learns about
peer destinations as they announce, and emits that up to Rust as an
event. RNS.Identity.recall requires having seen an announce first, so
this is what makes `link.open` work for destinations not yet seen this
session.
"""

import RNS

from rns_bridge import config


class BridgeAnnounceHandler(
    RNS.AnnounceHandler if hasattr(RNS, "AnnounceHandler") else object  # type: ignore[misc]
):
    """Fires `on_announce(dest_hash_hex, app_data_bytes)` for every
    announce on our app/aspect filter."""

    def __init__(self, on_announce):
        self.aspect_filter = f"{config.APP_NAME}.{config.ASPECT}"
        self._on_announce = on_announce

    def received_announce(self, destination_hash, announced_identity, app_data):
        try:
            self._on_announce(destination_hash.hex(), app_data)
        except Exception as e:  # noqa: BLE001 - never let a callback crash RNS's thread
            RNS.log(f"[bridge] announce callback error: {e}", RNS.LOG_ERROR)


def register(on_announce):
    """Registers a handler and returns it — caller must keep a reference;
    RNS.Transport's registration doesn't itself hold ownership.
    """
    handler = BridgeAnnounceHandler(on_announce)
    RNS.Transport.register_announce_handler(handler)
    return handler


def send(destination):
    """Announces `destination` so peers can recall our identity and open
    a Link to us."""
    destination.announce()
