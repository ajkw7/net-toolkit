"""Wires `RNS.Link`'s resource callbacks to `Bridge`'s handlers.
`RNS.Resource` (RNS's built-in mechanism for sending a payload over a
`Link` with automatic segmentation, progress tracking, and integrity
verification) still does the actual per-transfer work — this module
just registers the callback quartet a `Link` needs to receive one, and
insulates RNS's own callback thread from an unhandled exception in any
of them. See `chunked_transfer.py` for what's built on top: splitting
one logical file into several `RNS.Resource`s so a bridge-process crash
mid-transfer only costs whichever one was in flight, not the whole file.
"""

import RNS


def listen_for_incoming(link, on_advertised, on_started, on_progress, on_concluded):
    """Registers callbacks on `link` so any Resource the peer sends over it
    is surfaced to us. `on_advertised(advertisement)` is the accept/reject
    gate, called synchronously with an `RNS.ResourceAdvertisement` (no
    application metadata yet — RNS hasn't constructed a `Resource` at
    this point). `on_started(resource)` fires once an accepted resource
    starts transferring, the first point the real object exists.
    """

    def _advertised(advertisement):
        try:
            return on_advertised(advertisement)
        except Exception as e:  # noqa: BLE001 - never let a callback crash RNS's thread
            RNS.log(f"[bridge] resource-advertised callback error: {e}", RNS.LOG_ERROR)
            return False  # fail closed: an unhandled error must not admit the transfer

    def _started(resource):
        try:
            on_started(resource)
        except Exception as e:  # noqa: BLE001
            RNS.log(f"[bridge] resource-started callback error: {e}", RNS.LOG_ERROR)

    link.set_resource_strategy(RNS.Link.ACCEPT_APP)
    link.set_resource_callback(_advertised)
    link.set_resource_started_callback(_started)
    link.set_resource_concluded_callback(
        lambda resource: _handle_concluded(resource, on_progress, on_concluded)
    )


def _handle_concluded(resource, on_progress, on_concluded):
    # `on_progress` and `on_concluded` must not share a try/except: if
    # `on_progress` raised, an exception there would skip `on_concluded`
    # entirely, leaving the transfer's bookkeeping (and the Rust side
    # waiting on a terminal event) stuck forever.
    try:
        progress = 1.0 if resource.status == RNS.Resource.COMPLETE else resource.get_progress()
        on_progress(resource, progress)
    except Exception as e:  # noqa: BLE001
        RNS.log(f"[bridge] resource-progress callback error: {e}", RNS.LOG_ERROR)
    try:
        on_concluded(resource)
    except Exception as e:  # noqa: BLE001
        RNS.log(f"[bridge] resource-concluded callback error: {e}", RNS.LOG_ERROR)
