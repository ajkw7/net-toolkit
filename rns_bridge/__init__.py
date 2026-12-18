"""stdio JSON sidecar wrapping upstream Reticulum (RNS)
Identity/Destination/Link/Resource for the Rust net tools.

Run directly as: python3 -m rns_bridge.bridge
"""

import importlib

__all__ = ["announce", "bridge", "chunked_transfer", "config", "link", "resource"]


def __getattr__(name):
    if name in __all__:
        return importlib.import_module(f"{__name__}.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
