"""rns_bridge: a small stdio JSON sidecar that wraps upstream Reticulum
(RNS) Identity/Destination/Link/Resource for the Rust net tools.

Run directly as: python3 -m rns_bridge.bridge
"""

from . import announce, bridge, config, link, resource  # noqa: F401
