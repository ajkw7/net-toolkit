"""Shared configuration for the rns_bridge sidecar."""

import os

APP_NAME = "net_file_transfer"
ASPECT = "transfer"

# None = RNS default (~/.reticulum).
RETICULUM_CONFIG_DIR = os.environ.get("NETFT_RNS_CONFIG_DIR")

IDENTITY_PATH = os.environ.get(
    "NETFT_IDENTITY_PATH",
    os.path.join(os.path.expanduser("~"), ".netft", "identity"),
)

DEFAULT_RECEIVE_DIR = os.environ.get(
    "NETFT_RECEIVE_DIR",
    os.path.join(os.path.expanduser("~"), ".netft", "received"),
)

LINK_ESTABLISH_TIMEOUT = 15.0

# Fallback on timeout is reject, not accept — see bridge._on_file_offer.
RESOURCE_ACCEPT_TIMEOUT = 10.0

# How large a slice of a file each `RNS.Resource` chunk carries — see
# chunked_transfer.py's module doc for why a file is split into several
# of these rather than sent as one Resource. Kept at (just under)
# RNS.Resource.MAX_EFFICIENT_SIZE by default so one chunk maps to
# exactly one RNS-level segment, rather than also being split again by
# RNS's own internal segmentation on top of this module's.
CHUNK_SIZE = int(os.environ.get("NETFT_CHUNK_SIZE", str(1024 * 1024 - 1)))

# How long a sender waits for a `file_offer` request's response — the
# receiver's own handler can itself block for up to
# RESOURCE_ACCEPT_TIMEOUT waiting on the accept/reject decision (see
# bridge._on_file_offer), so this needs comfortable margin above that,
# the same reasoning net_rns_file_transfer's receiver.rs gives its own
# DECISION_CALL_TIMEOUT relative to this same RESOURCE_ACCEPT_TIMEOUT.
FILE_OFFER_TIMEOUT = RESOURCE_ACCEPT_TIMEOUT + LINK_ESTABLISH_TIMEOUT

# RNS.Resource buffers a transfer in memory, so this bounds worst-case
# memory use regardless of accept policy. Default 2 GiB.
MAX_RESOURCE_SIZE = int(
    os.environ.get("NETFT_MAX_RESOURCE_SIZE", str(2 * 1024 * 1024 * 1024))
)

# Every incoming Link is accepted automatically at the RNS layer, so this
# is the only cap on how many a peer can open.
MAX_CONCURRENT_LINKS = int(os.environ.get("NETFT_MAX_CONCURRENT_LINKS", "32"))

# How many times a sender re-asks "did you actually finish?" (a
# `file_check` request — see bridge._on_file_check) after every chunk it
# sent was individually acknowledged, and how long it waits between
# asks. A chunk's own RNS.Resource concluding COMPLETE on the sending
# side only proves the bytes were delivered, not that the *receiving*
# side's own reassembly (an independent step, on its own callback) has
# actually run yet — this bridges that gap instead of just trusting it.
FILE_CHECK_ATTEMPTS = 5
FILE_CHECK_INTERVAL = 0.5

# Unlike file_offer, a file_check response never waits on a human/policy
# decision (_on_file_check is a cheap, near-instant disk check) — so its
# per-attempt timeout stays short, rather than reusing FILE_OFFER_TIMEOUT
# and letting a dead link take FILE_CHECK_ATTEMPTS * that long (minutes)
# to finally report failure.
FILE_CHECK_TIMEOUT = LINK_ESTABLISH_TIMEOUT
