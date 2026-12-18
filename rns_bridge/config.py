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

# Size of each RNS.Resource chunk — see chunked_transfer.py's module doc
# for why a file is split into several instead of sent as one Resource.
# Kept just under RNS.Resource.MAX_EFFICIENT_SIZE so one chunk maps to
# exactly one RNS-level segment, not further split by RNS's own internal
# segmentation.
CHUNK_SIZE = int(os.environ.get("NETFT_CHUNK_SIZE", str(1024 * 1024 - 1)))

# The receiver's file_offer handler can itself block up to
# RESOURCE_ACCEPT_TIMEOUT waiting on the accept/reject decision (see
# bridge._on_file_offer), so this needs margin above that — same
# reasoning net_rns_file_transfer's receiver.rs gives its
# DECISION_CALL_TIMEOUT relative to the same RESOURCE_ACCEPT_TIMEOUT.
FILE_OFFER_TIMEOUT = RESOURCE_ACCEPT_TIMEOUT + LINK_ESTABLISH_TIMEOUT

# RNS.Resource buffers a transfer in memory, so this bounds worst-case
# memory use regardless of accept policy. Default 2 GiB.
MAX_RESOURCE_SIZE = int(
    os.environ.get("NETFT_MAX_RESOURCE_SIZE", str(2 * 1024 * 1024 * 1024))
)

# Every incoming Link is accepted automatically at the RNS layer, so this
# is the only cap on how many a peer can open.
MAX_CONCURRENT_LINKS = int(os.environ.get("NETFT_MAX_CONCURRENT_LINKS", "32"))

for _name, _val in (
    ("CHUNK_SIZE", CHUNK_SIZE),
    ("MAX_RESOURCE_SIZE", MAX_RESOURCE_SIZE),
    ("MAX_CONCURRENT_LINKS", MAX_CONCURRENT_LINKS),
):
    if _val < 1:
        raise ValueError(f"{_name} must be >= 1, got {_val}")

# Retry count/interval for the sender's "did you actually finish?"
# file_check request (bridge._on_file_check) after every chunk it sent
# was acknowledged — an ack alone doesn't prove the receiver's own
# reassembly has run yet; see bridge._confirm_delivery.
FILE_CHECK_ATTEMPTS = 5
FILE_CHECK_INTERVAL = 0.5

# Unlike file_offer, file_check never waits on a human/policy decision
# (_on_file_check is a cheap disk check), so its timeout stays short —
# reusing FILE_OFFER_TIMEOUT would let a dead link take
# FILE_CHECK_ATTEMPTS * that long (minutes) to report failure.
FILE_CHECK_TIMEOUT = LINK_ESTABLISH_TIMEOUT
