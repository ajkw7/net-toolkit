#!/usr/bin/env bash
# Runs everything the `linux` job in `.github/workflows/ci.yml` runs,
# locally. Keep the two in sync — this script is meant to be liftable
# into that workflow unchanged.
#
# Usage: ./scripts/ci.sh

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."   # -> net/

echo "==> cargo fmt --check"
cargo fmt --all -- --check

echo "==> cargo build --workspace --all-targets"
cargo build --workspace --all-targets

echo "==> cargo clippy --workspace --all-targets -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> cargo test --workspace"
cargo test --workspace

# Not covered by build/clippy/test/fmt: a rustdoc intra-doc link
# (`` [`item`] ``) pointing at something private/renamed/removed only
# surfaces here.
echo "==> cargo doc --workspace --no-deps"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

if command -v python3 &>/dev/null; then
    echo "==> pytest rns_bridge/tests"
    python3 -m pytest rns_bridge/tests -q
else
    echo "==> skipping rns_bridge tests: python3 not found on PATH" >&2
fi

echo "==> all checks passed"
