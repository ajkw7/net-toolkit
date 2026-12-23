#!/usr/bin/env bash
# Usage: ./scripts/build.sh [--release]

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."   # -> net/

if [[ "$#" -gt 1 ]]; then
    echo "usage: $0 [--release]" >&2
    exit 2
fi

MODE="${1:-debug}"
case "$MODE" in
    debug|--release) ;;
    *)
        echo "error: unknown argument '$MODE' (expected --release)" >&2
        exit 2
        ;;
esac

if ! command -v cargo &>/dev/null; then
    echo "error: cargo not found on PATH — install Rust via https://rustup.rs" >&2
    exit 1
fi

echo "==> building Rust workspace ($MODE)"
if [[ "$MODE" == "--release" ]]; then
    cargo build --workspace --release
else
    cargo build --workspace
fi

echo "==> build complete"
