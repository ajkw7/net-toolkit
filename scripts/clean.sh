#!/usr/bin/env bash
# Usage: ./scripts/clean.sh [--deep]

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."   # -> net/

echo "==> cargo clean"
cargo clean

echo "==> removing Python caches"
find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
find . -type f -name "*.pyc" -delete

echo "==> removing packaged artifacts"
rm -rf dist/

if [[ "${1:-}" == "--deep" ]]; then
    echo "==> removing local netft identity + received files (~/.netft)"
    rm -rf "${HOME}/.netft"
    echo "==> NOT touching ~/.reticulum (shared with other RNS tools); remove manually if needed"
fi

echo "==> clean complete"
