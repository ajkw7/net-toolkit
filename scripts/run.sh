#!/usr/bin/env bash
# Runs one of the workspace's example binaries.
#
# Usage: ./scripts/run.sh viewer [args...]

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."   # -> net-toolkit/

if [[ $# -lt 1 ]]; then
    echo "usage: $0 <example-name> [args...]" >&2
    echo "available examples:" >&2
    cargo metadata --no-deps --format-version 1 \
        | python3 -c 'import json,sys; [print(" -", t["name"], f"({p[\"name\"]})") for p in json.load(sys.stdin)["packages"] for t in p["targets"] if "example" in t["kind"]]'
    exit 1
fi

EXAMPLE="$1"; shift

cargo run --quiet --example "$EXAMPLE" -- "$@"
