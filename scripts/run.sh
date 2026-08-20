# Runs one of the workspace's tools with --net-dir already pointed at
# this repo, so `rns_bridge/` resolves without extra flags.
#
# Usage: ./scripts/run.sh netft receive
#        ./scripts/run.sh netft send ./file.txt <dest_hash>
#        RUST_LOG=debug ./scripts/run.sh netft receive --auto-accept

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."   # -> net/

if [[ $# -lt 1 ]]; then
    echo "usage: $0 <tool-name> [args...]" >&2
    echo "available tools:" >&2
    cargo metadata --no-deps --format-version 1 \
        | python3 -c 'import json,sys; [print(" -", p["name"]) for p in json.load(sys.stdin)["packages"]]'
    exit 1
fi

TOOL="$1"; shift

cargo run --quiet --bin "$TOOL" -- --net-dir "$(pwd)" "$@"
