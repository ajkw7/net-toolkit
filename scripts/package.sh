#!/usr/bin/env bash
# Bundles release binaries + rns_bridge (+ its requirements.txt) into a
# single tarball for distribution. Unlike install.sh, this doesn't touch
# the local machine, just produces dist/net-tools-<target>.tar.gz.
#
# Usage: ./scripts/package.sh

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."   # -> net/

TARGET="$(rustc -vV | sed -n 's/host: //p')"
STAGE="dist/net-tools-${TARGET}"

echo "==> building release examples for $TARGET"
cargo build --workspace --examples --release

echo "==> staging $STAGE"
rm -rf "$STAGE"
mkdir -p "$STAGE/bin"

for bin in target/release/examples/*; do
    [[ -f "$bin" && -x "$bin" && "$bin" != *.so && "$bin" != *.dylib ]] || continue
    name="$(basename "$bin")"
    [[ "$name" =~ -[0-9a-f]{16}(\.exe)?$ ]] && continue
    cp "$bin" "$STAGE/bin/"
done

cp -r rns_bridge "$STAGE/rns_bridge"
rm -rf "$STAGE/rns_bridge/__pycache__" "$STAGE/rns_bridge"/.mypy_cache "$STAGE/rns_bridge"/.pytest_cache "$STAGE/rns_bridge"/.ruff_cache "$STAGE/rns_bridge/tests"
cp README.md "$STAGE/" 2>/dev/null || true

cat > "$STAGE/README_INSTALL.txt" <<'EOF'
1. pip install -r rns_bridge/requirements.txt
2. Run any example binary in bin/ directly (e.g. bin/viewer or bin/live_check).
EOF

echo "==> archiving"
tar -C dist -czf "dist/net-tools-${TARGET}.tar.gz" "net-tools-${TARGET}"
echo "==> wrote dist/net-tools-${TARGET}.tar.gz"
