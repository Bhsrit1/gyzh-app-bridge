#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
NATIVE_DIR="$ROOT_DIR/native"

echo "[gyzh-app-bridge] Compiling native Swift core (gyzh-mac-core)..."
swiftc -O -swift-version 5 \
  -framework AppKit \
  -framework ApplicationServices \
  -framework CoreGraphics \
  -framework ScreenCaptureKit \
  -framework Vision \
  -framework Accelerate \
  "$NATIVE_DIR/gyzh-mac-core.swift" \
  -o "$NATIVE_DIR/gyzh-mac-core.new"

mv -f "$NATIVE_DIR/gyzh-mac-core.new" "$NATIVE_DIR/gyzh-mac-core"
chmod +x "$NATIVE_DIR/gyzh-mac-core" "$ROOT_DIR/src/mcp_server.py" "$ROOT_DIR/tests/verify_v3.py" "$ROOT_DIR/tests/test_unit.py"

echo "[gyzh-app-bridge] Build complete: $(ls -lh "$NATIVE_DIR/gyzh-mac-core" | awk '{print $5, $9}')"
echo "[gyzh-app-bridge] Permissions check:"
"$NATIVE_DIR/gyzh-mac-core" permissions
