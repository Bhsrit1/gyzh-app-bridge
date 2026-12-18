#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
NATIVE_DIR="$ROOT_DIR/native"
SRC_DIR="$NATIVE_DIR/src"

echo "[gyzh-app-bridge] Compiling modular native Swift core (6 files)..."
swiftc -O -swift-version 5 \
  -framework AppKit \
  -framework ApplicationServices \
  -framework CoreGraphics \
  -framework ScreenCaptureKit \
  -framework Vision \
  -framework Accelerate \
  "$SRC_DIR/Common.swift" \
  "$SRC_DIR/Capture.swift" \
  "$SRC_DIR/VisionMatch.swift" \
  "$SRC_DIR/Input.swift" \
  "$SRC_DIR/AX.swift" \
  "$SRC_DIR/main.swift" \
  -o "$NATIVE_DIR/gyzh-mac-core.new"

mv -f "$NATIVE_DIR/gyzh-mac-core.new" "$NATIVE_DIR/gyzh-mac-core"
chmod +x "$NATIVE_DIR/gyzh-mac-core" "$ROOT_DIR/src/mcp_server.py" "$ROOT_DIR/tests/verify_v3.py" "$ROOT_DIR/tests/test_unit.py"

echo "[gyzh-app-bridge] Build complete: $(ls -lh "$NATIVE_DIR/gyzh-mac-core" | awk '{print $5, $9}')"
echo "[gyzh-app-bridge] Permissions & Displays check:"
"$NATIVE_DIR/gyzh-mac-core" permissions
