#!/usr/bin/env bash
# Build rozetta as a standalone macOS app.
# Run from the repo root: ./build_app.sh
set -e

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"
ELECTRON_DIR="$REPO_ROOT/electron"
# ── 2. npm install ───────────────────────────────────────────────────────────
echo ""
echo "→ Installing npm dependencies..."
cd "$ELECTRON_DIR"
npm install --silent

echo "✓ npm packages ready"

# ── 3. electron-builder (arm64 only) ─────────────────────────────────────────
echo ""
echo "→ Building macOS app (arm64)..."
npx electron-builder --mac --arm64

# ── 4. Install to /Applications ──────────────────────────────────────────────
APP_PATH="$ELECTRON_DIR/dist/mac-arm64/rozetta.app"

if [ -d "$APP_PATH" ]; then
  if [ "${1:-}" != "--install" ]; then
    echo "Built $APP_PATH"
    exit 0
  fi
  rm -rf /Applications/rozetta.app
  cp -r "$APP_PATH" /Applications/rozetta.app
  echo ""
  echo "╔══════════════════════════════════════╗"
  echo "║   Build complete ✓                   ║"
  echo "╚══════════════════════════════════════╝"
  echo ""
  echo "  Installed: /Applications/rozetta.app"
  echo "  First launch will set up Python env (~30s, once only)"
  echo ""
else
  echo "✗ Build failed - app not found at $APP_PATH"
  exit 1
fi
