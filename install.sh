#!/usr/bin/env bash
set -euo pipefail

REPO="LiamC-VPI/vpi-spy"
INSTALL_DIR="${VPI_SPY_DIR:-$HOME/.local/bin}"
mkdir -p "$INSTALL_DIR"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="x86_64" ;;
  arm64|aarch64) ARCH="aarch64" ;;
  *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac

ASSET="vpi-spy-${ARCH}-${OS}"
URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"

echo "[VPI-SPY] Checking prebuilt release binary: $ASSET"
if curl -fsSL "$URL" -o "$INSTALL_DIR/vpi-spy.tmp" 2>/dev/null; then
  chmod +x "$INSTALL_DIR/vpi-spy.tmp"
  mv "$INSTALL_DIR/vpi-spy.tmp" "$INSTALL_DIR/vpi-spy"
  echo "[OK] Installed prebuilt binary to $INSTALL_DIR/vpi-spy"
else
  rm -f "$INSTALL_DIR/vpi-spy.tmp"
  echo "[INFO] No prebuilt release found for $ASSET; building from source with Zig 0.13.0..."
  command -v zig >/dev/null 2>&1 || { echo "Error: Zig 0.13.0 is required to build from source."; exit 1; }
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  git clone --depth 1 "https://github.com/${REPO}.git" "$TMP_DIR/vpi-spy"
  (cd "$TMP_DIR/vpi-spy" && zig build -Doptimize=ReleaseSafe)
  cp "$TMP_DIR/vpi-spy/zig-out/bin/vpi-spy" "$INSTALL_DIR/vpi-spy"
  chmod +x "$INSTALL_DIR/vpi-spy"
  echo "[OK] Built and installed to $INSTALL_DIR/vpi-spy"
fi

echo ""
echo "Run interactive Terminal UI : $INSTALL_DIR/vpi-spy --tui"
echo "Run local web workstation   : SPY_PORT=8250 $INSTALL_DIR/vpi-spy"
