#!/usr/bin/env sh
# LeakGuard one-line installer for macOS and Linux
# Usage: curl -fsSL https://leakguard.andacbasaran.com/install.sh | sh

set -eu

OS="$(uname -s)"
ARCH="$(uname -m)"
INSTALL_DIR="${LEAKGUARD_INSTALL_DIR:-$HOME/.local/bin}"

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64|aarch64) ASSET="LeakGuard-macOS-arm64.tar.gz" ;;
      x86_64)        ASSET="LeakGuard-macOS-x86_64.tar.gz" ;;
      *) echo "Unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  Linux)
    case "$ARCH" in
      x86_64|amd64)  ASSET="LeakGuard-Linux-x86_64.tar.gz" ;;
      aarch64|arm64) ASSET="LeakGuard-Linux-aarch64.tar.gz" ;;
      *) echo "Unsupported Linux architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS. Download Windows binary at https://leakguard.andacbasaran.com" >&2
    exit 1
    ;;
esac

URL="https://leakguard.andacbasaran.com/downloads/${ASSET}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading LeakGuard (${ASSET})..."
curl -fsSL "$URL" -o "${TMP_DIR}/${ASSET}"

mkdir -p "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${ASSET}" -C "$TMP_DIR"
install -m 755 "${TMP_DIR}/leakguard" "${INSTALL_DIR}/leakguard"

echo "✓ Installed leakguard to ${INSTALL_DIR}/leakguard"
case ":$PATH:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add ${INSTALL_DIR} to your PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac
