#!/bin/sh
# Veil one-command updater for Debian / Ubuntu / Linux Mint
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

echo "[Veil Update] Pulling latest changes from GitHub..."
git pull --ff-only

echo "[Veil Update] Syncing Python dependencies..."
uv sync --frozen --python 3.12

echo "[Veil Update] Building Linux bundle..."
uv run pyinstaller packaging/linux/VeilLinux.spec --noconfirm --clean

echo "[Veil Update] Packaging .deb installer..."
sh packaging/linux/build_deb.sh

echo "[Veil Update] Installing updated Veil package..."
sudo apt install --reinstall -y ./dist/linux/veil_*.deb

echo "[Veil Update] Service status:"
systemctl status veil-daemon.service --no-pager || true
