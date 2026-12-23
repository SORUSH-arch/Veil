#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)"
DIST_BUNDLE="${1:-$REPO_ROOT/dist/VeilLinux}"
OUT_DIR="${2:-$REPO_ROOT/dist/linux}"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
VERSION="${VEIL_VERSION:-2.2.0}"

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "Error: dpkg-deb not found. Install dpkg on Debian/Ubuntu." >&2
    exit 1
fi

if [ ! -x "$DIST_BUNDLE/veil-tray" ] || [ ! -x "$DIST_BUNDLE/veil-daemon" ]; then
    echo "Error: Expected PyInstaller bundle at $DIST_BUNDLE (veil-tray + veil-daemon)." >&2
    exit 2
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

mkdir -p "$STAGE_DIR/DEBIAN"
mkdir -p "$STAGE_DIR/opt/veil"
mkdir -p "$STAGE_DIR/usr/lib/systemd/system"
mkdir -p "$STAGE_DIR/usr/share/applications"
mkdir -p "$STAGE_DIR/usr/share/pixmaps"
mkdir -p "$STAGE_DIR/usr/share/icons/hicolor/256x256/apps"

cp -a "$DIST_BUNDLE/." "$STAGE_DIR/opt/veil/"
chmod -R go-w,a+rX "$STAGE_DIR/opt/veil"
chmod 0755 "$STAGE_DIR/opt/veil/veil-tray" "$STAGE_DIR/opt/veil/veil-daemon"

install -m 0644 "$SCRIPT_DIR/veil-daemon.service" \
    "$STAGE_DIR/usr/lib/systemd/system/veil-daemon.service"
install -m 0644 "$SCRIPT_DIR/veil-tray.desktop" \
    "$STAGE_DIR/usr/share/applications/veil-tray.desktop"
if [ -f "$REPO_ROOT/assets/veil.png" ]; then
    install -m 0644 "$REPO_ROOT/assets/veil.png" "$STAGE_DIR/usr/share/pixmaps/veil.png"
    install -m 0644 "$REPO_ROOT/assets/veil.png" \
        "$STAGE_DIR/usr/share/icons/hicolor/256x256/apps/veil.png"
elif [ -f "$REPO_ROOT/assets/veil.ico" ]; then
    install -m 0644 "$REPO_ROOT/assets/veil.ico" "$STAGE_DIR/usr/share/pixmaps/veil.ico"
fi
install -m 0755 "$SCRIPT_DIR/debian/postinst" "$STAGE_DIR/DEBIAN/postinst"
install -m 0755 "$SCRIPT_DIR/debian/prerm" "$STAGE_DIR/DEBIAN/prerm"
install -m 0755 "$SCRIPT_DIR/debian/postrm" "$STAGE_DIR/DEBIAN/postrm"

cat > "$STAGE_DIR/DEBIAN/control" <<EOF
Package: veil
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: Veil Maintainers <security@veil-privacy.local>
Depends: nftables, libegl1, libgl1, libxkbcommon0, libdbus-1-3, libxcb-cursor0
Description: Veil — Cross-Platform System Privacy Shield
 System timezone synchronization, crash-safe nftables kill switch,
 DNS leak guard, atomic hosts blocking, and managed browser policies.
EOF

mkdir -p "$OUT_DIR"
DEB_PATH="$OUT_DIR/veil_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$STAGE_DIR" "$DEB_PATH"

(
    cd "$OUT_DIR"
    sha256sum "$(basename "$DEB_PATH")" > SHA256SUMS.txt
)
echo "Built $DEB_PATH"
