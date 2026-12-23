#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)"
DIST_DIR="${1:-$REPO_ROOT/dist}"
OUT_DIR="${2:-$REPO_ROOT/dist/macos}"
VERSION="${VEIL_VERSION:-2.2.0}"

APP_BUNDLE="$DIST_DIR/Veil.app"
DAEMON_DIR="$DIST_DIR/veil-daemon"
APP_ENTITLEMENTS="$SCRIPT_DIR/entitlements.plist"
DAEMON_ENTITLEMENTS="$SCRIPT_DIR/entitlements_daemon.plist"

if [ ! -d "$APP_BUNDLE" ] || [ ! -x "$DAEMON_DIR/veil-daemon" ]; then
    echo "Error: Expected $APP_BUNDLE and $DAEMON_DIR/veil-daemon from VeilMac.spec." >&2
    exit 2
fi

STAGE_DIR="$(mktemp -d)"
SCRIPTS_STAGE="$(mktemp -d)"
COMPONENT_PLIST="$(mktemp -t veil-component).plist"
trap 'rm -rf "$STAGE_DIR" "$SCRIPTS_STAGE" "$COMPONENT_PLIST"' EXIT

mkdir -p "$STAGE_DIR/Applications"
mkdir -p "$STAGE_DIR/Library/Application Support/Veil/bin"
mkdir -p "$STAGE_DIR/Library/LaunchDaemons"

# Stage copies before signing so dist/ artifacts are never mutated in place.
cp -a "$APP_BUNDLE" "$STAGE_DIR/Applications/"
cp -a "$DAEMON_DIR/." "$STAGE_DIR/Library/Application Support/Veil/bin/"
install -m 0755 "$SCRIPT_DIR/uninstall.sh" \
    "$STAGE_DIR/Library/Application Support/Veil/bin/uninstall.sh"
install -m 0644 "$SCRIPT_DIR/com.veil.daemon.plist" \
    "$STAGE_DIR/Library/LaunchDaemons/com.veil.daemon.plist"

STAGED_APP="$STAGE_DIR/Applications/Veil.app"
STAGED_DAEMON_DIR="$STAGE_DIR/Library/Application Support/Veil/bin"
STAGED_DAEMON="$STAGED_DAEMON_DIR/veil-daemon"

sign_inside_out() {
    identity="$1"
    extra_flags="$2"
    # 1. Sign all nested Mach-O libraries/extensions and bundled VPN helpers inside Veil.app and veil-daemon first.
    find "$STAGED_APP" "$STAGED_DAEMON_DIR" -type f \( -name '*.dylib' -o -name '*.so' -o -name 'tun2socks' -o -name 'usque' \) | while IFS= read -r bin; do
        # shellcheck disable=SC2086
        codesign --force $extra_flags --sign "$identity" "$bin"
    done
    # 2. Sign main daemon executable with daemon-only entitlements.
    # shellcheck disable=SC2086
    codesign --force $extra_flags --entitlements "$DAEMON_ENTITLEMENTS" \
        --sign "$identity" "$STAGED_DAEMON"
    # 3. Sign Veil.app main executable and outer bundle with GUI entitlements.
    # shellcheck disable=SC2086
    codesign --force $extra_flags --entitlements "$APP_ENTITLEMENTS" \
        --sign "$identity" "$STAGED_APP/Contents/MacOS/Veil"
    # shellcheck disable=SC2086
    codesign --force $extra_flags --entitlements "$APP_ENTITLEMENTS" \
        --sign "$identity" "$STAGED_APP"
}

if [ -n "${DEVELOPER_ID_APP:-}" ]; then
    echo "[build_pkg] Signing Veil.app and veil-daemon inside-out with Developer ID Application..."
    sign_inside_out "$DEVELOPER_ID_APP" "--options runtime --timestamp"
    codesign --verify --strict --verbose=2 "$STAGED_APP"
    codesign --verify --strict --verbose=2 "$STAGED_DAEMON"
else
    echo "[build_pkg] DEVELOPER_ID_APP not set; applying local ad-hoc signatures inside-out..."
    sign_inside_out "-" ""
    codesign --verify --strict "$STAGED_APP"
    codesign --verify --strict "$STAGED_DAEMON"
fi

install -m 0755 "$SCRIPT_DIR/scripts/preinstall" "$SCRIPTS_STAGE/preinstall"
install -m 0755 "$SCRIPT_DIR/scripts/postinstall" "$SCRIPTS_STAGE/postinstall"

# Disable bundle relocation so Installer.app always installs to /Applications/Veil.app.
pkgbuild --analyze --root "$STAGE_DIR" "$COMPONENT_PLIST"
plutil -replace 0.BundleIsRelocatable -bool false "$COMPONENT_PLIST"

mkdir -p "$OUT_DIR"
COMPONENT_PKG="$OUT_DIR/Veil-component-${VERSION}.pkg"
FINAL_PKG="$OUT_DIR/Veil-${VERSION}.pkg"

pkgbuild \
    --root "$STAGE_DIR" \
    --component-plist "$COMPONENT_PLIST" \
    --scripts "$SCRIPTS_STAGE" \
    --identifier "com.veil.pkg" \
    --version "$VERSION" \
    --install-location "/" \
    "$COMPONENT_PKG"

if [ -n "${DEVELOPER_ID_INSTALLER:-}" ]; then
    productbuild \
        --package "$COMPONENT_PKG" \
        --sign "$DEVELOPER_ID_INSTALLER" \
        "$FINAL_PKG"
else
    productbuild \
        --package "$COMPONENT_PKG" \
        "$FINAL_PKG"
fi

rm -f "$COMPONENT_PKG"

if [ -n "${NOTARY_KEYCHAIN_PROFILE:-}" ] && [ -n "${DEVELOPER_ID_INSTALLER:-}" ]; then
    echo "[build_pkg] Submitting $FINAL_PKG for notarization..."
    xcrun notarytool submit "$FINAL_PKG" --keychain-profile "$NOTARY_KEYCHAIN_PROFILE" --wait
    xcrun stapler staple "$FINAL_PKG"
fi

(
    cd "$OUT_DIR"
    shasum -a 256 "$(basename "$FINAL_PKG")" > SHA256SUMS.txt
)
echo "Built $FINAL_PKG"
