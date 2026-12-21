# macOS Code Signing, Notarization & Browser Policy Guide

## 1. Local Ad-Hoc Build (No Apple Developer Account Required)
1. Build the `.app` bundle and standalone `veil-daemon` binary on macOS 14+:
   ```sh
   uv run pyinstaller packaging/macos/VeilMac.spec --noconfirm --clean
   ```
2. Package into a non-relocatable ad-hoc `.pkg` installer:
   ```sh
   sh packaging/macos/build_pkg.sh
   ```
3. Verify offline rollback and uninstall at any time (installed alongside the daemon):
   ```sh
   sudo sh "/Library/Application Support/Veil/bin/uninstall.sh"
   ```

## 2. Public Distribution (Apple Developer ID + Hardened Runtime + Notarization)
Set the signing environment variables before running `packaging/macos/build_pkg.sh`:

```sh
export DEVELOPER_ID_APP="Developer ID Application: Your Name (TEAMID)"
export DEVELOPER_ID_INSTALLER="Developer ID Installer: Your Name (TEAMID)"
export NOTARY_KEYCHAIN_PROFILE="veil-notary"
sh packaging/macos/build_pkg.sh
```

- `packaging/macos/entitlements.plist` (GUI `Veil.app`) grants `com.apple.security.cs.allow-unsigned-executable-memory` and `com.apple.security.automation.apple-events` (paired with `NSAppleEventsUsageDescription` in `Info.plist`).
- `packaging/macos/entitlements_daemon.plist` (`veil-daemon`) grants ONLY `com.apple.security.cs.allow-unsigned-executable-memory`.
- `build_pkg.sh` signs all nested `.dylib`/`.so` binaries inside-out (never deprecated `--deep`), signs `veil-daemon` and `Veil.app` with `--options runtime --timestamp`, verifies both with `codesign --verify --strict`, disables bundle relocation (`BundleIsRelocatable=false`), submits to Apple Notary via `xcrun notarytool submit --wait`, and staples the ticket via `xcrun stapler staple`.

## 3. Hard Security Invariants on macOS
- **Never mutate `.app` bundles:** Veil never writes inside `/Applications/*.app` (Chrome, Edge, Brave, Firefox, or Veil.app itself), preserving Apple code signatures and Gatekeeper seals.
- **Browser Policies on macOS 14/15:** Veil writes baseline-tracked `/Library/Preferences/*.plist` files and provides an **Export `.mobileconfig`...** button in the Advanced tab for mandatory locked browser policies via System Settings → General → Device Management.
- **CoreLocation TCC:** Veil never writes to `TCC.db`; Location Services are audited read-only with a direct button to open macOS Location Privacy Settings.
