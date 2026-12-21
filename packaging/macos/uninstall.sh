#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: uninstall.sh must be run as root (sudo sh uninstall.sh)." >&2
    exit 1
fi

DAEMON_BIN="/Library/Application Support/Veil/bin/veil-daemon"
PLIST_PATH="/Library/LaunchDaemons/com.veil.daemon.plist"

echo "[veil-uninstall] Stopping and unloading LaunchDaemon before rollback..."
launchctl bootout system/com.veil.daemon >/dev/null 2>&1 || true
sleep 1

echo "[veil-uninstall] Restoring Veil-managed pf anchors, DNS, hosts, timezone, and policies..."
if [ -x "$DAEMON_BIN" ]; then
    "$DAEMON_BIN" --emergency-restore || true
fi

rm -f "$PLIST_PATH"
rm -f "/var/log/veil-daemon.log" "/var/log/veil-daemon.err.log"
rm -rf "/Applications/Veil.app"
rm -rf "/Library/Application Support/Veil"
rm -rf "/var/run/veil"
pkgutil --forget com.veil.pkg >/dev/null 2>&1 || true

echo "[veil-uninstall] System components removed cleanly."
echo "Note: If you enabled login autostart, remove ~/Library/LaunchAgents/com.veil.tray.plist"
echo "as your normal user, and remove any installed Veil .mobileconfig profile in System Settings."
exit 0
