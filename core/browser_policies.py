from __future__ import annotations
import json
from pathlib import Path
import winreg
from core.win_timezone import STATE_DIR, is_admin

CHROMIUM_POLICY_PATHS = {
    "Chrome": r"SOFTWARE\Policies\Google\Chrome",
    "Edge": r"SOFTWARE\Policies\Microsoft\Edge",
}

FIREFOX_POLICY_PATH = r"SOFTWARE\Policies\Mozilla\Firefox"
FIREFOX_BACKUP_FILE = STATE_DIR / "firefox_policies_backup.json"

FIREFOX_PREFS = {
    "media.peerconnection.ice.proxy_only_if_behind_proxy": {
        "Value": True,
        "Status": "locked",
        "Type": "boolean",
    },
    "media.peerconnection.ice.default_address_only": {
        "Value": True,
        "Status": "locked",
        "Type": "boolean",
    },
    "media.peerconnection.ice.no_host": {
        "Value": True,
        "Status": "locked",
        "Type": "boolean",
    },
}


def _set_chromium_policies(subkey: str) -> None:
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "WebRtcIPHandling", 0, winreg.REG_SZ, "disable_non_proxied_udp")
        winreg.SetValueEx(key, "NetworkPredictionOptions", 0, winreg.REG_DWORD, 2)


def _clear_chromium_policies(subkey: str) -> None:
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_SET_VALUE) as key:
            for name in ("WebRtcIPHandling", "NetworkPredictionOptions"):
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
    except FileNotFoundError:
        pass


def _is_chromium_policy_active(subkey: str) -> bool:
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
            webrtc_val, _ = winreg.QueryValueEx(key, "WebRtcIPHandling")
            pred_val, _ = winreg.QueryValueEx(key, "NetworkPredictionOptions")
            return webrtc_val == "disable_non_proxied_udp" and pred_val == 2
    except FileNotFoundError:
        return False


def _cleanup_legacy_firefox_json() -> None:
    """Restore or remove any policies.json written by the earlier file-based implementation."""
    if not FIREFOX_BACKUP_FILE.exists():
        return
    try:
        backups: dict[str, str | None] = json.loads(FIREFOX_BACKUP_FILE.read_text(encoding="utf-8"))
        for path_str, original in backups.items():
            p = Path(path_str)
            if original is None:
                p.unlink(missing_ok=True)
            else:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(original, encoding="utf-8")
    except Exception:
        pass
    FIREFOX_BACKUP_FILE.unlink(missing_ok=True)


def _enable_firefox_policies() -> None:
    _cleanup_legacy_firefox_json()
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, FIREFOX_POLICY_PATH, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "NetworkPrediction", 0, winreg.REG_DWORD, 0)
        winreg.SetValueEx(key, "DisableTelemetry", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "Preferences", 0, winreg.REG_MULTI_SZ, [json.dumps(FIREFOX_PREFS)])


def _disable_firefox_policies() -> None:
    _cleanup_legacy_firefox_json()
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, FIREFOX_POLICY_PATH, 0, winreg.KEY_SET_VALUE) as key:
            for name in ("NetworkPrediction", "DisableTelemetry", "Preferences"):
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
    except FileNotFoundError:
        pass


def is_firefox_policy_active() -> bool:
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, FIREFOX_POLICY_PATH, 0, winreg.KEY_READ) as key:
            pred_val, _ = winreg.QueryValueEx(key, "NetworkPrediction")
            prefs_val, _ = winreg.QueryValueEx(key, "Preferences")
            prefs_text = "\n".join(prefs_val) if isinstance(prefs_val, list) else str(prefs_val)
            return pred_val == 0 and "media.peerconnection.ice.proxy_only_if_behind_proxy" in prefs_text
    except FileNotFoundError:
        return False


def get_browser_policy_status() -> dict[str, bool]:
    status = {name: _is_chromium_policy_active(path) for name, path in CHROMIUM_POLICY_PATHS.items()}
    status["Firefox"] = is_firefox_policy_active()
    return status


def enable_browser_policies() -> str:
    if not is_admin():
        raise PermissionError("Administrator privileges required to write browser policies.")
    for path in CHROMIUM_POLICY_PATHS.values():
        _set_chromium_policies(path)
    _enable_firefox_policies()
    return "Registry policies applied (Chrome, Edge, Firefox). Restart open browsers to enforce."


def disable_browser_policies() -> str:
    if not is_admin():
        raise PermissionError("Administrator privileges required to remove browser policies.")
    for path in CHROMIUM_POLICY_PATHS.values():
        _clear_chromium_policies(path)
    _disable_firefox_policies()
    return "Registry policies removed (Chrome, Edge, Firefox). Restart browsers to revert."
