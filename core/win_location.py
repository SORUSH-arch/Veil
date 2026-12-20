from __future__ import annotations
import json
import winreg
from core.win_timezone import STATE_DIR, STATE_FILE, is_admin

LOCATION_CONSENT_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location"


def _read_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def _write_state(data: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def get_location_consent() -> str:
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, LOCATION_CONSENT_KEY, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, "Value")
            return str(val)
    except FileNotFoundError:
        return "Unknown"


def is_location_blocked() -> bool:
    return get_location_consent().lower() == "deny"


def block_windows_location() -> None:
    if not is_admin():
        raise PermissionError("Administrator privileges required to change Windows Location consent.")

    state = _read_state()
    if "original_location_consent" not in state:
        current = get_location_consent()
        state["original_location_consent"] = current if current != "Unknown" else "Allow"
        _write_state(state)

    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, LOCATION_CONSENT_KEY, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "Value", 0, winreg.REG_SZ, "Deny")


def restore_windows_location() -> str:
    if not is_admin():
        raise PermissionError("Administrator privileges required to restore Windows Location consent.")

    state = _read_state()
    original = state.pop("original_location_consent", "Allow")
    _write_state(state)

    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, LOCATION_CONSENT_KEY, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "Value", 0, winreg.REG_SZ, original)

    return original