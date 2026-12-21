"""Windows timezone mapping (bundled static CLDR) and transactional timezone synchronization."""

from __future__ import annotations

import ctypes
import winreg

from core.paths import get_service_state_file
from core.state_store import StateStore
from core.sys_utils import is_admin, run_system_cmd
from core.tz_data import (
    FALLBACK_IANA_TO_WIN,
    IANA_ALIASES,
    effective_utc_offset_minutes,
    iana_to_windows_tz,
    load_bundled_cldr_map,
)

__all__ = [
    "FALLBACK_IANA_TO_WIN",
    "IANA_ALIASES",
    "TIME_ZONES_REG_KEY",
    "TIME_ZONE_ID_INVALID",
    "apply_windows_tz",
    "effective_utc_offset_minutes",
    "get_current_windows_tz",
    "iana_to_windows_tz",
    "list_valid_windows_tz_ids",
    "load_bundled_cldr_map",
    "restore_original_tz",
]

TIME_ZONES_REG_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones"
TIME_ZONE_ID_INVALID = 0xFFFFFFFF


class _SYSTEMTIME(ctypes.Structure):
    _fields_ = [
        ("wYear", ctypes.c_uint16),
        ("wMonth", ctypes.c_uint16),
        ("wDayOfWeek", ctypes.c_uint16),
        ("wDay", ctypes.c_uint16),
        ("wHour", ctypes.c_uint16),
        ("wMinute", ctypes.c_uint16),
        ("wSecond", ctypes.c_uint16),
        ("wMilliseconds", ctypes.c_uint16),
    ]


class _DYNAMIC_TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Bias", ctypes.c_int32),
        ("StandardName", ctypes.c_wchar * 32),
        ("StandardDate", _SYSTEMTIME),
        ("StandardBias", ctypes.c_int32),
        ("DaylightName", ctypes.c_wchar * 32),
        ("DaylightDate", _SYSTEMTIME),
        ("DaylightBias", ctypes.c_int32),
        ("TimeZoneKeyName", ctypes.c_wchar * 128),
        ("DynamicDaylightTimeDisabled", ctypes.c_ubyte),
    ]


def list_valid_windows_tz_ids() -> set[str]:
    """Enumerate valid Windows TimeZone IDs registered in HKLM."""
    valid: set[str] = set()
    access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, TIME_ZONES_REG_KEY, 0, access) as key:
            idx = 0
            while True:
                try:
                    valid.add(winreg.EnumKey(key, idx))
                    idx += 1
                except OSError:
                    break
    except (FileNotFoundError, PermissionError, OSError):
        return set()
    return valid


def _get_windows_tz_win32() -> str | None:
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetDynamicTimeZoneInformation.argtypes = [
            ctypes.POINTER(_DYNAMIC_TIME_ZONE_INFORMATION)
        ]
        kernel32.GetDynamicTimeZoneInformation.restype = ctypes.c_uint32
        dtzi = _DYNAMIC_TIME_ZONE_INFORMATION()
        res = int(kernel32.GetDynamicTimeZoneInformation(ctypes.byref(dtzi)))
        if res != TIME_ZONE_ID_INVALID and dtzi.TimeZoneKeyName:
            return str(dtzi.TimeZoneKeyName).strip()
    except (OSError, AttributeError):
        return None
    return None


def get_current_windows_tz() -> str:
    """Read active Windows timezone via GetDynamicTimeZoneInformation with tzutil fallback."""
    tz_win32 = _get_windows_tz_win32()
    if tz_win32:
        return tz_win32
    res = run_system_cmd("tzutil.exe", ["/g"], timeout=10.0)
    if res.returncode != 0:
        raise RuntimeError(
            res.stderr.strip() or res.stdout.strip() or f"tzutil exited {res.returncode}"
        )
    return res.stdout.strip()


def _validate_tz_id(win_tz_id: str) -> None:
    if not win_tz_id or win_tz_id.startswith("/") or any(c in win_tz_id for c in "\r\n\x00"):
        raise ValueError(f"Invalid Windows timezone identifier: {win_tz_id!r}")
    valid = list_valid_windows_tz_ids()
    if valid and win_tz_id not in valid:
        raise ValueError(f"Unknown Windows timezone ID not present in OS registry: {win_tz_id!r}")


def _set_windows_tz(win_tz_id: str) -> None:
    res = run_system_cmd("tzutil.exe", ["/s", win_tz_id], timeout=15.0)
    if res.returncode != 0:
        raise RuntimeError(
            res.stderr.strip() or res.stdout.strip() or f"tzutil /s exited {res.returncode}"
        )


def _get_store(store: StateStore | None) -> StateStore:
    return store if store is not None else StateStore(get_service_state_file())


def apply_windows_tz(win_tz_id: str, *, store: StateStore | None = None) -> str:
    """Validate, snapshot original timezone, and apply a Windows timezone ID."""
    if not is_admin():
        raise PermissionError("Administrator privileges required to change Windows timezone.")
    _validate_tz_id(win_tz_id)
    st = _get_store(store)
    current = get_current_windows_tz()
    st.record_apply("timezone", {"tz_id": current}, veil_owned=True)
    if current != win_tz_id:
        _set_windows_tz(win_tz_id)
    return get_current_windows_tz()


def restore_original_tz(*, store: StateStore | None = None) -> str | None:
    """Restore original Windows timezone (apply-before-pop, respecting veil_owned)."""
    st = _get_store(store)
    entry = st.get_subsystem("timezone")
    if not entry or not entry.get("veil_owned"):
        return None
    baseline = entry.get("baseline")
    original = baseline.get("tz_id") if isinstance(baseline, dict) else None
    if not isinstance(original, str) or not original:
        return None
    if not is_admin():
        raise PermissionError("Administrator privileges required to restore Windows timezone.")
    _validate_tz_id(original)
    _set_windows_tz(original)
    st.clear_after_restore("timezone")
    return get_current_windows_tz()
