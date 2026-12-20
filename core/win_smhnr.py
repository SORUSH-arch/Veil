"""Windows Smart Multi-Homed Name Resolution (SMHNR) policy management with exact snapshots."""

from __future__ import annotations

import contextlib
import winreg
from typing import Any

from core.paths import get_service_state_file
from core.state_store import StateStore
from core.sys_utils import is_admin

REG_READ_64 = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
REG_WRITE_64 = winreg.KEY_SET_VALUE | winreg.KEY_READ | winreg.KEY_WOW64_64KEY

DNSCLIENT_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
SMHNR_VALUE_NAME = "DisableSmartNameResolution"


def _key_exists(subkey: str) -> bool:
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, REG_READ_64):
            return True
    except (FileNotFoundError, PermissionError, OSError):
        return False


def _read_smhnr() -> tuple[Any, int] | None:
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, DNSCLIENT_POLICY_KEY, 0, REG_READ_64) as k:
            return winreg.QueryValueEx(k, SMHNR_VALUE_NAME)
    except (FileNotFoundError, PermissionError, OSError):
        return None


def _delete_key_if_empty(subkey: str) -> None:
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, REG_READ_64) as key:
            num_subkeys, num_values, _ = winreg.QueryInfoKey(key)
        if num_subkeys == 0 and num_values == 0:
            winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, winreg.KEY_WOW64_64KEY, 0)
    except (FileNotFoundError, PermissionError, OSError):
        pass


def is_smhnr_disabled() -> bool:
    """Return True if DisableSmartNameResolution DWORD is set to 1."""
    val = _read_smhnr()
    return val is not None and val[0] == 1


def _get_store(store: StateStore | None) -> StateStore:
    return store if store is not None else StateStore(get_service_state_file())


def enable_smhnr_protection(*, store: StateStore | None = None) -> dict[str, Any]:
    """Set DisableSmartNameResolution=1 with prior-value snapshot (reboot recommended on Win11)."""
    if not is_admin():
        raise PermissionError("Administrator privileges required to modify SMHNR policy.")

    st = _get_store(store)
    key_existed = _key_exists(DNSCLIENT_POLICY_KEY)
    prev = _read_smhnr()
    baseline: dict[str, Any] = {
        "key_existed": key_existed,
        "prior_value": int(prev[0]) if prev is not None else None,
        "prior_type": int(prev[1]) if prev is not None else None,
    }
    st.record_apply("smhnr", baseline, veil_owned=True)

    with winreg.CreateKeyEx(
        winreg.HKEY_LOCAL_MACHINE, DNSCLIENT_POLICY_KEY, 0, REG_WRITE_64
    ) as key:
        winreg.SetValueEx(key, SMHNR_VALUE_NAME, 0, winreg.REG_DWORD, 1)

    return {
        "ok": True,
        "enabled": True,
        "reboot_recommended": True,
        "note": "Stops parallel DNS races; reboot recommended because Dnscache cannot stop.",
    }


def restore_smhnr(*, store: StateStore | None = None) -> dict[str, Any]:
    """Restore pre-Veil SMHNR registry state (apply-before-pop, respecting veil_owned)."""
    if not is_admin():
        raise PermissionError("Administrator privileges required to restore SMHNR policy.")

    st = _get_store(store)
    entry = st.get_subsystem("smhnr")
    if not entry or not entry.get("veil_owned"):
        return {"ok": True, "enabled": is_smhnr_disabled(), "restored": False}

    baseline = entry.get("baseline") or {}
    prior_val = baseline.get("prior_value")
    prior_type = baseline.get("prior_type")

    if prior_val is None:
        with (
            contextlib.suppress(FileNotFoundError),
            winreg.OpenKeyEx(
                winreg.HKEY_LOCAL_MACHINE, DNSCLIENT_POLICY_KEY, 0, REG_WRITE_64
            ) as key,
        ):
            winreg.DeleteValue(key, SMHNR_VALUE_NAME)
        if not baseline.get("key_existed", True):
            _delete_key_if_empty(DNSCLIENT_POLICY_KEY)
    else:
        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE, DNSCLIENT_POLICY_KEY, 0, REG_WRITE_64
        ) as key:
            winreg.SetValueEx(
                key,
                SMHNR_VALUE_NAME,
                0,
                int(prior_type or winreg.REG_DWORD),
                int(prior_val),
            )

    st.clear_after_restore("smhnr")
    return {"ok": True, "enabled": is_smhnr_disabled(), "restored": True}
