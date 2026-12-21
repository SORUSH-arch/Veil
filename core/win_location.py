"""Windows OS Location guard with DisableLocation GPO, tzautoupdate guard, and safe restore."""

from __future__ import annotations

import contextlib
import winreg
from typing import Any

from core.paths import get_service_state_file
from core.state_store import StateStore
from core.sys_utils import is_admin

REG_READ_64 = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
REG_WRITE_64 = winreg.KEY_SET_VALUE | winreg.KEY_READ | winreg.KEY_WOW64_64KEY

LOCATION_CONSENT_KEY = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location"
)
HKCU_LOCATION_KEY = (
    r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location"
)
HKCU_NONPACKAGED_KEY = (
    r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager"
    r"\ConsentStore\location\NonPackaged"
)
LOCATION_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors"
TZ_AUTOUPDATE_KEY = r"SYSTEM\CurrentControlSet\Services\tzautoupdate"

VALID_CONSENT_VALUES: frozenset[str] = frozenset({"Allow", "Deny"})


def _read_reg(hive: int, subkey: str, name: str) -> tuple[Any, int] | None:
    try:
        with winreg.OpenKeyEx(hive, subkey, 0, REG_READ_64) as key:
            return winreg.QueryValueEx(key, name)
    except (FileNotFoundError, PermissionError, OSError):
        return None


def _write_reg(hive: int, subkey: str, name: str, value: Any, reg_type: int) -> None:
    with winreg.CreateKeyEx(hive, subkey, 0, REG_WRITE_64) as key:
        winreg.SetValueEx(key, name, 0, reg_type, value)


def _delete_reg_value(hive: int, subkey: str, name: str) -> None:
    with (
        contextlib.suppress(FileNotFoundError),
        winreg.OpenKeyEx(hive, subkey, 0, REG_WRITE_64) as key,
    ):
        winreg.DeleteValue(key, name)


def get_location_consent() -> str:
    """Return HKLM ConsentStore location value ('Allow', 'Deny', or 'Unknown')."""
    res = _read_reg(winreg.HKEY_LOCAL_MACHINE, LOCATION_CONSENT_KEY, "Value")
    if res is None:
        return "Unknown"
    return str(res[0])


def is_location_blocked() -> bool:
    """Return True if HKLM ConsentStore is Deny or DisableLocation policy is 1."""
    consent = get_location_consent().lower()
    policy = _read_reg(winreg.HKEY_LOCAL_MACHINE, LOCATION_POLICY_KEY, "DisableLocation")
    return consent == "deny" or (policy is not None and policy[0] == 1)


def audit_user_location_state() -> dict[str, str]:
    """Read interactive user HKCU location consent values (must run in unprivileged Tray)."""
    hkcu_consent = _read_reg(winreg.HKEY_CURRENT_USER, HKCU_LOCATION_KEY, "Value")
    hkcu_nonpkg = _read_reg(winreg.HKEY_CURRENT_USER, HKCU_NONPACKAGED_KEY, "Value")
    return {
        "hkcu_consent": str(hkcu_consent[0]) if hkcu_consent is not None else "Unknown",
        "hkcu_nonpackaged": str(hkcu_nonpkg[0]) if hkcu_nonpkg is not None else "Unknown",
    }


def audit_location_state(*, include_hkcu: bool = True) -> dict[str, Any]:
    """Read full Windows location & auto-timezone state for diagnostics and health pills."""
    hklm_consent = get_location_consent()
    policy = _read_reg(winreg.HKEY_LOCAL_MACHINE, LOCATION_POLICY_KEY, "DisableLocation")
    tz_auto = _read_reg(winreg.HKEY_LOCAL_MACHINE, TZ_AUTOUPDATE_KEY, "Start")
    user_audit = (
        audit_user_location_state()
        if include_hkcu
        else {"hkcu_consent": "Session0", "hkcu_nonpackaged": "Session0"}
    )
    return {
        "hklm_consent": hklm_consent,
        "disable_location_policy": policy[0] if policy is not None else None,
        "hkcu_consent": user_audit["hkcu_consent"],
        "hkcu_nonpackaged": user_audit["hkcu_nonpackaged"],
        "tzautoupdate_start": int(tz_auto[0]) if tz_auto is not None else None,
    }


def _get_store(store: StateStore | None) -> StateStore:
    return store if store is not None else StateStore(get_service_state_file())


def block_windows_location(
    *,
    store: StateStore | None = None,
    disable_tzautoupdate: bool = False,
) -> None:
    """Block OS location via ConsentStore=Deny + DisableLocation=1 (and optional tzautoupdate)."""
    if not is_admin():
        raise PermissionError(
            "Administrator privileges required to change Windows Location consent."
        )

    st = _get_store(store)
    prev_consent = _read_reg(winreg.HKEY_LOCAL_MACHINE, LOCATION_CONSENT_KEY, "Value")
    prev_policy = _read_reg(winreg.HKEY_LOCAL_MACHINE, LOCATION_POLICY_KEY, "DisableLocation")
    prev_tz_auto = (
        _read_reg(winreg.HKEY_LOCAL_MACHINE, TZ_AUTOUPDATE_KEY, "Start")
        if disable_tzautoupdate
        else None
    )

    baseline: dict[str, Any] = {
        "hklm_consent": str(prev_consent[0])
        if prev_consent is not None and str(prev_consent[0]) in VALID_CONSENT_VALUES
        else None,
        "disable_location_policy": int(prev_policy[0]) if prev_policy is not None else None,
        "tzautoupdate_managed": disable_tzautoupdate,
        "tzautoupdate_start": int(prev_tz_auto[0]) if prev_tz_auto is not None else None,
    }
    st.record_apply("location", baseline, veil_owned=True)

    _write_reg(winreg.HKEY_LOCAL_MACHINE, LOCATION_CONSENT_KEY, "Value", "Deny", winreg.REG_SZ)
    _write_reg(
        winreg.HKEY_LOCAL_MACHINE, LOCATION_POLICY_KEY, "DisableLocation", 1, winreg.REG_DWORD
    )
    if disable_tzautoupdate:
        _write_reg(winreg.HKEY_LOCAL_MACHINE, TZ_AUTOUPDATE_KEY, "Start", 4, winreg.REG_DWORD)


def restore_windows_location(*, store: StateStore | None = None) -> str | None:
    """Restore Windows Location ONLY if Veil modified it (apply-before-pop; never invert Deny)."""
    if not is_admin():
        raise PermissionError(
            "Administrator privileges required to restore Windows Location consent."
        )

    st = _get_store(store)
    entry = st.get_subsystem("location")
    if not entry or not entry.get("veil_owned"):
        return None

    baseline = entry.get("baseline")
    if not isinstance(baseline, dict):
        return None

    prior_consent = baseline.get("hklm_consent")
    if prior_consent in VALID_CONSENT_VALUES:
        _write_reg(
            winreg.HKEY_LOCAL_MACHINE, LOCATION_CONSENT_KEY, "Value", prior_consent, winreg.REG_SZ
        )
    elif prior_consent is None:
        _delete_reg_value(winreg.HKEY_LOCAL_MACHINE, LOCATION_CONSENT_KEY, "Value")
    else:
        raise ValueError(f"Corrupt baseline location consent value: {prior_consent!r}")

    prior_policy = baseline.get("disable_location_policy")
    if prior_policy is None:
        _delete_reg_value(winreg.HKEY_LOCAL_MACHINE, LOCATION_POLICY_KEY, "DisableLocation")
    else:
        _write_reg(
            winreg.HKEY_LOCAL_MACHINE,
            LOCATION_POLICY_KEY,
            "DisableLocation",
            int(prior_policy),
            winreg.REG_DWORD,
        )

    if baseline.get("tzautoupdate_managed"):
        prior_tz = baseline.get("tzautoupdate_start")
        if isinstance(prior_tz, int) and prior_tz in (2, 3, 4):
            _write_reg(
                winreg.HKEY_LOCAL_MACHINE, TZ_AUTOUPDATE_KEY, "Start", prior_tz, winreg.REG_DWORD
            )

    # Apply-before-pop: only clear snapshot after all registry restorations succeeded.
    st.clear_after_restore("location")
    return prior_consent if isinstance(prior_consent, str) else "Deleted"
