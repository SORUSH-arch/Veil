"""Hardened HKLM browser privacy policies for Chrome, Edge, Brave, and Firefox.

Uses verified vendor policy names (Edge: WebRtcLocalhostIpHandling; Chrome/Brave:
WebRtcIPHandling; Firefox: network.http.http3.enable), KEY_WOW64_64KEY, exact
baseline snapshotting/merging, and zero legacy user-writable JSON file execution.
"""

from __future__ import annotations

import contextlib
import json
import os
import winreg
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.paths import get_service_state_file
from core.state_store import StateStore
from core.sys_utils import is_admin

REG_READ_64 = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
REG_WRITE_64 = winreg.KEY_SET_VALUE | winreg.KEY_READ | winreg.KEY_WOW64_64KEY

CHROMIUM_BROWSERS: dict[str, dict[str, str]] = {
    "Chrome": {
        "subkey": r"SOFTWARE\Policies\Google\Chrome",
        "webrtc_key": "WebRtcIPHandling",
        "telemetry_key": "MetricsReportingEnabled",
    },
    "Edge": {
        "subkey": r"SOFTWARE\Policies\Microsoft\Edge",
        "webrtc_key": "WebRtcLocalhostIpHandling",
        "legacy_webrtc_key": "WebRtcIPHandling",
        "telemetry_key": "DiagnosticData",
    },
    "Brave": {
        "subkey": r"SOFTWARE\Policies\BraveSoftware\Brave",
        "webrtc_key": "WebRtcIPHandling",
        "telemetry_key": "MetricsReportingEnabled",
    },
}

FIREFOX_POLICY_PATH = r"SOFTWARE\Policies\Mozilla\Firefox"
FIREFOX_DOH_SUBKEY = r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"
FIREFOX_LOC_SUBKEY = r"SOFTWARE\Policies\Mozilla\Firefox\Permissions\Location"

FIREFOX_WEBRTC_PREFS: dict[str, dict[str, Any]] = {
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

FIREFOX_QUIC_PREF_KEY = "network.http.http3.enable"


@dataclass(frozen=True)
class BrowserPolicyOptions:
    webrtc_block: bool = True
    disable_network_prediction: bool = True
    disable_doh: bool = False
    disable_quic: bool = False
    block_geolocation: bool = True
    disable_telemetry: bool = True
    only_installed: bool = True


_APP_PATHS_ROOT = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"


def detect_installed_browsers() -> dict[str, bool]:
    """Detect installed browsers via Program Files and HKLM App Paths (zero LOCALAPPDATA)."""
    pf = os.environ.get("PROGRAMFILES", r"C:\Program Files")
    pf86 = os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")

    def _any_exists(rel_paths: tuple[str, ...], exe_name: str) -> bool:
        roots = [r for r in (pf, pf86) if r]
        for root in roots:
            for rel in rel_paths:
                if (Path(root) / rel).exists():
                    return True
        return _key_exists(f"{_APP_PATHS_ROOT}\\{exe_name}")

    return {
        "Chrome": _any_exists((r"Google\Chrome\Application\chrome.exe",), "chrome.exe"),
        "Edge": _any_exists((r"Microsoft\Edge\Application\msedge.exe",), "msedge.exe"),
        "Brave": _any_exists((r"BraveSoftware\Brave-Browser\Application\brave.exe",), "brave.exe"),
        "Firefox": _any_exists((r"Mozilla Firefox\firefox.exe",), "firefox.exe"),
    }


def _key_exists(subkey: str) -> bool:
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, REG_READ_64):
            return True
    except (FileNotFoundError, PermissionError, OSError):
        return False


def _read_value(subkey: str, name: str) -> tuple[Any, int] | None:
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, REG_READ_64) as key:
            return winreg.QueryValueEx(key, name)
    except (FileNotFoundError, PermissionError, OSError):
        return None


def _write_value(subkey: str, name: str, value: Any, reg_type: int) -> None:
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, REG_WRITE_64) as key:
        winreg.SetValueEx(key, name, 0, reg_type, value)


def _delete_value_if_present(subkey: str, name: str) -> None:
    with (
        contextlib.suppress(FileNotFoundError),
        winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, REG_WRITE_64) as key,
    ):
        winreg.DeleteValue(key, name)


def _delete_key_if_empty(subkey: str) -> None:
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, REG_READ_64) as key:
            num_subkeys, num_values, _ = winreg.QueryInfoKey(key)
        if num_subkeys == 0 and num_values == 0:
            winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, winreg.KEY_WOW64_64KEY, 0)
    except (FileNotFoundError, PermissionError, OSError):
        pass


def _build_chromium_desired(spec: dict[str, str], opts: BrowserPolicyOptions) -> dict[str, Any]:
    desired: dict[str, tuple[Any, int]] = {}
    if opts.webrtc_block:
        desired[spec["webrtc_key"]] = ("disable_non_proxied_udp", winreg.REG_SZ)
    if opts.disable_network_prediction:
        desired["NetworkPredictionOptions"] = (2, winreg.REG_DWORD)
    if opts.disable_doh:
        desired["DnsOverHttpsMode"] = ("off", winreg.REG_SZ)
    if opts.disable_quic:
        desired["QuicAllowed"] = (0, winreg.REG_DWORD)
    if opts.block_geolocation:
        desired["DefaultGeolocationSetting"] = (2, winreg.REG_DWORD)
    if opts.disable_telemetry:
        desired[spec["telemetry_key"]] = (0, winreg.REG_DWORD)
    return desired


def _read_firefox_prefs_json() -> tuple[dict[str, Any], bool]:
    """Read existing Firefox Preferences REG_MULTI_SZ JSON dict, plus whether value existed."""
    existing = _read_value(FIREFOX_POLICY_PATH, "Preferences")
    if existing is None:
        return {}, False
    raw_val, _ = existing
    text = "\n".join(raw_val) if isinstance(raw_val, list) else str(raw_val)
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed, True
    except json.JSONDecodeError:
        pass
    return {}, True


def _apply_chromium_browser(
    name: str,
    spec: dict[str, str],
    opts: BrowserPolicyOptions,
    *,
    existing_snap: dict[str, Any] | None = None,
) -> dict[str, Any]:
    subkey = spec["subkey"]
    key_existed = (
        bool(existing_snap.get("key_existed", True))
        if isinstance(existing_snap, dict)
        else _key_exists(subkey)
    )
    desired = _build_chromium_desired(spec, opts)

    # Clean up legacy incorrect Edge WebRtcIPHandling left by Veil v1.
    legacy_key = spec.get("legacy_webrtc_key")
    if legacy_key:
        _delete_value_if_present(subkey, legacy_key)

    snapshot_values: dict[str, dict[str, Any] | None] = (
        dict(existing_snap.get("values") or {}) if isinstance(existing_snap, dict) else {}
    )

    # Restore any previously Veil-managed values that are now disabled in opts.
    for val_name in list(snapshot_values):
        if val_name not in desired:
            prior = snapshot_values.pop(val_name)
            if prior is None:
                _delete_value_if_present(subkey, val_name)
            else:
                _write_value(subkey, val_name, prior["value"], int(prior["type"]))

    # Snapshot newly enabled keys before writing; preserve earlier pre-Veil baselines.
    for val_name, (val_data, reg_type) in desired.items():
        if val_name not in snapshot_values:
            prev = _read_value(subkey, val_name)
            snapshot_values[val_name] = (
                {"value": prev[0], "type": prev[1]} if prev is not None else None
            )
        _write_value(subkey, val_name, val_data, reg_type)

    return {
        "browser": name,
        "subkey": subkey,
        "key_existed": key_existed,
        "values": snapshot_values,
    }


def _apply_firefox(
    opts: BrowserPolicyOptions,
    *,
    existing_snap: dict[str, Any] | None = None,
) -> dict[str, Any]:
    perm_parent = r"SOFTWARE\Policies\Mozilla\Firefox\Permissions"
    if isinstance(existing_snap, dict):
        root_existed = bool(existing_snap.get("root_existed", True))
        perm_existed = bool(existing_snap.get("perm_existed", True))
        doh_existed = bool(existing_snap.get("doh_existed", True))
        loc_existed = bool(existing_snap.get("loc_existed", True))
        root_snapshot: dict[str, dict[str, Any] | None] = dict(
            existing_snap.get("root_values") or {}
        )
        prefs_existed = bool(existing_snap.get("prefs_existed", False))
        prefs_baseline: dict[str, Any] = dict(existing_snap.get("prefs_baseline") or {})
        doh_snapshot: dict[str, dict[str, Any] | None] = dict(existing_snap.get("doh_values") or {})
        loc_snapshot: dict[str, dict[str, Any] | None] = dict(existing_snap.get("loc_values") or {})
    else:
        root_existed = _key_exists(FIREFOX_POLICY_PATH)
        perm_existed = _key_exists(perm_parent)
        doh_existed = _key_exists(FIREFOX_DOH_SUBKEY)
        loc_existed = _key_exists(FIREFOX_LOC_SUBKEY)
        root_snapshot = {}
        _, prefs_existed = _read_firefox_prefs_json()
        prefs_baseline = {}
        doh_snapshot = {}
        loc_snapshot = {}

    desired_root: dict[str, tuple[int, int]] = {}
    if opts.disable_network_prediction:
        desired_root["NetworkPrediction"] = (0, winreg.REG_DWORD)
    if opts.disable_telemetry:
        desired_root["DisableTelemetry"] = (1, winreg.REG_DWORD)

    for vname in list(root_snapshot):
        if vname not in desired_root:
            _restore_value_map(FIREFOX_POLICY_PATH, {vname: root_snapshot.pop(vname)})
    for vname, (vval, vtype) in desired_root.items():
        if vname not in root_snapshot:
            prev = _read_value(FIREFOX_POLICY_PATH, vname)
            root_snapshot[vname] = {"value": prev[0], "type": prev[1]} if prev else None
        _write_value(FIREFOX_POLICY_PATH, vname, vval, vtype)

    # Merge Preferences JSON so existing user/enterprise Firefox prefs are preserved.
    existing_prefs, _ = _read_firefox_prefs_json()
    desired_prefs: dict[str, dict[str, Any]] = {}
    if opts.webrtc_block:
        desired_prefs.update(FIREFOX_WEBRTC_PREFS)
    if opts.disable_quic:
        desired_prefs[FIREFOX_QUIC_PREF_KEY] = {
            "Value": False,
            "Status": "locked",
            "Type": "boolean",
        }

    prefs_changed = False
    for pref_key in list(prefs_baseline):
        if pref_key not in desired_prefs:
            prior_spec = prefs_baseline.pop(pref_key)
            if prior_spec is None:
                existing_prefs.pop(pref_key, None)
            else:
                existing_prefs[pref_key] = prior_spec
            prefs_changed = True

    for pref_key, pref_spec in desired_prefs.items():
        if pref_key not in prefs_baseline:
            prefs_baseline[pref_key] = existing_prefs.get(pref_key)
        existing_prefs[pref_key] = pref_spec
        prefs_changed = True

    if prefs_changed:
        if existing_prefs:
            _write_value(
                FIREFOX_POLICY_PATH,
                "Preferences",
                [json.dumps(existing_prefs, sort_keys=True)],
                winreg.REG_MULTI_SZ,
            )
        elif not prefs_existed:
            _delete_value_if_present(FIREFOX_POLICY_PATH, "Preferences")

    if opts.disable_doh:
        for vname, vval in (("Enabled", 0), ("Locked", 1)):
            if vname not in doh_snapshot:
                prev = _read_value(FIREFOX_DOH_SUBKEY, vname)
                doh_snapshot[vname] = {"value": prev[0], "type": prev[1]} if prev else None
            _write_value(FIREFOX_DOH_SUBKEY, vname, vval, winreg.REG_DWORD)
    elif doh_snapshot:
        _restore_value_map(FIREFOX_DOH_SUBKEY, doh_snapshot)
        doh_snapshot.clear()
        if not doh_existed:
            _delete_key_if_empty(FIREFOX_DOH_SUBKEY)

    if opts.block_geolocation:
        for vname, vval in (("BlockNewRequests", 1), ("Locked", 1)):
            if vname not in loc_snapshot:
                prev = _read_value(FIREFOX_LOC_SUBKEY, vname)
                loc_snapshot[vname] = {"value": prev[0], "type": prev[1]} if prev else None
            _write_value(FIREFOX_LOC_SUBKEY, vname, vval, winreg.REG_DWORD)
    elif loc_snapshot:
        _restore_value_map(FIREFOX_LOC_SUBKEY, loc_snapshot)
        loc_snapshot.clear()
        if not loc_existed:
            _delete_key_if_empty(FIREFOX_LOC_SUBKEY)
        if not perm_existed:
            _delete_key_if_empty(perm_parent)

    return {
        "root_existed": root_existed,
        "perm_existed": perm_existed,
        "doh_existed": doh_existed,
        "loc_existed": loc_existed,
        "root_values": root_snapshot,
        "prefs_existed": prefs_existed,
        "prefs_baseline": prefs_baseline,
        "doh_values": doh_snapshot,
        "loc_values": loc_snapshot,
    }


def _restore_value_map(subkey: str, values: dict[str, dict[str, Any] | None]) -> None:
    for val_name, prior in values.items():
        if prior is None:
            _delete_value_if_present(subkey, val_name)
        else:
            _write_value(subkey, val_name, prior["value"], int(prior["type"]))


def _restore_firefox(snapshot: dict[str, Any]) -> None:
    _restore_value_map(FIREFOX_POLICY_PATH, snapshot.get("root_values", {}))

    prefs_baseline: dict[str, Any] = snapshot.get("prefs_baseline", {})
    if prefs_baseline:
        current_prefs, _ = _read_firefox_prefs_json()
        for pref_key, prior_spec in prefs_baseline.items():
            if prior_spec is None:
                current_prefs.pop(pref_key, None)
            else:
                current_prefs[pref_key] = prior_spec
        if current_prefs:
            _write_value(
                FIREFOX_POLICY_PATH,
                "Preferences",
                [json.dumps(current_prefs, sort_keys=True)],
                winreg.REG_MULTI_SZ,
            )
        elif not snapshot.get("prefs_existed", False):
            _delete_value_if_present(FIREFOX_POLICY_PATH, "Preferences")

    _restore_value_map(FIREFOX_DOH_SUBKEY, snapshot.get("doh_values", {}))
    if not snapshot.get("doh_existed", True):
        _delete_key_if_empty(FIREFOX_DOH_SUBKEY)

    _restore_value_map(FIREFOX_LOC_SUBKEY, snapshot.get("loc_values", {}))
    if not snapshot.get("loc_existed", True):
        _delete_key_if_empty(FIREFOX_LOC_SUBKEY)
    if not snapshot.get("perm_existed", True):
        _delete_key_if_empty(r"SOFTWARE\Policies\Mozilla\Firefox\Permissions")

    if not snapshot.get("root_existed", True):
        _delete_key_if_empty(FIREFOX_POLICY_PATH)


def is_chromium_policy_active(browser_name: str) -> bool:
    """Verify exact vendor WebRTC + NetworkPrediction policies for Chrome, Edge, or Brave."""
    spec = CHROMIUM_BROWSERS.get(browser_name)
    if spec is None:
        return False
    webrtc = _read_value(spec["subkey"], spec["webrtc_key"])
    pred = _read_value(spec["subkey"], "NetworkPredictionOptions")
    return (
        webrtc is not None
        and webrtc[0] == "disable_non_proxied_udp"
        and pred is not None
        and pred[0] == 2
    )


def is_firefox_policy_active() -> bool:
    """Verify Firefox NetworkPrediction=0 and parsed Preferences JSON WebRTC locks."""
    pred = _read_value(FIREFOX_POLICY_PATH, "NetworkPrediction")
    if pred is None or pred[0] != 0:
        return False
    prefs, existed = _read_firefox_prefs_json()
    if not existed:
        return False
    for pref_key in FIREFOX_WEBRTC_PREFS:
        entry = prefs.get(pref_key)
        if not isinstance(entry, dict) or entry.get("Value") is not True:
            return False
    return True


def get_browser_policy_status() -> dict[str, bool]:
    """Return active policy status for Chrome, Edge, Brave, and Firefox."""
    status = {name: is_chromium_policy_active(name) for name in CHROMIUM_BROWSERS}
    status["Firefox"] = is_firefox_policy_active()
    return status


def _get_store(store: StateStore | None) -> StateStore:
    return store if store is not None else StateStore(get_service_state_file())


def enable_browser_policies(
    options: BrowserPolicyOptions | None = None,
    *,
    store: StateStore | None = None,
    installed: dict[str, bool] | None = None,
) -> str:
    """Apply hardened HKLM policies with exact pre-existing value snapshots."""
    if not is_admin():
        raise PermissionError("Administrator privileges required to write browser policies.")
    opts = options or BrowserPolicyOptions()
    st = _get_store(store)
    detected = installed if installed is not None else detect_installed_browsers()

    existing_entry = st.get_subsystem("browser_policies")
    existing_baseline = (
        existing_entry.get("baseline")
        if isinstance(existing_entry, dict)
        and existing_entry.get("applied")
        and existing_entry.get("veil_owned")
        and isinstance(existing_entry.get("baseline"), dict)
        else None
    )
    existing_chromium: dict[str, Any] = (
        dict(existing_baseline.get("chromium") or {}) if existing_baseline else {}
    )
    existing_firefox: dict[str, Any] | None = (
        existing_baseline.get("firefox")
        if existing_baseline and isinstance(existing_baseline.get("firefox"), dict)
        else None
    )

    baseline: dict[str, Any] = {"chromium": dict(existing_chromium), "firefox": existing_firefox}
    applied_names: list[str] = []

    for name, spec in CHROMIUM_BROWSERS.items():
        if opts.only_installed and not detected.get(name, False):
            continue
        baseline["chromium"][name] = _apply_chromium_browser(
            name, spec, opts, existing_snap=existing_chromium.get(name)
        )
        applied_names.append(name)

    if not opts.only_installed or detected.get("Firefox", False):
        baseline["firefox"] = _apply_firefox(opts, existing_snap=existing_firefox)
        applied_names.append("Firefox")

    if existing_baseline is not None:
        st.update_baseline("browser_policies", baseline)
    else:
        st.record_apply("browser_policies", baseline, veil_owned=True)
    if not applied_names:
        return "No supported browsers detected; no registry policies written."
    return (
        f"Registry policies applied ({', '.join(applied_names)}). Restart open browsers to enforce."
    )


def disable_browser_policies(*, store: StateStore | None = None) -> str:
    """Restore pre-Veil browser policy baselines and clean Veil-created empty keys."""
    if not is_admin():
        raise PermissionError("Administrator privileges required to remove browser policies.")
    st = _get_store(store)
    entry = st.get_subsystem("browser_policies")
    if not entry or not entry.get("veil_owned"):
        return "No Veil-owned browser policies recorded; nothing modified."

    baseline = entry.get("baseline") or {}
    chromium_snaps: dict[str, Any] = baseline.get("chromium") or {}
    for _name, snap in chromium_snaps.items():
        subkey = snap["subkey"]
        _restore_value_map(subkey, snap.get("values", {}))
        if not snap.get("key_existed", True):
            _delete_key_if_empty(subkey)

    firefox_snap = baseline.get("firefox")
    if isinstance(firefox_snap, dict):
        _restore_firefox(firefox_snap)

    st.clear_after_restore("browser_policies")
    return "Browser registry policies restored to pre-Veil state. Restart browsers to revert."
