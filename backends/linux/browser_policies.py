"""Linux managed JSON browser policies (Chrome, Chromium, Edge, Brave, Firefox) + Snap/Flatpak."""

from __future__ import annotations

import contextlib
import json
import os
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.paths import get_service_state_file
from core.state_store import StateStore


class BrowserPolicySecurityError(RuntimeError):
    """Raised when a browser policy target or parent path is a symlink."""


@dataclass(frozen=True)
class LinuxBrowserPolicyOptions:
    webrtc_block: bool = True
    disable_network_prediction: bool = True
    disable_doh: bool = False
    disable_quic: bool = False
    block_geolocation: bool = True
    disable_telemetry: bool = True
    only_installed: bool = True


CHROMIUM_POLICY_SPECS: dict[str, dict[str, Any]] = {
    "Chrome": {
        "rel_path": "etc/opt/chrome/policies/managed/veil.json",
        "webrtc_key": "WebRtcIPHandling",
        "telemetry_key": "MetricsReportingEnabled",
        "binaries": ("usr/bin/google-chrome", "usr/bin/google-chrome-stable"),
        "flatpak_ids": ("com.google.Chrome",),
    },
    "Chromium": {
        "rel_path": "etc/chromium/policies/managed/veil.json",
        "webrtc_key": "WebRtcIPHandling",
        "telemetry_key": "MetricsReportingEnabled",
        "binaries": ("usr/bin/chromium", "usr/bin/chromium-browser"),
        "snap_dirs": ("snap/chromium",),
        "flatpak_ids": ("org.chromium.Chromium",),
    },
    "Edge": {
        "rel_path": "etc/opt/edge/policies/managed/veil.json",
        "webrtc_key": "WebRtcLocalhostIpHandling",
        "telemetry_key": "DiagnosticData",
        "binaries": ("usr/bin/microsoft-edge", "usr/bin/microsoft-edge-stable"),
        "flatpak_ids": ("com.microsoft.Edge",),
    },
    "Brave": {
        "rel_path": "etc/brave/policies/managed/veil.json",
        "webrtc_key": "WebRtcIPHandling",
        "telemetry_key": "MetricsReportingEnabled",
        "binaries": ("usr/bin/brave-browser", "usr/bin/brave"),
        "snap_dirs": ("snap/brave",),
        "flatpak_ids": ("com.brave.Browser",),
    },
}

FIREFOX_POLICY_REL = "etc/firefox/policies/policies.json"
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


def _assert_no_symlink_components(path: Path, *, stop_at: Path) -> None:
    cur = path
    resolved_stop = stop_at.resolve()
    while True:
        if cur.is_symlink():
            raise BrowserPolicySecurityError(f"Refusing symlink in policy path: {cur}")
        if cur.exists():
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise BrowserPolicySecurityError(f"Refusing symlink in policy path: {cur}")
        if cur == stop_at or cur.parent == cur:
            break
        try:
            if cur.resolve() == resolved_stop:
                break
        except OSError as exc:
            raise BrowserPolicySecurityError(
                f"Failed to resolve policy path safely (possible symlink loop): {cur}"
            ) from exc
        cur = cur.parent


def _atomic_write_json_0644(path: Path, data: dict[str, Any], *, root: Path) -> None:
    _assert_no_symlink_components(path, stop_at=root)
    path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        # Ensure policy directories remain world-traversable (0o755) even under daemon UMask=0077.
        cur = path.parent
        resolved_root = root.resolve()
        while cur != root and cur.parent != cur:
            with contextlib.suppress(OSError):
                os.chmod(cur, 0o755)  # noqa: S103
            try:
                if cur.resolve() == resolved_root:
                    break
            except OSError:
                break
            cur = cur.parent
    _assert_no_symlink_components(path.parent, stop_at=root)
    payload = json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n"
    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            dir=str(path.parent),
            prefix=f".{path.stem}.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            if sys.platform != "win32":
                os.fchmod(fh.fileno(), 0o644)
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        _assert_no_symlink_components(path, stop_at=root)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


def _read_json_safe(path: Path, *, root: Path) -> dict[str, Any] | None:
    _assert_no_symlink_components(path, stop_at=root)
    if not path.exists():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        parsed = json.loads(fh.read())
    return parsed if isinstance(parsed, dict) else None


class LinuxBrowserPolicyManager:
    """Manages /etc/*/policies/managed/veil.json and /etc/firefox/policies/policies.json."""

    def __init__(
        self,
        *,
        root_dir: Path = Path("/"),
        user_home: Path | None = None,
        store: StateStore | None = None,
    ) -> None:
        self.root_dir = root_dir
        self.user_home = user_home if user_home is not None else Path.home()
        self.store = store if store is not None else StateStore(get_service_state_file())

    def detect_browser_installs(self) -> dict[str, dict[str, Any]]:
        """Detect native, Snap, and Flatpak browser installations and sandbox caveats."""
        results: dict[str, dict[str, Any]] = {}
        flatpak_roots = (
            self.root_dir / "var" / "lib" / "flatpak" / "app",
            self.user_home / ".local" / "share" / "flatpak" / "app",
        )
        for name, spec in CHROMIUM_POLICY_SPECS.items():
            native = any((self.root_dir / rel).exists() for rel in spec.get("binaries", ()))
            snap = any((self.root_dir / rel).exists() for rel in spec.get("snap_dirs", ()))
            flatpak = any(
                (fp_root / app_id).exists()
                for fp_root in flatpak_roots
                for app_id in spec.get("flatpak_ids", ())
            )
            results[name] = {
                "installed": native or snap or flatpak,
                "native": native,
                "snap": snap,
                "flatpak": flatpak,
            }

        ff_native = any(
            (self.root_dir / rel).exists()
            for rel in ("usr/bin/firefox", "usr/bin/firefox-esr", "usr/lib/firefox/firefox")
        )
        ff_snap = (self.root_dir / "snap" / "firefox").exists()
        ff_flatpak = any((fp_root / "org.mozilla.firefox").exists() for fp_root in flatpak_roots)
        results["Firefox"] = {
            "installed": ff_native or ff_snap or ff_flatpak,
            "native": ff_native,
            "snap": ff_snap,
            "flatpak": ff_flatpak,
        }
        return results

    def build_caveats(self) -> list[str]:
        installs = self.detect_browser_installs()
        caveats: list[str] = []
        flatpak_browsers = [k for k, v in installs.items() if v.get("flatpak")]
        snap_browsers = [k for k, v in installs.items() if v.get("snap")]
        if flatpak_browsers:
            caveats.append(
                f"Flatpak browser(s) detected ({', '.join(flatpak_browsers)}): "
                "sandboxed Flatpak apps may ignore /etc/*/policies/managed/ unless granted access."
            )
        if snap_browsers:
            caveats.append(
                f"Snap browser(s) detected ({', '.join(snap_browsers)}): "
                "verify policy pickup in chrome://policy or about:policies after restart."
            )
        return caveats

    def _build_chromium_policy_dict(
        self, spec: dict[str, Any], opts: LinuxBrowserPolicyOptions
    ) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if opts.webrtc_block:
            out[spec["webrtc_key"]] = "disable_non_proxied_udp"
        if opts.disable_network_prediction:
            out["NetworkPredictionOptions"] = 2
        if opts.disable_doh:
            out["DnsOverHttpsMode"] = "off"
        if opts.disable_quic:
            out["QuicAllowed"] = False
        if opts.block_geolocation:
            out["DefaultGeolocationSetting"] = 2
        if opts.disable_telemetry:
            out[spec["telemetry_key"]] = False if spec["telemetry_key"] != "DiagnosticData" else 0
        return out

    def _apply_firefox(
        self,
        opts: LinuxBrowserPolicyOptions,
        *,
        existing_snap: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ff_path = self.root_dir / FIREFOX_POLICY_REL
        existing_doc = _read_json_safe(ff_path, root=self.root_dir)
        file_existed = (
            bool(existing_snap.get("file_existed", True))
            if isinstance(existing_snap, dict)
            else (existing_doc is not None)
        )
        doc = dict(existing_doc) if isinstance(existing_doc, dict) else {}
        policies: dict[str, Any] = (
            dict(doc["policies"]) if isinstance(doc.get("policies"), dict) else {}
        )
        snap_keys: dict[str, Any] = (
            dict(existing_snap.get("managed_keys") or {}) if isinstance(existing_snap, dict) else {}
        )
        snap_prefs: dict[str, Any] = (
            dict(existing_snap.get("managed_prefs") or {})
            if isinstance(existing_snap, dict)
            else {}
        )

        desired_top: dict[str, Any] = {}
        if opts.disable_telemetry:
            desired_top["DisableTelemetry"] = True
        if opts.disable_doh:
            desired_top["DNSOverHTTPS"] = {"Enabled": False, "Locked": True}

        desired_prefs: dict[str, Any] = {}
        if opts.webrtc_block:
            desired_prefs.update(FIREFOX_WEBRTC_PREFS)
        if opts.disable_quic:
            desired_prefs[FIREFOX_QUIC_PREF_KEY] = {
                "Value": False,
                "Status": "locked",
                "Type": "boolean",
            }

        # Restore previously managed top-level keys now disabled.
        for key in list(snap_keys):
            if key not in desired_top:
                prior = snap_keys.pop(key)
                if prior is None:
                    policies.pop(key, None)
                else:
                    policies[key] = prior

        for key, val in desired_top.items():
            if key not in snap_keys:
                snap_keys[key] = policies.get(key)
            policies[key] = val

        # Merge ONLY Permissions.Location so enterprise Camera/Microphone/Notifications survive.
        had_loc_snap = isinstance(existing_snap, dict) and "perm_location_baseline" in existing_snap
        perm_loc_baseline: Any = (
            existing_snap.get("perm_location_baseline") if had_loc_snap and existing_snap else None
        )
        perms_dict: dict[str, Any] = (
            dict(policies["Permissions"]) if isinstance(policies.get("Permissions"), dict) else {}
        )
        if opts.block_geolocation:
            if not had_loc_snap:
                perm_loc_baseline = perms_dict.get("Location")
                had_loc_snap = True
            perms_dict["Location"] = {"BlockNewRequests": True, "Locked": True}
            policies["Permissions"] = perms_dict
        elif had_loc_snap:
            if perm_loc_baseline is None:
                perms_dict.pop("Location", None)
            else:
                perms_dict["Location"] = perm_loc_baseline
            if perms_dict:
                policies["Permissions"] = perms_dict
            else:
                policies.pop("Permissions", None)
            had_loc_snap = False
            perm_loc_baseline = None

        prefs_dict: dict[str, Any] = (
            dict(policies["Preferences"]) if isinstance(policies.get("Preferences"), dict) else {}
        )
        for pkey in list(snap_prefs):
            if pkey not in desired_prefs:
                prior_p = snap_prefs.pop(pkey)
                if prior_p is None:
                    prefs_dict.pop(pkey, None)
                else:
                    prefs_dict[pkey] = prior_p

        for pkey, pval in desired_prefs.items():
            if pkey not in snap_prefs:
                snap_prefs[pkey] = prefs_dict.get(pkey)
            prefs_dict[pkey] = pval

        if prefs_dict:
            policies["Preferences"] = prefs_dict
        else:
            policies.pop("Preferences", None)

        doc["policies"] = policies
        _atomic_write_json_0644(ff_path, doc, root=self.root_dir)
        out_snap: dict[str, Any] = {
            "path": str(ff_path),
            "file_existed": file_existed,
            "managed_keys": snap_keys,
            "managed_prefs": snap_prefs,
        }
        if had_loc_snap:
            out_snap["perm_location_baseline"] = perm_loc_baseline
        return out_snap

    def enable(self, options: dict[str, Any] | None = None) -> dict[str, Any]:
        opts_raw = options or {}
        opts = LinuxBrowserPolicyOptions(
            webrtc_block=bool(opts_raw.get("webrtc_block", True)),
            disable_network_prediction=bool(opts_raw.get("disable_network_prediction", True)),
            disable_doh=bool(opts_raw.get("disable_doh", False)),
            disable_quic=bool(opts_raw.get("disable_quic", False)),
            block_geolocation=bool(opts_raw.get("block_geolocation", True)),
            disable_telemetry=bool(opts_raw.get("disable_telemetry", True)),
            only_installed=bool(opts_raw.get("only_installed", True)),
        )
        installs = self.detect_browser_installs()
        existing_entry = self.store.get_subsystem("browser_policies")
        existing_baseline = (
            dict(existing_entry.get("baseline") or {}) if isinstance(existing_entry, dict) else {}
        )
        chromium_snaps: dict[str, Any] = dict(existing_baseline.get("chromium") or {})
        applied: list[str] = []

        for name, spec in CHROMIUM_POLICY_SPECS.items():
            if opts.only_installed and not installs[name]["installed"]:
                continue
            target = self.root_dir / spec["rel_path"]
            if name not in chromium_snaps:
                chromium_snaps[name] = {
                    "path": str(target),
                    "file_existed": target.exists(),
                    "previous": _read_json_safe(target, root=self.root_dir),
                }
            policy_data = self._build_chromium_policy_dict(spec, opts)
            _atomic_write_json_0644(target, policy_data, root=self.root_dir)
            applied.append(name)

        ff_snap = existing_baseline.get("firefox")
        if not opts.only_installed or installs["Firefox"]["installed"]:
            ff_snap = self._apply_firefox(
                opts,
                existing_snap=ff_snap if isinstance(ff_snap, dict) else None,
            )
            applied.append("Firefox")

        baseline = {"chromium": chromium_snaps, "firefox": ff_snap}
        if existing_entry and existing_entry.get("applied"):
            self.store.update_baseline("browser_policies", baseline)
        else:
            self.store.record_apply("browser_policies", baseline, veil_owned=True)

        return {
            "ok": True,
            "enabled": True,
            "applied": applied,
            "caveats": self.build_caveats(),
        }

    def disable(self) -> dict[str, Any]:
        entry = self.store.get_subsystem("browser_policies")
        if not entry or not entry.get("veil_owned"):
            return {"ok": True, "enabled": False, "restored": []}

        baseline = entry.get("baseline") or {}
        restored: list[str] = []

        for name, snap in (baseline.get("chromium") or {}).items():
            if not isinstance(snap, dict):
                continue
            target = Path(str(snap["path"]))
            _assert_no_symlink_components(target, stop_at=self.root_dir)
            if snap.get("file_existed") and isinstance(snap.get("previous"), dict):
                _atomic_write_json_0644(target, snap["previous"], root=self.root_dir)
            elif target.exists():
                target.unlink()
            restored.append(name)

        ff_snap = baseline.get("firefox")
        if isinstance(ff_snap, dict) and ff_snap.get("path"):
            ff_path = Path(str(ff_snap["path"]))
            _assert_no_symlink_components(ff_path, stop_at=self.root_dir)
            if not ff_snap.get("file_existed"):
                if ff_path.exists():
                    ff_path.unlink()
            else:
                cur_doc = _read_json_safe(ff_path, root=self.root_dir) or {}
                policies = (
                    dict(cur_doc["policies"]) if isinstance(cur_doc.get("policies"), dict) else {}
                )
                for key, prior in (ff_snap.get("managed_keys") or {}).items():
                    if prior is None:
                        policies.pop(key, None)
                    else:
                        policies[key] = prior
                if "perm_location_baseline" in ff_snap:
                    perms = (
                        dict(policies["Permissions"])
                        if isinstance(policies.get("Permissions"), dict)
                        else {}
                    )
                    prior_loc = ff_snap["perm_location_baseline"]
                    if prior_loc is None:
                        perms.pop("Location", None)
                    else:
                        perms["Location"] = prior_loc
                    if perms:
                        policies["Permissions"] = perms
                    else:
                        policies.pop("Permissions", None)
                prefs = (
                    dict(policies["Preferences"])
                    if isinstance(policies.get("Preferences"), dict)
                    else {}
                )
                for pkey, prior_p in (ff_snap.get("managed_prefs") or {}).items():
                    if prior_p is None:
                        prefs.pop(pkey, None)
                    else:
                        prefs[pkey] = prior_p
                if prefs:
                    policies["Preferences"] = prefs
                else:
                    policies.pop("Preferences", None)
                cur_doc["policies"] = policies
                _atomic_write_json_0644(ff_path, cur_doc, root=self.root_dir)
            restored.append("Firefox")

        self.store.clear_after_restore("browser_policies")
        return {"ok": True, "enabled": False, "restored": restored}

    def get_status(self) -> dict[str, bool]:
        status: dict[str, bool] = {}
        for name, spec in CHROMIUM_POLICY_SPECS.items():
            target = self.root_dir / spec["rel_path"]
            try:
                data = _read_json_safe(target, root=self.root_dir)
                status[name] = bool(data)
            except (OSError, json.JSONDecodeError, BrowserPolicySecurityError):
                status[name] = False
        ff_path = self.root_dir / FIREFOX_POLICY_REL
        try:
            ff_doc = _read_json_safe(ff_path, root=self.root_dir)
            pols = ff_doc.get("policies") if isinstance(ff_doc, dict) else None
            status["Firefox"] = bool(isinstance(pols, dict) and pols)
        except (OSError, json.JSONDecodeError, BrowserPolicySecurityError):
            status["Firefox"] = False
        return status
