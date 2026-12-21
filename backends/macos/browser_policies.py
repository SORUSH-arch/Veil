"""Signature-safe macOS browser policies (/Library/Preferences/*.plist + .mobileconfig export).

HARD INVARIANT: Never modifies any `.app` bundle contents or breaks code signatures.
"""

from __future__ import annotations

import contextlib
import os
import plistlib
import stat
import sys
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from backends.macos.runner import MacCommandRunner, SubprocessMacCommandRunner
from core.paths import get_service_state_file
from core.state_store import StateStore


class MacosPolicySecurityError(RuntimeError):
    """Raised when a macOS plist policy path violates symlink or bundle-integrity invariants."""


@dataclass(frozen=True)
class MacosBrowserPolicyOptions:
    webrtc_block: bool = True
    disable_network_prediction: bool = True
    disable_doh: bool = False
    disable_quic: bool = False
    block_geolocation: bool = True
    disable_telemetry: bool = True
    only_installed: bool = True


MACOS_CHROMIUM_SPECS: dict[str, dict[str, Any]] = {
    "Chrome": {
        "bundle_id": "com.google.Chrome",
        "app_name": "Google Chrome.app",
        "webrtc_key": "WebRtcIPHandling",
        "telemetry_key": "MetricsReportingEnabled",
    },
    "Edge": {
        "bundle_id": "com.microsoft.Edge",
        "app_name": "Microsoft Edge.app",
        "webrtc_key": "WebRtcLocalhostIpHandling",
        "telemetry_key": "DiagnosticData",
    },
    "Brave": {
        "bundle_id": "com.brave.Browser",
        "app_name": "Brave Browser.app",
        "webrtc_key": "WebRtcIPHandling",
        "telemetry_key": "MetricsReportingEnabled",
    },
}

FIREFOX_BUNDLE_ID = "org.mozilla.firefox"
FIREFOX_APP_NAME = "Firefox.app"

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


def _assert_safe_plist_path(path: Path, *, stop_at: Path) -> None:
    if ".app/" in path.as_posix().lower() or path.as_posix().lower().endswith(".app"):
        raise MacosPolicySecurityError(
            f"Refusing to write inside macOS .app bundle (code-signature invariant): {path}"
        )
    cur = path
    resolved_stop = stop_at.resolve()
    while True:
        if cur.is_symlink():
            raise MacosPolicySecurityError(f"Refusing symlink in plist path: {cur}")
        if cur.exists():
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise MacosPolicySecurityError(f"Refusing symlink in plist path: {cur}")
        if cur == stop_at or cur.parent == cur:
            break
        try:
            if cur.resolve() == resolved_stop:
                break
        except OSError as exc:
            raise MacosPolicySecurityError(f"Failed to safely resolve plist path: {cur}") from exc
        cur = cur.parent


def _read_plist_safe(path: Path, *, prefs_dir: Path) -> dict[str, Any] | None:
    _assert_safe_plist_path(path, stop_at=prefs_dir)
    if not path.exists():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read()
    if not raw:
        return {}
    parsed = plistlib.loads(raw)
    return dict(parsed) if isinstance(parsed, dict) else {}


def _write_plist_atomic_0644(path: Path, data: dict[str, Any], *, prefs_dir: Path) -> None:
    _assert_safe_plist_path(path, stop_at=prefs_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = plistlib.dumps(data, fmt=plistlib.FMT_XML, sort_keys=True)
    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            dir=str(path.parent),
            prefix=f".{path.stem}.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "wb") as fh:
            if sys.platform != "win32":
                os.fchmod(fh.fileno(), 0o644)
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        _assert_safe_plist_path(path, stop_at=prefs_dir)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


def _build_chromium_policy_dict(
    spec: dict[str, Any], opts: MacosBrowserPolicyOptions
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


def _build_firefox_policy_dict(opts: MacosBrowserPolicyOptions) -> dict[str, Any]:
    out: dict[str, Any] = {"EnterprisePoliciesEnabled": True}
    if opts.disable_telemetry:
        out["DisableTelemetry"] = True
    if opts.disable_doh:
        out["DNSOverHTTPS"] = {"Enabled": False, "Locked": True}
    if opts.block_geolocation:
        out["Permissions"] = {"Location": {"BlockNewRequests": True, "Locked": True}}
    prefs: dict[str, Any] = {}
    if opts.webrtc_block:
        prefs.update(FIREFOX_WEBRTC_PREFS)
    if opts.disable_quic:
        prefs[FIREFOX_QUIC_PREF_KEY] = {
            "Value": False,
            "Status": "locked",
            "Type": "boolean",
        }
    if prefs:
        out["Preferences"] = prefs
    return out


def build_mobileconfig_payload(opts: MacosBrowserPolicyOptions) -> dict[str, Any]:
    """Build a valid Apple Configuration Profile (.mobileconfig) dict for Chrome/Edge/Brave/FF."""
    ns = uuid.UUID("72a94402-36d7-4f63-9187-b15b12340000")
    payloads: list[dict[str, Any]] = []

    for name, spec in MACOS_CHROMIUM_SPECS.items():
        bundle_id = str(spec["bundle_id"])
        pol = _build_chromium_policy_dict(spec, opts)
        payloads.append(
            {
                "PayloadType": bundle_id,
                "PayloadVersion": 1,
                "PayloadIdentifier": f"com.veil.profile.{bundle_id}",
                "PayloadUUID": str(uuid.uuid5(ns, bundle_id)),
                "PayloadDisplayName": f"Veil Privacy Policy ({name})",
                **pol,
            }
        )

    ff_pol = _build_firefox_policy_dict(opts)
    payloads.append(
        {
            "PayloadType": FIREFOX_BUNDLE_ID,
            "PayloadVersion": 1,
            "PayloadIdentifier": f"com.veil.profile.{FIREFOX_BUNDLE_ID}",
            "PayloadUUID": str(uuid.uuid5(ns, FIREFOX_BUNDLE_ID)),
            "PayloadDisplayName": "Veil Privacy Policy (Firefox)",
            **ff_pol,
        }
    )

    return {
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": "com.veil.browser.privacy",
        "PayloadUUID": str(uuid.uuid5(ns, "com.veil.browser.privacy")),
        "PayloadDisplayName": "Veil Browser Privacy Policies",
        "PayloadDescription": (
            "Enforces WebRTC IP handling, geolocation blocking, telemetry reduction, "
            "and optional QUIC/DoH controls on macOS without altering .app bundles."
        ),
        "PayloadOrganization": "Veil",
        "PayloadScope": "System",
        "PayloadContent": payloads,
    }


def export_mobileconfig(
    dest: Path,
    options: MacosBrowserPolicyOptions | dict[str, Any] | None = None,
) -> Path:
    """Write a valid Apple XML `.mobileconfig` Configuration Profile atomically to `dest`."""
    if isinstance(options, MacosBrowserPolicyOptions):
        opts = options
    else:
        raw = options or {}
        opts = MacosBrowserPolicyOptions(
            webrtc_block=bool(raw.get("webrtc_block", True)),
            disable_network_prediction=bool(raw.get("disable_network_prediction", True)),
            disable_doh=bool(raw.get("disable_doh", False)),
            disable_quic=bool(raw.get("disable_quic", False)),
            block_geolocation=bool(raw.get("block_geolocation", True)),
            disable_telemetry=bool(raw.get("disable_telemetry", True)),
            only_installed=bool(raw.get("only_installed", False)),
        )
    profile = build_mobileconfig_payload(opts)
    _assert_safe_plist_path(dest, stop_at=dest.parent)
    dest.parent.mkdir(parents=True, exist_ok=True)
    data = plistlib.dumps(profile, fmt=plistlib.FMT_XML, sort_keys=True)
    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            dir=str(dest.parent),
            prefix=f".{dest.stem}.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "wb") as fh:
            if sys.platform != "win32":
                os.fchmod(fh.fileno(), 0o644)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, dest)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
    return dest


class MacosBrowserPolicyManager:
    """Manages /Library/Preferences/*.plist browser policies with baseline merge & rollback."""

    def __init__(
        self,
        *,
        prefs_dir: Path = Path("/Library/Preferences"),
        applications_dirs: tuple[Path, ...] = (Path("/Applications"),),
        runner: MacCommandRunner | None = None,
        store: StateStore | None = None,
    ) -> None:
        self.prefs_dir = prefs_dir
        self.applications_dirs = applications_dirs
        self.runner: MacCommandRunner = (
            runner if runner is not None else SubprocessMacCommandRunner()
        )
        self.store = store if store is not None else StateStore(get_service_state_file())

    def detect_installed_browsers(self) -> dict[str, bool]:
        def _has_app(app_name: str) -> bool:
            return any((app_dir / app_name).exists() for app_dir in self.applications_dirs)

        out = {name: _has_app(str(spec["app_name"])) for name, spec in MACOS_CHROMIUM_SPECS.items()}
        out["Firefox"] = _has_app(FIREFOX_APP_NAME)
        return out

    def _reload_cfprefsd(self) -> None:
        with contextlib.suppress(OSError, FileNotFoundError):
            self.runner.run("killall", ["cfprefsd"], timeout=5.0)

    def _apply_chromium(
        self,
        spec: dict[str, Any],
        opts: MacosBrowserPolicyOptions,
        *,
        existing_snap: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        plist_path = self.prefs_dir / f"{spec['bundle_id']}.plist"
        existing = _read_plist_safe(plist_path, prefs_dir=self.prefs_dir)
        file_existed = (
            bool(existing_snap.get("file_existed", True))
            if isinstance(existing_snap, dict)
            else (existing is not None)
        )
        doc = dict(existing) if existing is not None else {}
        managed_keys: dict[str, Any] = (
            dict(existing_snap.get("managed_keys") or {}) if isinstance(existing_snap, dict) else {}
        )
        desired = _build_chromium_policy_dict(spec, opts)

        for key in list(managed_keys):
            if key not in desired:
                prior = managed_keys.pop(key)
                if prior is None:
                    doc.pop(key, None)
                else:
                    doc[key] = prior

        for key, val in desired.items():
            if key not in managed_keys:
                managed_keys[key] = doc.get(key)
            doc[key] = val

        _write_plist_atomic_0644(plist_path, doc, prefs_dir=self.prefs_dir)
        return {
            "path": str(plist_path),
            "file_existed": file_existed,
            "managed_keys": managed_keys,
        }

    def _apply_firefox(
        self,
        opts: MacosBrowserPolicyOptions,
        *,
        existing_snap: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        plist_path = self.prefs_dir / f"{FIREFOX_BUNDLE_ID}.plist"
        existing = _read_plist_safe(plist_path, prefs_dir=self.prefs_dir)
        file_existed = (
            bool(existing_snap.get("file_existed", True))
            if isinstance(existing_snap, dict)
            else (existing is not None)
        )
        doc = dict(existing) if existing is not None else {}
        managed_keys: dict[str, Any] = (
            dict(existing_snap.get("managed_keys") or {}) if isinstance(existing_snap, dict) else {}
        )
        managed_prefs: dict[str, Any] = (
            dict(existing_snap.get("managed_prefs") or {})
            if isinstance(existing_snap, dict)
            else {}
        )

        desired_top: dict[str, Any] = {"EnterprisePoliciesEnabled": True}
        if opts.disable_telemetry:
            desired_top["DisableTelemetry"] = True
        if opts.disable_doh:
            desired_top["DNSOverHTTPS"] = {"Enabled": False, "Locked": True}

        for key in list(managed_keys):
            if key not in desired_top:
                prior = managed_keys.pop(key)
                if prior is None:
                    doc.pop(key, None)
                else:
                    doc[key] = prior
        for key, val in desired_top.items():
            if key not in managed_keys:
                managed_keys[key] = doc.get(key)
            doc[key] = val

        # Merge Permissions.Location without overwriting Camera/Microphone/etc.
        had_loc = isinstance(existing_snap, dict) and "perm_location_baseline" in existing_snap
        perm_loc_baseline = (
            existing_snap.get("perm_location_baseline") if had_loc and existing_snap else None
        )
        perms = dict(doc["Permissions"]) if isinstance(doc.get("Permissions"), dict) else {}
        if opts.block_geolocation:
            if not had_loc:
                perm_loc_baseline = perms.get("Location")
                had_loc = True
            perms["Location"] = {"BlockNewRequests": True, "Locked": True}
            doc["Permissions"] = perms
        elif had_loc:
            if perm_loc_baseline is None:
                perms.pop("Location", None)
            else:
                perms["Location"] = perm_loc_baseline
            if perms:
                doc["Permissions"] = perms
            else:
                doc.pop("Permissions", None)
            had_loc = False
            perm_loc_baseline = None

        desired_prefs: dict[str, Any] = {}
        if opts.webrtc_block:
            desired_prefs.update(FIREFOX_WEBRTC_PREFS)
        if opts.disable_quic:
            desired_prefs[FIREFOX_QUIC_PREF_KEY] = {
                "Value": False,
                "Status": "locked",
                "Type": "boolean",
            }
        prefs = dict(doc["Preferences"]) if isinstance(doc.get("Preferences"), dict) else {}
        for pkey in list(managed_prefs):
            if pkey not in desired_prefs:
                prior_p = managed_prefs.pop(pkey)
                if prior_p is None:
                    prefs.pop(pkey, None)
                else:
                    prefs[pkey] = prior_p
        for pkey, pval in desired_prefs.items():
            if pkey not in managed_prefs:
                managed_prefs[pkey] = prefs.get(pkey)
            prefs[pkey] = pval
        if prefs:
            doc["Preferences"] = prefs
        else:
            doc.pop("Preferences", None)

        _write_plist_atomic_0644(plist_path, doc, prefs_dir=self.prefs_dir)
        out: dict[str, Any] = {
            "path": str(plist_path),
            "file_existed": file_existed,
            "managed_keys": managed_keys,
            "managed_prefs": managed_prefs,
        }
        if had_loc:
            out["perm_location_baseline"] = perm_loc_baseline
        return out

    def enable(self, options: dict[str, Any] | None = None) -> dict[str, Any]:
        raw = options or {}
        opts = MacosBrowserPolicyOptions(
            webrtc_block=bool(raw.get("webrtc_block", True)),
            disable_network_prediction=bool(raw.get("disable_network_prediction", True)),
            disable_doh=bool(raw.get("disable_doh", False)),
            disable_quic=bool(raw.get("disable_quic", False)),
            block_geolocation=bool(raw.get("block_geolocation", True)),
            disable_telemetry=bool(raw.get("disable_telemetry", True)),
            only_installed=bool(raw.get("only_installed", True)),
        )
        installed = self.detect_installed_browsers()
        existing_entry = self.store.get_subsystem("browser_policies")
        existing_base = (
            dict(existing_entry.get("baseline") or {}) if isinstance(existing_entry, dict) else {}
        )
        chromium_snaps: dict[str, Any] = dict(existing_base.get("chromium") or {})
        applied: list[str] = []

        for name, spec in MACOS_CHROMIUM_SPECS.items():
            if opts.only_installed and not installed.get(name):
                continue
            prev_snap = chromium_snaps.get(name)
            chromium_snaps[name] = self._apply_chromium(
                spec,
                opts,
                existing_snap=prev_snap if isinstance(prev_snap, dict) else None,
            )
            applied.append(name)

        ff_snap = existing_base.get("firefox")
        if not opts.only_installed or installed.get("Firefox"):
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
        self._reload_cfprefsd()
        return {
            "ok": True,
            "enabled": True,
            "applied": applied,
            "caveat": (
                "Written to /Library/Preferences/*.plist without altering .app signatures; "
                "export .mobileconfig for mandatory MDM-locked policies on macOS 14/15."
            ),
        }

    def disable(self) -> dict[str, Any]:
        entry = self.store.get_subsystem("browser_policies")
        if not entry or not entry.get("veil_owned"):
            return {"ok": True, "enabled": False, "restored": []}
        baseline = entry.get("baseline") or {}
        restored: list[str] = []

        for name, snap in (baseline.get("chromium") or {}).items():
            if not isinstance(snap, dict) or not snap.get("path"):
                continue
            target = Path(str(snap["path"]))
            _assert_safe_plist_path(target, stop_at=self.prefs_dir)
            if not snap.get("file_existed"):
                if target.exists():
                    target.unlink()
            else:
                doc = _read_plist_safe(target, prefs_dir=self.prefs_dir) or {}
                for key, prior in (snap.get("managed_keys") or {}).items():
                    if prior is None:
                        doc.pop(key, None)
                    else:
                        doc[key] = prior
                _write_plist_atomic_0644(target, doc, prefs_dir=self.prefs_dir)
            restored.append(name)

        ff_snap = baseline.get("firefox")
        if isinstance(ff_snap, dict) and ff_snap.get("path"):
            ff_path = Path(str(ff_snap["path"]))
            _assert_safe_plist_path(ff_path, stop_at=self.prefs_dir)
            if not ff_snap.get("file_existed"):
                if ff_path.exists():
                    ff_path.unlink()
            else:
                doc = _read_plist_safe(ff_path, prefs_dir=self.prefs_dir) or {}
                for key, prior in (ff_snap.get("managed_keys") or {}).items():
                    if prior is None:
                        doc.pop(key, None)
                    else:
                        doc[key] = prior
                if "perm_location_baseline" in ff_snap:
                    perms = (
                        dict(doc["Permissions"]) if isinstance(doc.get("Permissions"), dict) else {}
                    )
                    prior_loc = ff_snap["perm_location_baseline"]
                    if prior_loc is None:
                        perms.pop("Location", None)
                    else:
                        perms["Location"] = prior_loc
                    if perms:
                        doc["Permissions"] = perms
                    else:
                        doc.pop("Permissions", None)
                prefs = dict(doc["Preferences"]) if isinstance(doc.get("Preferences"), dict) else {}
                for pkey, prior_p in (ff_snap.get("managed_prefs") or {}).items():
                    if prior_p is None:
                        prefs.pop(pkey, None)
                    else:
                        prefs[pkey] = prior_p
                if prefs:
                    doc["Preferences"] = prefs
                else:
                    doc.pop("Preferences", None)
                _write_plist_atomic_0644(ff_path, doc, prefs_dir=self.prefs_dir)
            restored.append("Firefox")

        self.store.clear_after_restore("browser_policies")
        self._reload_cfprefsd()
        return {"ok": True, "enabled": False, "restored": restored}

    def get_status(self) -> dict[str, bool]:
        status: dict[str, bool] = {}
        for name, spec in MACOS_CHROMIUM_SPECS.items():
            plist_path = self.prefs_dir / f"{spec['bundle_id']}.plist"
            veil_keys = {
                spec["webrtc_key"],
                "NetworkPredictionOptions",
                "DnsOverHttpsMode",
                "QuicAllowed",
                "DefaultGeolocationSetting",
                spec["telemetry_key"],
            }
            try:
                doc = _read_plist_safe(plist_path, prefs_dir=self.prefs_dir)
                status[name] = bool(doc and any(k in doc for k in veil_keys))
            except (OSError, plistlib.InvalidFileException, MacosPolicySecurityError):
                status[name] = False
        ff_path = self.prefs_dir / f"{FIREFOX_BUNDLE_ID}.plist"
        try:
            ff_doc = _read_plist_safe(ff_path, prefs_dir=self.prefs_dir)
            status["Firefox"] = bool(ff_doc and ff_doc.get("EnterprisePoliciesEnabled"))
        except (OSError, plistlib.InvalidFileException, MacosPolicySecurityError):
            status["Firefox"] = False
        return status
