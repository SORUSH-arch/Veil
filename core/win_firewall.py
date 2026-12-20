"""Hardened Windows Firewall WebRTC STUN/TURN UDP block helper (System32 netsh + strict verify)."""

from __future__ import annotations

import re

from core.paths import get_service_state_file
from core.state_store import StateStore
from core.sys_utils import is_admin, run_system_cmd

RULE_NAME = "Veil WebRTC STUN-TURN UDP Block"
STUN_TURN_PORTS = "3478,3479,5349,5350,19302,19305"

_RE_ENABLED_YES = re.compile(r"^\s*Enabled:\s*Yes\s*$", re.IGNORECASE | re.MULTILINE)
_RE_DIR_OUT = re.compile(r"^\s*Direction:\s*Out\s*$", re.IGNORECASE | re.MULTILINE)
_RE_ACTION_BLOCK = re.compile(r"^\s*Action:\s*Block\s*$", re.IGNORECASE | re.MULTILINE)


def _run_netsh(*args: str) -> tuple[int, str, str]:
    res = run_system_cmd("netsh.exe", ["advfirewall", "firewall", *args], timeout=15.0)
    return res.returncode, res.stdout, res.stderr


def is_webrtc_firewall_enabled() -> bool:
    """Verify the rule exists AND is Enabled=Yes, Direction=Out, Action=Block."""
    code, stdout, _ = _run_netsh("show", "rule", f"name={RULE_NAME}")
    if code != 0 or RULE_NAME not in stdout:
        return False
    return bool(
        _RE_ENABLED_YES.search(stdout)
        and _RE_DIR_OUT.search(stdout)
        and _RE_ACTION_BLOCK.search(stdout)
    )


def _get_store(store: StateStore | None) -> StateStore:
    return store if store is not None else StateStore(get_service_state_file())


def enable_webrtc_firewall(*, store: StateStore | None = None) -> None:
    """Create/replace outbound UDP block rule for WebRTC STUN/TURN ports."""
    if not is_admin():
        raise PermissionError("Administrator privileges required to modify Windows Firewall.")

    existed = is_webrtc_firewall_enabled()
    st = _get_store(store)
    st.record_apply("webrtc_firewall", {"existed": existed}, veil_owned=True)

    # Remove any prior Veil rule before adding cleanly.
    _run_netsh("delete", "rule", f"name={RULE_NAME}")
    code, stdout, stderr = _run_netsh(
        "add",
        "rule",
        f"name={RULE_NAME}",
        "dir=out",
        "action=block",
        "protocol=UDP",
        f"remoteport={STUN_TURN_PORTS}",
        "enable=yes",
    )
    if code != 0:
        raise RuntimeError(stderr.strip() or stdout.strip() or f"netsh add rule exited {code}")


def disable_webrtc_firewall(*, store: StateStore | None = None) -> None:
    """Delete the Veil WebRTC UDP block rule and verify removal."""
    if not is_admin():
        raise PermissionError("Administrator privileges required to modify Windows Firewall.")

    code, stdout, stderr = _run_netsh("delete", "rule", f"name={RULE_NAME}")
    if code != 0 and is_webrtc_firewall_enabled():
        raise RuntimeError(
            stderr.strip() or stdout.strip() or f"Failed to delete firewall rule (code={code})"
        )
    _get_store(store).clear_after_restore("webrtc_firewall")
