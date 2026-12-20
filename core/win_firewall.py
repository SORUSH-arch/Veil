from __future__ import annotations
import subprocess
from core.win_timezone import is_admin

RULE_NAME = "Veil WebRTC STUN-TURN UDP Block"
STUN_TURN_PORTS = "3478,3479,5349,5350,19302,19305"


def _run_netsh(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["netsh", "advfirewall", "firewall", *args],
        capture_output=True,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )


def is_webrtc_firewall_enabled() -> bool:
    res = _run_netsh("show", "rule", f"name={RULE_NAME}")
    return res.returncode == 0 and RULE_NAME in res.stdout


def enable_webrtc_firewall() -> None:
    if not is_admin():
        raise PermissionError("Administrator privileges required to modify Windows Firewall.")
    _run_netsh("delete", "rule", f"name={RULE_NAME}")
    res = _run_netsh(
        "add",
        "rule",
        f"name={RULE_NAME}",
        "dir=out",
        "action=block",
        "protocol=UDP",
        f"remoteport={STUN_TURN_PORTS}",
        "enable=yes",
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or res.stdout.strip() or "Failed to add firewall rule.")


def disable_webrtc_firewall() -> None:
    if not is_admin():
        raise PermissionError("Administrator privileges required to modify Windows Firewall.")
    _run_netsh("delete", "rule", f"name={RULE_NAME}")