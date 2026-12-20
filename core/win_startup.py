from __future__ import annotations
from pathlib import Path
import subprocess
import sys
from core.win_timezone import is_admin

TASK_NAME = "Veil"


def _run_schtasks(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["schtasks", *args],
        capture_output=True,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )


def is_startup_enabled() -> bool:
    res = _run_schtasks("/Query", "/TN", TASK_NAME)
    return res.returncode == 0


def enable_startup() -> str:
    if not is_admin():
        raise PermissionError("Administrator privileges required to register elevated startup task.")

    if getattr(sys, "frozen", False):
        cmd = f'"{sys.executable}"'
    else:
        script = Path(sys.argv[0]).resolve()
        cmd = f'"{sys.executable}" "{script}"'

    res = _run_schtasks(
        "/Create",
        "/TN", TASK_NAME,
        "/TR", cmd,
        "/SC", "ONLOGON",
        "/RL", "HIGHEST",
        "/F",
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or res.stdout.strip() or "Failed to create startup task.")
    return f"Startup task registered ({cmd})."


def disable_startup() -> str:
    if not is_admin():
        raise PermissionError("Administrator privileges required to remove startup task.")
    _run_schtasks("/Delete", "/TN", TASK_NAME, "/F")
    return "Startup task removed."