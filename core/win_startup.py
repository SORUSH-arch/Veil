"""Legacy v1 /RL HIGHEST scheduled task detector and cleaner (replaced by user_startup)."""

from __future__ import annotations

from core.sys_utils import is_admin, run_system_cmd

LEGACY_TASK_NAME = "Veil"


def is_legacy_startup_task_present() -> bool:
    """Return True if the deprecated Veil v1 Task Scheduler logon task still exists."""
    res = run_system_cmd("schtasks.exe", ["/Query", "/TN", LEGACY_TASK_NAME], timeout=10.0)
    return res.returncode == 0


def remove_legacy_startup_task() -> str:
    """Remove the deprecated Veil v1 /RL HIGHEST scheduled task safely."""
    if not is_admin():
        raise PermissionError("Administrator privileges required to remove legacy startup task.")
    res = run_system_cmd("schtasks.exe", ["/Delete", "/TN", LEGACY_TASK_NAME, "/F"], timeout=10.0)
    if res.returncode != 0 and is_legacy_startup_task_present():
        raise RuntimeError(
            res.stderr.strip()
            or res.stdout.strip()
            or f"Failed to delete legacy startup task (code={res.returncode})"
        )
    return "Legacy elevated startup task removed."
