"""Unprivileged per-user logon autostart via HKCU CurrentVersion\\Run."""

from __future__ import annotations

import contextlib
import sys
import winreg
from pathlib import Path

RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE_NAME = "Veil"


def build_startup_command(*, minimized: bool = True) -> str:
    """Build quoted startup command line for HKCU Run key."""
    flag = " --minimized" if minimized else ""
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"{flag}'
    script = Path(sys.argv[0]).resolve()
    return f'"{sys.executable}" "{script}"{flag}'


def is_user_startup_enabled() -> bool:
    """Return True if HKCU Run\\Veil entry exists and is non-empty."""
    try:
        with winreg.OpenKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, RUN_VALUE_NAME)
            return bool(str(val).strip())
    except (FileNotFoundError, PermissionError, OSError):
        return False


def enable_user_startup(*, minimized: bool = True, command: str | None = None) -> str:
    """Register unprivileged logon startup in HKCU Run (no /RL HIGHEST task or battery kill)."""
    cmd = command if command is not None else build_startup_command(minimized=minimized)
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, RUN_VALUE_NAME, 0, winreg.REG_SZ, cmd)
    return f"User startup registered ({cmd})."


def disable_user_startup() -> str:
    """Remove Veil entry from HKCU Run."""
    with (
        contextlib.suppress(FileNotFoundError),
        winreg.OpenKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key,
    ):
        winreg.DeleteValue(key, RUN_VALUE_NAME)
    return "User startup entry removed."
