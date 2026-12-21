"""Centralized OS-aware path resolution separating privileged daemon state from user data."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def _resolve_platform(platform: str | None = None) -> str:
    plat = (platform or sys.platform).lower()
    if plat.startswith("win"):
        return "win32"
    if plat == "darwin" or plat == "macos":
        return "darwin"
    return "linux"


def resource_path(rel_path: str) -> Path:
    """Resolve a bundled asset path under PyInstaller (_MEIPASS) or the source repo."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base / rel_path


def get_service_state_dir(*, platform: str | None = None) -> Path:
    """Return machine-wide privileged state directory (root/SYSTEM-owned)."""
    plat = _resolve_platform(platform)
    if plat == "win32":
        program_data = os.environ.get("PROGRAMDATA")
        if program_data:
            return Path(program_data) / "Veil"
        return Path(r"C:\ProgramData\Veil")
    if plat == "darwin":
        return Path("/Library/Application Support/Veil")
    return Path("/var/lib/veil")


def get_user_config_dir(*, platform: str | None = None) -> Path:
    """Return per-user configuration directory."""
    plat = _resolve_platform(platform)
    if plat == "win32":
        appdata = os.environ.get("APPDATA")
        if appdata:
            return Path(appdata) / "Veil"
        return Path.home() / "AppData" / "Roaming" / "Veil"
    if plat == "darwin":
        return Path.home() / "Library" / "Application Support" / "Veil"
    xdg_config = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg_config:
        return Path(xdg_config) / "veil"
    return Path.home() / ".config" / "veil"


def get_user_data_dir(*, platform: str | None = None) -> Path:
    """Return per-user local data directory."""
    plat = _resolve_platform(platform)
    if plat == "win32":
        local_appdata = os.environ.get("LOCALAPPDATA")
        if local_appdata:
            return Path(local_appdata) / "Veil"
        return Path.home() / "AppData" / "Local" / "Veil"
    if plat == "darwin":
        return Path.home() / "Library" / "Application Support" / "Veil"
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data:
        return Path(xdg_data) / "veil"
    return Path.home() / ".local" / "share" / "veil"


def get_daemon_socket_path(*, platform: str | None = None) -> Path:
    """Return privileged POSIX Unix Domain Socket path (or Windows fallback path)."""
    plat = _resolve_platform(platform)
    if plat == "darwin":
        return Path("/var/run/veil/veil.sock")
    if plat == "linux":
        return Path("/run/veil/veil.sock")
    return get_service_state_dir(platform="win32") / "veil.sock"


def get_hosts_file_path(*, platform: str | None = None) -> Path:
    """Return OS hosts file path (uses /private/etc/hosts on macOS where /etc is a symlink)."""
    plat = _resolve_platform(platform)
    if plat == "win32":
        if sys.platform == "win32":
            from core.sys_utils import get_system_directory

            return get_system_directory() / "drivers" / "etc" / "hosts"
        return Path(r"C:\Windows\System32\drivers\etc\hosts")
    if plat == "darwin":
        return Path("/private/etc/hosts")
    return Path("/etc/hosts")


def get_service_state_file() -> Path:
    """Return machine-wide transactional rollback snapshot file."""
    return get_service_state_dir() / "state.json"


def get_user_state_file() -> Path:
    """Return per-user transactional rollback snapshot file (proxy, etc.)."""
    return get_user_data_dir() / "user_state.json"


def get_user_config_file() -> Path:
    """Return per-user versioned configuration file."""
    return get_user_config_dir() / "config.json"


def get_cdp_profile_dir() -> Path:
    """Return dedicated Chrome user-data-dir for Shielded Chrome."""
    return get_user_data_dir() / "ShieldedChromeProfile"
