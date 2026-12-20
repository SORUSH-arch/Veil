"""Centralized path resolution separating privileged service state from user data."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def resource_path(rel_path: str) -> Path:
    """Resolve a bundled asset path under PyInstaller (_MEIPASS) or the source repo."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base / rel_path


def get_service_state_dir() -> Path:
    """Return machine-wide privileged state directory (%ProgramData%\\Veil)."""
    program_data = os.environ.get("PROGRAMDATA")
    if program_data:
        return Path(program_data) / "Veil"
    return Path(r"C:\ProgramData\Veil")


def get_user_config_dir() -> Path:
    """Return per-user roaming configuration directory (%APPDATA%\\Veil)."""
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "Veil"
    return Path.home() / "AppData" / "Roaming" / "Veil"


def get_user_data_dir() -> Path:
    """Return per-user local data directory (%LOCALAPPDATA%\\Veil)."""
    local_appdata = os.environ.get("LOCALAPPDATA")
    if local_appdata:
        return Path(local_appdata) / "Veil"
    return Path.home() / "AppData" / "Local" / "Veil"


def get_service_state_file() -> Path:
    """Return machine-wide transactional rollback snapshot file."""
    return get_service_state_dir() / "state.json"


def get_user_state_file() -> Path:
    """Return per-user transactional rollback snapshot file (HKCU proxy, etc.)."""
    return get_user_data_dir() / "user_state.json"


def get_user_config_file() -> Path:
    """Return per-user versioned configuration file."""
    return get_user_config_dir() / "config.json"


def get_cdp_profile_dir() -> Path:
    """Return dedicated Chrome user-data-dir for Shielded Chrome."""
    return get_user_data_dir() / "ShieldedChromeProfile"
