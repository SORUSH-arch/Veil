"""Unit tests for core.user_startup (HKCU Run) and legacy task removal in core.win_startup."""

from __future__ import annotations

import subprocess
import sys

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only module tests", allow_module_level=True)

import winreg

from core import user_startup, win_startup
from tests.conftest import FakeRegistry


def test_user_startup_registers_minimized_hkcu_run_without_admin(
    fake_registry: FakeRegistry,
) -> None:
    assert user_startup.is_user_startup_enabled() is False
    msg = user_startup.enable_user_startup(
        minimized=True, command=r'"C:\Program Files\Veil\VeilTray.exe" --minimized'
    )
    assert "--minimized" in msg
    assert user_startup.is_user_startup_enabled() is True
    assert fake_registry.get_value(
        winreg.HKEY_CURRENT_USER, user_startup.RUN_KEY_PATH, user_startup.RUN_VALUE_NAME
    ) == (r'"C:\Program Files\Veil\VeilTray.exe" --minimized', winreg.REG_SZ)

    user_startup.disable_user_startup()
    assert user_startup.is_user_startup_enabled() is False


def test_legacy_startup_has_no_rl_highest_creator_and_cleans_safely(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert not hasattr(win_startup, "enable_startup")
    monkeypatch.setattr(win_startup, "is_admin", lambda: True)

    calls: list[list[str]] = []

    def fake_run(
        exe: str, args: list[str], *, timeout: float = 10.0
    ) -> subprocess.CompletedProcess[str]:
        assert exe == "schtasks.exe"
        calls.append(list(args))
        return subprocess.CompletedProcess([exe, *args], 0, "SUCCESS", "")

    monkeypatch.setattr(win_startup, "run_system_cmd", fake_run)
    win_startup.remove_legacy_startup_task()
    assert ["/Delete", "/TN", "Veil", "/F"] in calls
