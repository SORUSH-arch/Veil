"""Smoke tests verifying zero-live-host-mutation guards in tests/conftest.py."""

from __future__ import annotations

import subprocess
import sys

import httpx
import pytest


def test_live_subprocess_is_blocked() -> None:
    with pytest.raises(RuntimeError, match="Live subprocess blocked"):
        subprocess.run([r"C:\Windows\System32\cmd.exe", "/c", "echo", "hi"], check=False)  # noqa: S603


@pytest.mark.skipif(sys.platform != "win32", reason="winreg is Windows-only")
def test_live_winreg_is_blocked() -> None:
    import winreg

    with pytest.raises(RuntimeError, match="Live winreg blocked"):
        winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE", 0, winreg.KEY_READ)


def test_live_http_is_blocked() -> None:
    with (
        httpx.Client(trust_env=False) as client,
        pytest.raises(RuntimeError, match="Live network HTTP blocked"),
    ):
        client.get("https://example.com")
