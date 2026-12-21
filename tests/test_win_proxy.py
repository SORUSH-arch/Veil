"""Unit tests for core.win_proxy validation, round-trip conversion, and ProxyOverride backup."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only module tests", allow_module_level=True)

import winreg

from core import win_proxy
from core.state_store import StateStore
from tests.conftest import FakeRegistry


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("socks5://127.0.0.1:10808", "socks=127.0.0.1:10808"),
        ("socks5h://127.0.0.1:10808", "socks=127.0.0.1:10808"),
        ("http://127.0.0.1:10809", "127.0.0.1:10809"),
        ("127.0.0.1:8080", "127.0.0.1:8080"),
        ("socks=127.0.0.1:10808", "socks=127.0.0.1:10808"),
    ],
)
def test_validate_and_normalize_proxy_valid_inputs(raw: str, expected: str) -> None:
    assert win_proxy.validate_and_normalize_wininet_proxy(raw) == expected


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "   ",
        "http=evil:80;https=evil:80",
        "socks5://127.0.0.1:10808;http=evil:80",
        "127.0.0.1:99999",
        "127.0.0.1:0",
        "127.0.0.1",
        "http://user:pass@127.0.0.1:8080",
        "http://127.0.0.1:8080/path",
        "127.0.0.1:8080\r\nInjected",
    ],
)
def test_validate_and_normalize_proxy_rejects_injection(bad_input: str) -> None:
    with pytest.raises(ValueError):
        win_proxy.validate_and_normalize_wininet_proxy(bad_input)


def test_wininet_to_url_proxy_fixes_socks_round_trip() -> None:
    assert win_proxy.wininet_to_url_proxy("socks=127.0.0.1:10808") == "socks5://127.0.0.1:10808"
    assert win_proxy.wininet_to_url_proxy("127.0.0.1:10809") == "http://127.0.0.1:10809"
    assert win_proxy.wininet_to_url_proxy("socks5://127.0.0.1:10808") == "socks5://127.0.0.1:10808"


def test_enable_and_restore_preserves_proxy_override_and_apply_before_pop(
    monkeypatch: pytest.MonkeyPatch,
    fake_registry: FakeRegistry,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(win_proxy, "_notify_wininet", lambda: None)
    fake_registry.seed_value(
        winreg.HKEY_CURRENT_USER,
        win_proxy.INTERNET_SETTINGS_PATH,
        "ProxyEnable",
        0,
        winreg.REG_DWORD,
    )
    fake_registry.seed_value(
        winreg.HKEY_CURRENT_USER,
        win_proxy.INTERNET_SETTINGS_PATH,
        "ProxyOverride",
        "*.corp.local;<local>",
    )

    store = StateStore(tmp_path / "user_state.json")
    applied = win_proxy.enable_system_proxy("socks5://127.0.0.1:10808", store=store)
    assert applied == "socks=127.0.0.1:10808"
    override = fake_registry.get_value(
        winreg.HKEY_CURRENT_USER, win_proxy.INTERNET_SETTINGS_PATH, "ProxyOverride"
    )
    assert override is not None
    assert "172.16.*" in override[0]
    assert "[::1]" in override[0]

    # Failure during restore preserves snapshot.
    fake_registry.fail_on_write = PermissionError("locked")
    with pytest.raises(PermissionError):
        win_proxy.restore_system_proxy(store=store)
    assert store.get_subsystem("proxy") is not None

    # Clean restore recovers exact prior ProxyOverride!
    fake_registry.fail_on_write = None
    win_proxy.restore_system_proxy(store=store)
    assert fake_registry.get_value(
        winreg.HKEY_CURRENT_USER, win_proxy.INTERNET_SETTINGS_PATH, "ProxyOverride"
    ) == ("*.corp.local;<local>", winreg.REG_SZ)
    assert fake_registry.get_value(
        winreg.HKEY_CURRENT_USER, win_proxy.INTERNET_SETTINGS_PATH, "ProxyEnable"
    ) == (0, winreg.REG_DWORD)
    assert store.get_subsystem("proxy") is None
