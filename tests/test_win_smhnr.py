"""Unit tests for core.win_smhnr (DisableSmartNameResolution snapshot & safe restore)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only module tests", allow_module_level=True)

import winreg

from core import win_smhnr
from core.state_store import StateStore
from tests.conftest import FakeRegistry


def test_smhnr_enable_sets_dword_1_uses_wow64_and_cleans_empty_key(
    monkeypatch: pytest.MonkeyPatch,
    fake_registry: FakeRegistry,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(win_smhnr, "is_admin", lambda: True)
    store = StateStore(tmp_path / "state.json")

    res = win_smhnr.enable_smhnr_protection(store=store)
    assert res["ok"] is True
    assert res["enabled"] is True
    assert res["reboot_recommended"] is True
    assert win_smhnr.is_smhnr_disabled() is True
    assert fake_registry.get_value(
        winreg.HKEY_LOCAL_MACHINE, win_smhnr.DNSCLIENT_POLICY_KEY, win_smhnr.SMHNR_VALUE_NAME
    ) == (1, winreg.REG_DWORD)
    assert all(
        acc & winreg.KEY_WOW64_64KEY
        for hive, _k, acc in fake_registry.observed_access
        if hive == winreg.HKEY_LOCAL_MACHINE
    )

    restore_res = win_smhnr.restore_smhnr(store=store)
    assert restore_res["restored"] is True
    assert win_smhnr.is_smhnr_disabled() is False
    assert not fake_registry.has_key(winreg.HKEY_LOCAL_MACHINE, win_smhnr.DNSCLIENT_POLICY_KEY)
    assert store.get_subsystem("smhnr") is None


def test_smhnr_preserves_preexisting_enterprise_policy_and_respects_veil_owned(
    monkeypatch: pytest.MonkeyPatch,
    fake_registry: FakeRegistry,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(win_smhnr, "is_admin", lambda: True)
    fake_registry.seed_value(
        winreg.HKEY_LOCAL_MACHINE,
        win_smhnr.DNSCLIENT_POLICY_KEY,
        win_smhnr.SMHNR_VALUE_NAME,
        0,
        winreg.REG_DWORD,
    )
    store = StateStore(tmp_path / "state.json")

    # Restore when Veil never enabled it must be a no-op.
    assert win_smhnr.restore_smhnr(store=store)["restored"] is False
    assert fake_registry.get_value(
        winreg.HKEY_LOCAL_MACHINE, win_smhnr.DNSCLIENT_POLICY_KEY, win_smhnr.SMHNR_VALUE_NAME
    ) == (0, winreg.REG_DWORD)

    # Enable then restore recovers exact original DWORD=0.
    win_smhnr.enable_smhnr_protection(store=store)
    assert win_smhnr.is_smhnr_disabled() is True
    win_smhnr.restore_smhnr(store=store)
    assert fake_registry.get_value(
        winreg.HKEY_LOCAL_MACHINE, win_smhnr.DNSCLIENT_POLICY_KEY, win_smhnr.SMHNR_VALUE_NAME
    ) == (0, winreg.REG_DWORD)
