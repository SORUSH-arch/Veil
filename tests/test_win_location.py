"""Unit tests for core.win_location (RB-03 privacy regression, RB-02 apply-before-pop, GPO)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only module tests", allow_module_level=True)

import winreg

from core import win_location
from core.state_store import StateStore
from tests.conftest import FakeRegistry


def test_rb03_preexisting_deny_is_never_flipped_to_allow_on_restore(
    monkeypatch: pytest.MonkeyPatch,
    fake_registry: FakeRegistry,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(win_location, "is_admin", lambda: True)
    fake_registry.seed_value(
        winreg.HKEY_LOCAL_MACHINE, win_location.LOCATION_CONSENT_KEY, "Value", "Deny"
    )
    store = StateStore(tmp_path / "state.json")

    assert win_location.is_location_blocked() is True
    # Veil never owned/applied location -> restore MUST be a safe no-op!
    assert win_location.restore_windows_location(store=store) is None
    assert win_location.get_location_consent() == "Deny"


def test_block_and_restore_preserves_original_and_handles_apply_before_pop(
    monkeypatch: pytest.MonkeyPatch,
    fake_registry: FakeRegistry,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(win_location, "is_admin", lambda: True)
    fake_registry.seed_value(
        winreg.HKEY_LOCAL_MACHINE, win_location.LOCATION_CONSENT_KEY, "Value", "Allow"
    )
    fake_registry.seed_value(
        winreg.HKEY_LOCAL_MACHINE, win_location.TZ_AUTOUPDATE_KEY, "Start", 3, winreg.REG_DWORD
    )
    store = StateStore(tmp_path / "state.json")

    win_location.block_windows_location(store=store, disable_tzautoupdate=True)
    assert win_location.get_location_consent() == "Deny"
    assert fake_registry.get_value(
        winreg.HKEY_LOCAL_MACHINE, win_location.LOCATION_POLICY_KEY, "DisableLocation"
    ) == (1, winreg.REG_DWORD)
    assert fake_registry.get_value(
        winreg.HKEY_LOCAL_MACHINE, win_location.TZ_AUTOUPDATE_KEY, "Start"
    ) == (4, winreg.REG_DWORD)

    # RB-02: Registry failure during restore must keep snapshot intact!
    fake_registry.fail_on_write = PermissionError("Registry locked")
    with pytest.raises(PermissionError):
        win_location.restore_windows_location(store=store)
    assert store.get_subsystem("location") is not None

    # Now succeed: original consent, DisableLocation deletion, and tzautoupdate Start=3 restored.
    fake_registry.fail_on_write = None
    assert win_location.restore_windows_location(store=store) == "Allow"
    assert win_location.get_location_consent() == "Allow"
    assert (
        fake_registry.get_value(
            winreg.HKEY_LOCAL_MACHINE, win_location.LOCATION_POLICY_KEY, "DisableLocation"
        )
        is None
    )
    assert fake_registry.get_value(
        winreg.HKEY_LOCAL_MACHINE, win_location.TZ_AUTOUPDATE_KEY, "Start"
    ) == (3, winreg.REG_DWORD)
    assert store.get_subsystem("location") is None
