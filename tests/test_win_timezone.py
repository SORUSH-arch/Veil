"""Unit tests for core.win_timezone static CLDR mapping and transactional restore."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only module tests", allow_module_level=True)

import winreg

from core import win_timezone
from core.cdp_engine import COUNTRY_TO_LOCALE
from core.state_store import StateStore
from tests.conftest import FakeRegistry


def test_bundled_cldr_maps_major_and_previously_missing_zones() -> None:
    assert win_timezone.iana_to_windows_tz("America/New_York", "US") == "Eastern Standard Time"
    assert win_timezone.iana_to_windows_tz("Europe/Berlin", "DE") == "W. Europe Standard Time"
    # Countries previously omitted by the 29-entry fallback dict:
    assert win_timezone.iana_to_windows_tz("Pacific/Auckland", "NZ") == "New Zealand Standard Time"
    assert win_timezone.iana_to_windows_tz("Asia/Kolkata", "IN") == "India Standard Time"
    assert (
        win_timezone.iana_to_windows_tz("America/Sao_Paulo", "BR")
        == "E. South America Standard Time"
    )
    assert win_timezone.iana_to_windows_tz("Asia/Taipei", "TW") == "Taipei Standard Time"
    assert len(COUNTRY_TO_LOCALE) >= 65


def test_effective_utc_offset_minutes() -> None:
    assert win_timezone.effective_utc_offset_minutes("UTC") == 0
    assert win_timezone.effective_utc_offset_minutes("Asia/Tokyo") == 540
    assert win_timezone.effective_utc_offset_minutes("Invalid/Zone") is None


def test_apply_rejects_unknown_or_flag_like_tz_id(
    monkeypatch: pytest.MonkeyPatch,
    fake_registry: FakeRegistry,
    tmp_path: Path,
) -> None:
    fake_registry.seed_key(
        winreg.HKEY_LOCAL_MACHINE,
        rf"{win_timezone.TIME_ZONES_REG_KEY}\Eastern Standard Time",
    )
    monkeypatch.setattr(win_timezone, "is_admin", lambda: True)
    store = StateStore(tmp_path / "state.json")

    with pytest.raises(ValueError, match="Invalid Windows timezone"):
        win_timezone.apply_windows_tz("/g", store=store)

    with pytest.raises(ValueError, match="Unknown Windows timezone"):
        win_timezone.apply_windows_tz("Fake Standard Time", store=store)


def test_apply_and_restore_apply_before_pop(
    monkeypatch: pytest.MonkeyPatch,
    fake_registry: FakeRegistry,
    tmp_path: Path,
) -> None:
    for tz_name in ("Eastern Standard Time", "W. Europe Standard Time"):
        fake_registry.seed_key(
            winreg.HKEY_LOCAL_MACHINE, rf"{win_timezone.TIME_ZONES_REG_KEY}\{tz_name}"
        )

    active = {"tz": "Eastern Standard Time"}
    fail_next = {"fail": False}

    def fake_run(
        exe: str, args: list[str], *, timeout: float = 15.0
    ) -> subprocess.CompletedProcess[str]:
        assert exe == "tzutil.exe"
        assert timeout > 0
        if args[0] == "/s":
            if fail_next["fail"]:
                return subprocess.CompletedProcess([exe, *args], 1, "", "access denied")
            active["tz"] = args[1]
            return subprocess.CompletedProcess([exe, *args], 0, "", "")
        return subprocess.CompletedProcess([exe, *args], 0, active["tz"], "")

    monkeypatch.setattr(win_timezone, "is_admin", lambda: True)
    monkeypatch.setattr(win_timezone, "_get_windows_tz_win32", lambda: active["tz"])
    monkeypatch.setattr(win_timezone, "run_system_cmd", fake_run)

    store = StateStore(tmp_path / "state.json")
    assert win_timezone.apply_windows_tz("W. Europe Standard Time", store=store) == (
        "W. Europe Standard Time"
    )
    assert store.get_subsystem("timezone") is not None

    # Failure during restore must retain snapshot (apply-before-pop).
    fail_next["fail"] = True
    with pytest.raises(RuntimeError, match="access denied"):
        win_timezone.restore_original_tz(store=store)
    assert store.get_subsystem("timezone") is not None

    # Successful restore clears snapshot.
    fail_next["fail"] = False
    assert win_timezone.restore_original_tz(store=store) == "Eastern Standard Time"
    assert store.get_subsystem("timezone") is None
    # Subsequent restore is a safe no-op.
    assert win_timezone.restore_original_tz(store=store) is None
