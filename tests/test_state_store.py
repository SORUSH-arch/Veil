"""Unit tests for core.state_store transactional atomic snapshots."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from core.state_store import STATE_SCHEMA_VERSION, StateCorruptionError, StateStore


def test_atomic_record_preserves_original_baseline_on_reapply(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.record_apply("timezone", {"tz_id": "Eastern Standard Time"}, veil_owned=True)
    # Second apply must NOT clobber the original baseline.
    store.record_apply("timezone", {"tz_id": "W. Europe Standard Time"}, veil_owned=True)

    entry = store.get_subsystem("timezone")
    assert entry is not None
    assert entry["veil_owned"] is True
    assert entry["applied"] is True
    assert entry["baseline"] == {"tz_id": "Eastern Standard Time"}


def test_corrupt_state_is_quarantined_and_never_silently_wiped(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text("{corrupt json", encoding="utf-8")
    store = StateStore(path)

    with pytest.raises(StateCorruptionError) as exc_info:
        store.load()

    assert exc_info.value.quarantine_path.exists()
    assert not path.exists()
    assert exc_info.value.quarantine_path.read_text(encoding="utf-8") == "{corrupt json"


def test_v1_flat_state_migrates_cleanly_to_v2(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text(
        json.dumps(
            {
                "original_tz": "Eastern Standard Time",
                "original_location_consent": "Allow",
                "original_proxy": {"enabled": False, "server": ""},
            }
        ),
        encoding="utf-8",
    )
    store = StateStore(path)
    data = store.load()
    assert data["schema_version"] == STATE_SCHEMA_VERSION
    assert data["subsystems"]["timezone"]["baseline"] == {"tz_id": "Eastern Standard Time"}
    assert data["subsystems"]["location"]["baseline"] == {"hklm_consent": "Allow"}
    assert data["subsystems"]["proxy"]["baseline"] == {"enabled": False, "server": ""}


def test_transactions_and_pause_until_persist(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.begin_transaction("apply_kill_switch")
    tx = store.get_dirty_transaction()
    assert tx is not None
    assert tx["name"] == "apply_kill_switch"

    store.commit_transaction()
    assert store.get_dirty_transaction() is None

    store.set_pause_until("2026-12-20T20:00:00+00:00")
    assert store.get_pause_until() == "2026-12-20T20:00:00+00:00"
    store.set_pause_until(None)
    assert store.get_pause_until() is None


def test_clear_after_restore_removes_only_target_subsystem(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.record_apply("timezone", {"tz_id": "UTC"})
    store.record_apply("location", {"hklm_consent": "Allow"})
    store.clear_after_restore("timezone")

    assert store.get_subsystem("timezone") is None
    assert store.get_subsystem("location") is not None
