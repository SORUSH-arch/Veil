"""Unit tests for core.pause_manager and service.veil_service boot recovery / emergency restore."""

from __future__ import annotations

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only module tests", allow_module_level=True)

from core.backend import LocalPrivilegedBackend
from core.pause_manager import NetworkPauseManager
from core.state_store import StateStore
from service import veil_service


def test_pause_disables_only_active_network_layers_and_resumes_cleanly(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    now = [datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)]
    state = {"kill_switch": True, "ipv6_guard": False, "hosts": True, "webrtc_firewall": False}

    def _mk(name: str) -> tuple:
        return (
            lambda: state[name],
            lambda: state.__setitem__(name, False),
            lambda: state.__setitem__(name, True),
        )

    mgr = NetworkPauseManager(
        store,
        {k: _mk(k) for k in state},
        utc_now=lambda: now[0],
        enable_timer=False,
    )

    res = mgr.pause(duration_sec=900)
    assert res["paused"] is True
    assert set(res["paused_layers"]) == {"kill_switch", "hosts"}
    assert state["kill_switch"] is False
    assert state["hosts"] is False
    assert state["ipv6_guard"] is False
    assert store.get_pause_until() is not None

    # Advance 16 minutes -> reconcile_expired_pause auto-resumes exact paused layers.
    now[0] = now[0] + timedelta(minutes=16)
    assert mgr.reconcile_expired_pause() is True
    assert state["kill_switch"] is True
    assert state["hosts"] is True
    assert state["ipv6_guard"] is False
    assert state["webrtc_firewall"] is False
    assert store.get_pause_until() is None


def test_pause_rejects_non_network_layers_like_timezone_or_policies(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    with pytest.raises(ValueError, match="Non-network layers cannot be paused"):
        NetworkPauseManager(
            store,
            {"timezone": (lambda: True, lambda: None, lambda: None)},
            enable_timer=False,
        )


def test_service_startup_reconcile_clears_dirty_tx_and_resumes_expired_pause(
    tmp_path: Path,
) -> None:
    store = StateStore(tmp_path / "state.json")
    store.begin_transaction("interrupted_apply")
    expired = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
    store.set_pause_until(expired)

    backend = LocalPrivilegedBackend(store=store, enable_pause_timer=False)
    res = veil_service.reconcile_on_startup(backend, harden_acl=False)
    assert res["ok"] is True
    assert store.get_dirty_transaction() is None
    assert store.get_pause_until() is None
    assert any("cleared_dirty_tx" in a for a in res["actions"])
    assert "resumed_expired_pause" in res["actions"]


def test_emergency_restore_cli_runs_cleanly(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    store = StateStore(tmp_path / "state.json")
    backend = LocalPrivilegedBackend(store=store, enable_pause_timer=False)
    monkeypatch.setattr(veil_service, "is_legacy_startup_task_present", lambda: False)
    monkeypatch.setattr("core.backend.is_webrtc_firewall_enabled", lambda: False)
    monkeypatch.setattr("core.backend.is_hosts_blocker_enabled", lambda: False)
    monkeypatch.setattr("core.backend.restore_windows_location", lambda *, store=None: None)
    monkeypatch.setattr("core.backend.restore_original_tz", lambda *, store=None: None)

    rc = veil_service.run_emergency_restore(backend)
    assert rc == 0


def test_pause_resume_preserves_wfp_kwargs_across_backend_restart(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from service import wfp_engine
    from service.wfp_engine import WFPEngine
    from tests.test_wfp_engine import _FakeWFPDriver

    monkeypatch.setattr(wfp_engine, "is_admin", lambda: True)
    monkeypatch.setattr("core.backend.is_hosts_blocker_enabled", lambda: False)
    monkeypatch.setattr("core.backend.is_webrtc_firewall_enabled", lambda: False)

    store = StateStore(tmp_path / "state.json")
    drv1 = _FakeWFPDriver()
    eng1 = WFPEngine(driver=drv1, store=store, detect_vpn_luid=lambda: None)
    be1 = LocalPrivilegedBackend(store=store, wfp_engine=eng1, enable_pause_timer=False)

    res = be1.set_kill_switch(
        True,
        mode="proxy_app_allowlist",
        lan_mdns_allow=True,
        custom_lan_cidrs=["192.168.77.0/24"],
        vpn_app_paths=[r"C:\VPN\xray.exe"],
    )
    assert res["enabled"] is True
    assert eng1.kill_switch_active is True

    # Pause disables WFP kill switch and persists kwargs to StateStore.
    p = be1.pause_network_layers(900)
    assert p["paused"] is True
    assert eng1.kill_switch_active is False

    # Simulate VeilService restart (fresh LocalPrivilegedBackend with empty in-memory kwargs).
    drv2 = _FakeWFPDriver()
    eng2 = WFPEngine(driver=drv2, store=store, detect_vpn_luid=lambda: None)
    be2 = LocalPrivilegedBackend(store=store, wfp_engine=eng2, enable_pause_timer=False)
    r = be2.resume_network_layers()
    assert r["ok"] is True
    assert "kill_switch" in r["resumed_layers"]
    assert eng2.kill_switch_active is True
    cond_vals = {v for f in drv2.installed_filters for _k, v in f.conditions}
    assert r"C:\VPN\xray.exe" in cond_vals
    assert "192.168.77.0/24" in cond_vals
