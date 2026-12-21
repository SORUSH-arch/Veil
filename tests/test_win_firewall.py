"""Unit tests for core.win_firewall strict rule parsing and error checking."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only module tests", allow_module_level=True)

from core import win_firewall
from core.state_store import StateStore


def test_is_webrtc_firewall_enabled_requires_enabled_out_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    good_output = (
        f"Rule Name:                            {win_firewall.RULE_NAME}\n"
        "Enabled:                              Yes\n"
        "Direction:                            Out\n"
        "Action:                               Block\n"
    )
    disabled_output = good_output.replace("Yes", "No")
    allow_output = good_output.replace("Block", "Allow")

    monkeypatch.setattr(
        win_firewall,
        "run_system_cmd",
        lambda _exe, _args, *, timeout=15.0: subprocess.CompletedProcess([], 0, good_output, ""),
    )
    assert win_firewall.is_webrtc_firewall_enabled() is True

    monkeypatch.setattr(
        win_firewall,
        "run_system_cmd",
        lambda _exe, _args, *, timeout=15.0: subprocess.CompletedProcess(
            [], 0, disabled_output, ""
        ),
    )
    assert win_firewall.is_webrtc_firewall_enabled() is False

    monkeypatch.setattr(
        win_firewall,
        "run_system_cmd",
        lambda _exe, _args, *, timeout=15.0: subprocess.CompletedProcess([], 0, allow_output, ""),
    )
    assert win_firewall.is_webrtc_firewall_enabled() is False


def test_disable_webrtc_firewall_raises_if_delete_fails_and_rule_persists(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(win_firewall, "is_admin", lambda: True)
    monkeypatch.setattr(
        win_firewall,
        "run_system_cmd",
        lambda _exe, args, *, timeout=15.0: (
            subprocess.CompletedProcess([], 1, "", "Access denied")
            if "delete" in args
            else subprocess.CompletedProcess(
                [],
                0,
                (
                    f"Rule Name: {win_firewall.RULE_NAME}\n"
                    "Enabled: Yes\nDirection: Out\nAction: Block\n"
                ),
                "",
            )
        ),
    )

    store = StateStore(tmp_path / "state.json")
    store.record_apply("webrtc_firewall", {"existed": False})
    with pytest.raises(RuntimeError, match="Access denied"):
        win_firewall.disable_webrtc_firewall(store=store)
    assert store.get_subsystem("webrtc_firewall") is not None
