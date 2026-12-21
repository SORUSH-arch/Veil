"""Unit tests for hardened core.hosts_blocker (IPv4+IPv6, markers, reparse check, ReplaceFileW)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only module tests", allow_module_level=True)

from core import hosts_blocker
from core.state_store import StateStore
from core.sys_utils import FILE_ATTRIBUTE_READONLY, SecurityError


def test_hosts_blocker_writes_ipv4_and_ipv6_preserves_crlf_and_migrates_legacy(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(hosts_blocker, "is_admin", lambda: True)
    monkeypatch.setattr(hosts_blocker, "is_reparse_point", lambda _p: False)
    monkeypatch.setattr(hosts_blocker, "flush_dns_cache", lambda: True)

    hosts_file = tmp_path / "System32" / "drivers" / "etc" / "hosts"
    hosts_file.write_bytes(
        b"127.0.0.1 localhost\r\n"
        b"# >>> VEIL-ADBLOCK-START\r\n"
        b"0.0.0.0 old.example.com\r\n"
        b"# <<< VEIL-ADBLOCK-END\r\n"
    )
    store = StateStore(tmp_path / "state.json")

    count = hosts_blocker.enable_hosts_blocker(hosts_path=hosts_file, store=store)
    assert count == len(hosts_blocker.TRACKER_DOMAINS)

    raw = hosts_file.read_bytes()
    assert b"\r\n" in raw
    text = raw.decode("utf-8")
    assert "127.0.0.1 localhost" in text
    assert "old.example.com" not in text
    assert hosts_blocker.LEGACY_START_MARKER not in text
    assert hosts_blocker.START_MARKER in text
    assert hosts_blocker.END_MARKER in text
    assert "0.0.0.0 doubleclick.net" in text
    assert ":: doubleclick.net" in text
    assert hosts_blocker.is_hosts_blocker_enabled(hosts_path=hosts_file) is True

    hosts_blocker.disable_hosts_blocker(hosts_path=hosts_file, store=store)
    after = hosts_file.read_text(encoding="utf-8")
    assert after.strip() == "127.0.0.1 localhost"
    assert hosts_blocker.is_hosts_blocker_enabled(hosts_path=hosts_file) is False
    assert store.get_subsystem("hosts") is None


def test_hosts_recovers_from_truncated_start_marker() -> None:
    broken = "127.0.0.1 localhost\n# >>> VEIL-ADBLOCK-START\n0.0.0.0 partial.tracker\n"
    cleaned = hosts_blocker.strip_veil_blocks(broken)
    assert cleaned == "127.0.0.1 localhost\n"


def test_hosts_rejects_reparse_point_symlink(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(hosts_blocker, "is_admin", lambda: True)
    hosts_file = tmp_path / "System32" / "drivers" / "etc" / "hosts"
    hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    monkeypatch.setattr(hosts_blocker, "is_reparse_point", lambda p: p == hosts_file)

    with pytest.raises(SecurityError, match="reparse point"):
        hosts_blocker.enable_hosts_blocker(
            hosts_path=hosts_file, store=StateStore(tmp_path / "s.json")
        )


def test_hosts_restores_readonly_attribute_and_surfaces_av_permission_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(hosts_blocker, "is_admin", lambda: True)
    monkeypatch.setattr(hosts_blocker, "is_reparse_point", lambda _p: False)
    hosts_file = tmp_path / "System32" / "drivers" / "etc" / "hosts"
    hosts_file.write_text(
        (
            f"127.0.0.1 localhost\n{hosts_blocker.START_MARKER}\n"
            f"0.0.0.0 a.com\n{hosts_blocker.END_MARKER}\n"
        ),
        encoding="utf-8",
    )

    set_calls: list[int] = []

    def _record_attrs(_p: Path, attrs: int) -> bool:
        set_calls.append(attrs)
        return True

    monkeypatch.setattr(
        hosts_blocker, "get_file_attributes", lambda _p: FILE_ATTRIBUTE_READONLY | 0x20
    )
    monkeypatch.setattr(hosts_blocker, "set_file_attributes", _record_attrs)
    monkeypatch.setattr(
        hosts_blocker,
        "replace_file_atomic",
        lambda _t, _r: (_ for _ in ()).throw(PermissionError("denied")),
    )

    with pytest.raises(PermissionError, match="Controlled Folder Access"):
        hosts_blocker.disable_hosts_blocker(
            hosts_path=hosts_file, store=StateStore(tmp_path / "s.json")
        )

    # Cleared READONLY before write, restored exact original mask in finally.
    assert set_calls == [0x20, FILE_ATTRIBUTE_READONLY | 0x20]
