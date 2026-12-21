"""Unit tests for core.sys_utils allowlist, System32 path safety, and reparse detection."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only module tests", allow_module_level=True)

from core import sys_utils


def test_system_exe_allows_only_allowlisted_names(tmp_path: Path) -> None:
    exe = sys_utils.system_exe("tzutil.exe")
    assert exe.name == "tzutil.exe"
    assert exe.parent == sys_utils.get_system_directory()


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "cmd.exe",
        "powershell.exe",
        "../tzutil.exe",
        r"C:\Tools\Veil\netsh.exe",
        "subdir/netsh.exe",
    ],
)
def test_system_exe_rejects_traversal_and_unlisted_binaries(bad_name: str) -> None:
    with pytest.raises(sys_utils.SecurityError):
        sys_utils.system_exe(bad_name)


def test_is_reparse_point_detects_attribute_bit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "hosts"
    target.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    monkeypatch.setattr(sys_utils, "get_file_attributes", lambda _p: 0x00000420)
    assert sys_utils.is_reparse_point(target) is True

    monkeypatch.setattr(sys_utils, "get_file_attributes", lambda _p: 0x00000020)
    assert sys_utils.is_reparse_point(target) is False
