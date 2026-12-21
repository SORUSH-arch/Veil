"""Unit tests for core.single_instance per-user Local\\ named mutex."""

from __future__ import annotations

import sys
from typing import Any

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only module tests", allow_module_level=True)

from core.single_instance import ERROR_ALREADY_EXISTS, SingleInstanceMutex, build_tray_mutex_name


class _FakeKernel32:
    def __init__(self, *, already_exists: bool = False) -> None:
        self.already_exists = already_exists
        self.created_names: list[str] = []
        self.released: list[int] = []
        self.closed: list[int] = []

    def CreateMutexW(self, _sa: Any, _initial: bool, name: Any) -> int:
        self.created_names.append(str(name.value))
        return 777

    def GetLastError(self) -> int:
        return ERROR_ALREADY_EXISTS if self.already_exists else 0

    def ReleaseMutex(self, handle: Any) -> int:
        self.released.append(int(handle.value))
        return 1

    def CloseHandle(self, handle: Any) -> int:
        self.closed.append(int(handle.value))
        return 1


def test_mutex_name_uses_local_namespace_and_user_sid() -> None:
    name = build_tray_mutex_name("S-1-5-21-100-200-1001")
    assert name == r"Local\VeilTray_S-1-5-21-100-200-1001"
    assert not name.startswith("Global\\")


def test_single_instance_acquire_release_and_duplicate_rejection() -> None:
    k_ok = _FakeKernel32(already_exists=False)
    m1 = SingleInstanceMutex(r"Local\VeilTray_Test", kernel32=k_ok)
    assert m1.acquire() is True
    assert m1.acquired is True
    m1.release()
    assert k_ok.released == [777]
    assert k_ok.closed == [777]

    k_dup = _FakeKernel32(already_exists=True)
    m2 = SingleInstanceMutex(r"Local\VeilTray_Test", kernel32=k_dup)
    assert m2.acquire() is False
    assert m2.acquired is False
    # Duplicate handle is immediately closed without releasing another process's mutex.
    assert k_dup.released == []
    assert k_dup.closed == [777]
