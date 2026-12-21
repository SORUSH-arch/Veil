"""Global pytest fixtures guaranteeing zero live host mutations on Windows, Linux, and macOS."""

from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest

if sys.platform == "win32":
    import winreg as _winreg

    winreg: Any = _winreg
else:
    winreg = None

_REG_SZ = winreg.REG_SZ if winreg is not None else 1
_KEY_READ = winreg.KEY_READ if winreg is not None else 0x20019
_KEY_ALL_ACCESS = winreg.KEY_ALL_ACCESS if winreg is not None else 0xF003F
_KEY_SET_VALUE = winreg.KEY_SET_VALUE if winreg is not None else 0x0002
_KEY_WRITE = winreg.KEY_WRITE if winreg is not None else 0x20006
_KEY_WOW64_64KEY = winreg.KEY_WOW64_64KEY if winreg is not None else 0x0100


def _norm_key(subkey: str) -> str:
    return subkey.strip("\\").lower()


@dataclass
class _FakeKeyHandle:
    registry: FakeRegistry
    hive: int
    path: str
    access: int

    def __enter__(self) -> _FakeKeyHandle:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        return None


class FakeRegistry:
    """In-memory Windows Registry simulator for HKLM/HKCU unit testing."""

    def __init__(self) -> None:
        self._keys: dict[tuple[int, str], dict[str, tuple[Any, int]]] = {}
        self._display_names: dict[tuple[int, str], str] = {}
        self.observed_access: list[tuple[int, str, int]] = []
        self.fail_on_write: Exception | None = None
        self.permission_error_keys: set[tuple[int, str]] = set()

    def seed_key(self, hive: int, subkey: str) -> None:
        parts = [p for p in subkey.strip("\\").split("\\") if p]
        cur = ""
        for part in parts:
            cur = f"{cur}\\{part}" if cur else part
            norm = _norm_key(cur)
            self._keys.setdefault((hive, norm), {})
            self._display_names.setdefault((hive, norm), part)

    def seed_value(
        self,
        hive: int,
        subkey: str,
        name: str,
        value: Any,
        reg_type: int = _REG_SZ,
    ) -> None:
        self.seed_key(hive, subkey)
        self._keys[(hive, _norm_key(subkey))][name] = (value, reg_type)

    def has_key(self, hive: int, subkey: str) -> bool:
        return (hive, _norm_key(subkey)) in self._keys

    def get_value(self, hive: int, subkey: str, name: str) -> tuple[Any, int] | None:
        bucket = self._keys.get((hive, _norm_key(subkey)))
        if bucket is None:
            return None
        return bucket.get(name)

    def _check_perm(self, hive: int, subkey: str) -> None:
        if (hive, _norm_key(subkey)) in self.permission_error_keys:
            raise PermissionError(f"Simulated access denied on {subkey}")

    def OpenKeyEx(
        self,
        hive: int,
        subkey: str,
        reserved: int = 0,
        access: int = _KEY_READ,
    ) -> _FakeKeyHandle:
        del reserved
        self.observed_access.append((hive, subkey, access))
        self._check_perm(hive, subkey)
        norm = _norm_key(subkey)
        if (hive, norm) not in self._keys:
            raise FileNotFoundError(subkey)
        return _FakeKeyHandle(self, hive, norm, access)

    def CreateKeyEx(
        self,
        hive: int,
        subkey: str,
        reserved: int = 0,
        access: int = _KEY_ALL_ACCESS,
    ) -> _FakeKeyHandle:
        del reserved
        self.observed_access.append((hive, subkey, access))
        self._check_perm(hive, subkey)
        if self.fail_on_write is not None:
            raise self.fail_on_write
        self.seed_key(hive, subkey)
        return _FakeKeyHandle(self, hive, _norm_key(subkey), access)

    def QueryValueEx(self, key: _FakeKeyHandle, name: str) -> tuple[Any, int]:
        bucket = self._keys.get((key.hive, key.path))
        if bucket is None or name not in bucket:
            raise FileNotFoundError(name)
        return bucket[name]

    def SetValueEx(
        self,
        key: _FakeKeyHandle,
        name: str,
        reserved: int,
        reg_type: int,
        value: Any,
    ) -> None:
        del reserved
        if self.fail_on_write is not None:
            raise self.fail_on_write
        if not (key.access & (_KEY_SET_VALUE | _KEY_WRITE | _KEY_ALL_ACCESS)):
            raise PermissionError("Key not opened for write access")
        self._keys[(key.hive, key.path)][name] = (value, reg_type)

    def DeleteValue(self, key: _FakeKeyHandle, name: str) -> None:
        if self.fail_on_write is not None:
            raise self.fail_on_write
        bucket = self._keys.get((key.hive, key.path))
        if bucket is None or name not in bucket:
            raise FileNotFoundError(name)
        del bucket[name]

    def _child_keys(self, hive: int, path: str) -> list[str]:
        prefix = f"{path}\\" if path else ""
        children: list[str] = []
        for h, k in self._keys:
            if h != hive:
                continue
            if prefix and k.startswith(prefix):
                rest = k[len(prefix) :]
                if "\\" not in rest and rest:
                    children.append(self._display_names.get((h, k), rest))
        return sorted(set(children))

    def DeleteKey(self, hive: int, subkey: str) -> None:
        if self.fail_on_write is not None:
            raise self.fail_on_write
        norm = _norm_key(subkey)
        if (hive, norm) not in self._keys:
            raise FileNotFoundError(subkey)
        if self._child_keys(hive, norm):
            raise OSError("Cannot delete key with subkeys")
        del self._keys[(hive, norm)]

    def DeleteKeyEx(
        self,
        hive: int,
        subkey: str,
        access: int = _KEY_WOW64_64KEY,
        reserved: int = 0,
    ) -> None:
        del reserved
        self.observed_access.append((hive, subkey, access))
        self.DeleteKey(hive, subkey)

    def EnumKey(self, key: _FakeKeyHandle, index: int) -> str:
        children = self._child_keys(key.hive, key.path)
        if index < 0 or index >= len(children):
            raise OSError(259, "No more data is available")
        return children[index]

    def EnumValue(self, key: _FakeKeyHandle, index: int) -> tuple[str, Any, int]:
        bucket = self._keys.get((key.hive, key.path), {})
        items = list(bucket.items())
        if index < 0 or index >= len(items):
            raise OSError(259, "No more data is available")
        name, (val, reg_type) = items[index]
        return name, val, reg_type

    def QueryInfoKey(self, key: _FakeKeyHandle) -> tuple[int, int, int]:
        children = self._child_keys(key.hive, key.path)
        bucket = self._keys.get((key.hive, key.path), {})
        return len(children), len(bucket), 0

    def install(self, monkeypatch: pytest.MonkeyPatch) -> FakeRegistry:
        if winreg is None:
            pytest.skip("FakeRegistry requires Windows winreg module")
        monkeypatch.setattr(winreg, "OpenKeyEx", self.OpenKeyEx)
        monkeypatch.setattr(winreg, "CreateKeyEx", self.CreateKeyEx)
        monkeypatch.setattr(winreg, "QueryValueEx", self.QueryValueEx)
        monkeypatch.setattr(winreg, "SetValueEx", self.SetValueEx)
        monkeypatch.setattr(winreg, "DeleteValue", self.DeleteValue)
        monkeypatch.setattr(winreg, "DeleteKey", self.DeleteKey)
        monkeypatch.setattr(winreg, "DeleteKeyEx", self.DeleteKeyEx)
        monkeypatch.setattr(winreg, "EnumKey", self.EnumKey)
        monkeypatch.setattr(winreg, "EnumValue", self.EnumValue)
        monkeypatch.setattr(winreg, "QueryInfoKey", self.QueryInfoKey)
        return self


@pytest.fixture
def fake_registry(monkeypatch: pytest.MonkeyPatch) -> FakeRegistry:
    """Provide an installed in-memory Windows registry."""
    return FakeRegistry().install(monkeypatch)


@pytest.fixture(autouse=True)
def block_live_host_mutations(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Hard-block any live subprocess, winreg, HTTP, or real OS directory access in tests."""

    def _blocked_subprocess(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("Live subprocess blocked in tests")

    def _blocked_winreg(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("Live winreg blocked in tests")

    def _blocked_http_send(self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
        transport = getattr(self, "_transport", None)
        if isinstance(transport, (httpx.MockTransport, httpx.BaseTransport)) and not isinstance(
            transport, (httpx.HTTPTransport, httpx.AsyncHTTPTransport)
        ):
            return _orig_sync_send(self, request, *args, **kwargs)
        raise RuntimeError(f"Live network HTTP blocked in tests: {request.url}")

    async def _blocked_async_http_send(self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
        transport = getattr(self, "_transport", None)
        if isinstance(
            transport, (httpx.MockTransport, httpx.AsyncBaseTransport)
        ) and not isinstance(transport, httpx.AsyncHTTPTransport):
            return await _orig_async_send(self, request, *args, **kwargs)
        raise RuntimeError(f"Live async network HTTP blocked in tests: {request.url}")

    _orig_sync_send = httpx.Client.send
    _orig_async_send = httpx.AsyncClient.send

    monkeypatch.setattr(subprocess, "run", _blocked_subprocess)
    monkeypatch.setattr(subprocess, "Popen", _blocked_subprocess)
    if winreg is not None:
        for fn_name in (
            "OpenKeyEx",
            "CreateKeyEx",
            "SetValueEx",
            "DeleteValue",
            "DeleteKey",
            "DeleteKeyEx",
            "QueryValueEx",
            "EnumKey",
            "EnumValue",
            "QueryInfoKey",
        ):
            monkeypatch.setattr(winreg, fn_name, _blocked_winreg)
    monkeypatch.setattr(httpx.Client, "send", _blocked_http_send)
    monkeypatch.setattr(httpx.AsyncClient, "send", _blocked_async_http_send)

    # Isolate all Veil paths and fake System32 / POSIX system dirs into tmp_path.
    fake_programdata = tmp_path / "programdata" / "Veil"
    fake_appdata = tmp_path / "appdata" / "Veil"
    fake_localappdata = tmp_path / "localappdata" / "Veil"
    fake_system32 = tmp_path / "System32"
    fake_etc = tmp_path / "etc"
    fake_run = tmp_path / "run" / "veil"
    (fake_system32 / "drivers" / "etc").mkdir(parents=True, exist_ok=True)
    fake_etc.mkdir(parents=True, exist_ok=True)
    fake_run.mkdir(parents=True, exist_ok=True)

    try:
        import core.paths as paths_mod

        monkeypatch.setattr(paths_mod, "get_service_state_dir", lambda **_kw: fake_programdata)
        monkeypatch.setattr(paths_mod, "get_user_config_dir", lambda **_kw: fake_appdata)
        monkeypatch.setattr(paths_mod, "get_user_data_dir", lambda **_kw: fake_localappdata)
        monkeypatch.setattr(
            paths_mod, "get_daemon_socket_path", lambda **_kw: fake_run / "veil.sock"
        )
        monkeypatch.setattr(paths_mod, "get_hosts_file_path", lambda **_kw: fake_etc / "hosts")
    except ImportError:
        pass

    if sys.platform == "win32":
        try:
            import core.sys_utils as sys_utils_mod

            monkeypatch.setattr(sys_utils_mod, "get_system_directory", lambda: fake_system32)
            monkeypatch.setattr(sys_utils_mod, "flush_dns_cache", lambda: True)
        except ImportError:
            pass
