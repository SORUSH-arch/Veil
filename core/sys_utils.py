"""Hardened Windows system helpers: full System32 paths, reparse checks, atomic swap, DNS flush."""

from __future__ import annotations

import ctypes
import os
import subprocess
import time
from collections.abc import Sequence
from pathlib import Path

FILE_ATTRIBUTE_READONLY = 0x00000001
FILE_ATTRIBUTE_NORMAL = 0x00000080
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF

ERROR_ACCESS_DENIED = 5
ERROR_SHARING_VIOLATION = 32

ALLOWED_SYSTEM_EXES: frozenset[str] = frozenset(
    {
        "tzutil.exe",
        "netsh.exe",
        "ipconfig.exe",
        "schtasks.exe",
        "gpupdate.exe",
    }
)


class SecurityError(RuntimeError):
    """Raised when a security invariant (reparse point, path allowlist, ACL) is violated."""


def is_admin() -> bool:
    """Return True if the current process token has Administrator privileges."""
    try:
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        shell32.IsUserAnAdmin.argtypes = []
        shell32.IsUserAnAdmin.restype = ctypes.c_bool
        return bool(shell32.IsUserAnAdmin())
    except OSError:
        return False


def get_system_directory() -> Path:
    """Resolve the true Windows System32 directory via GetSystemDirectoryW (never env vars)."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetSystemDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
    kernel32.GetSystemDirectoryW.restype = ctypes.c_uint32
    buf = ctypes.create_unicode_buffer(260)
    length = kernel32.GetSystemDirectoryW(buf, len(buf))
    if length == 0:
        raise OSError(ctypes.get_last_error(), "GetSystemDirectoryW failed")
    if length >= len(buf):
        buf = ctypes.create_unicode_buffer(length + 1)
        length = kernel32.GetSystemDirectoryW(buf, len(buf))
        if length == 0:
            raise OSError(ctypes.get_last_error(), "GetSystemDirectoryW failed")
    return Path(buf.value)


def system_exe(name: str) -> Path:
    """Return an allowlisted System32 executable path, rejecting path traversal or bare hijacks."""
    if not name or "/" in name or "\\" in name or ".." in name:
        raise SecurityError(f"Invalid system executable name: {name!r}")
    normalized = name.lower()
    if normalized not in ALLOWED_SYSTEM_EXES:
        raise SecurityError(f"Executable not in system allowlist: {name!r}")
    return get_system_directory() / normalized


def run_system_cmd(
    exe_name: str,
    args: Sequence[str],
    *,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    """Run an allowlisted System32 executable with full path, CREATE_NO_WINDOW, and timeout."""
    exe_path = system_exe(exe_name)
    cmd = [str(exe_path), *args]
    return subprocess.run(  # noqa: S603 - exe_path strictly validated via system_exe allowlist
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        check=False,
    )


def get_file_attributes(path: Path) -> int | None:
    """Return Win32 file attributes bitmask, or None if the path does not exist."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
    kernel32.GetFileAttributesW.restype = ctypes.c_uint32
    attrs = int(kernel32.GetFileAttributesW(str(path)))
    if attrs == INVALID_FILE_ATTRIBUTES:
        return None
    return attrs


def set_file_attributes(path: Path, attrs: int) -> bool:
    """Set Win32 file attributes and return True on success."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.SetFileAttributesW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
    kernel32.SetFileAttributesW.restype = ctypes.c_bool
    return bool(kernel32.SetFileAttributesW(str(path), int(attrs)))


def is_reparse_point(path: Path) -> bool:
    """Return True if path is a symlink, junction, or NTFS reparse point."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True
    attrs = get_file_attributes(path)
    if attrs is None:
        return False
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def replace_file_atomic(
    target: Path,
    replacement: Path,
    *,
    retries: int = 5,
    base_delay: float = 0.1,
) -> None:
    """Atomically swap replacement onto target, preserving target ACLs via ReplaceFileW."""
    if not target.exists():
        os.replace(replacement, target)
        return

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.ReplaceFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    kernel32.ReplaceFileW.restype = ctypes.c_bool

    last_err = 0
    for attempt in range(max(1, retries)):
        ok = kernel32.ReplaceFileW(str(target), str(replacement), None, 0, None, None)
        if ok:
            return
        last_err = ctypes.get_last_error()
        if last_err in (ERROR_SHARING_VIOLATION, ERROR_ACCESS_DENIED) and attempt + 1 < retries:
            time.sleep(base_delay * (2**attempt))
            continue
        break

    if last_err == ERROR_ACCESS_DENIED:
        raise PermissionError(last_err, "ReplaceFileW access denied", str(target))
    raise OSError(last_err, f"ReplaceFileW failed (winerror={last_err})", str(target))


def flush_dns_cache() -> bool:
    """Flush Windows DNS resolver cache via DnsFlushResolverCache with ipconfig fallback."""
    try:
        dnsapi = ctypes.WinDLL("dnsapi", use_last_error=True)
        dnsapi.DnsFlushResolverCache.argtypes = []
        dnsapi.DnsFlushResolverCache.restype = ctypes.c_uint32
        if dnsapi.DnsFlushResolverCache():
            return True
    except (OSError, AttributeError):
        pass

    try:
        res = run_system_cmd("ipconfig.exe", ["/flushdns"], timeout=10.0)
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
