"""Per-user Local\\ single-instance Windows mutex preventing duplicate Veil Tray races."""

from __future__ import annotations

import ctypes
import getpass
import re
from typing import Any

ERROR_ALREADY_EXISTS = 183
TOKEN_QUERY = 0x0008
TOKEN_USER_CLASS = 1


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", ctypes.c_uint32)]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", _SID_AND_ATTRIBUTES)]


def _bind_kernel32_mutex(kernel32: Any) -> None:
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.ReleaseMutex.argtypes = [ctypes.c_void_p]
    kernel32.ReleaseMutex.restype = ctypes.c_bool
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_bool


def get_current_user_sid() -> str:
    """Resolve the current user's Windows SID string (or sanitized username fallback)."""
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.argtypes = []
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_bool

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi32.OpenProcessToken.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi32.OpenProcessToken.restype = ctypes.c_bool
        advapi32.GetTokenInformation.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        advapi32.GetTokenInformation.restype = ctypes.c_bool
        advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_wchar_p),
        ]
        advapi32.ConvertSidToStringSidW.restype = ctypes.c_bool

        h_token = ctypes.c_void_p()
        if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), ctypes.c_uint32(TOKEN_QUERY), ctypes.byref(h_token)
        ):
            raise OSError("OpenProcessToken failed")
        try:
            needed = ctypes.c_uint32(0)
            advapi32.GetTokenInformation(h_token, TOKEN_USER_CLASS, None, 0, ctypes.byref(needed))
            if needed.value == 0:
                raise OSError("GetTokenInformation size query failed")
            buf = ctypes.create_string_buffer(needed.value)
            if not advapi32.GetTokenInformation(
                h_token, TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)
            ):
                raise OSError("GetTokenInformation failed")
            token_user = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER)).contents
            sid_str_ptr = ctypes.c_wchar_p()
            if not advapi32.ConvertSidToStringSidW(token_user.User.Sid, ctypes.byref(sid_str_ptr)):
                raise OSError("ConvertSidToStringSidW failed")
            try:
                if sid_str_ptr.value:
                    return str(sid_str_ptr.value)
            finally:
                kernel32.LocalFree(ctypes.cast(sid_str_ptr, ctypes.c_void_p))
        finally:
            kernel32.CloseHandle(h_token)
    except (OSError, AttributeError):
        pass

    safe_user = re.sub(r"[^A-Za-z0-9_.-]", "_", getpass.getuser())
    return safe_user or "user"


def build_tray_mutex_name(user_sid: str | None = None) -> str:
    """Build per-user Local\\ mutex name (never Global\\ for unprivileged Tray)."""
    sid = user_sid if user_sid else get_current_user_sid()
    safe_sid = re.sub(r"[^A-Za-z0-9_.-]", "_", sid)
    return f"Local\\VeilTray_{safe_sid}"


class SingleInstanceMutex:
    """Windows named mutex ensuring only one VeilTray runs per interactive user."""

    def __init__(
        self,
        name: str | None = None,
        *,
        kernel32: Any | None = None,
    ) -> None:
        self.name = name if name is not None else build_tray_mutex_name()
        self._kernel32 = (
            kernel32 if kernel32 is not None else ctypes.WinDLL("kernel32", use_last_error=True)
        )
        if isinstance(self._kernel32, ctypes.CDLL):
            _bind_kernel32_mutex(self._kernel32)
        self._handle: int | None = None
        self.acquired: bool = False

    def acquire(self) -> bool:
        """Attempt to acquire the named mutex; return False if another instance already holds it."""
        if self._handle is not None:
            return self.acquired
        handle = self._kernel32.CreateMutexW(None, True, ctypes.c_wchar_p(self.name))
        last_err = (
            ctypes.get_last_error()
            if isinstance(self._kernel32, ctypes.CDLL)
            else self._kernel32.GetLastError()
            if hasattr(self._kernel32, "GetLastError")
            else ctypes.get_last_error()
        )
        if not handle:
            self.acquired = False
            return False
        if int(last_err) == ERROR_ALREADY_EXISTS:
            self._kernel32.CloseHandle(ctypes.c_void_p(int(handle)))
            self.acquired = False
            return False
        self._handle = int(handle)
        self.acquired = True
        return True

    def release(self) -> None:
        """Release and close the Windows mutex handle cleanly."""
        if self._handle is not None:
            h = self._handle
            self._handle = None
            if self.acquired:
                self._kernel32.ReleaseMutex(ctypes.c_void_p(h))
            self._kernel32.CloseHandle(ctypes.c_void_p(h))
        self.acquired = False

    def __enter__(self) -> SingleInstanceMutex:
        self.acquire()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.release()
