"""Win32 SDDL security descriptors, protected DACLs, and Named Pipe client session verification."""

from __future__ import annotations

import contextlib
import ctypes
from collections.abc import Callable, Iterator
from pathlib import Path

# Protected DACL: SYSTEM & Administrators Full; Interactive console users RW; Medium+ IL SACL.
SERVICE_PIPE_SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)S:(ML;;NW;;;ME)"

# Protected DACL for %ProgramData%\Veil: SYSTEM & Administrators Full Control only.
PROGRAMDATA_DIR_SDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

SDDL_REVISION_1 = 1
SE_FILE_OBJECT = 1
DACL_SECURITY_INFORMATION = 0x00000004
PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000

PIPE_ACCESS_DUPLEX = 0x00000003
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_TYPE_BYTE = 0x00000000
PIPE_READMODE_BYTE = 0x00000000
PIPE_WAIT = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008

SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IDENTIFICATION = 0x00010000


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", ctypes.c_uint32),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", ctypes.c_int),
    ]


@contextlib.contextmanager
def sddl_security_attributes(sddl: str) -> Iterator[SECURITY_ATTRIBUTES]:
    """Convert an SDDL string to a Win32 SECURITY_ATTRIBUTES and LocalFree it on exit."""
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_bool
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    sd_ptr = ctypes.c_void_p()
    ok = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        ctypes.c_wchar_p(sddl),
        ctypes.c_uint32(SDDL_REVISION_1),
        ctypes.byref(sd_ptr),
        None,
    )
    if not ok or not sd_ptr.value:
        raise OSError(ctypes.get_last_error(), f"Failed to parse SDDL: {sddl}")
    try:
        sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), sd_ptr.value, 0)
        yield sa
    finally:
        kernel32.LocalFree(sd_ptr)


def apply_protected_dacl(path: Path, sddl: str = PROGRAMDATA_DIR_SDDL) -> None:
    """Apply a protected SDDL DACL (SYSTEM + Administrators only) to a directory or file."""
    path.mkdir(parents=True, exist_ok=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_bool
    advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_int),
    ]
    advapi32.GetSecurityDescriptorDacl.restype = ctypes.c_bool
    advapi32.SetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    advapi32.SetNamedSecurityInfoW.restype = ctypes.c_uint32
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    sd_ptr = ctypes.c_void_p()
    ok = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        ctypes.c_wchar_p(sddl),
        ctypes.c_uint32(SDDL_REVISION_1),
        ctypes.byref(sd_ptr),
        None,
    )
    if not ok or not sd_ptr.value:
        raise OSError(ctypes.get_last_error(), "ConvertStringSecurityDescriptorW failed")

    try:
        dacl_present = ctypes.c_int(0)
        dacl_ptr = ctypes.c_void_p()
        dacl_defaulted = ctypes.c_int(0)
        if not advapi32.GetSecurityDescriptorDacl(
            sd_ptr, ctypes.byref(dacl_present), ctypes.byref(dacl_ptr), ctypes.byref(dacl_defaulted)
        ):
            raise OSError(ctypes.get_last_error(), "GetSecurityDescriptorDacl failed")

        sec_info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        err = int(
            advapi32.SetNamedSecurityInfoW(
                ctypes.c_wchar_p(str(path)),
                ctypes.c_uint32(SE_FILE_OBJECT),
                ctypes.c_uint32(sec_info),
                None,
                None,
                dacl_ptr,
                None,
            )
        )
        if err != 0:
            raise OSError(err, f"SetNamedSecurityInfoW failed on {path} (err={err})")
    finally:
        kernel32.LocalFree(sd_ptr)


def _win32_get_pipe_client_pid(pipe_handle: int) -> int:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetNamedPipeClientProcessId.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    kernel32.GetNamedPipeClientProcessId.restype = ctypes.c_bool
    pid = ctypes.c_uint32(0)
    if not kernel32.GetNamedPipeClientProcessId(ctypes.c_void_p(pipe_handle), ctypes.byref(pid)):
        raise OSError(ctypes.get_last_error(), "GetNamedPipeClientProcessId failed")
    return int(pid.value)


def _win32_pid_to_session(pid: int) -> int:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.ProcessIdToSessionId.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
    kernel32.ProcessIdToSessionId.restype = ctypes.c_bool
    sess = ctypes.c_uint32(0)
    if not kernel32.ProcessIdToSessionId(ctypes.c_uint32(pid), ctypes.byref(sess)):
        raise OSError(ctypes.get_last_error(), "ProcessIdToSessionId failed")
    return int(sess.value)


def _win32_active_console_session() -> int:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.WTSGetActiveConsoleSessionId.argtypes = []
    kernel32.WTSGetActiveConsoleSessionId.restype = ctypes.c_uint32
    return int(kernel32.WTSGetActiveConsoleSessionId())


def verify_pipe_client_session(
    pipe_handle: int,
    *,
    get_client_pid: Callable[[int], int] = _win32_get_pipe_client_pid,
    pid_to_session: Callable[[int], int] = _win32_pid_to_session,
    get_active_console_session: Callable[[], int] = _win32_active_console_session,
) -> tuple[bool, str]:
    """Verify the connecting pipe client belongs to the active interactive console session."""
    try:
        pid = get_client_pid(pipe_handle)
        client_session = pid_to_session(pid)
        active_console = get_active_console_session()
    except OSError as exc:
        return False, f"Failed to verify pipe client session: {exc}"

    if client_session == 0:
        return False, f"Rejected Session 0 pipe client (pid={pid})"
    if active_console == 0xFFFFFFFF:
        return False, "No active interactive console session"
    if client_session != active_console:
        return (
            False,
            f"Rejected non-console session {client_session} (active={active_console}, pid={pid})",
        )
    return True, f"Verified console client pid={pid} session={client_session}"
