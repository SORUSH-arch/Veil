"""Electron desktop app timezone-staleness detection and opt-in confirmed safe relaunch."""

from __future__ import annotations

import ctypes
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath

from core.sys_utils import get_system_directory

KNOWN_ELECTRON_APPS: dict[str, tuple[str, ...]] = {
    "ChatGPT": ("chatgpt.exe",),
    "Claude": ("claude.exe",),
    "Discord": ("discord.exe",),
    "Slack": ("slack.exe",),
    "VS Code": ("code.exe",),
}

TH32CS_SNAPPROCESS = 0x00000002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
WM_CLOSE = 0x0010
_FILETIME_EPOCH_DIFF = 116444736000000000  # 100ns ticks between 1601-01-01 and 1970-01-01


@dataclass(frozen=True)
class ElectronAppInstance:
    display_name: str
    exe_name: str
    pid: int
    exe_path: str | None
    started_at_utc: datetime
    aumid: str | None
    launch_kind: str  # "msix" | "squirrel" | "direct"
    needs_restart: bool


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ProcessID", ctypes.c_uint32),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", ctypes.c_uint32),
        ("cntThreads", ctypes.c_uint32),
        ("th32ParentProcessID", ctypes.c_uint32),
        ("pcPriClassBase", ctypes.c_int32),
        ("dwFlags", ctypes.c_uint32),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


def classify_launch_kind(
    exe_path: str | None,
    aumid: str | None,
    *,
    exists_fn: Callable[[Path], bool] | None = None,
) -> str:
    """Classify Windows Electron app packaging: MSIX/Store, Squirrel/Velopack, or direct."""
    if aumid and aumid.strip():
        return "msix"
    if exe_path:
        low = exe_path.lower()
        if "\\windowsapps\\" in low:
            return "msix"
        p = PureWindowsPath(exe_path)
        parent_name = p.parent.name.lower()
        if parent_name.startswith("app-"):
            checker = exists_fn if exists_fn is not None else Path.exists
            update_stub = Path(str(p.parent.parent / "Update.exe"))
            if checker(update_stub):
                return "squirrel"
    return "direct"


def build_relaunch_command(inst: ElectronAppInstance) -> list[str]:
    """Build packaging-safe unprivileged relaunch command (MSIX AUMID or Squirrel Update.exe)."""
    if inst.launch_kind == "msix":
        if not inst.aumid:
            raise ValueError(
                f"Cannot safely relaunch MSIX app {inst.display_name!r} without its AUMID."
            )
        explorer = get_system_directory().parent / "explorer.exe"
        return [str(explorer), f"shell:AppsFolder\\{inst.aumid}"]

    if inst.launch_kind == "squirrel" and inst.exe_path:
        p = PureWindowsPath(inst.exe_path)
        update_exe = str(p.parent.parent / "Update.exe")
        return [update_exe, "--processStart", inst.exe_name]

    if not inst.exe_path:
        raise ValueError(f"Executable path unknown for {inst.display_name!r}")
    return [inst.exe_path]


def _filetime_to_utc(ft: _FILETIME) -> datetime:
    ticks = (ft.dwHighDateTime << 32) | ft.dwLowDateTime
    unix_sec = (ticks - _FILETIME_EPOCH_DIFF) / 10_000_000.0
    return datetime.fromtimestamp(max(0.0, unix_sec), tz=UTC)


def _win32_list_processes() -> list[dict[str, object]]:
    """Enumerate running processes with creation times, exe paths, and MSIX AUMIDs."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = ctypes.c_bool
    kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = ctypes.c_bool
    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_bool, ctypes.c_uint32]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.GetProcessTimes.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
    ]
    kernel32.GetProcessTimes.restype = ctypes.c_bool
    kernel32.QueryFullProcessImageNameW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    kernel32.QueryFullProcessImageNameW.restype = ctypes.c_bool
    if hasattr(kernel32, "GetApplicationUserModelId"):
        kernel32.GetApplicationUserModelId.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_wchar_p,
        ]
        kernel32.GetApplicationUserModelId.restype = ctypes.c_int32
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_bool
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return []

    results: list[dict[str, object]] = []
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if not kernel32.Process32FirstW(ctypes.c_void_p(snap), ctypes.byref(entry)):
            return results

        while True:
            pid = int(entry.th32ProcessID)
            exe_name = str(entry.szExeFile)
            exe_path: str | None = None
            aumid: str | None = None
            started_utc = datetime.now(UTC)

            h_proc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if h_proc:
                try:
                    c_ft, e_ft, k_ft, u_ft = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
                    if kernel32.GetProcessTimes(
                        ctypes.c_void_p(h_proc),
                        ctypes.byref(c_ft),
                        ctypes.byref(e_ft),
                        ctypes.byref(k_ft),
                        ctypes.byref(u_ft),
                    ):
                        started_utc = _filetime_to_utc(c_ft)

                    buf = ctypes.create_unicode_buffer(1024)
                    size = ctypes.c_uint32(len(buf))
                    if kernel32.QueryFullProcessImageNameW(
                        ctypes.c_void_p(h_proc), 0, buf, ctypes.byref(size)
                    ):
                        exe_path = buf.value

                    aumid_len = ctypes.c_uint32(256)
                    aumid_buf = ctypes.create_unicode_buffer(256)
                    if (
                        hasattr(kernel32, "GetApplicationUserModelId")
                        and kernel32.GetApplicationUserModelId(
                            ctypes.c_void_p(h_proc), ctypes.byref(aumid_len), aumid_buf
                        )
                        == 0
                        and aumid_buf.value
                    ):
                        aumid = aumid_buf.value
                finally:
                    kernel32.CloseHandle(ctypes.c_void_p(h_proc))

            results.append(
                {
                    "pid": pid,
                    "exe_name": exe_name,
                    "exe_path": exe_path,
                    "aumid": aumid,
                    "started_at_utc": started_utc,
                }
            )
            if not kernel32.Process32NextW(ctypes.c_void_p(snap), ctypes.byref(entry)):
                break
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(snap))
    return results


def _build_exe_to_display_map(tracked_names: Sequence[str]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for name in tracked_names:
        cleaned = name.strip()
        if not cleaned:
            continue
        if cleaned in KNOWN_ELECTRON_APPS:
            for exe in KNOWN_ELECTRON_APPS[cleaned]:
                mapping[exe.lower()] = cleaned
        else:
            exe = cleaned.lower()
            if not exe.endswith(".exe"):
                exe = f"{exe}.exe"
            mapping[exe] = cleaned
    return mapping


def find_stale_electron_apps(
    tracked_names: Sequence[str],
    last_tz_change_utc: datetime | None,
    *,
    process_lister: Callable[[], list[dict[str, object]]] | None = None,
    exists_fn: Callable[[Path], bool] | None = None,
) -> list[ElectronAppInstance]:
    """Return tracked running Electron apps (deduped by earliest main PID) with restart status."""
    exe_map = _build_exe_to_display_map(tracked_names)
    if not exe_map:
        return []
    lister = process_lister if process_lister is not None else _win32_list_processes
    procs = lister()

    # Electron spawns multi-process trees; group by display_name keeping earliest start time.
    by_app: dict[str, ElectronAppInstance] = {}
    for proc in procs:
        exe_name = str(proc.get("exe_name") or "")
        display = exe_map.get(exe_name.lower())
        if not display:
            continue
        started = proc.get("started_at_utc")
        if not isinstance(started, datetime):
            continue
        if started.tzinfo is None:
            started = started.replace(tzinfo=UTC)
        exe_path = str(proc["exe_path"]) if proc.get("exe_path") else None
        aumid = str(proc["aumid"]) if proc.get("aumid") else None
        pid_raw = proc.get("pid", 0)
        pid = int(pid_raw) if isinstance(pid_raw, int) else 0
        kind = classify_launch_kind(exe_path, aumid, exists_fn=exists_fn)
        needs = bool(last_tz_change_utc is not None and started < last_tz_change_utc)

        candidate = ElectronAppInstance(
            display_name=display,
            exe_name=exe_name,
            pid=pid,
            exe_path=exe_path,
            started_at_utc=started,
            aumid=aumid,
            launch_kind=kind,
            needs_restart=needs,
        )
        prev = by_app.get(display)
        if prev is None or candidate.started_at_utc < prev.started_at_utc:
            by_app[display] = candidate

    return sorted(by_app.values(), key=lambda inst: inst.display_name.lower())


def _send_wm_close_to_pid(target_pid: int) -> bool:
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    sent = [False]
    enum_cb = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
    user32.EnumWindows.argtypes = [enum_cb, ctypes.c_void_p]
    user32.EnumWindows.restype = ctypes.c_bool
    user32.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    user32.GetWindowThreadProcessId.restype = ctypes.c_uint32
    user32.IsWindowVisible.argtypes = [ctypes.c_void_p]
    user32.IsWindowVisible.restype = ctypes.c_bool
    user32.PostMessageW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_size_t,
        ctypes.c_ssize_t,
    ]
    user32.PostMessageW.restype = ctypes.c_bool

    def _cb(hwnd: int, _lparam: int) -> int:
        pid = ctypes.c_uint32(0)
        user32.GetWindowThreadProcessId(ctypes.c_void_p(hwnd), ctypes.byref(pid))
        if int(pid.value) == target_pid and user32.IsWindowVisible(ctypes.c_void_p(hwnd)):
            user32.PostMessageW(ctypes.c_void_p(hwnd), WM_CLOSE, 0, 0)
            sent[0] = True
        return 1

    user32.EnumWindows(enum_cb(_cb), 0)
    return sent[0]


def soft_restart_electron_app(
    inst: ElectronAppInstance,
    *,
    confirmed: bool = False,
    close_fn: Callable[[int], bool] = _send_wm_close_to_pid,
    launch_fn: Callable[[list[str]], object] | None = None,
) -> list[str]:
    """Opt-in confirmed unprivileged soft restart (never silent force-kill)."""
    if not confirmed:
        raise PermissionError(
            "Explicit user confirmation required before restarting Electron apps "
            "(unsaved prompts/active MCP sessions may be interrupted)."
        )
    cmd = build_relaunch_command(inst)
    close_fn(inst.pid)
    if launch_fn is not None:
        launch_fn(cmd)
    else:
        subprocess.Popen(cmd, creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))  # noqa: S603
    return cmd
