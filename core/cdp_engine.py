"""Hardened Chrome DevTools Protocol engine with pipe transport, strict WS validation, and locks."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import json
import math
import os
import struct
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

if sys.platform == "win32":
    import msvcrt
else:
    msvcrt: Any = None

import httpx
import websockets

from core.ip_detector import ExitInfo
from core.paths import get_cdp_profile_dir

CDP_PORT = 9222
MAX_WS_MESSAGE_BYTES = 1_048_576
_ATTACHABLE_TARGET_TYPES: frozenset[str] = frozenset({"page", "worker", "service_worker", "iframe"})

COUNTRY_TO_LOCALE: dict[str, str] = {
    "US": "en-US",
    "GB": "en-GB",
    "CA": "en-CA",
    "AU": "en-AU",
    "NZ": "en-NZ",
    "IE": "en-IE",
    "ZA": "en-ZA",
    "DE": "de-DE",
    "AT": "de-AT",
    "CH": "de-CH",
    "NL": "nl-NL",
    "BE": "nl-BE",
    "LU": "fr-LU",
    "FR": "fr-FR",
    "ES": "es-ES",
    "IT": "it-IT",
    "PT": "pt-PT",
    "SE": "sv-SE",
    "NO": "nb-NO",
    "DK": "da-DK",
    "FI": "fi-FI",
    "IS": "is-IS",
    "PL": "pl-PL",
    "CZ": "cs-CZ",
    "SK": "sk-SK",
    "RO": "ro-RO",
    "BG": "bg-BG",
    "HU": "hu-HU",
    "HR": "hr-HR",
    "SI": "sl-SI",
    "RS": "sr-RS",
    "UA": "uk-UA",
    "LT": "lt-LT",
    "LV": "lv-LV",
    "EE": "et-EE",
    "GR": "el-GR",
    "CY": "el-CY",
    "TR": "tr-TR",
    "IL": "he-IL",
    "AE": "ar-AE",
    "SA": "ar-SA",
    "QA": "ar-QA",
    "EG": "ar-EG",
    "MA": "ar-MA",
    "SG": "en-SG",
    "MY": "ms-MY",
    "ID": "id-ID",
    "TH": "th-TH",
    "VN": "vi-VN",
    "PH": "en-PH",
    "JP": "ja-JP",
    "KR": "ko-KR",
    "HK": "zh-HK",
    "TW": "zh-TW",
    "CN": "zh-CN",
    "IN": "en-IN",
    "PK": "ur-PK",
    "IR": "fa-IR",
    "BR": "pt-BR",
    "MX": "es-MX",
    "AR": "es-AR",
    "CL": "es-CL",
    "CO": "es-CO",
    "PE": "es-PE",
    "RU": "ru-RU",
    "KZ": "kk-KZ",
    "GE": "ka-GE",
    "AM": "hy-AM",
    "MD": "ro-MD",
    "AL": "sq-AL",
}


def country_to_locale(country_code: str) -> str:
    """Map an ISO-3166 alpha-2 country code to a BCP-47 locale tag."""
    return COUNTRY_TO_LOCALE.get(country_code.strip().upper(), "en-US")


def _safe_coord(val: float | None, *, min_val: float, max_val: float) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num) or not (min_val <= num <= max_val):
        return None
    return round(num, 6)


def _build_shield_js(
    lat: float | None,
    lon: float | None,
    *,
    spoof_geo_permission: bool = False,
) -> str:
    """Build safe page-init JS masking battery/connection and optional geolocation coordinates."""
    safe_lat = _safe_coord(lat, min_val=-90.0, max_val=90.0)
    safe_lon = _safe_coord(lon, min_val=-180.0, max_val=180.0)
    lat_js = json.dumps(safe_lat, allow_nan=False)
    lon_js = json.dumps(safe_lon, allow_nan=False)
    spoof_perm_js = "true" if spoof_geo_permission else "false"
    return f"""
(() => {{
  try {{
    const lat = {lat_js};
    const lon = {lon_js};
    const spoofGeoPerm = {spoof_perm_js};
    if (navigator.getBattery) {{
      Object.defineProperty(Navigator.prototype, 'getBattery', {{
        value: () => Promise.resolve({{
          charging: true, chargingTime: 0, dischargingTime: Infinity, level: 1.0,
          addEventListener: () => {{}}, removeEventListener: () => {{}}
        }}),
        configurable: true
      }});
    }}
    if ('connection' in navigator) {{
      Object.defineProperty(Navigator.prototype, 'connection', {{
        get: () => ({{
          effectiveType: '4g', rtt: 50, downlink: 10, saveData: false,
          addEventListener: () => {{}}, removeEventListener: () => {{}}
        }}),
        configurable: true
      }});
    }}
    if (lat !== null && lon !== null && navigator.geolocation) {{
      const makePos = () => ({{
        coords: {{
          latitude: lat,
          longitude: lon,
          accuracy: 42,
          altitude: null,
          altitudeAccuracy: null,
          heading: null,
          speed: null
        }},
        timestamp: Date.now()
      }});
      const proto = Object.getPrototypeOf(navigator.geolocation);
      Object.defineProperty(proto, 'getCurrentPosition', {{
        value: function(success) {{
          if (typeof success === 'function') {{
            setTimeout(() => success(makePos()), 25);
          }}
        }},
        configurable: true
      }});
      Object.defineProperty(proto, 'watchPosition', {{
        value: function(success) {{
          if (typeof success === 'function') {{
            setTimeout(() => success(makePos()), 25);
          }}
          return 1;
        }},
        configurable: true
      }});
      Object.defineProperty(proto, 'clearWatch', {{
        value: function() {{}},
        configurable: true
      }});
      if (spoofGeoPerm && navigator.permissions && navigator.permissions.query) {{
        const origQuery = navigator.permissions.query.bind(navigator.permissions);
        navigator.permissions.query = (desc) => {{
          if (desc && desc.name === 'geolocation') {{
            return Promise.resolve({{
              state: 'granted',
              name: 'geolocation',
              onchange: null,
              addEventListener: () => {{}},
              removeEventListener: () => {{}}
            }});
          }}
          return origQuery(desc);
        }};
      }}
    }}
  }} catch (_) {{}}
}})();
"""


def find_chrome_exe() -> Path | None:
    """Locate Google Chrome in standard Windows install locations without CWD fallback."""
    candidates: list[Path] = []
    for env_var, default_dir in (
        ("ProgramFiles", r"C:\Program Files"),
        ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ):
        base = os.environ.get(env_var, default_dir).strip()
        if base:
            candidates.append(Path(base) / "Google" / "Chrome" / "Application" / "chrome.exe")

    local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
    if local_appdata:
        candidates.append(Path(local_appdata) / "Google" / "Chrome" / "Application" / "chrome.exe")

    for path in candidates:
        if path.exists():
            return path
    return None


def validate_cdp_ws_url(url: str, expected_port: int) -> str:
    """Strictly validate that a CDP WebSocket URL targets loopback 127.0.0.1 on expected_port."""
    parsed = urlsplit(url)
    if parsed.scheme != "ws":
        raise ValueError(f"CDP WebSocket URL must use ws:// scheme: {url!r}")
    if parsed.hostname != "127.0.0.1":
        raise ValueError(f"CDP WebSocket URL must target 127.0.0.1, got {parsed.hostname!r}")
    if parsed.port != expected_port:
        raise ValueError(
            f"CDP WebSocket URL port {parsed.port!r} does not match expected {expected_port}"
        )
    if not parsed.path.startswith("/devtools/browser/"):
        raise ValueError(f"Unexpected CDP WebSocket path: {parsed.path!r}")
    return url


def _get_browser_ws_url(port: int = CDP_PORT) -> str | None:
    try:
        with httpx.Client(timeout=1.5, trust_env=False, follow_redirects=False) as client:
            r = client.get(f"http://127.0.0.1:{port}/json/version")
            r.raise_for_status()
            data = r.json()
            if not isinstance(data, dict):
                return None
            ws_url = data.get("webSocketDebuggerUrl")
            if not isinstance(ws_url, str):
                return None
            return validate_cdp_ws_url(ws_url, expected_port=port)
    except Exception:
        return None


def build_crt_fd_block(fd3_handle: int, fd4_handle: int) -> bytes:
    """Serialize UCRT lpReserved2 block mapping child inherited pipe handles to FD 3 & FD 4."""
    count = 5
    f_open_pipe = 0x01 | 0x08  # FOPEN | FPIPE
    flags = bytes([0x00, 0x00, 0x00, f_open_pipe, f_open_pipe])
    ptr_fmt = "<Q" if ctypes.sizeof(ctypes.c_void_p) == 8 else "<I"
    invalid = (1 << (8 * ctypes.sizeof(ctypes.c_void_p))) - 1
    handles = b"".join(
        struct.pack(ptr_fmt, h) for h in (invalid, invalid, invalid, fd3_handle, fd4_handle)
    )
    return struct.pack("<I", count) + flags + handles


class CDPTransport(Protocol):
    """Abstract async bidirectional JSON transport for CDP."""

    async def send_json(self, payload: dict[str, Any]) -> None: ...
    async def recv_json(self) -> dict[str, Any] | None: ...
    async def close(self) -> None: ...


class WebSocketCDPTransport:
    """Hardened localhost WebSocket transport (proxy=None, bounded frame size)."""

    def __init__(self, ws_url: str) -> None:
        self.ws_url = ws_url
        self._ws: Any = None

    async def connect(self) -> None:
        self._ws = await websockets.connect(
            self.ws_url,
            open_timeout=3.0,
            max_size=MAX_WS_MESSAGE_BYTES,
            proxy=None,
        )

    async def send_json(self, payload: dict[str, Any]) -> None:
        if self._ws is None:
            raise ConnectionError("CDP WebSocket is not connected")
        await self._ws.send(json.dumps(payload, allow_nan=False))

    async def recv_json(self) -> dict[str, Any] | None:
        if self._ws is None:
            return None
        try:
            raw = await self._ws.recv()
        except websockets.ConnectionClosed:
            return None
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None

    async def close(self) -> None:
        if self._ws is not None:
            with contextlib.suppress(Exception):
                await self._ws.close()
            self._ws = None


class PipeCDPTransport:
    """Zero-TCP-port CDP transport using NUL-delimited JSON over inherited anonymous pipes."""

    def __init__(
        self,
        write_fd: int,
        read_fd: int,
        proc_handle: int | None = None,
        *,
        proc: subprocess.Popen[bytes] | None = None,
    ) -> None:
        self._write_fd: int | None = write_fd
        self._read_fd: int | None = read_fd
        self._proc_handle = proc_handle
        self._proc = proc
        self._buf = bytearray()
        self._closed = False

    def _read_chunk(self) -> bytes:
        if self._read_fd is None:
            return b""
        return os.read(self._read_fd, 65536)

    def _write_all(self, data: bytes) -> None:
        if self._write_fd is None:
            raise ConnectionError("CDP pipe is closed")
        view = memoryview(data)
        total = 0
        while total < len(data):
            written = os.write(self._write_fd, view[total:])
            if written <= 0:
                raise ConnectionError("CDP pipe write failed")
            total += written

    async def send_json(self, payload: dict[str, Any]) -> None:
        if self._closed:
            raise ConnectionError("CDP pipe is closed")
        frame = json.dumps(payload, allow_nan=False).encode("utf-8") + b"\x00"
        await asyncio.to_thread(self._write_all, frame)

    async def recv_json(self) -> dict[str, Any] | None:
        while not self._closed:
            nul_idx = self._buf.find(b"\x00")
            if nul_idx != -1:
                raw = bytes(self._buf[:nul_idx])
                del self._buf[: nul_idx + 1]
                if not raw:
                    continue
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else None
            if len(self._buf) > MAX_WS_MESSAGE_BYTES:
                raise ValueError("CDP pipe frame exceeded maximum allowed size")
            chunk = await asyncio.to_thread(self._read_chunk)
            if not chunk:
                return None
            self._buf.extend(chunk)
        return None

    async def close(self) -> None:
        self._closed = True
        for attr in ("_write_fd", "_read_fd"):
            fd = getattr(self, attr)
            if fd is not None:
                setattr(self, attr, None)
                with contextlib.suppress(OSError):
                    os.close(fd)
        if self._proc_handle and sys.platform == "win32":
            with contextlib.suppress(OSError):
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
                kernel32.CloseHandle.restype = ctypes.c_bool
                kernel32.CloseHandle(ctypes.c_void_p(self._proc_handle))
            self._proc_handle = None
        if self._proc is not None:
            with contextlib.suppress(OSError):
                self._proc.poll()
        self._proc = None


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", ctypes.c_uint32),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", ctypes.c_int),
    ]


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("lpReserved", ctypes.c_wchar_p),
        ("lpDesktop", ctypes.c_wchar_p),
        ("lpTitle", ctypes.c_wchar_p),
        ("dwX", ctypes.c_uint32),
        ("dwY", ctypes.c_uint32),
        ("dwXSize", ctypes.c_uint32),
        ("dwYSize", ctypes.c_uint32),
        ("dwXCountChars", ctypes.c_uint32),
        ("dwYCountChars", ctypes.c_uint32),
        ("dwFillAttribute", ctypes.c_uint32),
        ("dwFlags", ctypes.c_uint32),
        ("wShowWindow", ctypes.c_uint16),
        ("cbReserved2", ctypes.c_uint16),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", ctypes.c_void_p),
        ("hStdOutput", ctypes.c_void_p),
        ("hStdError", ctypes.c_void_p),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", ctypes.c_void_p),
        ("hThread", ctypes.c_void_p),
        ("dwProcessId", ctypes.c_uint32),
        ("dwThreadId", ctypes.c_uint32),
    ]


def build_chrome_launch_args(
    exe: Path,
    *,
    profile_dir: Path,
    use_pipe: bool = True,
    port: int = CDP_PORT,
    lang: str | None = None,
) -> list[str]:
    """Build Google Chrome command-line arguments with custom user-data-dir and optional --lang."""
    args = [
        str(exe),
        "--remote-debugging-pipe" if use_pipe else f"--remote-debugging-port={port}",
        f"--user-data-dir={profile_dir}",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    if lang and lang.strip():
        args.append(f"--lang={lang.strip()}")
    args.append("about:blank")
    return args


def launch_shielded_chrome_pipe(
    *,
    lang: str | None = None,
    profile_dir: Path | None = None,
) -> tuple[Path, PipeCDPTransport]:
    """Launch Shielded Chrome connected over anonymous Win32 pipes (zero TCP port exposure)."""
    if sys.platform != "win32":
        raise RuntimeError("launch_shielded_chrome_pipe (Win32) is only supported on Windows.")
    exe = find_chrome_exe()
    if not exe:
        raise FileNotFoundError("Google Chrome executable not found in standard Windows locations.")
    prof = profile_dir if profile_dir is not None else get_cdp_profile_dir()
    prof.mkdir(parents=True, exist_ok=True)
    args = build_chrome_launch_args(exe, profile_dir=prof, use_pipe=True, lang=lang)
    cmdline = subprocess.list2cmdline(args)

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreatePipe.argtypes = [
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(_SECURITY_ATTRIBUTES),
        ctypes.c_uint32,
    ]
    kernel32.CreatePipe.restype = ctypes.c_bool
    kernel32.SetHandleInformation.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]
    kernel32.SetHandleInformation.restype = ctypes.c_bool
    kernel32.CreateProcessW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_bool,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.POINTER(_STARTUPINFOW),
        ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    kernel32.CreateProcessW.restype = ctypes.c_bool
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_bool
    sa = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), None, 1)
    handle_flag_inherit = 0x00000001

    c_read = ctypes.c_void_p()
    p_write = ctypes.c_void_p()
    p_read = ctypes.c_void_p()
    c_write = ctypes.c_void_p()

    if not kernel32.CreatePipe(ctypes.byref(c_read), ctypes.byref(p_write), ctypes.byref(sa), 0):
        raise OSError(ctypes.get_last_error(), "CreatePipe (parent->chrome) failed")
    if not kernel32.CreatePipe(ctypes.byref(p_read), ctypes.byref(c_write), ctypes.byref(sa), 0):
        kernel32.CloseHandle(c_read)
        kernel32.CloseHandle(p_write)
        raise OSError(ctypes.get_last_error(), "CreatePipe (chrome->parent) failed")

    # Parent endpoints must NOT be inherited by Chrome.
    kernel32.SetHandleInformation(p_write, handle_flag_inherit, 0)
    kernel32.SetHandleInformation(p_read, handle_flag_inherit, 0)

    crt_block = build_crt_fd_block(int(c_read.value or 0), int(c_write.value or 0))
    crt_buf = ctypes.create_string_buffer(crt_block)

    si = _STARTUPINFOW()
    si.cb = ctypes.sizeof(_STARTUPINFOW)
    si.cbReserved2 = len(crt_block)
    si.lpReserved2 = ctypes.addressof(crt_buf)
    pi = _PROCESS_INFORMATION()

    cmd_buf = ctypes.create_unicode_buffer(cmdline)
    ok = kernel32.CreateProcessW(
        str(exe),
        cmd_buf,
        None,
        None,
        True,
        0,
        None,
        None,
        ctypes.byref(si),
        ctypes.byref(pi),
    )
    # Close child pipe ends in parent regardless of outcome.
    kernel32.CloseHandle(c_read)
    kernel32.CloseHandle(c_write)
    if not ok:
        err = ctypes.get_last_error()
        kernel32.CloseHandle(p_write)
        kernel32.CloseHandle(p_read)
        raise OSError(err, "CreateProcessW failed launching Shielded Chrome")

    kernel32.CloseHandle(pi.hThread)
    write_fd = msvcrt.open_osfhandle(int(p_write.value or 0), os.O_WRONLY)
    read_fd = msvcrt.open_osfhandle(int(p_read.value or 0), os.O_RDONLY)
    return exe, PipeCDPTransport(write_fd, read_fd, proc_handle=int(pi.hProcess or 0))


def _setup_posix_cdp_child_fds(child_read_fd: int, child_write_fd: int) -> None:
    """Map child pipe endpoints onto FD 3 (read) and FD 4 (write) safely inside child process."""
    r_fd = child_read_fd
    w_fd = child_write_fd
    if r_fd == 4:
        tmp = os.dup(r_fd)
        os.close(r_fd)
        r_fd = tmp
    if w_fd == 3:
        tmp = os.dup(w_fd)
        os.close(w_fd)
        w_fd = tmp
    if r_fd != 3:
        os.dup2(r_fd, 3)
        os.close(r_fd)
    if w_fd != 4:
        os.dup2(w_fd, 4)
        os.close(w_fd)
    os.set_inheritable(3, True)
    os.set_inheritable(4, True)


def launch_posix_chrome_pipe(
    chrome_bin: Path,
    *,
    lang: str | None = None,
    profile_dir: Path | None = None,
    popen_fn: Callable[..., Any] | None = None,
) -> tuple[Path, PipeCDPTransport]:
    """Launch Chrome/Chromium on Linux or macOS over anonymous FD 3/4 pipes (zero TCP port)."""
    prof = profile_dir if profile_dir is not None else get_cdp_profile_dir()
    prof.mkdir(parents=True, exist_ok=True)
    args = build_chrome_launch_args(chrome_bin, profile_dir=prof, use_pipe=True, lang=lang)

    to_chrome_r: int | None = None
    to_chrome_w: int | None = None
    from_chrome_r: int | None = None
    from_chrome_w: int | None = None

    def _safe_close(fd: int | None) -> None:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)

    try:
        to_chrome_r, to_chrome_w = os.pipe()
        from_chrome_r, from_chrome_w = os.pipe()
        # Keep all pipe FDs non-inheritable in the parent; pass_fds marks child ends inheritable
        # strictly for this spawn so concurrent Popen calls never inherit them.
        spawner = popen_fn if popen_fn is not None else subprocess.Popen
        c_read = to_chrome_r
        c_write = from_chrome_w
        proc = spawner(
            args,
            pass_fds=(c_read, c_write),
            preexec_fn=lambda: _setup_posix_cdp_child_fds(c_read, c_write),
            start_new_session=True,
        )
    except Exception:
        _safe_close(to_chrome_r)
        _safe_close(to_chrome_w)
        _safe_close(from_chrome_r)
        _safe_close(from_chrome_w)
        raise

    # Close child endpoints in parent exactly once after successful spawn.
    _safe_close(to_chrome_r)
    _safe_close(from_chrome_w)
    if to_chrome_w is None or from_chrome_r is None:
        raise OSError("Failed to allocate POSIX CDP pipe descriptors")
    return chrome_bin, PipeCDPTransport(
        to_chrome_w,
        from_chrome_r,
        proc=proc if isinstance(proc, subprocess.Popen) else None,
    )


def launch_shielded_chrome(
    port: int = CDP_PORT,
    *,
    lang: str | None = None,
    profile_dir: Path | None = None,
) -> Path:
    """Launch Shielded Chrome using legacy loopback port (fallback when pipe is unused)."""
    if sys.platform != "win32":
        raise RuntimeError("launch_shielded_chrome (Win32) is only supported on Windows.")
    exe = find_chrome_exe()
    if not exe:
        raise FileNotFoundError("Google Chrome executable not found in standard Windows locations.")
    prof = profile_dir if profile_dir is not None else get_cdp_profile_dir()
    prof.mkdir(parents=True, exist_ok=True)
    args = build_chrome_launch_args(exe, profile_dir=prof, use_pipe=False, port=port, lang=lang)
    subprocess.Popen(args, creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))  # noqa: S603
    return exe


class CDPEngine:
    """Thread-safe persistent CDP session manager with serialized per-session overrides."""

    def __init__(
        self,
        port: int = CDP_PORT,
        *,
        align_locale: bool = True,
        spoof_geo_permission: bool = False,
    ) -> None:
        self.port = port
        self.align_locale = align_locale
        self.spoof_geo_permission = spoof_geo_permission

        self._conn_lock = threading.Lock()
        self._generation = 0
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ready = threading.Event()
        self._transport: CDPTransport | None = None
        self._connected = False
        self._next_id = 1
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._sessions: set[str] = set()
        self._session_types: dict[str, str] = {}
        self._session_locks: dict[str, asyncio.Lock] = {}
        self._script_ids: dict[str, str] = {}
        self._tasks: set[asyncio.Task[Any]] = set()
        self._info: ExitInfo | None = None

    def attach_transport(self, transport: CDPTransport) -> bool:
        """Start the CDP event loop bound to an explicit transport (e.g. PipeCDPTransport)."""
        with self._conn_lock:
            self._close_unlocked()
            self._generation += 1
            gen = self._generation
            self._ready.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                args=(transport, gen),
                name=f"veil-cdp-session-{gen}",
                daemon=True,
            )
            self._thread.start()
        self._ready.wait(timeout=12.0)
        return self._connected

    def _ensure_connected(self) -> bool:
        with self._conn_lock:
            if self._connected and self._loop and self._loop.is_running():
                return True
            ws_url = _get_browser_ws_url(self.port)
            if not ws_url:
                return False
            transport = WebSocketCDPTransport(ws_url)
            self._close_unlocked()
            self._generation += 1
            gen = self._generation
            self._ready.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                args=(transport, gen),
                name=f"veil-cdp-session-{gen}",
                daemon=True,
            )
            self._thread.start()

        self._ready.wait(timeout=4.0)
        return self._connected

    def _close_unlocked(self) -> None:
        loop = self._loop
        transport = self._transport
        thread = self._thread
        self._connected = False
        if loop and loop.is_running():
            if transport is not None:
                with contextlib.suppress(RuntimeError):
                    asyncio.run_coroutine_threadsafe(transport.close(), loop)
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(self._cancel_all_tasks_in_loop)
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=2.0)

    def _cancel_all_tasks_in_loop(self) -> None:
        for task in list(self._tasks):
            if not task.done():
                task.cancel()

    def close(self) -> None:
        """Cleanly shut down the CDP transport, asyncio loop, and background thread."""
        with self._conn_lock:
            self._generation += 1
            self._close_unlocked()

    def _run_loop(self, transport: CDPTransport, gen: int) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        with self._conn_lock:
            if gen != self._generation:
                loop.close()
                return
            self._loop = loop
        try:
            loop.run_until_complete(self._session_main(transport, gen))
        finally:
            with self._conn_lock:
                if gen == self._generation:
                    self._connected = False
                    self._transport = None
                    self._sessions.clear()
                    self._session_types.clear()
                    self._session_locks.clear()
                    self._script_ids.clear()
                    for fut in list(self._pending.values()):
                        if not fut.done():
                            fut.set_exception(ConnectionError("CDP transport closed"))
                    self._pending.clear()
                    self._loop = None
                    self._ready.set()
            with contextlib.suppress(Exception):
                loop.run_until_complete(transport.close())
            loop.close()

    def _spawn_task(self, coro: Any) -> asyncio.Task[Any]:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def _send(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        session_id: str | None = None,
        *,
        timeout: float = 3.0,
    ) -> dict[str, Any]:
        if self._transport is None or self._loop is None:
            raise ConnectionError("CDP transport is not connected")
        msg_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"id": msg_id, "method": method, "params": params or {}}
        if session_id:
            payload["sessionId"] = session_id

        fut: asyncio.Future[dict[str, Any]] = self._loop.create_future()
        self._pending[msg_id] = fut
        await self._transport.send_json(payload)
        try:
            res = await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending.pop(msg_id, None)
        if "error" in res:
            raise RuntimeError(f"CDP {method} error: {res['error']}")
        return res

    async def _session_main(self, transport: CDPTransport, gen: int) -> None:
        try:
            if isinstance(transport, WebSocketCDPTransport):
                await transport.connect()
            self._transport = transport
            reader = self._spawn_task(self._reader_loop(transport))
            await self._send("Target.setDiscoverTargets", {"discover": True}, timeout=10.0)
            await self._send(
                "Target.setAutoAttach",
                {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True},
                timeout=10.0,
            )
            with self._conn_lock:
                if gen == self._generation:
                    self._connected = True
                    self._ready.set()
            await reader
        except asyncio.CancelledError:
            pass
        except Exception:
            with self._conn_lock:
                if gen == self._generation:
                    self._connected = False
                    self._ready.set()

    async def _reader_loop(self, transport: CDPTransport) -> None:
        while True:
            msg = await transport.recv_json()
            if msg is None:
                break
            msg_id = msg.get("id")
            if isinstance(msg_id, int):
                fut = self._pending.get(msg_id)
                if fut and not fut.done():
                    fut.set_result(msg)
                continue

            method = msg.get("method")
            params = msg.get("params")
            if not isinstance(params, dict):
                continue
            if method == "Target.attachedToTarget":
                sid = params.get("sessionId")
                target_info = params.get("targetInfo")
                ttype = target_info.get("type") if isinstance(target_info, dict) else None
                if isinstance(sid, str) and ttype in _ATTACHABLE_TARGET_TYPES:
                    self._sessions.add(sid)
                    self._session_types[sid] = str(ttype)
                    if self._info is not None:
                        self._spawn_task(self._apply_to_session(sid, self._info, str(ttype)))
            elif method == "Target.detachedFromTarget":
                sid = params.get("sessionId")
                if isinstance(sid, str):
                    self._sessions.discard(sid)
                    self._session_types.pop(sid, None)
                    self._session_locks.pop(sid, None)
                    self._script_ids.pop(sid, None)

    async def _apply_to_session(
        self,
        session_id: str,
        info: ExitInfo,
        target_type: str = "page",
    ) -> bool:
        lock = self._session_locks.setdefault(session_id, asyncio.Lock())
        async with lock:
            locale = country_to_locale(info.country_code)
            accept_lang = f"{locale},{locale.split('-')[0]};q=0.9"
            try:
                if info.iana_tz:
                    await self._send(
                        "Emulation.setTimezoneOverride", {"timezoneId": info.iana_tz}, session_id
                    )

                if self.align_locale:
                    with contextlib.suppress(RuntimeError):
                        await self._send("Emulation.setLocaleOverride", {"locale": ""}, session_id)
                    await self._send("Emulation.setLocaleOverride", {"locale": locale}, session_id)

                safe_lat = _safe_coord(info.lat, min_val=-90.0, max_val=90.0)
                safe_lon = _safe_coord(info.lon, min_val=-180.0, max_val=180.0)
                if safe_lat is not None and safe_lon is not None and target_type == "page":
                    await self._send(
                        "Emulation.setGeolocationOverride",
                        {"latitude": safe_lat, "longitude": safe_lon, "accuracy": 42},
                        session_id,
                    )

                if self.align_locale and target_type in ("page", "iframe"):
                    await self._send("Network.enable", {}, session_id)
                    await self._send(
                        "Network.setExtraHTTPHeaders",
                        {"headers": {"Accept-Language": accept_lang}},
                        session_id,
                    )

                if target_type == "page":
                    await self._send("Page.enable", {}, session_id)
                    old_id = self._script_ids.get(session_id)
                    if old_id:
                        with contextlib.suppress(RuntimeError):
                            await self._send(
                                "Page.removeScriptToEvaluateOnNewDocument",
                                {"identifier": old_id},
                                session_id,
                            )
                    res = await self._send(
                        "Page.addScriptToEvaluateOnNewDocument",
                        {
                            "source": _build_shield_js(
                                safe_lat,
                                safe_lon,
                                spoof_geo_permission=self.spoof_geo_permission,
                            )
                        },
                        session_id,
                    )
                    result_obj = res.get("result")
                    new_id = result_obj.get("identifier") if isinstance(result_obj, dict) else None
                    if isinstance(new_id, str) and new_id:
                        self._script_ids[session_id] = new_id
                return True
            except Exception:
                return False

    async def _apply_to_all_sessions(self, info: ExitInfo) -> int:
        await asyncio.sleep(0.15)
        sessions = list(self._sessions)
        synced = 0
        for sid in sessions:
            ttype = self._session_types.get(sid, "page")
            if await self._apply_to_session(sid, info, ttype):
                synced += 1
        return synced

    def sync_all_tabs(self, info: ExitInfo) -> tuple[int, str]:
        self._info = info
        if not self._ensure_connected():
            return 0, f"No Shielded Chrome CDP session active (port {self.port})."
        with self._conn_lock:
            loop = self._loop
        if loop is None or not loop.is_running():
            return 0, "CDP event loop is not running."

        locale = country_to_locale(info.country_code)
        try:
            fut = asyncio.run_coroutine_threadsafe(self._apply_to_all_sessions(info), loop)
            count = fut.result(timeout=6.0)
            return count, f"CDP shield active on {count} target(s) -> {info.iana_tz} | {locale}"
        except Exception as exc:
            return 0, f"CDP sync error: {exc}"
