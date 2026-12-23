"""Unprivileged Tray Named Pipe client implementing PrivilegedBackend."""

from __future__ import annotations

import ctypes
import uuid
from collections.abc import Callable
from typing import Any

from core.backend import LocalPrivilegedBackend, PrivilegedBackend
from service.ipc_protocol import PIPE_NAME, decode_frame, encode_frame
from service.security import SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class ServiceUnavailableError(RuntimeError):
    """Raised when VeilService Named Pipe cannot be reached."""


class ServiceRPCError(RuntimeError):
    """Raised when VeilService returns a structured RPC failure."""

    def __init__(self, message: str, error_type: str = "RuntimeError") -> None:
        super().__init__(message)
        self.error_type = error_type


def _win32_pipe_exchange(pipe_name: str, payload: bytes, timeout_ms: int) -> bytes:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
    kernel32.WaitNamedPipeW.restype = ctypes.c_bool
    kernel32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.WriteFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
    ]
    kernel32.WriteFile.restype = ctypes.c_bool
    kernel32.ReadFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
    ]
    kernel32.ReadFile.restype = ctypes.c_bool
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_bool
    if not kernel32.WaitNamedPipeW(ctypes.c_wchar_p(pipe_name), ctypes.c_uint32(timeout_ms)):
        err = ctypes.get_last_error()
        raise ServiceUnavailableError(
            f"Veil Service is not running or pipe unavailable (winerror={err})."
        )

    flags = SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION
    handle = kernel32.CreateFileW(
        ctypes.c_wchar_p(pipe_name),
        ctypes.c_uint32(GENERIC_READ | GENERIC_WRITE),
        ctypes.c_uint32(0),
        None,
        ctypes.c_uint32(OPEN_EXISTING),
        ctypes.c_uint32(flags),
        None,
    )
    if handle == INVALID_HANDLE_VALUE or not handle:
        err = ctypes.get_last_error()
        raise ServiceUnavailableError(f"Failed to connect to Veil Service pipe (winerror={err}).")

    try:
        total = 0
        while total < len(payload):
            chunk = payload[total:]
            written = ctypes.c_uint32(0)
            ok = kernel32.WriteFile(
                ctypes.c_void_p(handle),
                chunk,
                ctypes.c_uint32(len(chunk)),
                ctypes.byref(written),
                None,
            )
            if not ok or written.value == 0:
                raise ServiceUnavailableError("Write to Veil Service pipe failed.")
            total += int(written.value)

        def _read_exact(count: int) -> bytes:
            out = bytearray()
            while len(out) < count:
                buf = ctypes.create_string_buffer(count - len(out))
                read_n = ctypes.c_uint32(0)
                ok_r = kernel32.ReadFile(
                    ctypes.c_void_p(handle),
                    buf,
                    ctypes.c_uint32(count - len(out)),
                    ctypes.byref(read_n),
                    None,
                )
                if not ok_r or read_n.value == 0:
                    break
                out.extend(buf.raw[: read_n.value])
            return bytes(out)

        resp_dict = decode_frame(_read_exact)
        return encode_frame(resp_dict)
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(handle))


class PipePrivilegedBackend:
    """PrivilegedBackend implementation talking to VeilService over a hardened Named Pipe."""

    def __init__(
        self,
        *,
        pipe_name: str = PIPE_NAME,
        timeout_ms: int = 3000,
        exchange_fn: Callable[[str, bytes, int], bytes] | None = None,
    ) -> None:
        self.pipe_name = pipe_name
        self.timeout_ms = timeout_ms
        self._exchange = exchange_fn if exchange_fn is not None else _win32_pipe_exchange

    def _call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = uuid.uuid4().hex[:16]
        frame = encode_frame({"id": req_id, "method": method, "params": params or {}})
        resp_bytes = self._exchange(self.pipe_name, frame, self.timeout_ms)
        offset = 0

        def _read_exact(n: int) -> bytes:
            nonlocal offset
            chunk = resp_bytes[offset : offset + n]
            offset += n
            return chunk

        resp = decode_frame(_read_exact)
        if not resp.get("ok"):
            err_type = str(resp.get("error_type", "RuntimeError"))
            err_msg = str(resp.get("error", "Unknown Veil Service error"))
            if err_type == "PermissionError":
                raise PermissionError(err_msg)
            raise ServiceRPCError(err_msg, error_type=err_type)
        result = resp.get("result")
        return dict(result) if isinstance(result, dict) else {"value": result}

    def ping(self) -> bool:
        try:
            self.get_status()
            return True
        except (ServiceUnavailableError, ServiceRPCError, OSError):
            return False

    def get_status(self) -> dict[str, Any]:
        return self._call("get_status")

    def sync_timezone(self, win_tz_id: str) -> dict[str, Any]:
        return self._call("sync_timezone", {"win_tz_id": win_tz_id})

    def restore_timezone(self) -> dict[str, Any]:
        return self._call("restore_timezone")

    def set_hosts_blocker(self, enabled: bool) -> dict[str, Any]:
        return self._call("set_hosts_blocker", {"enabled": enabled})

    def set_browser_policies(
        self, enabled: bool, options: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return self._call("set_browser_policies", {"enabled": enabled, "options": options})

    def set_smhnr(self, enabled: bool) -> dict[str, Any]:
        return self._call("set_smhnr", {"enabled": enabled})

    def set_location_guard(
        self, enabled: bool, *, disable_tzautoupdate: bool = False
    ) -> dict[str, Any]:
        return self._call(
            "set_location_guard",
            {"enabled": enabled, "disable_tzautoupdate": disable_tzautoupdate},
        )

    def set_webrtc_udp_block(self, enabled: bool) -> dict[str, Any]:
        return self._call("set_webrtc_udp_block", {"enabled": enabled})

    def set_ipv6_guard(
        self,
        enabled: bool,
        *,
        allow_tunneled_v6: bool = True,
        vpn_luid: int | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"enabled": enabled, "allow_tunneled_v6": allow_tunneled_v6}
        if vpn_luid is not None:
            params["vpn_luid"] = vpn_luid
        return self._call("set_ipv6_guard", params)

    def set_kill_switch(
        self,
        enabled: bool,
        *,
        lan_exclusion: bool = True,
        vpn_luid: int | None = None,
        vpn_app_paths: list[str] | None = None,
        vpn_endpoints: list[str] | None = None,
        lan_mdns_allow: bool = False,
        custom_lan_cidrs: list[str] | None = None,
        mode: str = "tunnel",
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "enabled": enabled,
            "lan_exclusion": lan_exclusion,
            "lan_mdns_allow": lan_mdns_allow,
            "mode": mode,
        }
        if vpn_luid is not None:
            params["vpn_luid"] = vpn_luid
        if vpn_app_paths is not None:
            params["vpn_app_paths"] = vpn_app_paths
        if vpn_endpoints is not None:
            params["vpn_endpoints"] = vpn_endpoints
        if custom_lan_cidrs is not None:
            params["custom_lan_cidrs"] = custom_lan_cidrs
        return self._call("set_kill_switch", params)

    def start_vpn_tunnel(
        self,
        *,
        proxy_host: str = "127.0.0.1",
        proxy_port: int = 1080,
        pinned_endpoints: list[str] | None = None,
        tun_binary_path: str = "",
        enable_kill_switch: bool = True,
        lan_exclusion: bool = True,
        lan_mdns_allow: bool = False,
        custom_lan_cidrs: list[str] | None = None,
        block_ipv6: bool = True,
    ) -> dict[str, Any]:
        return self._call(
            "start_vpn_tunnel",
            {
                "proxy_host": proxy_host,
                "proxy_port": proxy_port,
                "pinned_endpoints": list(pinned_endpoints or ()),
                "tun_binary_path": tun_binary_path,
                "enable_kill_switch": enable_kill_switch,
                "lan_exclusion": lan_exclusion,
                "lan_mdns_allow": lan_mdns_allow,
                "custom_lan_cidrs": list(custom_lan_cidrs or ()),
                "block_ipv6": block_ipv6,
            },
        )

    def stop_vpn_tunnel(self, *, keep_kill_switch: bool = False) -> dict[str, Any]:
        return self._call("stop_vpn_tunnel", {"keep_kill_switch": keep_kill_switch})

    def get_vpn_tunnel_status(self) -> dict[str, Any]:
        return self._call("get_vpn_tunnel_status")

    def pause_network_layers(self, duration_sec: int) -> dict[str, Any]:
        return self._call("pause_network_layers", {"duration_sec": duration_sec})

    def resume_network_layers(self) -> dict[str, Any]:
        return self._call("resume_network_layers")

    def flush_dns(self) -> dict[str, Any]:
        return self._call("flush_dns")

    def restore_all_defaults(self) -> dict[str, Any]:
        return self._call("restore_all_defaults")


def is_service_available(pipe_name: str = PIPE_NAME, timeout_ms: int = 500) -> bool:
    """Return True if VeilService Named Pipe is listening."""
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
        kernel32.WaitNamedPipeW.restype = ctypes.c_bool
        return bool(
            kernel32.WaitNamedPipeW(ctypes.c_wchar_p(pipe_name), ctypes.c_uint32(timeout_ms))
        )
    except OSError:
        return False


def create_backend(*, prefer_service: bool = True) -> tuple[PrivilegedBackend, str]:
    """Select VeilService pipe backend if available, otherwise fall back to local backend."""
    if prefer_service and is_service_available():
        return PipePrivilegedBackend(), "service"
    return LocalPrivilegedBackend(), "local"
