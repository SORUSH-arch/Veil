"""Hardened macOS Unix Domain Socket IPC server and client using LOCAL_PEERCRED / /dev/console."""

from __future__ import annotations

import contextlib
import logging
import os
import socket
import stat
import struct
import sys
import threading
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from core.ipc_common import (
    IPCValidationError,
    decode_frame,
    encode_frame,
    validate_rpc_request,
)
from core.paths import get_daemon_socket_path
from core.platform_protocol import MACOS_CAPABILITIES, PlatformBackend, PlatformCapabilities

logger = logging.getLogger(__name__)

# macOS sys/un.h constants for LOCAL_PEERCRED & LOCAL_PEERPID
SOL_LOCAL = 0
LOCAL_PEERCRED = 0x001
LOCAL_PEERPID = 0x002
_XUCRED_MIN_BYTES = 76  # uint32 cr_version + uint32 cr_uid + int16 cr_ngroups + 16*uint32


class MacosIPCError(RuntimeError):
    """Raised when macOS UDS transport or peer credential checks fail."""


class MacosDaemonUnavailableError(MacosIPCError):
    """Raised when the macOS LaunchDaemon Unix Domain Socket is unreachable."""


def get_active_console_uid(*, console_path: Path = Path("/dev/console")) -> int | None:
    """Return the UID owning `/dev/console` (active interactive local macOS GUI user)."""
    try:
        return int(os.stat(console_path).st_uid)
    except OSError:
        return None


def verify_macos_peer_cred(
    uid: int,
    pid: int,
    *,
    console_uid_fn: Callable[[], int | None] = get_active_console_uid,
) -> tuple[bool, str]:
    """Allow root (UID 0) OR active local console user owning `/dev/console`."""
    if pid <= 0 or uid < 0:
        return False, f"Invalid macOS peer credentials pid={pid} uid={uid}"
    if uid == 0:
        return True, "root"
    console_uid = console_uid_fn()
    if console_uid is not None and uid == console_uid:
        return True, f"active_console_uid={uid}"
    return (
        False,
        f"Rejected UID {uid} (pid={pid}): not root and does not match /dev/console UID.",
    )


def verify_macos_daemon_peer_uid(uid: int) -> tuple[bool, str]:
    """Verify the connected macOS LaunchDaemon peer runs as root (UID 0)."""
    if uid == 0:
        return True, "root"
    return False, f"Refusing spoofed macOS Veil daemon socket owned by non-root UID {uid}"


XUCRED_VERSION = 0


def parse_macos_xucred(raw_cred: bytes, raw_pid: bytes) -> tuple[int, int]:
    """Validate and unpack macOS xucred (LOCAL_PEERCRED) + int32 (LOCAL_PEERPID)."""
    if len(raw_cred) < _XUCRED_MIN_BYTES:
        raise MacosIPCError(f"Short LOCAL_PEERCRED buffer: {len(raw_cred)} < {_XUCRED_MIN_BYTES}")
    if len(raw_pid) != 4:
        raise MacosIPCError(f"Invalid LOCAL_PEERPID buffer length: {len(raw_pid)}")
    cr_version, cr_uid = struct.unpack_from("<II", raw_cred, 0)
    if cr_version != XUCRED_VERSION:
        raise MacosIPCError(f"Unsupported macOS xucred version: {cr_version}")
    (pid,) = struct.unpack("<i", raw_pid)
    return int(cr_uid), int(pid)


def _read_macos_local_peercred(conn: socket.socket) -> tuple[int, int]:
    """Read (uid, pid) via macOS SOL_LOCAL LOCAL_PEERCRED (xucred) + LOCAL_PEERPID."""
    raw_cred = conn.getsockopt(SOL_LOCAL, LOCAL_PEERCRED, _XUCRED_MIN_BYTES)
    raw_pid = conn.getsockopt(SOL_LOCAL, LOCAL_PEERPID, 4)
    return parse_macos_xucred(raw_cred, raw_pid)


def _recv_exact(conn: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = conn.recv(count - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _assert_safe_macos_socket_dir(sock_path: Path, *, require_root_owner: bool = False) -> None:
    parent = sock_path.parent
    if sock_path.is_symlink():
        raise MacosIPCError(f"Refusing symlinked socket path: {sock_path}")
    # Note: on macOS /var is a symlink to /private/var; check parent leaf itself, not /var.
    if parent.is_symlink():
        raise MacosIPCError(f"Refusing symlinked socket parent directory: {parent}")
    if parent.exists():
        st = os.lstat(parent)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise MacosIPCError(f"Unsafe socket parent directory: {parent}")
        if sys.platform != "win32":
            if st.st_mode & 0o022:
                raise MacosIPCError(
                    f"Socket parent directory must not be group/world-writable: {parent}"
                )
            if (require_root_owner or os.geteuid() == 0) and st.st_uid != 0:
                raise MacosIPCError(f"Socket parent directory must be owned by root: {parent}")


class MacosUdsServer:
    """Hardened macOS AF_UNIX RPC server enforcing LOCAL_PEERCRED and allowlisted RPC schema."""

    def __init__(
        self,
        backend: PlatformBackend,
        *,
        socket_path: Path | None = None,
        verify_peer_fn: Callable[[int, int], tuple[bool, str]] = verify_macos_peer_cred,
        peer_cred_fn: Callable[[socket.socket], tuple[int, int]] = _read_macos_local_peercred,
    ) -> None:
        self.backend = backend
        self.socket_path = (
            socket_path if socket_path is not None else get_daemon_socket_path(platform="darwin")
        )
        self._verify_peer = verify_peer_fn
        self._get_peer_cred = peer_cred_fn
        self._stop_event = threading.Event()
        self._srv_sock: socket.socket | None = None

    def dispatch_request(self, raw: Any) -> dict[str, Any]:
        req_id = raw.get("id", "") if isinstance(raw, dict) else ""
        try:
            req = validate_rpc_request(raw, target_os="darwin")
        except IPCValidationError as exc:
            return {
                "id": str(req_id),
                "ok": False,
                "error": str(exc),
                "error_type": "IPCValidationError",
            }
        try:
            method_name = "set_dns_leak_guard" if req.method == "set_smhnr" else req.method
            params = dict(req.params)
            if method_name == "sync_timezone" and "win_tz_id" in params:
                params["tz_id"] = params.pop("win_tz_id")
            if method_name == "set_location_guard" and "disable_tzautoupdate" in params:
                params["disable_auto_timezone"] = params.pop("disable_tzautoupdate")
            if method_name in ("set_kill_switch", "set_ipv6_guard") and "vpn_luid" in params:
                params["vpn_interface"] = params.pop("vpn_luid")
            method_fn = getattr(self.backend, method_name)
            result = method_fn(**params)
            return {"id": req.request_id, "ok": True, "result": result}
        except Exception as exc:
            return {
                "id": req.request_id,
                "ok": False,
                "error": str(exc),
                "error_type": type(exc).__name__,
            }

    def _handle_client(self, conn: socket.socket) -> None:
        try:
            uid, pid = self._get_peer_cred(conn)
            ok, reason = self._verify_peer(uid, pid)
            if not ok:
                logger.warning("MacosUdsServer rejected client: %s", reason)
                err_resp = {
                    "id": "",
                    "ok": False,
                    "error": reason,
                    "error_type": "PermissionError",
                }
                with contextlib.suppress(OSError):
                    conn.sendall(encode_frame(err_resp))
                return

            raw = decode_frame(lambda n: _recv_exact(conn, n))
            resp = self.dispatch_request(raw)
        except (EOFError, OSError, TimeoutError, MacosIPCError) as exc:
            logger.debug("MacosUdsServer client connection ended cleanly/early: %s", exc)
            return
        except IPCValidationError as exc:
            resp = {
                "id": "",
                "ok": False,
                "error": str(exc),
                "error_type": "IPCValidationError",
            }
        with contextlib.suppress(OSError):
            conn.sendall(encode_frame(resp))

    def serve_forever(self) -> None:
        if sys.platform == "win32":
            raise RuntimeError("MacosUdsServer requires POSIX AF_UNIX sockets.")
        af_unix = getattr(socket, "AF_UNIX", 1)
        _assert_safe_macos_socket_dir(self.socket_path)
        self.socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        os.chmod(self.socket_path.parent, 0o755)  # noqa: S103
        if self.socket_path.exists():
            st = os.lstat(self.socket_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode):
                raise MacosIPCError(f"Refusing to unlink non-socket path: {self.socket_path}")
            with socket.socket(af_unix, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.25)
                try:
                    probe.connect(str(self.socket_path))
                except OSError:
                    self.socket_path.unlink()
                else:
                    raise MacosIPCError(
                        f"Another veil-daemon is already listening on {self.socket_path}"
                    )

        srv = socket.socket(af_unix, socket.SOCK_STREAM)
        self._srv_sock = srv
        try:
            srv.bind(str(self.socket_path))
            # Unprivileged Menu Bar app connects; LOCAL_PEERCRED enforces root or /dev/console.
            os.chmod(self.socket_path, 0o666)  # noqa: S103
            srv.listen(8)
            srv.settimeout(0.5)
            while not self._stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    if self._stop_event.is_set():
                        break
                    continue
                with conn:
                    conn.settimeout(5.0)
                    try:
                        self._handle_client(conn)
                    except (OSError, TimeoutError) as exc:
                        logger.debug("MacosUdsServer client I/O error: %s", exc)
        finally:
            with contextlib.suppress(OSError):
                srv.close()
            self._srv_sock = None
            with contextlib.suppress(OSError):
                if self.socket_path.exists() and not self.socket_path.is_symlink():
                    self.socket_path.unlink()

    def stop(self) -> None:
        self._stop_event.set()
        srv = self._srv_sock
        if srv is not None:
            with contextlib.suppress(OSError):
                srv.close()


def _macos_uds_exchange(socket_path: Path, payload: bytes, timeout_sec: float) -> bytes:
    if sys.platform == "win32":
        raise MacosDaemonUnavailableError("macOS UDS unavailable on Windows.")
    _assert_safe_macos_socket_dir(socket_path, require_root_owner=True)
    af_unix = getattr(socket, "AF_UNIX", 1)
    try:
        with socket.socket(af_unix, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout_sec)
            sock.connect(str(socket_path))
            peer_uid, _peer_pid = _read_macos_local_peercred(sock)
            ok, reason = verify_macos_daemon_peer_uid(peer_uid)
            if not ok:
                raise MacosIPCError(reason)
            sock.sendall(payload)
            resp_dict = decode_frame(lambda n: _recv_exact(sock, n))
            return encode_frame(resp_dict)
    except MacosIPCError:
        raise
    except OSError as exc:
        raise MacosDaemonUnavailableError(
            f"Veil macOS LaunchDaemon socket unavailable at {socket_path}: {exc}"
        ) from exc


class MacosUdsClient:
    """Unprivileged PlatformBackend client talking to macOS LaunchDaemon over AF_UNIX."""

    def __init__(
        self,
        *,
        socket_path: Path | None = None,
        timeout_sec: float = 20.0,
        exchange_fn: Callable[[Path, bytes, float], bytes] | None = None,
    ) -> None:
        self.socket_path = (
            socket_path if socket_path is not None else get_daemon_socket_path(platform="darwin")
        )
        self.timeout_sec = timeout_sec
        self._exchange = exchange_fn if exchange_fn is not None else _macos_uds_exchange

    @property
    def capabilities(self) -> PlatformCapabilities:
        return MACOS_CAPABILITIES

    def _call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = uuid.uuid4().hex[:16]
        frame = encode_frame({"id": req_id, "method": method, "params": params or {}})
        resp_bytes = self._exchange(self.socket_path, frame, self.timeout_sec)
        offset = 0

        def _read_exact(n: int) -> bytes:
            nonlocal offset
            chunk = resp_bytes[offset : offset + n]
            offset += n
            return chunk

        resp = decode_frame(_read_exact)
        if not resp.get("ok"):
            err_type = str(resp.get("error_type", "RuntimeError"))
            err_msg = str(resp.get("error", "Unknown Veil macOS daemon error"))
            if err_type == "PermissionError":
                raise PermissionError(err_msg)
            raise MacosIPCError(f"{err_type}: {err_msg}")
        result = resp.get("result")
        return dict(result) if isinstance(result, dict) else {"value": result}

    def get_status(self) -> dict[str, Any]:
        return self._call("get_status")

    def sync_timezone(self, tz_id: str, *, country_code: str = "") -> dict[str, Any]:
        params: dict[str, Any] = {"tz_id": tz_id}
        if country_code:
            params["country_code"] = country_code
        return self._call("sync_timezone", params)

    def restore_timezone(self) -> dict[str, Any]:
        return self._call("restore_timezone")

    def set_hosts_blocker(self, enabled: bool) -> dict[str, Any]:
        return self._call("set_hosts_blocker", {"enabled": enabled})

    def set_browser_policies(
        self, enabled: bool, options: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return self._call("set_browser_policies", {"enabled": enabled, "options": options})

    def set_dns_leak_guard(self, enabled: bool) -> dict[str, Any]:
        return self._call("set_dns_leak_guard", {"enabled": enabled})

    def set_location_guard(
        self, enabled: bool, *, disable_auto_timezone: bool = False
    ) -> dict[str, Any]:
        return self._call(
            "set_location_guard",
            {"enabled": enabled, "disable_auto_timezone": disable_auto_timezone},
        )

    def set_webrtc_udp_block(self, enabled: bool) -> dict[str, Any]:
        return self._call("set_webrtc_udp_block", {"enabled": enabled})

    def set_ipv6_guard(
        self,
        enabled: bool,
        *,
        allow_tunneled_v6: bool = True,
        vpn_interface: str | int | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"enabled": enabled, "allow_tunneled_v6": allow_tunneled_v6}
        if vpn_interface is not None:
            params["vpn_interface"] = vpn_interface
        return self._call("set_ipv6_guard", params)

    def set_kill_switch(
        self,
        enabled: bool,
        *,
        lan_exclusion: bool = True,
        vpn_interface: str | int | None = None,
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
        if vpn_interface is not None:
            params["vpn_interface"] = vpn_interface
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


def is_macos_daemon_available(socket_path: Path | None = None) -> bool:
    """Return True if the root-owned macOS LaunchDaemon socket accepts connections."""
    if sys.platform != "darwin":
        return False
    target = socket_path if socket_path is not None else get_daemon_socket_path(platform="darwin")
    try:
        _assert_safe_macos_socket_dir(target, require_root_owner=True)
    except MacosIPCError:
        return False
    if not target.exists():
        return False
    af_unix = getattr(socket, "AF_UNIX", 1)
    try:
        with socket.socket(af_unix, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            sock.connect(str(target))
            peer_uid, _peer_pid = _read_macos_local_peercred(sock)
            ok, _ = verify_macos_daemon_peer_uid(peer_uid)
            return ok
    except OSError:
        return False
