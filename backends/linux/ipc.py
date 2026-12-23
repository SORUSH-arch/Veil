"""Hardened Linux Unix Domain Socket IPC server and client with kernel SO_PEERCRED auth."""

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
from core.platform_protocol import LINUX_CAPABILITIES, PlatformBackend, PlatformCapabilities

logger = logging.getLogger(__name__)

# Linux SO_PEERCRED socket option number (17 on x86_64/arm64).
SO_PEERCRED_FALLBACK = 17


class LinuxIPCError(RuntimeError):
    """Raised when Linux UDS transport or peer credential verification fails."""


class LinuxDaemonUnavailableError(LinuxIPCError):
    """Raised when the Linux Veil daemon Unix Domain Socket is unreachable."""


def parse_logind_active_graphical_uids(
    sessions_dir: Path = Path("/run/systemd/sessions"),
) -> set[int]:
    """Return UIDs owning an active local graphical (wayland/x11) systemd-logind session."""
    active_uids: set[int] = set()
    if not sessions_dir.is_dir():
        return active_uids
    for entry in sessions_dir.iterdir():
        if (
            not entry.is_file()
            or entry.is_symlink()
            or entry.name.startswith(".")
            or entry.name.endswith(".ref")
        ):
            continue
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(entry), flags)
            with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        kv: dict[str, str] = {}
        for line in text.splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        # systemd-logind session_save() writes REMOTE=0/1; loginctl prints no/yes.
        # Require CLASS=user so display-manager greeters (CLASS=greeter) cannot call daemon RPCs.
        if (
            kv.get("STATE") == "active"
            and kv.get("TYPE") in ("wayland", "x11")
            and kv.get("REMOTE", "0").lower() in ("0", "no", "false")
            and kv.get("CLASS", "user") == "user"
            and kv.get("UID", "").isdigit()
        ):
            active_uids.add(int(kv["UID"]))
    return active_uids


def verify_linux_peer_cred(
    pid: int,
    uid: int,
    gid: int,
    *,
    active_session_uids_fn: Callable[[], set[int]] = parse_logind_active_graphical_uids,
) -> tuple[bool, str]:
    """Enforce root OR active local graphical logind session UID (reject remote SSH/daemons)."""
    del gid
    if pid <= 0 or uid < 0:
        return False, f"Invalid peer credentials pid={pid} uid={uid}"
    if uid == 0:
        return True, "root"
    allowed_uids = active_session_uids_fn()
    if uid in allowed_uids:
        return True, f"active_local_graphical_uid={uid}"
    return (
        False,
        f"Rejected UID {uid} (pid={pid}): not root and no active local graphical logind session.",
    )


def _read_linux_so_peercred(conn: socket.socket) -> tuple[int, int, int]:
    opt = int(getattr(socket, "SO_PEERCRED", SO_PEERCRED_FALLBACK))
    raw = conn.getsockopt(socket.SOL_SOCKET, opt, struct.calcsize("3i"))
    pid, uid, gid = struct.unpack("3i", raw)
    return int(pid), int(uid), int(gid)


def _recv_exact(conn: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = conn.recv(count - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _assert_safe_socket_dir(sock_path: Path, *, require_root_owner: bool = False) -> None:
    parent = sock_path.parent
    if parent.is_symlink():
        raise LinuxIPCError(f"Refusing symlinked socket parent directory: {parent}")
    if sock_path.is_symlink():
        raise LinuxIPCError(f"Refusing symlinked socket path: {sock_path}")
    if parent.exists():
        st = os.lstat(parent)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise LinuxIPCError(f"Unsafe socket parent directory: {parent}")
        if sys.platform != "win32":
            if st.st_mode & 0o022:
                raise LinuxIPCError(
                    f"Socket parent directory must not be group/world-writable: {parent}"
                )
            if (require_root_owner or os.geteuid() == 0) and st.st_uid != 0:
                raise LinuxIPCError(f"Socket parent directory must be owned by root: {parent}")


class LinuxUdsServer:
    """Hardened AF_UNIX RPC server verifying kernel SO_PEERCRED and allowlisted RPC schemas."""

    def __init__(
        self,
        backend: PlatformBackend,
        *,
        socket_path: Path | None = None,
        verify_peer_fn: Callable[[int, int, int], tuple[bool, str]] = verify_linux_peer_cred,
        peer_cred_fn: Callable[[socket.socket], tuple[int, int, int]] = _read_linux_so_peercred,
    ) -> None:
        self.backend = backend
        self.socket_path = (
            socket_path if socket_path is not None else get_daemon_socket_path(platform="linux")
        )
        self._verify_peer = verify_peer_fn
        self._get_peer_cred = peer_cred_fn
        self._stop_event = threading.Event()
        self._srv_sock: socket.socket | None = None

    def dispatch_request(self, raw: Any) -> dict[str, Any]:
        req_id = raw.get("id", "") if isinstance(raw, dict) else ""
        try:
            req = validate_rpc_request(raw, target_os="linux")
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
            pid, uid, gid = self._get_peer_cred(conn)
            ok, reason = self._verify_peer(pid, uid, gid)
            if not ok:
                logger.warning("LinuxUdsServer rejected client: %s", reason)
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
        except EOFError:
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
            raise RuntimeError("LinuxUdsServer requires POSIX AF_UNIX sockets.")
        af_unix = getattr(socket, "AF_UNIX", 1)
        _assert_safe_socket_dir(self.socket_path)
        self.socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        os.chmod(self.socket_path.parent, 0o755)  # noqa: S103
        if self.socket_path.exists():
            st = os.lstat(self.socket_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode):
                raise LinuxIPCError(f"Refusing to unlink non-socket path: {self.socket_path}")
            # Refuse to hijack an already-running veil-daemon socket.
            with socket.socket(af_unix, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.25)
                try:
                    probe.connect(str(self.socket_path))
                except OSError:
                    self.socket_path.unlink()
                else:
                    raise LinuxIPCError(
                        f"Another veil-daemon is already listening on {self.socket_path}"
                    )

        srv = socket.socket(af_unix, socket.SOCK_STREAM)
        self._srv_sock = srv
        try:
            srv.bind(str(self.socket_path))
            # Unprivileged local GUI connects to /run/veil/veil.sock; kernel SO_PEERCRED
            # enforces root or active local graphical logind UID on every accept().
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
                    self._handle_client(conn)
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


def verify_linux_daemon_peer_uid(uid: int) -> tuple[bool, str]:
    """Verify the connected daemon peer owns UID 0 (root) to prevent socket squatting."""
    if uid == 0:
        return True, "root"
    return False, f"Refusing spoofed Veil daemon socket owned by non-root UID {uid}"


def _posix_uds_exchange(socket_path: Path, payload: bytes, timeout_sec: float) -> bytes:
    if sys.platform == "win32":
        raise LinuxDaemonUnavailableError("POSIX UDS unavailable on Windows.")
    _assert_safe_socket_dir(socket_path, require_root_owner=True)
    af_unix = getattr(socket, "AF_UNIX", 1)
    try:
        with socket.socket(af_unix, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout_sec)
            sock.connect(str(socket_path))
            _pid, peer_uid, _gid = _read_linux_so_peercred(sock)
            ok, reason = verify_linux_daemon_peer_uid(peer_uid)
            if not ok:
                raise LinuxIPCError(reason)
            sock.sendall(payload)
            resp_dict = decode_frame(lambda n: _recv_exact(sock, n))
            return encode_frame(resp_dict)
    except LinuxIPCError:
        raise
    except OSError as exc:
        raise LinuxDaemonUnavailableError(
            f"Veil Linux daemon socket unavailable at {socket_path}: {exc}"
        ) from exc


class LinuxUdsClient:
    """Unprivileged PlatformBackend client talking to veil-daemon over AF_UNIX."""

    def __init__(
        self,
        *,
        socket_path: Path | None = None,
        timeout_sec: float = 20.0,
        exchange_fn: Callable[[Path, bytes, float], bytes] | None = None,
    ) -> None:
        self.socket_path = (
            socket_path if socket_path is not None else get_daemon_socket_path(platform="linux")
        )
        self.timeout_sec = timeout_sec
        self._exchange = exchange_fn if exchange_fn is not None else _posix_uds_exchange

    @property
    def capabilities(self) -> PlatformCapabilities:
        return LINUX_CAPABILITIES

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
            err_msg = str(resp.get("error", "Unknown Veil Linux daemon error"))
            if err_type == "PermissionError":
                raise PermissionError(err_msg)
            raise LinuxIPCError(f"{err_type}: {err_msg}")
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


def is_linux_daemon_available(socket_path: Path | None = None) -> bool:
    """Return True if the root-owned Veil Linux daemon socket accepts connections."""
    if sys.platform == "win32":
        return False
    target = socket_path if socket_path is not None else get_daemon_socket_path(platform="linux")
    try:
        _assert_safe_socket_dir(target, require_root_owner=True)
    except LinuxIPCError:
        return False
    if not target.exists():
        return False
    af_unix = getattr(socket, "AF_UNIX", 1)
    try:
        with socket.socket(af_unix, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            sock.connect(str(target))
            _pid, peer_uid, _gid = _read_linux_so_peercred(sock)
            ok, _ = verify_linux_daemon_peer_uid(peer_uid)
            return ok
    except OSError:
        return False
