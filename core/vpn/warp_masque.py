"""Unlimited Free Cloudflare WARP MASQUE runner backed by MIT Diniboy1123/usque v5.0.0."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from core.paths import get_user_config_dir

DEFAULT_WARP_ENDPOINTS_V4: tuple[str, ...] = ("162.159.198.1", "162.159.198.2")


class WarpMasqueError(RuntimeError):
    """Raised when usque registration or MASQUE SOCKS5 tunnel startup fails."""


def parse_custom_endpoint(raw: str) -> tuple[str, int | None]:
    """Parse an optional custom WARP endpoint ('IP' or 'IP:port' or '[IPv6]:port')."""
    text = raw.strip()
    if not text:
        return "", None
    host = text
    port: int | None = None
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise ValueError(f"Invalid IPv6 endpoint: {raw!r}")
        host = text[1:end]
        rest = text[end + 1 :]
        if rest.startswith(":"):
            port = int(rest[1:])
    elif text.count(":") == 1:
        host_part, port_part = text.rsplit(":", 1)
        if not port_part.isdigit():
            raise ValueError(f"Invalid endpoint port: {raw!r}")
        host = host_part
        port = int(port_part)
    ip_obj = ipaddress.ip_address(host)
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Endpoint port out of range: {port}")
    return str(ip_obj), port


def _find_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _subprocess_creation_flags() -> int:
    if sys.platform == "win32":
        return int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
    return 0


def _restrict_owner_only(path: Path) -> None:
    if sys.platform != "win32":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)


class WarpMasqueRunner:
    """Manages one-time anonymous WARP registration and local usque MASQUE SOCKS5 lifecycle."""

    def __init__(self, config_path: Path | None = None) -> None:
        self.config_path = (
            config_path
            if config_path is not None
            else (get_user_config_dir() / "vpn_warp_config.json")
        )
        self._lock = threading.RLock()
        self._proc: subprocess.Popen[str] | None = None
        self._temp_cfg: Path | None = None
        self._recent_logs: deque[str] = deque(maxlen=25)

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def _read_valid_config(self) -> dict[str, Any] | None:
        if not self.config_path.is_file() or self.config_path.is_symlink():
            return None
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            return None
        if not isinstance(data, dict):
            return None
        if not (
            isinstance(data.get("private_key"), str)
            and data["private_key"].strip()
            and isinstance(data.get("endpoint_pub_key"), str)
            and data["endpoint_pub_key"].strip()
            and (
                isinstance(data.get("endpoint_v4"), str)
                and data["endpoint_v4"].strip()
                or isinstance(data.get("endpoint_h2_v4"), str)
                and data["endpoint_h2_v4"].strip()
            )
        ):
            return None
        return data

    def ensure_registered(self, binary_path: Path, *, timeout_s: float = 25.0) -> dict[str, Any]:
        """Return existing WARP registration or anonymously register a fresh keypair once."""
        existing = self._read_valid_config()
        if existing is not None:
            return existing

        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            with contextlib.suppress(OSError):
                os.chmod(self.config_path.parent, 0o700)

        cmd = [
            str(binary_path),
            "-c",
            str(self.config_path),
            "register",
            "-a",
            "-n",
            "Veil",
        ]
        try:
            res = subprocess.run(  # noqa: S603
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
                creationflags=_subprocess_creation_flags(),
            )
        except subprocess.TimeoutExpired as exc:
            raise WarpMasqueError(
                "Timed out registering anonymous Cloudflare WARP device (25s). "
                "Check internet access or try again."
            ) from exc
        except OSError as exc:
            raise WarpMasqueError(f"Could not start usque binary: {exc}") from exc

        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "").strip().splitlines()
            tail = detail[-1] if detail else f"exit code {res.returncode}"
            raise WarpMasqueError(f"Cloudflare WARP registration failed: {tail}")

        _restrict_owner_only(self.config_path)
        parsed = self._read_valid_config()
        if parsed is None:
            raise WarpMasqueError("Cloudflare WARP registration completed without a valid config.")
        return parsed

    def extract_pinned_endpoints(
        self, cfg: dict[str, Any], *, custom_endpoint: str = ""
    ) -> tuple[str, ...]:
        """Collect IPv4 endpoints that must bypass Kill Switch so MASQUE stays reachable."""
        pinned: list[str] = []
        if custom_endpoint.strip():
            with contextlib.suppress(ValueError):
                ep_ip, _ = parse_custom_endpoint(custom_endpoint)
                if ep_ip and ":" not in ep_ip:
                    pinned.append(ep_ip)
        for key in ("endpoint_v4", "endpoint_h2_v4"):
            val = cfg.get(key)
            if isinstance(val, str) and val.strip():
                with contextlib.suppress(ValueError):
                    ip_obj = ipaddress.ip_address(val.strip())
                    if isinstance(ip_obj, ipaddress.IPv4Address) and str(ip_obj) not in pinned:
                        pinned.append(str(ip_obj))
        for fallback_ip in DEFAULT_WARP_ENDPOINTS_V4:
            if fallback_ip not in pinned:
                pinned.append(fallback_ip)
        return tuple(pinned)

    def _prepare_runtime_config(
        self, cfg: dict[str, Any], custom_endpoint: str
    ) -> tuple[Path, int | None]:
        cleaned = custom_endpoint.strip()
        if not cleaned:
            return self.config_path, None
        ep_ip, ep_port = parse_custom_endpoint(cleaned)
        patched = dict(cfg)
        if ":" in ep_ip:
            patched["endpoint_v6"] = ep_ip
            patched["endpoint_h2_v6"] = ep_ip
        else:
            patched["endpoint_v4"] = ep_ip
            patched["endpoint_h2_v4"] = ep_ip
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.config_path.parent),
            prefix=".veil_warp_rt_",
            suffix=".json",
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            if sys.platform != "win32":
                with contextlib.suppress(OSError):
                    os.fchmod(fh.fileno(), 0o600)
            json.dump(patched, fh, indent=2)
        _restrict_owner_only(tmp_path)
        self._temp_cfg = tmp_path
        return tmp_path, ep_port

    def start_socks(
        self,
        binary_path: Path,
        *,
        force_http2: bool = False,
        custom_endpoint: str = "",
        startup_timeout_s: float = 5.0,
    ) -> tuple[int, str, tuple[str, ...]]:
        """Start local usque SOCKS5 proxy on 127.0.0.1 and wait until listening."""
        with self._lock:
            self.stop()
            cfg = self.ensure_registered(binary_path)
            effective_cfg, custom_port = self._prepare_runtime_config(cfg, custom_endpoint)
            pinned = self.extract_pinned_endpoints(cfg, custom_endpoint=custom_endpoint)
            port = _find_free_loopback_port()

            cmd = [
                str(binary_path),
                "-c",
                str(effective_cfg),
                "socks",
                "-b",
                "127.0.0.1",
                "-p",
                str(port),
                "--always-reconnect",
                "-d",
                "1.1.1.1",
                "-d",
                "1.0.0.1",
            ]
            if force_http2:
                cmd.append("--http2")
            if custom_port is not None:
                cmd.extend(["-P", str(custom_port)])

            self._recent_logs.clear()
            try:
                proc = subprocess.Popen(  # noqa: S603
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    creationflags=_subprocess_creation_flags(),
                )
            except OSError as exc:
                self._cleanup_temp_cfg()
                raise WarpMasqueError(f"Failed to launch usque socks: {exc}") from exc

            self._proc = proc
            if proc.stdout is not None:
                threading.Thread(
                    target=self._drain_output,
                    args=(proc.stdout,),
                    name="VeilUsqueLogDrain",
                    daemon=True,
                ).start()

        deadline = time.monotonic() + startup_timeout_s
        ready = False
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                    ready = True
                    break
            except OSError:
                time.sleep(0.1)

        if not ready:
            tail = " | ".join(list(self._recent_logs)[-3:])
            self.stop()
            raise WarpMasqueError(
                f"WARP MASQUE proxy failed to start on 127.0.0.1:{port}"
                + (f" ({tail})" if tail else "")
            )

        transport_label = "HTTP/2 TCP" if force_http2 else "HTTP/3 QUIC"
        return port, transport_label, pinned

    def _drain_output(self, stream: Any) -> None:
        try:
            for line in stream:
                cleaned = str(line).strip()
                if cleaned:
                    self._recent_logs.append(cleaned[:240])
        except Exception:  # noqa: S110
            pass

    def _cleanup_temp_cfg(self) -> None:
        tmp = self._temp_cfg
        self._temp_cfg = None
        if tmp is not None:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)

    def stop(self) -> None:
        with self._lock:
            proc = self._proc
            self._proc = None
        if proc is not None:
            if proc.poll() is None:
                with contextlib.suppress(Exception):
                    proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(Exception):
                        proc.kill()
                    with contextlib.suppress(Exception):
                        proc.wait(timeout=1.0)
            if proc.stdout is not None:
                with contextlib.suppress(Exception):
                    proc.stdout.close()
        self._cleanup_temp_cfg()
