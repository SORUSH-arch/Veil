"""macOS event-driven PF_ROUTE network monitor and default adapter key resolver."""

from __future__ import annotations

import contextlib
import logging
import os
import select
import socket
import sys
import threading
import time
from collections.abc import Callable

from backends.macos.runner import (
    MacCommandRunner,
    SubprocessMacCommandRunner,
    parse_default_route_interface,
)
from core.net_events_base import BaseNetworkMonitor

logger = logging.getLogger(__name__)

# macOS sys/socket.h AF_ROUTE / PF_ROUTE = 17
PF_ROUTE_DARWIN = 17


def get_macos_default_adapter_key(*, runner: MacCommandRunner | None = None) -> str:
    """Return active macOS egress interface key (handles split /1 VPN routes via 1.1.1.1)."""
    r = runner if runner is not None else SubprocessMacCommandRunner()
    for target in ("1.1.1.1", "default"):
        try:
            res = r.run("route", ["-n", "get", target], timeout=5.0)
            if res.returncode == 0:
                iface = parse_default_route_interface(res.stdout)
                if iface:
                    return f"if-{iface}"
        except (OSError, FileNotFoundError):
            continue
    return "default"


class MacosNetworkMonitor(BaseNetworkMonitor):
    """Listens on macOS PF_ROUTE routing socket with wakeup pipe for instant clean shutdown."""

    def __init__(
        self,
        on_network_change: Callable[[str], None],
        *,
        debounce_sec: float = 2.0,
        wake_holdoff_sec: float = 5.0,
        proxy_poll_interval_sec: float = 60.0,
        proxy_mode: bool = False,
        enable_os_hooks: bool = True,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        super().__init__(
            on_network_change,
            debounce_sec=debounce_sec,
            wake_holdoff_sec=wake_holdoff_sec,
            proxy_poll_interval_sec=proxy_poll_interval_sec,
            proxy_mode=proxy_mode,
            enable_os_hooks=enable_os_hooks,
            clock=clock,
        )
        self._stop_event = threading.Event()
        self._wake_r: int | None = None
        self._wake_w: int | None = None
        self._route_thread: threading.Thread | None = None

    def _start_os_hooks(self) -> None:
        if sys.platform != "darwin":
            return
        self._stop_event.clear()
        try:
            self._wake_r, self._wake_w = os.pipe()
        except OSError as exc:
            logger.warning("Failed to create macOS PF_ROUTE wakeup pipe: %s", exc)
            return
        self._route_thread = threading.Thread(
            target=self._pf_route_loop,
            name="veil-macos-pf-route",
            daemon=True,
        )
        self._route_thread.start()

    def _pf_route_loop(self) -> None:
        if self._wake_r is None:
            return
        af_route = int(getattr(socket, "AF_ROUTE", PF_ROUTE_DARWIN))
        try:
            sock = socket.socket(af_route, socket.SOCK_RAW, 0)
            sock.setblocking(False)
        except OSError as exc:
            logger.warning("Failed to open macOS PF_ROUTE socket: %s", exc)
            return

        sock_fd = sock.fileno()
        try:
            while not self._stop_event.is_set():
                try:
                    ready, _, _ = select.select([sock_fd, self._wake_r], [], [], 1.0)
                except (OSError, ValueError):
                    break
                if self._wake_r in ready:
                    break
                if sock_fd in ready:
                    with contextlib.suppress(OSError):
                        data = sock.recv(65536)
                        if data:
                            self.notify_route_event("pf_route_change")
        finally:
            with contextlib.suppress(OSError):
                sock.close()

    def _stop_os_hooks(self) -> None:
        self._stop_event.set()
        if self._wake_w is not None:
            with contextlib.suppress(OSError):
                os.write(self._wake_w, b"x")
        if self._route_thread is not None and self._route_thread.is_alive():
            self._route_thread.join(timeout=1.5)
        self._route_thread = None
        for attr in ("_wake_r", "_wake_w"):
            fd = getattr(self, attr)
            if fd is not None:
                setattr(self, attr, None)
                with contextlib.suppress(OSError):
                    os.close(fd)
