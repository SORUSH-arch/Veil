"""Linux event-driven route (AF_NETLINK) and sleep/wake (logind) network monitor."""

from __future__ import annotations

import contextlib
import logging
import os
import select
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from backends.linux.runner import (
    parse_proc_net_route_default_ifaces,
    resolve_trusted_linux_binary,
)
from core.net_events_base import BaseNetworkMonitor

logger = logging.getLogger(__name__)

NETLINK_ROUTE = 0
RTMGRP_LINK = 1
RTMGRP_IPV4_IFADDR = 0x10
RTMGRP_IPV4_ROUTE = 0x40
RTMGRP_IPV6_IFADDR = 0x100
RTMGRP_IPV6_ROUTE = 0x400
_NETLINK_GROUPS = (
    RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE
)


def parse_logind_prepare_for_sleep_line(line: str) -> bool | None:
    """Parse `gdbus monitor` PrepareForSleep signal lines: True=sleeping, False=resumed."""
    if "PrepareForSleep" not in line:
        return None
    low = line.lower()
    if "(false" in low:
        return False
    if "(true" in low:
        return True
    return None


def get_linux_default_adapter_key(*, proc_net_route: Path = Path("/proc/net/route")) -> str:
    """Return the active default-route Linux interface key (e.g. 'if-wg0' or 'default')."""
    if proc_net_route.is_file():
        try:
            defaults = parse_proc_net_route_default_ifaces(
                proc_net_route.read_text(encoding="utf-8", errors="replace")
            )
            if defaults:
                return f"if-{defaults[0]}"
        except OSError:
            pass
    return "default"


class LinuxNetworkMonitor(BaseNetworkMonitor):
    """Listens on AF_NETLINK (NETLINK_ROUTE) with wakeup pipe for clean shutdown."""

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
        self._nl_thread: threading.Thread | None = None
        self._sleep_thread: threading.Thread | None = None
        self._sleep_proc: subprocess.Popen[str] | None = None

    def _start_os_hooks(self) -> None:
        if sys.platform != "linux":
            return
        self._stop_event.clear()
        try:
            self._wake_r, self._wake_w = os.pipe()
        except OSError as exc:
            logger.warning("Failed to create LinuxNetlink wakeup pipe: %s", exc)
            return
        self._nl_thread = threading.Thread(
            target=self._netlink_loop,
            name="veil-linux-netlink",
            daemon=True,
        )
        self._nl_thread.start()
        self._sleep_thread = threading.Thread(
            target=self._logind_sleep_loop,
            name="veil-linux-logind-sleep",
            daemon=True,
        )
        self._sleep_thread.start()

    def _logind_sleep_loop(self) -> None:
        try:
            gdbus = resolve_trusted_linux_binary("gdbus")
            proc = subprocess.Popen(  # noqa: S603
                [
                    str(gdbus),
                    "monitor",
                    "--system",
                    "--dest",
                    "org.freedesktop.login1",
                    "--object-path",
                    "/org/freedesktop/login1",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            self._sleep_proc = proc
        except (OSError, FileNotFoundError) as exc:
            logger.debug("gdbus logind sleep monitor unavailable: %s", exc)
            return

        try:
            if proc.stdout is None:
                return
            for line in proc.stdout:
                if self._stop_event.is_set():
                    break
                state = parse_logind_prepare_for_sleep_line(line)
                if state is False:
                    self.notify_wake_event()
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                proc.terminate()
                proc.wait(timeout=1.0)
            self._sleep_proc = None

    def _netlink_loop(self) -> None:
        af_netlink = getattr(socket, "AF_NETLINK", None)
        if af_netlink is None or self._wake_r is None:
            return
        try:
            sock = socket.socket(af_netlink, socket.SOCK_RAW, NETLINK_ROUTE)
            sock.bind((0, _NETLINK_GROUPS))
            sock.setblocking(False)
        except OSError as exc:
            logger.warning("Failed to bind Linux AF_NETLINK socket: %s", exc)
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
                            self.notify_route_event("netlink_route_change")
        finally:
            with contextlib.suppress(OSError):
                sock.close()

    def _stop_os_hooks(self) -> None:
        self._stop_event.set()
        if self._sleep_proc is not None:
            with contextlib.suppress(OSError):
                self._sleep_proc.terminate()
        if self._wake_w is not None:
            with contextlib.suppress(OSError):
                os.write(self._wake_w, b"x")
        if self._nl_thread is not None and self._nl_thread.is_alive():
            self._nl_thread.join(timeout=1.5)
        self._nl_thread = None
        if self._sleep_thread is not None and self._sleep_thread.is_alive():
            self._sleep_thread.join(timeout=1.5)
        self._sleep_thread = None
        for attr in ("_wake_r", "_wake_w"):
            fd = getattr(self, attr)
            if fd is not None:
                setattr(self, attr, None)
                with contextlib.suppress(OSError):
                    os.close(fd)
