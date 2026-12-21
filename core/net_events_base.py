"""OS-agnostic base network/wake/proxy monitor with trailing-edge debounce and hold-off."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable

logger = logging.getLogger(__name__)


class BaseNetworkMonitor:
    """Coalesces OS route/address hooks, sleep-wake hold-off, and adaptive proxy polling."""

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
        self._callback = on_network_change
        self.debounce_sec = debounce_sec
        self.wake_holdoff_sec = wake_holdoff_sec
        self.proxy_poll_interval_sec = proxy_poll_interval_sec
        self._proxy_mode = proxy_mode
        self._enable_os_hooks = enable_os_hooks
        self._clock = clock

        self._lock = threading.RLock()
        self._stopped = False
        self._started = False
        self._debounce_timer: threading.Timer | None = None
        self._proxy_poll_timer: threading.Timer | None = None
        self._wake_holdoff_until: float = 0.0
        self._pending_reason: str = "route_change"

    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            self._stopped = False
            self._started = True
            if self._enable_os_hooks:
                self._start_os_hooks()
            if self._proxy_mode:
                self._schedule_proxy_poll_unlocked()

    def _start_os_hooks(self) -> None:
        """Override in OS-specific subclasses to attach route/power/proxy listeners."""

    def _stop_os_hooks(self) -> None:
        """Override in OS-specific subclasses to detach route/power/proxy listeners."""

    def notify_route_event(self, reason: str = "route_change") -> None:
        """Record an OS route/interface flap and schedule a trailing-edge debounced dispatch."""
        with self._lock:
            if self._stopped:
                return
            now = self._clock()
            delay = self.debounce_sec
            if now < self._wake_holdoff_until:
                delay = max(delay, self._wake_holdoff_until - now)
            self._pending_reason = reason
            self._reschedule_debounce_unlocked(delay)

    def notify_wake_event(self) -> None:
        """Enforce wake hold-off window so VPN/Wi-Fi settles before querying exit IP."""
        with self._lock:
            if self._stopped:
                return
            self._wake_holdoff_until = self._clock() + self.wake_holdoff_sec
            self._pending_reason = "wake_resume"
            self._reschedule_debounce_unlocked(self.wake_holdoff_sec)

    def notify_proxy_registry_change(self) -> None:
        """Schedule a debounced refresh when OS system proxy configuration changes."""
        self.notify_route_event("proxy_registry_change")

    def notify_proxy_change(self) -> None:
        """Cross-OS alias for system proxy change events."""
        self.notify_route_event("proxy_change")

    def set_proxy_mode(self, enabled: bool) -> None:
        """Toggle adaptive low-frequency polling for local SOCKS5/HTTP proxy mode."""
        with self._lock:
            self._proxy_mode = enabled
            if self._proxy_poll_timer is not None:
                self._proxy_poll_timer.cancel()
                self._proxy_poll_timer = None
            if enabled and self._started and not self._stopped:
                self._schedule_proxy_poll_unlocked()

    def _reschedule_debounce_unlocked(self, delay: float) -> None:
        if self._debounce_timer is not None:
            self._debounce_timer.cancel()
        timer = threading.Timer(max(0.0, delay), self._fire_debounced)
        timer.daemon = True
        self._debounce_timer = timer
        timer.start()

    def _fire_debounced(self) -> None:
        with self._lock:
            if self._stopped:
                return
            reason = self._pending_reason
            self._debounce_timer = None
        try:
            self._callback(reason)
        except Exception as exc:
            logger.debug("Network change callback failed: %s", exc)

    def _schedule_proxy_poll_unlocked(self) -> None:
        timer = threading.Timer(self.proxy_poll_interval_sec, self._fire_proxy_poll)
        timer.daemon = True
        self._proxy_poll_timer = timer
        timer.start()

    def _fire_proxy_poll(self) -> None:
        with self._lock:
            if self._stopped or not self._proxy_mode:
                return
            self._schedule_proxy_poll_unlocked()
        try:
            self._callback("proxy_poll")
        except Exception as exc:
            logger.debug("Proxy poll callback failed: %s", exc)

    def stop(self) -> None:
        """Cancel timers and unregister all OS notification hooks."""
        with self._lock:
            self._stopped = True
            self._started = False
            if self._debounce_timer is not None:
                self._debounce_timer.cancel()
                self._debounce_timer = None
            if self._proxy_poll_timer is not None:
                self._proxy_poll_timer.cancel()
                self._proxy_poll_timer = None
        self._stop_os_hooks()
