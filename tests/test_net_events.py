"""Unit tests for core.net_events hybrid route debouncing, wake hold-off, and proxy polling."""

from __future__ import annotations

import sys
import threading
import time

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only module tests", allow_module_level=True)

from core.net_events import HybridNetworkMonitor


def test_route_flap_burst_coalesces_into_single_callback() -> None:
    events: list[str] = []
    fired = threading.Event()

    def on_change(reason: str) -> None:
        events.append(reason)
        fired.set()

    mon = HybridNetworkMonitor(
        on_change,
        debounce_sec=0.08,
        wake_holdoff_sec=0.2,
        proxy_poll_interval_sec=60.0,
        enable_os_hooks=False,
    )
    mon.start()
    try:
        for _ in range(25):
            mon.notify_route_event("route_change")
            time.sleep(0.005)
        assert fired.wait(timeout=1.0)
        time.sleep(0.15)
        assert events == ["route_change"]
    finally:
        mon.stop()


def test_wake_holdoff_delays_lookup_past_vpn_settle_window() -> None:
    timestamps: list[float] = []
    fired = threading.Event()
    t0 = time.monotonic()

    def on_change(_reason: str) -> None:
        timestamps.append(time.monotonic() - t0)
        fired.set()

    mon = HybridNetworkMonitor(
        on_change,
        debounce_sec=0.05,
        wake_holdoff_sec=0.22,
        enable_os_hooks=False,
    )
    mon.start()
    try:
        mon.notify_wake_event()
        # A route flap immediately after wake must NOT fire earlier than wake_holdoff_sec!
        mon.notify_route_event("route_change")
        assert fired.wait(timeout=1.5)
        assert timestamps[0] >= 0.18
    finally:
        mon.stop()


def test_proxy_mode_fires_adaptive_polls_without_os_route_events() -> None:
    reasons: list[str] = []
    got_two = threading.Event()

    def on_change(reason: str) -> None:
        reasons.append(reason)
        if len(reasons) >= 2:
            got_two.set()

    mon = HybridNetworkMonitor(
        on_change,
        debounce_sec=0.05,
        proxy_poll_interval_sec=0.06,
        proxy_mode=False,
        enable_os_hooks=False,
    )
    mon.start()
    try:
        mon.set_proxy_mode(True)
        assert got_two.wait(timeout=1.5)
        assert all(r == "proxy_poll" for r in reasons)
    finally:
        mon.stop()
