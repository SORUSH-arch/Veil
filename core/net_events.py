"""Hybrid event-driven Windows network, Modern Standby wake, and proxy change monitor."""

from __future__ import annotations

import contextlib
import ctypes
import logging
import socket
import struct
import sys
import threading
import time
from collections.abc import Callable
from typing import Any

from core.net_events_base import BaseNetworkMonitor

if sys.platform == "win32":
    import winreg
else:
    winreg: Any = None

AF_UNSPEC = 0
AF_INET = 2
DEVICE_NOTIFY_CALLBACK = 2
PBT_APMRESUMEAUTOMATIC = 18
PBT_APMRESUMESUSPEND = 7
REG_NOTIFY_CHANGE_LAST_SET = 0x00000004
INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

logger = logging.getLogger(__name__)


class _SOCKADDR_IN(ctypes.Structure):
    _fields_ = [
        ("sin_family", ctypes.c_uint16),
        ("sin_port", ctypes.c_uint16),
        ("sin_addr", ctypes.c_uint32),
        ("sin_zero", ctypes.c_char * 8),
    ]


class _DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS(ctypes.Structure):
    _fields_ = [
        ("Callback", ctypes.c_void_p),
        ("Context", ctypes.c_void_p),
    ]


if sys.platform == "win32":
    _ROUTE_CB: Any = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32)
    _POWER_CB: Any = ctypes.WINFUNCTYPE(
        ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p
    )
else:
    _ROUTE_CB = None
    _POWER_CB = None


def get_active_default_adapter_key() -> str:
    """Return active default-route interface index key via iphlpapi!GetBestInterfaceEx."""
    if sys.platform != "win32":
        return "default"
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
        iphlpapi.GetBestInterfaceEx.argtypes = [
            ctypes.POINTER(_SOCKADDR_IN),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        iphlpapi.GetBestInterfaceEx.restype = ctypes.c_uint32
        addr = _SOCKADDR_IN()
        addr.sin_family = AF_INET
        addr.sin_port = 0
        addr.sin_addr = struct.unpack("<I", socket.inet_aton("1.1.1.1"))[0]
        if_idx = ctypes.c_uint32(0)
        rc = int(iphlpapi.GetBestInterfaceEx(ctypes.byref(addr), ctypes.byref(if_idx)))
        if rc == 0 and if_idx.value > 0:
            return f"if-{if_idx.value}"
    except (OSError, AttributeError):
        pass
    return "default"


class HybridNetworkMonitor(BaseNetworkMonitor):
    """Coalesces OS route/address hooks, Modern Standby wake hold-off, proxy watch & proxy polls."""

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
        self._route_handle = ctypes.c_void_p()
        self._addr_handle = ctypes.c_void_p()
        self._power_handle = ctypes.c_void_p()
        self._callbacks_pinned: list[Any] = []
        self._reg_stop_event = threading.Event()
        self._reg_thread: threading.Thread | None = None

    def _start_os_hooks(self) -> None:
        if sys.platform != "win32":
            return
        self._register_os_hooks()
        self._start_proxy_reg_watcher()

    def _register_os_hooks(self) -> None:
        if sys.platform != "win32":
            return
        try:
            iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
            iphlpapi.NotifyRouteChange2.argtypes = [
                ctypes.c_uint16,
                _ROUTE_CB,
                ctypes.c_void_p,
                ctypes.c_bool,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            iphlpapi.NotifyRouteChange2.restype = ctypes.c_uint32
            iphlpapi.NotifyUnicastIpAddressChange.argtypes = [
                ctypes.c_uint16,
                _ROUTE_CB,
                ctypes.c_void_p,
                ctypes.c_bool,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            iphlpapi.NotifyUnicastIpAddressChange.restype = ctypes.c_uint32
            route_cb = _ROUTE_CB(lambda _ctx, _row, _nt: self.notify_route_event("route_change"))
            addr_cb = _ROUTE_CB(lambda _ctx, _row, _nt: self.notify_route_event("address_change"))
            self._callbacks_pinned.extend([route_cb, addr_cb])
            iphlpapi.NotifyRouteChange2(
                AF_UNSPEC, route_cb, None, False, ctypes.byref(self._route_handle)
            )
            iphlpapi.NotifyUnicastIpAddressChange(
                AF_UNSPEC, addr_cb, None, False, ctypes.byref(self._addr_handle)
            )
        except (OSError, AttributeError) as exc:
            logger.warning("Failed to register iphlpapi route/address hooks: %s", exc)

        try:
            powrprof = ctypes.WinDLL("powrprof", use_last_error=True)
            powrprof.PowerRegisterSuspendResumeNotification.argtypes = [
                ctypes.c_uint32,
                ctypes.POINTER(_DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS),
                ctypes.POINTER(ctypes.c_void_p),
            ]
            powrprof.PowerRegisterSuspendResumeNotification.restype = ctypes.c_uint32

            def _on_power(_ctx: int | None, pbt_type: int, _setting: int | None) -> int:
                if pbt_type in (PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND):
                    self.notify_wake_event()
                return 0

            power_cb = _POWER_CB(_on_power)
            params = _DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS(
                ctypes.cast(power_cb, ctypes.c_void_p).value, None
            )
            self._callbacks_pinned.extend([power_cb, params])
            powrprof.PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK, ctypes.byref(params), ctypes.byref(self._power_handle)
            )
        except (OSError, AttributeError) as exc:
            logger.warning("Failed to register Modern Standby wake hook: %s", exc)

    def _start_proxy_reg_watcher(self) -> None:
        self._reg_stop_event.clear()
        self._reg_thread = threading.Thread(
            target=self._watch_proxy_registry,
            name="veil-proxy-reg-watch",
            daemon=True,
        )
        self._reg_thread.start()

    def _watch_proxy_registry(self) -> None:
        if sys.platform != "win32":
            return
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateEventW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_bool,
            ctypes.c_bool,
            ctypes.c_wchar_p,
        ]
        kernel32.CreateEventW.restype = ctypes.c_void_p
        kernel32.ResetEvent.argtypes = [ctypes.c_void_p]
        kernel32.ResetEvent.restype = ctypes.c_bool
        kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        kernel32.WaitForSingleObject.restype = ctypes.c_uint32
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_bool
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi32.RegNotifyChangeKeyValue.argtypes = [
            ctypes.c_void_p,
            ctypes.c_bool,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_bool,
        ]
        advapi32.RegNotifyChangeKeyValue.restype = ctypes.c_int32
        h_event = kernel32.CreateEventW(None, True, False, None)
        if not h_event:
            return
        try:
            while not self._reg_stop_event.is_set():
                try:
                    with winreg.OpenKeyEx(
                        winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_NOTIFY
                    ) as key:
                        kernel32.ResetEvent(ctypes.c_void_p(h_event))
                        rc = advapi32.RegNotifyChangeKeyValue(
                            ctypes.c_void_p(key.handle),
                            False,
                            REG_NOTIFY_CHANGE_LAST_SET,
                            ctypes.c_void_p(h_event),
                            True,
                        )
                        if rc != 0:
                            break
                        while not self._reg_stop_event.is_set():
                            wait_rc = int(
                                kernel32.WaitForSingleObject(ctypes.c_void_p(h_event), 250)
                            )
                            if wait_rc == 0:
                                self.notify_proxy_registry_change()
                                break
                except OSError:
                    self._reg_stop_event.wait(2.0)
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(h_event))

    def _stop_os_hooks(self) -> None:
        self._reg_stop_event.set()
        if self._reg_thread is not None and self._reg_thread.is_alive():
            self._reg_thread.join(timeout=1.5)
        self._reg_thread = None

        if sys.platform == "win32" and self._enable_os_hooks:
            with contextlib.suppress(OSError, AttributeError):
                iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
                iphlpapi.CancelMibChangeNotify2.argtypes = [ctypes.c_void_p]
                iphlpapi.CancelMibChangeNotify2.restype = ctypes.c_uint32
                if self._route_handle.value:
                    iphlpapi.CancelMibChangeNotify2(self._route_handle)
                    self._route_handle = ctypes.c_void_p()
                if self._addr_handle.value:
                    iphlpapi.CancelMibChangeNotify2(self._addr_handle)
                    self._addr_handle = ctypes.c_void_p()
            with contextlib.suppress(OSError, AttributeError):
                powrprof = ctypes.WinDLL("powrprof", use_last_error=True)
                powrprof.PowerUnregisterSuspendResumeNotification.argtypes = [ctypes.c_void_p]
                powrprof.PowerUnregisterSuspendResumeNotification.restype = ctypes.c_uint32
                if self._power_handle.value:
                    powrprof.PowerUnregisterSuspendResumeNotification(self._power_handle)
                    self._power_handle = ctypes.c_void_p()
        self._callbacks_pinned.clear()
