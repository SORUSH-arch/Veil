"""Windows unprivileged UserSessionAdapter delegating to existing Win32 UI helpers."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from core.cdp_engine import PipeCDPTransport, launch_shielded_chrome_pipe
from core.electron_apps import find_stale_electron_apps, soft_restart_electron_app
from core.electron_common import ElectronAppInstance
from core.net_events import HybridNetworkMonitor, get_active_default_adapter_key
from core.net_events_base import BaseNetworkMonitor
from core.platform_protocol import WINDOWS_CAPABILITIES, PlatformCapabilities
from core.single_instance import SingleInstanceMutex
from core.sys_utils import is_admin
from core.user_startup import (
    disable_user_startup,
    enable_user_startup,
    is_user_startup_enabled,
)
from core.win_location import audit_user_location_state
from core.win_proxy import (
    enable_system_proxy,
    get_system_proxy_status,
    restore_system_proxy,
    wininet_to_url_proxy,
)
from core.win_timezone import get_current_windows_tz
from ui.theme import sync_dwm_window_chrome


class WindowsUserSessionAdapter:
    """Unprivileged Windows desktop/tray helper implementing UserSessionAdapter."""

    def __init__(self) -> None:
        self._mutex: SingleInstanceMutex | None = None

    @property
    def capabilities(self) -> PlatformCapabilities:
        return WINDOWS_CAPABILITIES

    def is_elevated(self) -> bool:
        return is_admin()

    def acquire_single_instance(self) -> bool:
        if self._mutex is None:
            self._mutex = SingleInstanceMutex()
        return self._mutex.acquire()

    def release_single_instance(self) -> None:
        if self._mutex is not None:
            self._mutex.release()
            self._mutex = None

    def get_active_tz(self) -> str:
        return get_current_windows_tz()

    def get_default_adapter_key(self) -> str:
        return get_active_default_adapter_key()

    def create_network_monitor(
        self,
        on_change: Callable[[str], None],
        *,
        proxy_mode: bool = False,
        enable_os_hooks: bool = True,
    ) -> BaseNetworkMonitor:
        return HybridNetworkMonitor(
            on_change,
            proxy_mode=proxy_mode,
            enable_os_hooks=enable_os_hooks,
        )

    def get_system_proxy_status(self) -> tuple[bool, str]:
        return get_system_proxy_status()

    def enable_system_proxy(self, url: str) -> str:
        return enable_system_proxy(url)

    def restore_system_proxy(self) -> str:
        return restore_system_proxy()

    def normalize_proxy_for_httpx(self, raw: str) -> str:
        return wininet_to_url_proxy(raw)

    def is_user_startup_enabled(self) -> bool:
        return is_user_startup_enabled()

    def enable_user_startup(self, *, minimized: bool = True) -> str:
        return enable_user_startup(minimized=minimized)

    def disable_user_startup(self) -> str:
        return disable_user_startup()

    def audit_user_location(self) -> dict[str, str]:
        return audit_user_location_state()

    def open_location_settings(self) -> bool:
        return False

    def launch_shielded_chrome_pipe(
        self, *, lang: str | None = None, profile_dir: Path | None = None
    ) -> tuple[Path, PipeCDPTransport]:
        return launch_shielded_chrome_pipe(lang=lang, profile_dir=profile_dir)

    def find_stale_electron_apps(
        self,
        tracked_names: Sequence[str],
        last_tz_change_utc: datetime | None,
    ) -> list[ElectronAppInstance]:
        return find_stale_electron_apps(tracked_names, last_tz_change_utc)

    def soft_restart_electron_app(
        self, inst: ElectronAppInstance, *, confirmed: bool = False
    ) -> list[str]:
        return soft_restart_electron_app(inst, confirmed=confirmed)

    def sync_window_chrome(self, widget: Any, *, dark: bool) -> None:
        sync_dwm_window_chrome(widget, dark=dark)
