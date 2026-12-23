"""Cross-OS PlatformCapabilities, PlatformBackend, and UserSessionAdapter protocols."""

from __future__ import annotations

import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from core.cdp_engine import PipeCDPTransport
    from core.electron_common import ElectronAppInstance
    from core.net_events_base import BaseNetworkMonitor


@dataclass(frozen=True)
class PlatformCapabilities:
    os_name: str  # "windows" | "linux" | "macos"
    firewall_engine_label: str  # "WFP" | "nftables" | "pf"
    supports_ephemeral_kill_switch: bool
    supports_dns_racing_guard: bool
    dns_guard_label: str
    supports_location_toggle: bool
    supports_system_proxy_toggle: bool
    supports_ipv6_transitions_audit: bool
    browser_policy_caveats: tuple[str, ...]
    supports_system_tray_retry: bool = False
    kill_switch_label: str = "Kill Switch"
    location_guard_label: str = "Block OS Location Service"
    startup_label: str = "Start Veil Tray at logon"


WINDOWS_CAPABILITIES = PlatformCapabilities(
    os_name="windows",
    firewall_engine_label="WFP",
    supports_ephemeral_kill_switch=True,
    supports_dns_racing_guard=True,
    dns_guard_label="Reduce Multi-Interface DNS Racing (Disable SMHNR)",
    supports_location_toggle=True,
    supports_system_proxy_toggle=True,
    supports_ipv6_transitions_audit=True,
    browser_policy_caveats=(),
    supports_system_tray_retry=False,
    kill_switch_label="WFP Kill Switch (Dynamic Crash-Safe)",
    location_guard_label="Block Windows OS Location Service (DisableLocation)",
    startup_label="Start Veil Tray at Windows logon (Unprivileged)",
)

LINUX_CAPABILITIES = PlatformCapabilities(
    os_name="linux",
    firewall_engine_label="nftables",
    supports_ephemeral_kill_switch=True,
    supports_dns_racing_guard=True,
    dns_guard_label="Enforce Tunnel DNS Routing (systemd-resolved ~.)",
    supports_location_toggle=True,
    supports_system_proxy_toggle=True,
    supports_ipv6_transitions_audit=False,
    browser_policy_caveats=(
        "Snap/Flatpak browsers run inside sandboxes and may require native packages or policy "
        "overrides outside /etc/*/policies/managed/.",
    ),
    supports_system_tray_retry=True,
    kill_switch_label="nftables Kill Switch (Isolated Table)",
    location_guard_label="Disable Linux Location Services (GNOME / GeoClue2)",
    startup_label="Start Veil Tray at login (XDG Autostart)",
)

MACOS_CAPABILITIES = PlatformCapabilities(
    os_name="macos",
    firewall_engine_label="pf",
    supports_ephemeral_kill_switch=False,
    supports_dns_racing_guard=False,
    dns_guard_label="DNS Leak Guard (Managed by VPN / pf on macOS)",
    supports_location_toggle=False,
    supports_system_proxy_toggle=True,
    supports_ipv6_transitions_audit=False,
    browser_policy_caveats=(
        "macOS 14/15 ignores unmanaged /Library/Managed Preferences; "
        "export .mobileconfig in Advanced for mandatory locked browser policies.",
    ),
    supports_system_tray_retry=False,
    kill_switch_label="pf Kill Switch (Scoped Anchor)",
    location_guard_label="macOS Location Services (Read-Only TCC Audit)",
    startup_label="Start Veil at login (LaunchAgent)",
)


def capabilities_for_platform(platform: str | None = None) -> PlatformCapabilities:
    """Return immutable PlatformCapabilities for the requested or active OS."""
    plat = (platform or sys.platform).lower()
    if plat.startswith("win"):
        return WINDOWS_CAPABILITIES
    if plat in ("darwin", "macos"):
        return MACOS_CAPABILITIES
    return LINUX_CAPABILITIES


@runtime_checkable
class PlatformBackend(Protocol):
    """Cross-OS privileged daemon RPC contract (14 allowlisted methods + capabilities)."""

    @property
    def capabilities(self) -> PlatformCapabilities: ...

    def get_status(self) -> dict[str, Any]: ...
    def sync_timezone(self, tz_id: str, *, country_code: str = "") -> dict[str, Any]: ...
    def restore_timezone(self) -> dict[str, Any]: ...
    def set_hosts_blocker(self, enabled: bool) -> dict[str, Any]: ...
    def set_browser_policies(
        self, enabled: bool, options: dict[str, Any] | None = None
    ) -> dict[str, Any]: ...
    def set_dns_leak_guard(self, enabled: bool) -> dict[str, Any]: ...
    def set_location_guard(
        self, enabled: bool, *, disable_auto_timezone: bool = False
    ) -> dict[str, Any]: ...
    def set_webrtc_udp_block(self, enabled: bool) -> dict[str, Any]: ...
    def set_ipv6_guard(
        self,
        enabled: bool,
        *,
        allow_tunneled_v6: bool = True,
        vpn_interface: str | int | None = None,
    ) -> dict[str, Any]: ...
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
    ) -> dict[str, Any]: ...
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
    ) -> dict[str, Any]: ...
    def stop_vpn_tunnel(self, *, keep_kill_switch: bool = False) -> dict[str, Any]: ...
    def get_vpn_tunnel_status(self) -> dict[str, Any]: ...
    def pause_network_layers(self, duration_sec: int) -> dict[str, Any]: ...
    def resume_network_layers(self) -> dict[str, Any]: ...
    def flush_dns(self) -> dict[str, Any]: ...
    def restore_all_defaults(self) -> dict[str, Any]: ...


@runtime_checkable
class UserSessionAdapter(Protocol):
    """Unprivileged per-user desktop/tray adapter isolating OS-specific UI helpers."""

    @property
    def capabilities(self) -> PlatformCapabilities: ...

    def is_elevated(self) -> bool: ...
    def acquire_single_instance(self) -> bool: ...
    def release_single_instance(self) -> None: ...
    def get_active_tz(self) -> str: ...
    def get_default_adapter_key(self) -> str: ...
    def create_network_monitor(
        self,
        on_change: Callable[[str], None],
        *,
        proxy_mode: bool = False,
        enable_os_hooks: bool = True,
    ) -> BaseNetworkMonitor: ...
    def get_system_proxy_status(self) -> tuple[bool, str]: ...
    def enable_system_proxy(self, url: str) -> str: ...
    def restore_system_proxy(self) -> str: ...
    def normalize_proxy_for_httpx(self, raw: str) -> str: ...
    def is_user_startup_enabled(self) -> bool: ...
    def enable_user_startup(self, *, minimized: bool = True) -> str: ...
    def disable_user_startup(self) -> str: ...
    def audit_user_location(self) -> dict[str, str]: ...
    def open_location_settings(self) -> bool: ...
    def launch_shielded_chrome_pipe(
        self, *, lang: str | None = None, profile_dir: Path | None = None
    ) -> tuple[Path, PipeCDPTransport]: ...
    def find_stale_electron_apps(
        self,
        tracked_names: Sequence[str],
        last_tz_change_utc: datetime | None,
    ) -> list[ElectronAppInstance]: ...
    def soft_restart_electron_app(
        self, inst: ElectronAppInstance, *, confirmed: bool = False
    ) -> list[str]: ...
    def sync_window_chrome(self, widget: Any, *, dark: bool) -> None: ...
