"""Windows PlatformBackend wrapping LocalPrivilegedBackend / PipePrivilegedBackend."""

from __future__ import annotations

from typing import Any

from core.backend import LocalPrivilegedBackend, PrivilegedBackend
from core.ipc_client import create_backend
from core.platform_protocol import WINDOWS_CAPABILITIES, PlatformCapabilities
from core.tz_data import iana_to_windows_tz, is_valid_iana_tz, windows_tz_to_sample_iana


class WindowsPlatformBackend:
    """Adapts Windows PrivilegedBackend to the cross-OS PlatformBackend protocol."""

    def __init__(self, inner: PrivilegedBackend | None = None) -> None:
        self._inner: PrivilegedBackend = inner if inner is not None else LocalPrivilegedBackend()

    @property
    def capabilities(self) -> PlatformCapabilities:
        return WINDOWS_CAPABILITIES

    def get_status(self) -> dict[str, Any]:
        raw = dict(self._inner.get_status())
        active_tz = str(raw.get("active_tz") or "Unknown")
        wfp = dict(raw.get("wfp") or {})
        firewall = {
            "engine": "WFP",
            "kill_switch_active": bool(wfp.get("kill_switch_active", False)),
            "ipv6_guard_active": bool(wfp.get("ipv6_guard_active", False)),
            "kill_switch_filters": int(wfp.get("kill_switch_filters", 0)),
            "vpn_coexistence": dict(
                wfp.get("vpn_coexistence") or {"conflict": False, "managed_by": None}
            ),
        }
        raw["capabilities"] = {
            "os_name": self.capabilities.os_name,
            "firewall_engine_label": self.capabilities.firewall_engine_label,
            "supports_ephemeral_kill_switch": self.capabilities.supports_ephemeral_kill_switch,
            "supports_dns_racing_guard": self.capabilities.supports_dns_racing_guard,
            "dns_guard_label": self.capabilities.dns_guard_label,
            "supports_location_toggle": self.capabilities.supports_location_toggle,
            "supports_system_proxy_toggle": self.capabilities.supports_system_proxy_toggle,
            "supports_ipv6_transitions_audit": self.capabilities.supports_ipv6_transitions_audit,
            "browser_policy_caveats": list(self.capabilities.browser_policy_caveats),
            "supports_system_tray_retry": self.capabilities.supports_system_tray_retry,
            "kill_switch_label": self.capabilities.kill_switch_label,
            "location_guard_label": self.capabilities.location_guard_label,
            "startup_label": self.capabilities.startup_label,
        }
        raw["firewall"] = firewall
        raw["dns_guard_active"] = bool(raw.get("smhnr_disabled", False))
        raw["active_tz_display"] = active_tz
        raw["active_iana_tz"] = windows_tz_to_sample_iana(active_tz) or ""
        return raw

    def sync_timezone(
        self,
        tz_id: str | None = None,
        *,
        country_code: str = "",
        win_tz_id: str | None = None,
    ) -> dict[str, Any]:
        raw_tz = win_tz_id if win_tz_id is not None else tz_id
        if not raw_tz:
            raise ValueError("sync_timezone requires 'tz_id' or 'win_tz_id'")
        target_win = raw_tz
        if "/" in raw_tz or (raw_tz != "UTC" and is_valid_iana_tz(raw_tz)):
            mapped = iana_to_windows_tz(raw_tz, country_code)
            if not mapped:
                raise ValueError(
                    f"Could not map IANA timezone {raw_tz!r} to a Windows TimeZone ID."
                )
            target_win = mapped
        return self._inner.sync_timezone(target_win)

    def restore_timezone(self) -> dict[str, Any]:
        return self._inner.restore_timezone()

    def set_hosts_blocker(self, enabled: bool) -> dict[str, Any]:
        return self._inner.set_hosts_blocker(enabled)

    def set_browser_policies(
        self, enabled: bool, options: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return self._inner.set_browser_policies(enabled, options)

    def set_smhnr(self, enabled: bool) -> dict[str, Any]:
        return self._inner.set_smhnr(enabled)

    def set_dns_leak_guard(self, enabled: bool) -> dict[str, Any]:
        return self._inner.set_smhnr(enabled)

    def set_location_guard(
        self,
        enabled: bool,
        *,
        disable_auto_timezone: bool = False,
        disable_tzautoupdate: bool | None = None,
    ) -> dict[str, Any]:
        disable_auto = (
            disable_tzautoupdate if disable_tzautoupdate is not None else disable_auto_timezone
        )
        return self._inner.set_location_guard(enabled, disable_tzautoupdate=disable_auto)

    def set_webrtc_udp_block(self, enabled: bool) -> dict[str, Any]:
        return self._inner.set_webrtc_udp_block(enabled)

    def set_ipv6_guard(
        self,
        enabled: bool,
        *,
        allow_tunneled_v6: bool = True,
        vpn_interface: str | int | None = None,
        vpn_luid: int | None = None,
    ) -> dict[str, Any]:
        luid = (
            vpn_luid
            if vpn_luid is not None
            else (vpn_interface if isinstance(vpn_interface, int) else None)
        )
        return self._inner.set_ipv6_guard(
            enabled,
            allow_tunneled_v6=allow_tunneled_v6,
            vpn_luid=luid,
        )

    def set_kill_switch(
        self,
        enabled: bool,
        *,
        lan_exclusion: bool = True,
        vpn_interface: str | int | None = None,
        vpn_luid: int | None = None,
        vpn_app_paths: list[str] | None = None,
        vpn_endpoints: list[str] | None = None,
        lan_mdns_allow: bool = False,
        custom_lan_cidrs: list[str] | None = None,
        mode: str = "tunnel",
    ) -> dict[str, Any]:
        luid = (
            vpn_luid
            if vpn_luid is not None
            else (vpn_interface if isinstance(vpn_interface, int) else None)
        )
        return self._inner.set_kill_switch(
            enabled,
            lan_exclusion=lan_exclusion,
            vpn_luid=luid,
            vpn_app_paths=vpn_app_paths,
            vpn_endpoints=vpn_endpoints,
            lan_mdns_allow=lan_mdns_allow,
            custom_lan_cidrs=custom_lan_cidrs,
            mode=mode,
        )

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
        return self._inner.start_vpn_tunnel(
            proxy_host=proxy_host,
            proxy_port=proxy_port,
            pinned_endpoints=pinned_endpoints,
            tun_binary_path=tun_binary_path,
            enable_kill_switch=enable_kill_switch,
            lan_exclusion=lan_exclusion,
            lan_mdns_allow=lan_mdns_allow,
            custom_lan_cidrs=custom_lan_cidrs,
            block_ipv6=block_ipv6,
        )

    def stop_vpn_tunnel(self, *, keep_kill_switch: bool = False) -> dict[str, Any]:
        return self._inner.stop_vpn_tunnel(keep_kill_switch=keep_kill_switch)

    def get_vpn_tunnel_status(self) -> dict[str, Any]:
        return self._inner.get_vpn_tunnel_status()

    def pause_network_layers(self, duration_sec: int) -> dict[str, Any]:
        return self._inner.pause_network_layers(duration_sec)

    def resume_network_layers(self) -> dict[str, Any]:
        return self._inner.resume_network_layers()

    def flush_dns(self) -> dict[str, Any]:
        return self._inner.flush_dns()

    def restore_all_defaults(self) -> dict[str, Any]:
        return self._inner.restore_all_defaults()


def create_windows_platform_backend(
    *, prefer_service: bool = True
) -> tuple[WindowsPlatformBackend, str]:
    """Create a WindowsPlatformBackend backed by VeilService pipe or local fallback."""
    inner, mode = create_backend(prefer_service=prefer_service)
    return WindowsPlatformBackend(inner), mode
