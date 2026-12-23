"""PrivilegedBackend protocol and LocalPrivilegedBackend implementation (full M1-M3 wiring)."""

from __future__ import annotations

from typing import Any, Protocol

from core.browser_policies import (
    BrowserPolicyOptions,
    disable_browser_policies,
    enable_browser_policies,
    get_browser_policy_status,
)
from core.hosts_blocker import (
    disable_hosts_blocker,
    enable_hosts_blocker,
    is_hosts_blocker_enabled,
)
from core.paths import get_service_state_file
from core.pause_manager import NetworkPauseManager
from core.state_store import StateStore
from core.sys_utils import flush_dns_cache, is_admin
from core.vpn_tunnel import SystemTunnelManager
from core.win_firewall import (
    disable_webrtc_firewall,
    enable_webrtc_firewall,
    is_webrtc_firewall_enabled,
)
from core.win_location import (
    audit_location_state,
    block_windows_location,
    is_location_blocked,
    restore_windows_location,
)
from core.win_smhnr import enable_smhnr_protection, is_smhnr_disabled, restore_smhnr
from core.win_timezone import (
    apply_windows_tz,
    get_current_windows_tz,
    restore_original_tz,
)
from service.wfp_engine import WFPEngine, audit_ipv6_transitions


class PrivilegedBackend(Protocol):
    """Allowlisted RPC contract shared by LocalPrivilegedBackend and Named Pipe VeilService."""

    def get_status(self) -> dict[str, Any]: ...
    def sync_timezone(self, win_tz_id: str) -> dict[str, Any]: ...
    def restore_timezone(self) -> dict[str, Any]: ...
    def set_hosts_blocker(self, enabled: bool) -> dict[str, Any]: ...
    def set_browser_policies(
        self, enabled: bool, options: dict[str, Any] | None = None
    ) -> dict[str, Any]: ...
    def set_smhnr(self, enabled: bool) -> dict[str, Any]: ...
    def set_location_guard(
        self, enabled: bool, *, disable_tzautoupdate: bool = False
    ) -> dict[str, Any]: ...
    def set_webrtc_udp_block(self, enabled: bool) -> dict[str, Any]: ...
    def set_ipv6_guard(
        self,
        enabled: bool,
        *,
        allow_tunneled_v6: bool = True,
        vpn_luid: int | None = None,
    ) -> dict[str, Any]: ...
    def set_kill_switch(
        self,
        enabled: bool,
        *,
        lan_exclusion: bool = True,
        vpn_luid: int | None = None,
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


class LocalPrivilegedBackend:
    """In-process privileged backend hosted by VeilService (or local elevated fallback)."""

    def __init__(
        self,
        store: StateStore | None = None,
        *,
        wfp_engine: WFPEngine | None = None,
        tunnel_manager: SystemTunnelManager | None = None,
        enable_pause_timer: bool = True,
    ) -> None:
        self.store = store if store is not None else StateStore(get_service_state_file())
        self.wfp = wfp_engine if wfp_engine is not None else WFPEngine(store=self.store)
        self.tunnel = (
            tunnel_manager
            if tunnel_manager is not None
            else SystemTunnelManager(store=self.store, platform_name="windows")
        )
        self._last_ks_kwargs: dict[str, Any] = {}
        self._last_v6_kwargs: dict[str, Any] = {}
        self.pause_manager = NetworkPauseManager(
            self.store,
            {
                "kill_switch": (
                    lambda: self.wfp.kill_switch_active,
                    self._pause_kill_switch,
                    self._resume_kill_switch,
                ),
                "ipv6_guard": (
                    lambda: self.wfp.ipv6_guard_active,
                    self._pause_ipv6_guard,
                    self._resume_ipv6_guard,
                ),
                "hosts": (
                    is_hosts_blocker_enabled,
                    lambda: disable_hosts_blocker(store=self.store),
                    lambda: enable_hosts_blocker(store=self.store),
                ),
                "webrtc_firewall": (
                    is_webrtc_firewall_enabled,
                    lambda: disable_webrtc_firewall(store=self.store),
                    lambda: enable_webrtc_firewall(store=self.store),
                ),
            },
            enable_timer=enable_pause_timer,
        )

    def _pause_kill_switch(self) -> dict[str, Any]:
        if not self._last_ks_kwargs:
            entry = self.store.get_subsystem("kill_switch")
            meta = (entry or {}).get("metadata")
            if isinstance(meta, dict) and isinstance(meta.get("kwargs"), dict):
                self._last_ks_kwargs = dict(meta["kwargs"])
        if self._last_ks_kwargs:
            self.store.record_apply(
                "pause_wfp_kwargs",
                {"kill_switch": dict(self._last_ks_kwargs)},
                veil_owned=True,
            )
            existing = self.store.get_subsystem("pause_wfp_kwargs")
            merged = dict((existing or {}).get("baseline") or {})
            merged["kill_switch"] = dict(self._last_ks_kwargs)
            self.store.update_baseline("pause_wfp_kwargs", merged)
        return self.wfp.disable_kill_switch()

    def _resume_kill_switch(self) -> dict[str, Any]:
        kwargs = dict(self._last_ks_kwargs)
        if not kwargs:
            entry = self.store.get_subsystem("pause_wfp_kwargs")
            saved = ((entry or {}).get("baseline") or {}).get("kill_switch")
            if isinstance(saved, dict):
                kwargs = dict(saved)
        res = self.wfp.enable_kill_switch(**kwargs)
        self._clear_saved_pause_kwarg("kill_switch")
        return res

    def _pause_ipv6_guard(self) -> dict[str, Any]:
        if not self._last_v6_kwargs:
            entry = self.store.get_subsystem("ipv6_guard")
            meta = (entry or {}).get("metadata")
            if isinstance(meta, dict) and isinstance(meta.get("kwargs"), dict):
                self._last_v6_kwargs = dict(meta["kwargs"])
        if self._last_v6_kwargs:
            self.store.record_apply(
                "pause_wfp_kwargs",
                {"ipv6_guard": dict(self._last_v6_kwargs)},
                veil_owned=True,
            )
            existing = self.store.get_subsystem("pause_wfp_kwargs")
            merged = dict((existing or {}).get("baseline") or {})
            merged["ipv6_guard"] = dict(self._last_v6_kwargs)
            self.store.update_baseline("pause_wfp_kwargs", merged)
        return self.wfp.disable_ipv6_guard()

    def _resume_ipv6_guard(self) -> dict[str, Any]:
        kwargs = dict(self._last_v6_kwargs)
        if not kwargs:
            entry = self.store.get_subsystem("pause_wfp_kwargs")
            saved = ((entry or {}).get("baseline") or {}).get("ipv6_guard")
            if isinstance(saved, dict):
                kwargs = dict(saved)
        res = self.wfp.enable_ipv6_guard(**kwargs)
        self._clear_saved_pause_kwarg("ipv6_guard")
        return res

    def _clear_saved_pause_kwarg(self, key: str) -> None:
        entry = self.store.get_subsystem("pause_wfp_kwargs")
        if not entry:
            return
        baseline = dict(entry.get("baseline") or {})
        baseline.pop(key, None)
        if baseline:
            self.store.update_baseline("pause_wfp_kwargs", baseline)
        else:
            self.store.clear_after_restore("pause_wfp_kwargs")

    def get_status(self) -> dict[str, Any]:
        try:
            active_tz = get_current_windows_tz()
        except Exception:
            active_tz = "Unknown"
        pause_stat = self.pause_manager.status()
        return {
            "is_admin": is_admin(),
            "active_tz": active_tz,
            "webrtc_firewall": is_webrtc_firewall_enabled(),
            "hosts_blocker": is_hosts_blocker_enabled(),
            "browser_policies": get_browser_policy_status(),
            "location_blocked": is_location_blocked(),
            "location_audit": audit_location_state(include_hkcu=False),
            "smhnr_disabled": is_smhnr_disabled(),
            "wfp": self.wfp.status(),
            "vpn_tunnel": self.tunnel.status(),
            "ipv6_transitions": audit_ipv6_transitions(),
            "pause": pause_stat,
            "pause_until_utc": pause_stat["pause_until_utc"],
        }

    def sync_timezone(
        self,
        win_tz_id: str | None = None,
        *,
        tz_id: str | None = None,
        country_code: str = "",
    ) -> dict[str, Any]:
        target = win_tz_id if win_tz_id is not None else tz_id
        if not target:
            raise ValueError("sync_timezone requires 'win_tz_id' or 'tz_id'")
        if "/" in target:
            from core.tz_data import iana_to_windows_tz

            mapped = iana_to_windows_tz(target, country_code)
            if not mapped:
                raise ValueError(f"Could not map IANA timezone {target!r} to Windows TZ ID")
            target = mapped
        active = apply_windows_tz(target, store=self.store)
        return {"ok": True, "active_tz": active}

    def restore_timezone(self) -> dict[str, Any]:
        restored = restore_original_tz(store=self.store)
        return {"ok": True, "restored_tz": restored}

    def set_hosts_blocker(self, enabled: bool) -> dict[str, Any]:
        if enabled:
            count = enable_hosts_blocker(store=self.store)
            return {"ok": True, "enabled": True, "domain_count": count}
        disable_hosts_blocker(store=self.store)
        return {"ok": True, "enabled": False}

    def set_browser_policies(
        self,
        enabled: bool,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if enabled:
            opts_kwargs = options or {}
            opts = BrowserPolicyOptions(
                webrtc_block=bool(opts_kwargs.get("webrtc_block", True)),
                disable_network_prediction=bool(
                    opts_kwargs.get("disable_network_prediction", True)
                ),
                disable_doh=bool(opts_kwargs.get("disable_doh", False)),
                disable_quic=bool(opts_kwargs.get("disable_quic", False)),
                block_geolocation=bool(opts_kwargs.get("block_geolocation", True)),
                disable_telemetry=bool(opts_kwargs.get("disable_telemetry", True)),
                only_installed=bool(opts_kwargs.get("only_installed", True)),
            )
            msg = enable_browser_policies(opts, store=self.store)
            return {"ok": True, "enabled": True, "message": msg}
        msg = disable_browser_policies(store=self.store)
        return {"ok": True, "enabled": False, "message": msg}

    def set_smhnr(self, enabled: bool) -> dict[str, Any]:
        if enabled:
            return enable_smhnr_protection(store=self.store)
        return restore_smhnr(store=self.store)

    def set_dns_leak_guard(self, enabled: bool) -> dict[str, Any]:
        return self.set_smhnr(enabled)

    def set_location_guard(
        self,
        enabled: bool,
        *,
        disable_tzautoupdate: bool = False,
        disable_auto_timezone: bool | None = None,
    ) -> dict[str, Any]:
        disable_auto = (
            disable_auto_timezone if disable_auto_timezone is not None else disable_tzautoupdate
        )
        if enabled:
            block_windows_location(store=self.store, disable_tzautoupdate=disable_auto)
            return {"ok": True, "enabled": True}
        restored = restore_windows_location(store=self.store)
        return {"ok": True, "enabled": False, "restored": restored}

    def set_webrtc_udp_block(self, enabled: bool) -> dict[str, Any]:
        if enabled:
            enable_webrtc_firewall(store=self.store)
            return {"ok": True, "enabled": True}
        disable_webrtc_firewall(store=self.store)
        return {"ok": True, "enabled": False}

    def set_ipv6_guard(
        self,
        enabled: bool,
        *,
        allow_tunneled_v6: bool = True,
        vpn_luid: int | None = None,
        vpn_interface: str | int | None = None,
    ) -> dict[str, Any]:
        resolved_luid = (
            vpn_luid
            if vpn_luid is not None
            else (vpn_interface if isinstance(vpn_interface, int) else None)
        )
        if enabled:
            self._last_v6_kwargs = {
                "allow_tunneled_v6": allow_tunneled_v6,
                "vpn_luid": resolved_luid,
            }
            return self.wfp.enable_ipv6_guard(
                allow_tunneled_v6=allow_tunneled_v6,
                vpn_luid=resolved_luid,
            )
        return self.wfp.disable_ipv6_guard()

    def set_kill_switch(
        self,
        enabled: bool,
        *,
        lan_exclusion: bool = True,
        vpn_luid: int | None = None,
        vpn_interface: str | int | None = None,
        vpn_app_paths: list[str] | None = None,
        vpn_endpoints: list[str] | None = None,
        lan_mdns_allow: bool = False,
        custom_lan_cidrs: list[str] | None = None,
        mode: str = "tunnel",
    ) -> dict[str, Any]:
        resolved_luid = (
            vpn_luid
            if vpn_luid is not None
            else (vpn_interface if isinstance(vpn_interface, int) else None)
        )
        if enabled:
            self._last_ks_kwargs = {
                "mode": mode,
                "lan_exclusion": lan_exclusion,
                "lan_mdns_allow": lan_mdns_allow,
                "custom_lan_cidrs": list(custom_lan_cidrs or ()),
                "vpn_luid": resolved_luid,
                "vpn_app_paths": list(vpn_app_paths or ()),
                "vpn_endpoints": list(vpn_endpoints or ()),
            }
            return self.wfp.enable_kill_switch(**self._last_ks_kwargs)
        return self.wfp.disable_kill_switch()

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
        pins = list(pinned_endpoints or ())
        res = self.tunnel.start(
            proxy_host=proxy_host,
            proxy_port=proxy_port,
            pinned_endpoints=pins,
            tun_binary_path=tun_binary_path,
            block_ipv6=block_ipv6,
        )
        ks_active = False
        v6_active = False
        try:
            if block_ipv6:
                v6_res = self.set_ipv6_guard(
                    True, allow_tunneled_v6=False, vpn_luid=res.get("luid")
                )
                v6_active = bool(v6_res.get("enabled", False))
            if enable_kill_switch:
                ks_res = self.set_kill_switch(
                    True,
                    lan_exclusion=lan_exclusion,
                    vpn_luid=res.get("luid"),
                    vpn_endpoints=pins,
                    lan_mdns_allow=lan_mdns_allow,
                    custom_lan_cidrs=custom_lan_cidrs,
                    mode="tunnel",
                )
                ks_active = bool(ks_res.get("enabled", False))
        except Exception:
            self.tunnel.stop()
            raise
        res["kill_switch_active"] = ks_active
        res["ipv6_guard_active"] = v6_active
        return res

    def stop_vpn_tunnel(self, *, keep_kill_switch: bool = False) -> dict[str, Any]:
        res = self.tunnel.stop()
        if not keep_kill_switch:
            if self.wfp.kill_switch_active or self.store.get_subsystem("kill_switch"):
                self.wfp.disable_kill_switch()
            if self.wfp.ipv6_guard_active or self.store.get_subsystem("ipv6_guard"):
                self.wfp.disable_ipv6_guard()
        res["kill_switch_active"] = self.wfp.kill_switch_active
        res["ipv6_guard_active"] = self.wfp.ipv6_guard_active
        return res

    def get_vpn_tunnel_status(self) -> dict[str, Any]:
        st = self.tunnel.status()
        st["kill_switch_active"] = self.wfp.kill_switch_active
        st["ipv6_guard_active"] = self.wfp.ipv6_guard_active
        return st

    def pause_network_layers(self, duration_sec: int) -> dict[str, Any]:
        return self.pause_manager.pause(duration_sec=duration_sec)

    def resume_network_layers(self) -> dict[str, Any]:
        return self.pause_manager.resume()

    def flush_dns(self) -> dict[str, Any]:
        return {"ok": flush_dns_cache()}

    def restore_all_defaults(self) -> dict[str, Any]:
        notes: list[str] = []
        errors: list[str] = []
        self.store.begin_transaction("restore_all_defaults")
        try:
            self.pause_manager.stop()
            self.store.set_pause_until(None)
            self.store.clear_after_restore("pause")
            self.store.clear_after_restore("pause_wfp_kwargs")

            if self.tunnel.active or self.store.get_subsystem("vpn_tunnel"):
                try:
                    self.tunnel.stop()
                    notes.append("Built-in VPN tunnel restored")
                except Exception as exc:
                    errors.append(f"VpnTunnel: {exc}")

            if self.wfp.kill_switch_active or self.store.get_subsystem("kill_switch"):
                try:
                    self.wfp.disable_kill_switch()
                    notes.append("Kill Switch cleared")
                except Exception as exc:
                    errors.append(f"KillSwitch: {exc}")

            if self.wfp.ipv6_guard_active or self.store.get_subsystem("ipv6_guard"):
                try:
                    self.wfp.disable_ipv6_guard()
                    notes.append("IPv6 guard cleared")
                except Exception as exc:
                    errors.append(f"IPv6: {exc}")

            try:
                restored_tz = restore_original_tz(store=self.store)
                if restored_tz:
                    notes.append(f"TZ={restored_tz}")
            except Exception as exc:
                errors.append(f"TZ: {exc}")

            try:
                if is_webrtc_firewall_enabled() or self.store.get_subsystem("webrtc_firewall"):
                    disable_webrtc_firewall(store=self.store)
                    notes.append("Firewall cleared")
            except Exception as exc:
                errors.append(f"FW: {exc}")

            try:
                if self.store.get_subsystem("smhnr"):
                    restore_smhnr(store=self.store)
                    notes.append("SMHNR restored")
            except Exception as exc:
                errors.append(f"SMHNR: {exc}")

            try:
                if self.store.get_subsystem("browser_policies"):
                    disable_browser_policies(store=self.store)
                    notes.append("Policies restored")
            except Exception as exc:
                errors.append(f"Policies: {exc}")

            try:
                if is_hosts_blocker_enabled() or self.store.get_subsystem("hosts"):
                    disable_hosts_blocker(store=self.store)
                    notes.append("Hosts cleared")
            except Exception as exc:
                errors.append(f"Hosts: {exc}")

            try:
                restored_loc = restore_windows_location(store=self.store)
                if restored_loc is not None:
                    notes.append(f"Location={restored_loc}")
            except Exception as exc:
                errors.append(f"Location: {exc}")

            self.store.commit_transaction()
        except Exception:
            raise
        return {"ok": not errors, "notes": notes, "errors": errors}
