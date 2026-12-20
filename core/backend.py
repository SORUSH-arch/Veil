"""PrivilegedBackend protocol and LocalPrivilegedBackend implementation (IPC seam for M2)."""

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
from core.state_store import StateStore
from core.sys_utils import flush_dns_cache, is_admin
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
from core.win_timezone import (
    apply_windows_tz,
    get_current_windows_tz,
    restore_original_tz,
)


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
        self, enabled: bool, *, allow_tunneled_v6: bool = True
    ) -> dict[str, Any]: ...
    def set_kill_switch(
        self,
        enabled: bool,
        *,
        lan_exclusion: bool = True,
        vpn_luid: int | None = None,
        vpn_app_paths: list[str] | None = None,
    ) -> dict[str, Any]: ...
    def pause_network_layers(self, duration_sec: int) -> dict[str, Any]: ...
    def resume_network_layers(self) -> dict[str, Any]: ...
    def flush_dns(self) -> dict[str, Any]: ...
    def restore_all_defaults(self) -> dict[str, Any]: ...


class LocalPrivilegedBackend:
    """In-process privileged backend used directly in M1 and hosted by VeilService in M2."""

    def __init__(self, store: StateStore | None = None) -> None:
        self.store = store if store is not None else StateStore(get_service_state_file())

    def get_status(self) -> dict[str, Any]:
        try:
            active_tz = get_current_windows_tz()
        except Exception:
            active_tz = "Unknown"
        return {
            "is_admin": is_admin(),
            "active_tz": active_tz,
            "webrtc_firewall": is_webrtc_firewall_enabled(),
            "hosts_blocker": is_hosts_blocker_enabled(),
            "browser_policies": get_browser_policy_status(),
            "location_blocked": is_location_blocked(),
            "location_audit": audit_location_state(),
            "pause_until_utc": self.store.get_pause_until(),
        }

    def sync_timezone(self, win_tz_id: str) -> dict[str, Any]:
        active = apply_windows_tz(win_tz_id, store=self.store)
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
        raise NotImplementedError("SMHNR hardening is implemented in Milestone 3")

    def set_location_guard(
        self,
        enabled: bool,
        *,
        disable_tzautoupdate: bool = False,
    ) -> dict[str, Any]:
        if enabled:
            block_windows_location(store=self.store, disable_tzautoupdate=disable_tzautoupdate)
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
    ) -> dict[str, Any]:
        del enabled, allow_tunneled_v6
        raise NotImplementedError("WFP IPv6 guard is implemented in Milestone 3")

    def set_kill_switch(
        self,
        enabled: bool,
        *,
        lan_exclusion: bool = True,
        vpn_luid: int | None = None,
        vpn_app_paths: list[str] | None = None,
    ) -> dict[str, Any]:
        del enabled, lan_exclusion, vpn_luid, vpn_app_paths
        raise NotImplementedError("WFP Kill Switch is implemented in Milestone 3")

    def pause_network_layers(self, duration_sec: int) -> dict[str, Any]:
        del duration_sec
        raise NotImplementedError("Network-layer pause is implemented in Milestone 3")

    def resume_network_layers(self) -> dict[str, Any]:
        raise NotImplementedError("Network-layer pause is implemented in Milestone 3")

    def flush_dns(self) -> dict[str, Any]:
        ok = flush_dns_cache()
        return {"ok": ok}

    def restore_all_defaults(self) -> dict[str, Any]:
        notes: list[str] = []
        errors: list[str] = []
        self.store.begin_transaction("restore_all_defaults")
        try:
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
