"""Linux PlatformBackend orchestrating nftables, DNS, timezone, hosts, policies, and recovery."""

from __future__ import annotations

import contextlib
import logging
from datetime import UTC, datetime
from typing import Any

from backends.linux.browser_policies import LinuxBrowserPolicyManager
from backends.linux.dns import LinuxDnsManager
from backends.linux.firewall import LinuxNftablesEngine
from backends.linux.hosts import LinuxHostsBlocker
from backends.linux.ipc import LinuxUdsClient, is_linux_daemon_available
from backends.linux.runner import CommandRunner, SubprocessCommandRunner
from backends.linux.timezone import LinuxTimezoneManager
from core.paths import get_service_state_file
from core.pause_manager import NetworkPauseManager
from core.platform_protocol import LINUX_CAPABILITIES, PlatformBackend, PlatformCapabilities
from core.state_store import StateCorruptionError, StateStore
from core.vpn_tunnel import SystemTunnelManager

logger = logging.getLogger(__name__)


class LinuxPlatformBackend:
    """Privileged Linux PlatformBackend hosted by veil-daemon (or local elevated fallback)."""

    def __init__(
        self,
        *,
        store: StateStore | None = None,
        runner: CommandRunner | None = None,
        firewall: LinuxNftablesEngine | None = None,
        dns: LinuxDnsManager | None = None,
        timezone: LinuxTimezoneManager | None = None,
        hosts: LinuxHostsBlocker | None = None,
        browser_policies: LinuxBrowserPolicyManager | None = None,
        tunnel_manager: SystemTunnelManager | None = None,
        enable_pause_timer: bool = True,
    ) -> None:
        self.store = store if store is not None else StateStore(get_service_state_file())
        self.tunnel = (
            tunnel_manager
            if tunnel_manager is not None
            else SystemTunnelManager(store=self.store, platform_name="linux")
        )
        self.runner: CommandRunner = runner if runner is not None else SubprocessCommandRunner()
        self.firewall = (
            firewall
            if firewall is not None
            else LinuxNftablesEngine(store=self.store, runner=self.runner)
        )
        self.dns = dns if dns is not None else LinuxDnsManager(store=self.store, runner=self.runner)
        self.timezone = (
            timezone
            if timezone is not None
            else LinuxTimezoneManager(store=self.store, runner=self.runner)
        )
        self.hosts = (
            hosts
            if hosts is not None
            else LinuxHostsBlocker(store=self.store, flush_dns_fn=self.dns.flush_dns)
        )
        self.browser_policies = (
            browser_policies
            if browser_policies is not None
            else LinuxBrowserPolicyManager(store=self.store)
        )
        self._last_ks_kwargs: dict[str, Any] = {}
        self._last_v6_kwargs: dict[str, Any] = {}
        self._location_blocked = False
        self.pause_manager = NetworkPauseManager(
            self.store,
            {
                "kill_switch": (
                    lambda: self.firewall.kill_switch_active,
                    self._pause_kill_switch,
                    self._resume_kill_switch,
                ),
                "ipv6_guard": (
                    lambda: self.firewall.ipv6_guard_active,
                    self._pause_ipv6_guard,
                    self._resume_ipv6_guard,
                ),
                "hosts": (
                    self.hosts.is_enabled,
                    self.hosts.disable,
                    self.hosts.enable,
                ),
                "webrtc_firewall": (
                    lambda: self.firewall.webrtc_block_active,
                    self.firewall.disable_webrtc_block,
                    self.firewall.enable_webrtc_block,
                ),
            },
            enable_timer=enable_pause_timer,
        )

    def _save_pause_kwarg(self, key: str, kwargs: dict[str, Any]) -> None:
        if not kwargs:
            return
        existing = self.store.get_subsystem("pause_fw_kwargs")
        merged = dict((existing or {}).get("baseline") or {})
        merged[key] = dict(kwargs)
        if existing and existing.get("applied"):
            self.store.update_baseline("pause_fw_kwargs", merged)
        else:
            self.store.record_apply("pause_fw_kwargs", merged, veil_owned=True)

    def _load_pause_kwarg(self, key: str, fallback: dict[str, Any]) -> dict[str, Any]:
        if fallback:
            return dict(fallback)
        entry = self.store.get_subsystem("pause_fw_kwargs")
        saved = ((entry or {}).get("baseline") or {}).get(key)
        return dict(saved) if isinstance(saved, dict) else {}

    def _clear_pause_kwarg(self, key: str) -> None:
        entry = self.store.get_subsystem("pause_fw_kwargs")
        if not entry:
            return
        baseline = dict(entry.get("baseline") or {})
        baseline.pop(key, None)
        if baseline:
            self.store.update_baseline("pause_fw_kwargs", baseline)
        else:
            self.store.clear_after_restore("pause_fw_kwargs")

    def _pause_kill_switch(self) -> dict[str, Any]:
        if not self._last_ks_kwargs:
            meta = (self.store.get_subsystem("kill_switch") or {}).get("metadata")
            if isinstance(meta, dict) and isinstance(meta.get("kwargs"), dict):
                self._last_ks_kwargs = dict(meta["kwargs"])
        self._save_pause_kwarg("kill_switch", self._last_ks_kwargs)
        return self.firewall.disable_kill_switch()

    def _resume_kill_switch(self) -> dict[str, Any]:
        kwargs = self._load_pause_kwarg("kill_switch", self._last_ks_kwargs)
        res = self.firewall.enable_kill_switch(**kwargs)
        self._clear_pause_kwarg("kill_switch")
        return res

    def _pause_ipv6_guard(self) -> dict[str, Any]:
        if not self._last_v6_kwargs:
            meta = (self.store.get_subsystem("ipv6_guard") or {}).get("metadata")
            if isinstance(meta, dict) and isinstance(meta.get("kwargs"), dict):
                self._last_v6_kwargs = dict(meta["kwargs"])
        self._save_pause_kwarg("ipv6_guard", self._last_v6_kwargs)
        return self.firewall.disable_ipv6_guard()

    def _resume_ipv6_guard(self) -> dict[str, Any]:
        kwargs = self._load_pause_kwarg("ipv6_guard", self._last_v6_kwargs)
        res = self.firewall.enable_ipv6_guard(**kwargs)
        self._clear_pause_kwarg("ipv6_guard")
        return res

    @property
    def capabilities(self) -> PlatformCapabilities:
        caveats = tuple(self.browser_policies.build_caveats()) or (
            LINUX_CAPABILITIES.browser_policy_caveats
        )
        return PlatformCapabilities(
            os_name=LINUX_CAPABILITIES.os_name,
            firewall_engine_label=LINUX_CAPABILITIES.firewall_engine_label,
            supports_ephemeral_kill_switch=self.firewall.supports_persistent_owner,
            supports_dns_racing_guard=self.dns.detect_dns_stack() == "systemd-resolved",
            dns_guard_label=LINUX_CAPABILITIES.dns_guard_label,
            supports_location_toggle=LINUX_CAPABILITIES.supports_location_toggle,
            supports_system_proxy_toggle=LINUX_CAPABILITIES.supports_system_proxy_toggle,
            supports_ipv6_transitions_audit=False,
            browser_policy_caveats=caveats,
            supports_system_tray_retry=True,
            kill_switch_label=LINUX_CAPABILITIES.kill_switch_label,
            location_guard_label=LINUX_CAPABILITIES.location_guard_label,
            startup_label=LINUX_CAPABILITIES.startup_label,
        )

    def get_status(self) -> dict[str, Any]:
        active_tz = self.timezone.get_current_tz()
        fw_status = self.firewall.status()
        pause_stat = self.pause_manager.status()
        caps = self.capabilities
        return {
            "active_tz": active_tz,
            "active_iana_tz": active_tz,
            "active_tz_display": active_tz,
            "firewall": fw_status,
            "vpn_tunnel": self.tunnel.status(),
            "webrtc_firewall": self.firewall.webrtc_block_active,
            "hosts_blocker": self.hosts.is_enabled(),
            "browser_policies": self.browser_policies.get_status(),
            "browser_policy_caveats": list(caps.browser_policy_caveats),
            "dns_guard_active": self.dns.is_guard_active(),
            "dns_stack": self.dns.detect_dns_stack(),
            "location_blocked": self._location_blocked
            or bool((self.store.get_subsystem("location") or {}).get("applied")),
            "pause": pause_stat,
            "pause_until_utc": pause_stat["pause_until_utc"],
            "capabilities": {
                "os_name": caps.os_name,
                "firewall_engine_label": caps.firewall_engine_label,
                "supports_ephemeral_kill_switch": caps.supports_ephemeral_kill_switch,
                "supports_dns_racing_guard": caps.supports_dns_racing_guard,
                "dns_guard_label": caps.dns_guard_label,
                "supports_location_toggle": caps.supports_location_toggle,
                "supports_system_proxy_toggle": caps.supports_system_proxy_toggle,
                "supports_ipv6_transitions_audit": caps.supports_ipv6_transitions_audit,
                "browser_policy_caveats": list(caps.browser_policy_caveats),
                "supports_system_tray_retry": caps.supports_system_tray_retry,
                "kill_switch_label": caps.kill_switch_label,
                "location_guard_label": caps.location_guard_label,
                "startup_label": caps.startup_label,
            },
        }

    def sync_timezone(self, tz_id: str, *, country_code: str = "") -> dict[str, Any]:
        del country_code
        active = self.timezone.sync_timezone(tz_id)
        return {"ok": True, "active_tz": active}

    def restore_timezone(self) -> dict[str, Any]:
        restored = self.timezone.restore_timezone()
        return {"ok": True, "restored_tz": restored}

    def set_hosts_blocker(self, enabled: bool) -> dict[str, Any]:
        if enabled:
            count = self.hosts.enable()
            return {"ok": True, "enabled": True, "domain_count": count}
        self.hosts.disable()
        return {"ok": True, "enabled": False}

    def set_browser_policies(
        self, enabled: bool, options: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        if enabled:
            return self.browser_policies.enable(options)
        return self.browser_policies.disable()

    def set_dns_leak_guard(self, enabled: bool) -> dict[str, Any]:
        if enabled:
            return self.dns.enable_dns_leak_guard()
        return self.dns.disable_dns_leak_guard()

    def set_location_guard(
        self, enabled: bool, *, disable_auto_timezone: bool = False
    ) -> dict[str, Any]:
        del disable_auto_timezone
        if enabled:
            prev_active = False
            try:
                chk = self.runner.run("systemctl", ["is-active", "--quiet", "geoclue.service"])
                prev_active = chk.returncode == 0
            except (OSError, FileNotFoundError):
                prev_active = False
            self.store.record_apply(
                "location",
                {"geoclue_was_active": prev_active, "masked_runtime": True},
                veil_owned=True,
            )
            with contextlib.suppress(OSError, FileNotFoundError):
                self.runner.run("systemctl", ["mask", "--runtime", "geoclue.service"])
                self.runner.run("systemctl", ["stop", "geoclue.service"])
            self._location_blocked = True
            return {"ok": True, "enabled": True}

        entry = self.store.get_subsystem("location")
        if entry and entry.get("veil_owned"):
            baseline = entry.get("baseline") or {}
            with contextlib.suppress(OSError, FileNotFoundError):
                self.runner.run("systemctl", ["unmask", "--runtime", "geoclue.service"])
                if baseline.get("geoclue_was_active"):
                    self.runner.run("systemctl", ["start", "geoclue.service"])
            self.store.clear_after_restore("location")
        self._location_blocked = False
        return {"ok": True, "enabled": False}

    def set_webrtc_udp_block(self, enabled: bool) -> dict[str, Any]:
        if enabled:
            return self.firewall.enable_webrtc_block()
        return self.firewall.disable_webrtc_block()

    def set_ipv6_guard(
        self,
        enabled: bool,
        *,
        allow_tunneled_v6: bool = True,
        vpn_interface: str | int | None = None,
    ) -> dict[str, Any]:
        if enabled:
            self._last_v6_kwargs = {
                "allow_tunneled_v6": allow_tunneled_v6,
                "vpn_interface": vpn_interface,
            }
            return self.firewall.enable_ipv6_guard(
                allow_tunneled_v6=allow_tunneled_v6,
                vpn_interface=vpn_interface,
            )
        return self.firewall.disable_ipv6_guard()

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
    ) -> dict[str, Any]:
        del vpn_app_paths
        if enabled:
            self._last_ks_kwargs = {
                "lan_exclusion": lan_exclusion,
                "vpn_interface": vpn_interface,
                "lan_mdns_allow": lan_mdns_allow,
                "custom_lan_cidrs": list(custom_lan_cidrs or ()),
                "vpn_endpoints": list(vpn_endpoints or ()),
                "mode": mode,
            }
            return self.firewall.enable_kill_switch(**self._last_ks_kwargs)
        return self.firewall.disable_kill_switch()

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
        iface = str(res.get("interface") or "")
        ks_active = False
        v6_active = False
        try:
            if block_ipv6:
                v6_res = self.set_ipv6_guard(True, allow_tunneled_v6=False, vpn_interface=iface)
                v6_active = bool(v6_res.get("enabled", False))
            if enable_kill_switch:
                ks_res = self.set_kill_switch(
                    True,
                    lan_exclusion=lan_exclusion,
                    vpn_interface=iface,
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
            if self.firewall.kill_switch_active or self.store.get_subsystem("kill_switch"):
                self.firewall.disable_kill_switch()
            if self.firewall.ipv6_guard_active or self.store.get_subsystem("ipv6_guard"):
                self.firewall.disable_ipv6_guard()
        res["kill_switch_active"] = self.firewall.kill_switch_active
        res["ipv6_guard_active"] = self.firewall.ipv6_guard_active
        return res

    def get_vpn_tunnel_status(self) -> dict[str, Any]:
        st = self.tunnel.status()
        st["kill_switch_active"] = self.firewall.kill_switch_active
        st["ipv6_guard_active"] = self.firewall.ipv6_guard_active
        return st

    def pause_network_layers(self, duration_sec: int) -> dict[str, Any]:
        return self.pause_manager.pause(duration_sec=duration_sec)

    def resume_network_layers(self) -> dict[str, Any]:
        return self.pause_manager.resume()

    def flush_dns(self) -> dict[str, Any]:
        return {"ok": self.dns.flush_dns()}

    def reconcile_on_startup(self) -> dict[str, Any]:
        """Boot/daemon-start crash recovery: clean orphaned nft tables, dirty tx, expired pause."""
        actions: list[str] = []
        try:
            dirty = self.store.get_dirty_transaction()
        except StateCorruptionError as exc:
            logger.warning("Corrupt Linux state quarantined during startup: %s", exc)
            self.firewall.cleanup_orphaned_tables()
            actions.append("quarantined_corrupt_state_and_cleaned_nft")
            return {"ok": True, "actions": actions}

        if dirty is not None:
            logger.warning("Found interrupted Linux transaction on startup: %s", dirty)
            self.firewall.cleanup_orphaned_tables()
            self.store.commit_transaction()
            actions.append(f"cleaned_dirty_tx:{dirty.get('name', 'unknown')}")

        if self.store.get_subsystem("vpn_tunnel") is not None and not self.tunnel.active:
            actions.extend(self.tunnel.cleanup_stale_tunnel())

        if (
            self.store.get_subsystem("kill_switch") is not None
            and not self.firewall.kill_switch_active
        ):
            self.firewall.disable_kill_switch()
            actions.append("cleared_stale_kill_switch_table")
        if (
            self.store.get_subsystem("ipv6_guard") is not None
            and not self.firewall.ipv6_guard_active
        ):
            self.firewall.disable_ipv6_guard()
            actions.append("cleared_stale_ipv6_guard_table")
        if (
            self.store.get_subsystem("webrtc_firewall") is not None
            and not self.firewall.webrtc_block_active
        ):
            self.firewall.disable_webrtc_block()
            actions.append("cleared_stale_webrtc_table")

        pause_until = self.store.get_pause_until()
        if pause_until:
            try:
                expiry = datetime.fromisoformat(pause_until)
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=UTC)
                if datetime.now(UTC) >= expiry:
                    self.resume_network_layers()
                    actions.append("resumed_expired_pause")
            except (ValueError, RuntimeError):
                self.store.set_pause_until(None)
                actions.append("cleared_invalid_pause")
        return {"ok": True, "actions": actions}

    def restore_all_defaults(self) -> dict[str, Any]:
        notes: list[str] = []
        errors: list[str] = []
        try:
            self.store.begin_transaction("restore_all_defaults")
        except StateCorruptionError as exc:
            notes.append(f"Quarantined corrupt state ({exc.quarantine_path.name})")
            self.store.begin_transaction("restore_all_defaults")
        self.pause_manager.stop()
        self.store.set_pause_until(None)
        self.store.clear_after_restore("pause")
        self.store.clear_after_restore("pause_fw_kwargs")

        for label, fn in (
            ("Built-in VPN tunnel restored", self.tunnel.stop),
            ("Kill Switch cleared", self.firewall.disable_kill_switch),
            ("IPv6 guard cleared", self.firewall.disable_ipv6_guard),
            ("WebRTC firewall cleared", self.firewall.disable_webrtc_block),
            ("DNS leak guard restored", self.dns.disable_dns_leak_guard),
            ("Browser policies restored", self.browser_policies.disable),
            ("Hosts cleared", self.hosts.disable),
            ("Location restored", lambda: self.set_location_guard(False)),
        ):
            try:
                fn()
                notes.append(label)
            except Exception as exc:
                errors.append(f"{label}: {exc}")

        try:
            restored_tz = self.timezone.restore_timezone()
            if restored_tz:
                notes.append(f"TZ={restored_tz}")
        except Exception as exc:
            errors.append(f"TZ: {exc}")

        self.store.commit_transaction()
        return {"ok": not errors, "notes": notes, "errors": errors}


def create_linux_platform_backend(*, prefer_service: bool = True) -> tuple[PlatformBackend, str]:
    """Select Linux UDS daemon client if listening, otherwise local elevated backend."""
    if prefer_service and is_linux_daemon_available():
        return LinuxUdsClient(), "service"
    return LinuxPlatformBackend(), "local"
