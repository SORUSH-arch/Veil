"""Cross-OS PlatformBackend / UserSessionAdapter contract & core abstraction tests."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import pytest

from core.config_store import UserConfig
from core.diagnostics import check_dns_resolvers, check_local_integrity, check_timezone_parity
from core.hosts_common import (
    END_MARKER,
    START_MARKER,
    TRACKER_DOMAINS,
    HostsSecurityError,
    build_enabled_hosts_content,
    read_posix_hosts_safe,
    strip_veil_blocks,
    write_posix_hosts_atomic,
)
from core.ip_detector import ExitInfo
from core.ipc_common import IPCValidationError, validate_rpc_request
from core.paths import (
    get_daemon_socket_path,
    get_service_state_dir,
    get_user_config_dir,
    get_user_data_dir,
)
from core.platform_protocol import (
    LINUX_CAPABILITIES,
    MACOS_CAPABILITIES,
    WINDOWS_CAPABILITIES,
    PlatformBackend,
    UserSessionAdapter,
    capabilities_for_platform,
)
from core.state_store import StateStore
from core.tz_data import (
    effective_utc_offset_minutes,
    is_valid_iana_tz,
    windows_tz_to_sample_iana,
)


def assert_platform_backend_contract(backend: PlatformBackend) -> None:
    """Reusable contract assertion suite for Windows, Linux, and macOS PlatformBackends."""
    assert isinstance(backend, PlatformBackend)
    caps = backend.capabilities
    assert caps.os_name in ("windows", "linux", "macos")
    assert caps.firewall_engine_label in ("WFP", "nftables", "pf")

    st = backend.get_status()
    assert isinstance(st, dict)
    assert "firewall" in st and isinstance(st["firewall"], dict)
    assert "hosts_blocker" in st
    assert "browser_policies" in st
    assert "webrtc_firewall" in st
    assert "pause" in st and isinstance(st["pause"], dict)

    # Timezone sync + restore
    tz_res = backend.sync_timezone("Europe/Berlin", country_code="DE")
    assert isinstance(tz_res, dict)
    tz_rest = backend.restore_timezone()
    assert isinstance(tz_rest, dict)

    # Hosts enable + disable
    h_on = backend.set_hosts_blocker(True)
    assert h_on.get("enabled") is True
    h_off = backend.set_hosts_blocker(False)
    assert h_off.get("enabled") is False

    # Browser policies enable + disable
    bp_on = backend.set_browser_policies(True, {"webrtc_block": True, "only_installed": False})
    assert bp_on.get("enabled") is True
    bp_off = backend.set_browser_policies(False)
    assert bp_off.get("enabled") is False

    # WebRTC UDP block enable + disable
    w_on = backend.set_webrtc_udp_block(True)
    assert w_on.get("enabled") is True
    w_off = backend.set_webrtc_udp_block(False)
    assert w_off.get("enabled") is False

    # DNS leak guard & location guard (may report supported=False on macOS, must not crash)
    dns_res = backend.set_dns_leak_guard(True)
    assert isinstance(dns_res, dict)
    if not caps.supports_dns_racing_guard:
        assert dns_res.get("supported") is False
    else:
        backend.set_dns_leak_guard(False)

    loc_res = backend.set_location_guard(True, disable_auto_timezone=False)
    assert isinstance(loc_res, dict)
    if not caps.supports_location_toggle:
        assert loc_res.get("supported") is False
    else:
        backend.set_location_guard(False)

    # IPv6 guard & Kill Switch
    v6_on = backend.set_ipv6_guard(True, allow_tunneled_v6=True)
    assert isinstance(v6_on, dict)
    v6_off = backend.set_ipv6_guard(False)
    assert isinstance(v6_off, dict)

    ks_on = backend.set_kill_switch(True, lan_exclusion=True)
    assert isinstance(ks_on, dict)
    ks_off = backend.set_kill_switch(False)
    assert isinstance(ks_off, dict)

    # Pause / resume / flush / restore_all
    p_res = backend.pause_network_layers(300)
    assert isinstance(p_res, dict)
    r_res = backend.resume_network_layers()
    assert isinstance(r_res, dict)
    f_res = backend.flush_dns()
    assert isinstance(f_res, dict)
    all_res = backend.restore_all_defaults()
    assert isinstance(all_res, dict)
    assert "notes" in all_res and "errors" in all_res


def test_platform_capabilities_honest_parity() -> None:
    assert capabilities_for_platform("win32") == WINDOWS_CAPABILITIES
    assert capabilities_for_platform("linux") == LINUX_CAPABILITIES
    assert capabilities_for_platform("darwin") == MACOS_CAPABILITIES

    assert WINDOWS_CAPABILITIES.supports_dns_racing_guard is True
    assert WINDOWS_CAPABILITIES.supports_ipv6_transitions_audit is True
    assert LINUX_CAPABILITIES.firewall_engine_label == "nftables"
    assert LINUX_CAPABILITIES.supports_system_tray_retry is True
    assert LINUX_CAPABILITIES.supports_ipv6_transitions_audit is False
    assert MACOS_CAPABILITIES.firewall_engine_label == "pf"
    assert MACOS_CAPABILITIES.supports_ephemeral_kill_switch is False
    assert MACOS_CAPABILITIES.supports_dns_racing_guard is False
    assert MACOS_CAPABILITIES.supports_location_toggle is False
    assert len(MACOS_CAPABILITIES.browser_policy_caveats) >= 1


def test_cross_os_paths_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    # Call the real unpatched implementations directly by re-importing functions?
    # Note: conftest patches core.paths getters with zero/kw lambdas, so check direct module logic.
    from core import paths as paths_mod

    assert paths_mod._resolve_platform("win32") == "win32"
    assert paths_mod._resolve_platform("linux") == "linux"
    assert paths_mod._resolve_platform("darwin") == "darwin"
    assert paths_mod._resolve_platform("macos") == "darwin"
    # Verify patched test getters accept platform= keyword without TypeError
    assert isinstance(get_service_state_dir(platform="linux"), Path)
    assert isinstance(get_user_config_dir(platform="darwin"), Path)
    assert isinstance(get_user_data_dir(platform="linux"), Path)
    assert isinstance(get_daemon_socket_path(platform="linux"), Path)


def test_config_store_validates_windows_and_posix_vpn_app_paths() -> None:
    cfg_win = UserConfig(vpn_app_paths=[r"C:\Program Files\WireGuard\wireguard.exe"])
    cfg_win.validate(target_os="win32")
    with pytest.raises(ValueError, match="absolute .exe path"):
        UserConfig(vpn_app_paths=[r"C:\Tools\not_exe.bat"]).validate(target_os="win32")

    cfg_linux = UserConfig(vpn_app_paths=["/usr/bin/wg-quick", "/usr/sbin/openvpn"])
    cfg_linux.validate(target_os="linux")
    assert cfg_linux.vpn_app_paths == ["/usr/bin/wg-quick", "/usr/sbin/openvpn"]

    cfg_mac = UserConfig(vpn_app_paths=["/Applications/WireGuard.app/Contents/MacOS/WireGuard"])
    cfg_mac.validate(target_os="darwin")

    with pytest.raises(ValueError, match="absolute POSIX path"):
        UserConfig(vpn_app_paths=["relative/bin"]).validate(target_os="linux")
    with pytest.raises(ValueError, match="absolute POSIX path"):
        UserConfig(vpn_app_paths=["//"]).validate(target_os="linux")
    with pytest.raises(ValueError, match="Invalid characters"):
        UserConfig(vpn_app_paths=["/usr/bin/../sbin/evil"]).validate(target_os="linux")


def test_ipc_common_validates_cross_os_methods_and_rejects_bad_inputs() -> None:
    req = validate_rpc_request(
        {
            "id": "r1",
            "method": "sync_timezone",
            "params": {"tz_id": "Europe/Berlin", "country_code": "DE"},
        },
        target_os="linux",
    )
    assert req.params["tz_id"] == "Europe/Berlin"
    assert req.params["country_code"] == "DE"

    req2 = validate_rpc_request(
        {"id": "r2", "method": "set_dns_leak_guard", "params": {"enabled": True}},
        target_os="linux",
    )
    assert req2.params["enabled"] is True

    req3 = validate_rpc_request(
        {
            "id": "r3",
            "method": "set_kill_switch",
            "params": {
                "enabled": True,
                "vpn_interface": "wg0",
                "vpn_app_paths": ["/usr/bin/openvpn"],
            },
        },
        target_os="linux",
    )
    assert req3.params["vpn_interface"] == "wg0"

    for bad in (
        {
            "id": "r4",
            "method": "set_kill_switch",
            "params": {"enabled": True, "vpn_interface": "wg0; rm -rf /"},
        },
        {
            "id": "r5",
            "method": "set_kill_switch",
            "params": {"enabled": True, "vpn_interface": "--flush"},
        },
        {"id": "r6", "method": "sync_timezone", "params": {"tz_id": " /etc/passwd"}},
        {"id": "r7", "method": "sync_timezone", "params": {"tz_id": "-s"}},
        {
            "id": "r8",
            "method": "sync_timezone",
            "params": {"tz_id": "Europe/Berlin", "win_tz_id": "UTC"},
        },
        {
            "id": "r9",
            "method": "set_kill_switch",
            "params": {"enabled": True, "vpn_app_paths": ["//"]},
        },
        {"id": "r10", "method": "set_ipv6_guard", "params": {"enabled": True, "vpn_luid": 1 << 64}},
    ):
        with pytest.raises(IPCValidationError):
            validate_rpc_request(bad, target_os="linux")


def test_state_store_reentrant_lock_does_not_deadlock(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    with store._locked(), store._locked():
        store.record_apply("timezone", {"tz_id": "UTC"})
    assert store.get_subsystem("timezone") is not None


def test_canonical_windows_tz_to_sample_iana_and_utc_sync() -> None:
    assert windows_tz_to_sample_iana("Central Asia Standard Time") == "Asia/Bishkek"
    assert effective_utc_offset_minutes("Asia/Bishkek") == 360
    assert windows_tz_to_sample_iana("Azores Standard Time") == "Atlantic/Azores"
    assert windows_tz_to_sample_iana("Central Pacific Standard Time") == "Pacific/Guadalcanal"


def test_tz_data_and_cross_os_diagnostics_parity() -> None:
    assert is_valid_iana_tz("Europe/Berlin") is True
    assert is_valid_iana_tz("/etc/passwd") is False
    assert is_valid_iana_tz("../UTC") is False
    assert effective_utc_offset_minutes("UTC") == 0

    exit_de = ExitInfo(
        ip="185.220.101.1",
        city="Frankfurt",
        country_name="Germany",
        country_code="DE",
        iana_tz="Europe/Berlin",
        utc_offset="UTC+01:00",
        lat=50.1109,
        lon=8.6821,
        isp="Mullvad VPN",
        provider="ipapi",
    )
    assert check_timezone_parity(exit_de, "Europe/Berlin").status == "pass"
    assert check_timezone_parity(exit_de, "Europe/Paris").status == "pass"
    assert check_timezone_parity(exit_de, "Asia/Tokyo").status == "fail"

    dns_linux = check_dns_resolvers(
        exit_de,
        probe_fn=lambda: [
            {"ip": "5.160.1.1", "asn": 12880, "org": "Residential ISP", "country_code": "IR"}
        ],
        capabilities=LINUX_CAPABILITIES,
    )
    assert dns_linux.status == "fail"
    assert dns_linux.fix_action == "enable_dns_guard"

    dns_macos = check_dns_resolvers(
        exit_de,
        probe_fn=lambda: [
            {"ip": "5.160.1.1", "asn": 12880, "org": "Residential ISP", "country_code": "IR"}
        ],
        capabilities=MACOS_CAPABILITIES,
    )
    assert dns_macos.status == "fail"
    assert dns_macos.fix_action == "flush_dns"

    integrity = check_local_integrity(
        {
            "hosts_blocker": False,
            "browser_policies": {"Firefox": True},
            "dns_guard_active": True,
            "firewall": {
                "engine": "nftables",
                "kill_switch_active": True,
                "kill_switch_filters": 12,
                "vpn_coexistence": {"conflict": False, "managed_by": None},
            },
        }
    )
    assert integrity.status == "pass"
    assert "nftables Kill Switch: ON" in integrity.detail
    assert "DNS Leak Guard: ON" in integrity.detail


def test_hosts_common_atomic_write_and_symlink_refusal(tmp_path: Path) -> None:
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    enabled = build_enabled_hosts_content(read_posix_hosts_safe(hosts_file))
    assert START_MARKER in enabled
    assert END_MARKER in enabled
    assert f"0.0.0.0 {TRACKER_DOMAINS[0]}" in enabled
    assert f":: {TRACKER_DOMAINS[0]}" in enabled

    write_posix_hosts_atomic(hosts_file, enabled)
    assert START_MARKER in hosts_file.read_text(encoding="utf-8")

    stripped = strip_veil_blocks(hosts_file.read_text(encoding="utf-8"))
    assert stripped == "127.0.0.1 localhost\n"

    # Symlink target must be rejected if OS supports symlinks cleanly.
    link_target = tmp_path / "real_target"
    link_target.write_text("secret\n", encoding="utf-8")
    link_path = tmp_path / "hosts_symlink"
    try:
        os.symlink(link_target, link_path)
    except (OSError, NotImplementedError):
        return
    with pytest.raises(HostsSecurityError, match="symlink"):
        write_posix_hosts_atomic(link_path, "127.0.0.1 localhost\n")


if sys.platform == "win32":

    def test_windows_platform_backend_satisfies_contract() -> None:
        from backends.windows.backend import WindowsPlatformBackend
        from backends.windows.session import WindowsUserSessionAdapter

        class _FakeInner:
            def __init__(self) -> None:
                self.active_tz = "Iran Standard Time"
                self.hosts = False
                self.bp = False
                self.fw = False
                self.smhnr = False
                self.loc = False
                self.ks = False
                self.v6 = False

            def get_status(self) -> dict[str, Any]:
                return {
                    "is_admin": True,
                    "active_tz": self.active_tz,
                    "webrtc_firewall": self.fw,
                    "hosts_blocker": self.hosts,
                    "browser_policies": {"Chrome": self.bp},
                    "location_blocked": self.loc,
                    "smhnr_disabled": self.smhnr,
                    "wfp": {
                        "kill_switch_active": self.ks,
                        "ipv6_guard_active": self.v6,
                        "kill_switch_filters": 14 if self.ks else 0,
                        "vpn_coexistence": {"conflict": False, "managed_by": None},
                    },
                    "pause": {"paused": False, "remaining_sec": 0},
                }

            def sync_timezone(self, win_tz_id: str) -> dict[str, Any]:
                self.active_tz = win_tz_id
                return {"ok": True, "active_tz": win_tz_id}

            def restore_timezone(self) -> dict[str, Any]:
                self.active_tz = "Iran Standard Time"
                return {"ok": True, "restored_tz": self.active_tz}

            def set_hosts_blocker(self, enabled: bool) -> dict[str, Any]:
                self.hosts = enabled
                return {"ok": True, "enabled": enabled}

            def set_browser_policies(
                self, enabled: bool, options: dict[str, Any] | None = None
            ) -> dict[str, Any]:
                del options
                self.bp = enabled
                return {"ok": True, "enabled": enabled}

            def set_smhnr(self, enabled: bool) -> dict[str, Any]:
                self.smhnr = enabled
                return {"ok": True, "enabled": enabled}

            def set_location_guard(
                self, enabled: bool, *, disable_tzautoupdate: bool = False
            ) -> dict[str, Any]:
                del disable_tzautoupdate
                self.loc = enabled
                return {"ok": True, "enabled": enabled}

            def set_webrtc_udp_block(self, enabled: bool) -> dict[str, Any]:
                self.fw = enabled
                return {"ok": True, "enabled": enabled}

            def set_ipv6_guard(
                self, enabled: bool, *, allow_tunneled_v6: bool = True, vpn_luid: int | None = None
            ) -> dict[str, Any]:
                del allow_tunneled_v6, vpn_luid
                self.v6 = enabled
                return {"ok": True, "enabled": enabled}

            def set_kill_switch(self, enabled: bool, **_kw: Any) -> dict[str, Any]:
                self.ks = enabled
                return {"ok": True, "enabled": enabled}

            def pause_network_layers(self, duration_sec: int) -> dict[str, Any]:
                return {"paused": True, "remaining_sec": duration_sec}

            def resume_network_layers(self) -> dict[str, Any]:
                return {"paused": False, "remaining_sec": 0}

            def flush_dns(self) -> dict[str, Any]:
                return {"ok": True}

            def restore_all_defaults(self) -> dict[str, Any]:
                return {"ok": True, "notes": ["All restored"], "errors": []}

        wrapper = WindowsPlatformBackend(_FakeInner())
        assert_platform_backend_contract(wrapper)
        assert wrapper.sync_timezone("Europe/Berlin", country_code="DE")["active_tz"] == (
            "W. Europe Standard Time"
        )
        assert wrapper.sync_timezone("UTC")["active_tz"] == "UTC"

        session = WindowsUserSessionAdapter()
        assert isinstance(session, UserSessionAdapter)
        assert session.capabilities == WINDOWS_CAPABILITIES
