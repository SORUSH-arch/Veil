"""Comprehensive mocked unit, contract, and POSIX security tests for backends/linux/."""

from __future__ import annotations

import json
import os
import signal
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from backends.linux.backend import LinuxPlatformBackend
from backends.linux.browser_policies import (
    BrowserPolicySecurityError,
    LinuxBrowserPolicyManager,
)
from backends.linux.dns import LinuxDnsManager
from backends.linux.firewall import (
    LinuxNftablesEngine,
    build_ipv6_guard_nft_script,
    build_kill_switch_nft_script,
    build_webrtc_block_nft_script,
    kernel_supports_nft_owner,
)
from backends.linux.hosts import LinuxHostsBlocker
from backends.linux.ipc import (
    LinuxUdsClient,
    LinuxUdsServer,
    parse_logind_active_graphical_uids,
    verify_linux_daemon_peer_uid,
    verify_linux_peer_cred,
)
from backends.linux.net_events import (
    LinuxNetworkMonitor,
    get_linux_default_adapter_key,
    parse_logind_prepare_for_sleep_line,
)
from backends.linux.runner import (
    CommandResult,
    LinuxSecurityError,
    detect_active_vpn_interfaces,
    parse_proc_net_route_default_ifaces,
    resolve_trusted_linux_binary,
    validate_interface_name,
)
from backends.linux.session import LinuxUserSessionAdapter, parse_proc_stat_start_utc
from backends.linux.timezone import LinuxTimezoneManager
from core.hosts_common import START_MARKER, HostsSecurityError
from core.ipc_common import decode_frame, encode_frame
from core.platform_protocol import UserSessionAdapter
from core.state_store import StateStore
from service import daemon_main
from tests.test_platform_backend_contract import assert_platform_backend_contract


class _FakeLinuxRunner:
    """In-memory CommandRunner recording commands and returning scripted responses."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, list[str], str | None]] = []
        self.active_services: set[str] = {"systemd-resolved"}
        self.current_tz = "UTC"
        self.resolved_domains: dict[str, str] = {"wg0": "Link 3 (wg0): ~corp.internal"}
        self.gnome_proxy_mode = "'none'"
        self.gnome_socks_host = "''"
        self.gnome_socks_port = "0"
        self.gnome_location = "true"
        self.fail_timedatectl = False

    def run(
        self,
        tool: str,
        args: Sequence[str],
        *,
        stdin_text: str | None = None,
        timeout: float = 15.0,
    ) -> CommandResult:
        del timeout
        argv = list(args)
        self.calls.append((tool, argv, stdin_text))

        if tool == "systemctl" and len(argv) >= 3 and argv[0] == "is-active":
            svc = argv[-1]
            return CommandResult(0 if svc in self.active_services else 3)
        if tool == "systemctl":
            return CommandResult(0)
        if tool == "nft":
            return CommandResult(0)
        if tool == "resolvectl":
            if argv[0] == "domain" and len(argv) == 2:
                return CommandResult(0, stdout=self.resolved_domains.get(argv[1], ""))
            if argv[0] == "domain" and len(argv) >= 3:
                self.resolved_domains[argv[1]] = f"Link 3 ({argv[1]}): {' '.join(argv[2:])}"
                return CommandResult(0)
            if argv[0] == "flush-caches":
                return CommandResult(0)
            return CommandResult(0)
        if tool == "timedatectl":
            if self.fail_timedatectl:
                return CommandResult(1, stderr="systemd-timedated unavailable")
            if argv[:2] == ["show", "-p"]:
                return CommandResult(0, stdout=f"{self.current_tz}\n")
            if argv[0] == "set-timezone":
                self.current_tz = argv[-1]
                return CommandResult(0)
        if tool == "gsettings":
            if argv == ["get", "org.gnome.system.proxy", "mode"]:
                return CommandResult(0, stdout=self.gnome_proxy_mode)
            if argv == ["get", "org.gnome.system.proxy.socks", "host"]:
                return CommandResult(0, stdout=self.gnome_socks_host)
            if argv == ["get", "org.gnome.system.proxy.socks", "port"]:
                return CommandResult(0, stdout=self.gnome_socks_port)
            if argv[:3] == ["set", "org.gnome.system.proxy", "mode"]:
                self.gnome_proxy_mode = f"'{argv[3]}'"
                return CommandResult(0)
            if argv[:3] == ["set", "org.gnome.system.proxy.socks", "host"]:
                self.gnome_socks_host = f"'{argv[3]}'"
                return CommandResult(0)
            if argv[:3] == ["set", "org.gnome.system.proxy.socks", "port"]:
                self.gnome_socks_port = argv[3]
                return CommandResult(0)
            if argv == ["get", "org.gnome.system.location", "enabled"]:
                return CommandResult(0, stdout=self.gnome_location)
        return CommandResult(0)


class _FakeNetlinkOwner:
    def __init__(self, *, available: bool = True, succeed: bool = True) -> None:
        self._available = available
        self._succeed = succeed
        self.applied: dict[str, str] = {}
        self.deleted: list[str] = []

    def is_available(self) -> bool:
        return self._available

    def apply_table(self, table_name: str, ruleset: str) -> bool:
        if not self._succeed:
            return False
        self.applied[table_name] = ruleset
        return True

    def delete_table(self, table_name: str) -> None:
        self.deleted.append(table_name)
        self.applied.pop(table_name, None)

    def close(self) -> None:
        self.applied.clear()


def _make_linux_backend(
    tmp_path: Path,
    *,
    runner: _FakeLinuxRunner | None = None,
    vpn_ifaces: list[str] | None = None,
    netlink_owner: _FakeNetlinkOwner | None = None,
    kernel_release: str = "6.8.0-generic",
) -> tuple[LinuxPlatformBackend, _FakeLinuxRunner]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    r = runner if runner is not None else _FakeLinuxRunner()
    store = StateStore(tmp_path / "var_lib_veil" / "state.json")
    stub_resolv = tmp_path / "stub-resolv.conf"
    stub_resolv.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
    hosts_file = tmp_path / "etc" / "hosts"
    hosts_file.parent.mkdir(parents=True, exist_ok=True)
    hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    ifaces = ["wg0"] if vpn_ifaces is None else list(vpn_ifaces)
    fw = LinuxNftablesEngine(
        store=store,
        runner=r,
        netlink_owner=netlink_owner,
        detect_vpn_fn=lambda: list(ifaces),
        kernel_release=kernel_release,
    )
    dns = LinuxDnsManager(
        store=store,
        runner=r,
        detect_vpn_fn=lambda: list(ifaces),
        stub_resolv_path=stub_resolv,
    )
    tz = LinuxTimezoneManager(
        store=store,
        runner=r,
        localtime_path=tmp_path / "etc" / "localtime",
        timezone_file=tmp_path / "etc" / "timezone",
        zoneinfo_dir=tmp_path / "zoneinfo",
    )
    hosts = LinuxHostsBlocker(hosts_path=hosts_file, store=store, flush_dns_fn=dns.flush_dns)
    root_dir = tmp_path / "rootfs"
    (root_dir / "usr" / "bin").mkdir(parents=True, exist_ok=True)
    (root_dir / "usr" / "bin" / "google-chrome").write_text("", encoding="utf-8")
    (root_dir / "usr" / "bin" / "firefox").write_text("", encoding="utf-8")
    bp = LinuxBrowserPolicyManager(root_dir=root_dir, user_home=tmp_path / "home", store=store)
    be = LinuxPlatformBackend(
        store=store,
        runner=r,
        firewall=fw,
        dns=dns,
        timezone=tz,
        hosts=hosts,
        browser_policies=bp,
        enable_pause_timer=False,
    )
    return be, r


def test_linux_platform_backend_satisfies_shared_contract(tmp_path: Path) -> None:
    backend, _runner = _make_linux_backend(tmp_path)
    assert_platform_backend_contract(backend)


def test_linux_nftables_rules_preserve_lan_dhcp_ndp_and_reject_injection(tmp_path: Path) -> None:
    ks = build_kill_switch_nft_script(
        vpn_interface="wg0",
        lan_exclusion=True,
        lan_mdns_allow=True,
        custom_lan_cidrs=["10.99.0.0/16", "100.64.0.0/10", "fd12::/64"],
        use_owner_flag=True,
    )
    assert "flush ruleset" not in ks
    assert "ct state established,related" not in ks
    assert "meta mark != 0 accept" in ks
    assert "table inet veil_ks" in ks
    assert "flags owner;" in ks
    assert 'oifname "lo" accept' in ks
    # Overlapping 10.99.0.0/16 and fd12::/64 collapse cleanly into 10.0.0.0/8 and fc00::/7
    assert "10.0.0.0/8" in ks and "172.16.0.0/12" in ks and "192.168.0.0/16" in ks
    assert "10.99.0.0/16" not in ks and "fd12::/64" not in ks
    assert "100.64.0.0/10" in ks
    assert "169.254.0.0/16" in ks and "fe80::/10" in ks and "fc00::/7" in ks
    assert "udp sport { 67, 68 }" in ks and "udp sport { 546, 547 }" in ks
    assert "nd-neighbor-solicit" in ks
    assert "224.0.0.251" in ks and "ff02::fb" in ks
    assert 'oifname "wg0" accept' in ks

    # Default-route CIDR in LAN exclusion must be rejected
    with pytest.raises(ValueError, match="default-route CIDR"):
        build_kill_switch_nft_script(vpn_interface="wg0", custom_lan_cidrs=["0.0.0.0/0"])

    v6 = build_ipv6_guard_nft_script(allow_tunneled_v6=True, vpn_interface="wg0")
    assert "ip6 daddr 2000::/3 drop" in v6
    assert 'oifname "wg0" accept' in v6
    assert "fe80::/10" in v6

    webrtc = build_webrtc_block_nft_script()
    assert "3478" in webrtc and "19302-19309" in webrtc

    # Injection attempts must be rejected cleanly.
    for bad_iface in ("wg0; flush ruleset", "--bad", "../eth0", ""):
        with pytest.raises(LinuxSecurityError):
            validate_interface_name(bad_iface)
    with pytest.raises(LinuxSecurityError):
        resolve_trusted_linux_binary("bash")
    with pytest.raises(LinuxSecurityError):
        resolve_trusted_linux_binary("../nft")

    # Anti-blackhole deferral when no VPN interface is active.
    be_no_vpn, _ = _make_linux_backend(tmp_path / "novpn", vpn_ifaces=[])
    res_def = be_no_vpn.set_kill_switch(True)
    assert res_def["enabled"] is False
    assert res_def["deferred"] is True

    # VPN firewall coexistence deferral (e.g. Mullvad active).
    r_mull = _FakeLinuxRunner()
    r_mull.active_services.add("mullvad-daemon")
    be_mull, _ = _make_linux_backend(tmp_path / "mull", runner=r_mull)
    res_mull = be_mull.set_kill_switch(True)
    assert res_mull["deferred"] is True
    assert res_mull["vpn_coexistence"]["managed_by"] == "Mullvad"


def test_linux_nftables_flags_owner_kernel_gating_and_cli_fallback(tmp_path: Path) -> None:
    assert kernel_supports_nft_owner("6.8.0-45-generic") is True
    assert kernel_supports_nft_owner("5.17.0") is True
    assert kernel_supports_nft_owner("5.15.0-100-generic") is False

    # Kernel >= 5.17 + available Netlink session -> persistent_netlink_owner
    owner = _FakeNetlinkOwner(available=True, succeed=True)
    be_owner, _ = _make_linux_backend(tmp_path / "k68", netlink_owner=owner, kernel_release="6.8.0")
    res = be_owner.set_kill_switch(True)
    assert res["enabled"] is True
    assert res["crash_cleanup_mode"] == "persistent_netlink_owner"
    assert "flags owner;" in owner.applied["veil_ks"]

    # Older kernel 5.15 -> falls back to nft -f - without flags owner
    owner_old = _FakeNetlinkOwner(available=True, succeed=True)
    be_old, runner_old = _make_linux_backend(
        tmp_path / "k515", netlink_owner=owner_old, kernel_release="5.15.0"
    )
    res_old = be_old.set_kill_switch(True)
    assert res_old["enabled"] is True
    assert res_old["crash_cleanup_mode"] == "nft_cli_execstoppost"
    nft_calls = [c for c in runner_old.calls if c[0] == "nft" and c[1] == ["-f", "-"]]
    assert len(nft_calls) == 1
    assert "flags owner;" not in (nft_calls[0][2] or "")


def test_linux_dns_timezone_hosts_and_browser_policies(tmp_path: Path) -> None:
    be, runner = _make_linux_backend(tmp_path)

    # DNS leak guard apply + baseline restore
    dns_on = be.set_dns_leak_guard(True)
    assert dns_on["enabled"] is True
    assert any(c[0] == "resolvectl" and c[1] == ["domain", "wg0", "~."] for c in runner.calls)
    dns_off = be.set_dns_leak_guard(False)
    assert dns_off["enabled"] is False
    assert any(
        c[0] == "resolvectl" and c[1] == ["domain", "wg0", "~corp.internal"] for c in runner.calls
    )

    # Timezone sync + restore
    assert be.sync_timezone("Europe/Berlin")["active_tz"] == "Europe/Berlin"
    assert be.restore_timezone()["restored_tz"] == "UTC"
    with pytest.raises(ValueError, match="Invalid IANA"):
        be.sync_timezone("../etc/passwd")

    # Hosts blocker apply + symlink refusal + disable
    assert be.set_hosts_blocker(True)["enabled"] is True
    assert START_MARKER in be.hosts.hosts_path.read_text(encoding="utf-8")
    assert be.set_hosts_blocker(False)["enabled"] is False
    assert START_MARKER not in be.hosts.hosts_path.read_text(encoding="utf-8")

    # Firefox enterprise policy merge preserves pre-existing keys & Flatpak caveat triggers
    ff_path = be.browser_policies.root_dir / "etc" / "firefox" / "policies" / "policies.json"
    ff_path.parent.mkdir(parents=True, exist_ok=True)
    ff_path.write_text(
        json.dumps({"policies": {"DisableAppUpdate": True, "CustomCorpKey": "keep"}}),
        encoding="utf-8",
    )
    (
        be.browser_policies.root_dir / "var" / "lib" / "flatpak" / "app" / "org.mozilla.firefox"
    ).mkdir(parents=True, exist_ok=True)
    bp_on = be.set_browser_policies(
        True, {"webrtc_block": True, "disable_quic": True, "only_installed": True}
    )
    assert "Firefox" in bp_on["applied"]
    assert any("Flatpak" in c for c in bp_on["caveats"])
    ff_after = json.loads(ff_path.read_text(encoding="utf-8"))
    assert ff_after["policies"]["CustomCorpKey"] == "keep"
    assert ff_after["policies"]["Preferences"]["network.http.http3.enable"]["Value"] is False

    # Restore removes Veil keys while preserving CustomCorpKey!
    be.set_browser_policies(False)
    ff_restored = json.loads(ff_path.read_text(encoding="utf-8"))
    assert ff_restored["policies"]["CustomCorpKey"] == "keep"
    assert "Preferences" not in ff_restored["policies"]

    # Symlink policy file refusal (when OS permits symlinks)
    sym_dir = tmp_path / "sym_root"
    chrome_dir = sym_dir / "etc" / "opt" / "chrome" / "policies" / "managed"
    chrome_dir.mkdir(parents=True, exist_ok=True)
    real_f = tmp_path / "outside.json"
    real_f.write_text("{}", encoding="utf-8")
    try:
        os.symlink(real_f, chrome_dir / "veil.json")
    except (OSError, NotImplementedError):
        return
    bp_sym = LinuxBrowserPolicyManager(root_dir=sym_dir, store=StateStore(tmp_path / "s2.json"))
    with pytest.raises(BrowserPolicySecurityError):
        bp_sym.enable({"only_installed": False})


def test_linux_so_peercred_logind_sessions_and_rpc_roundtrip(tmp_path: Path) -> None:
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    # Real systemd-logind writes REMOTE=0/1 and CLASS=user/greeter.
    (sessions_dir / "1").write_text(
        "UID=1000\nSTATE=active\nTYPE=wayland\nREMOTE=0\nCLASS=user\n", encoding="utf-8"
    )
    (sessions_dir / "2").write_text(
        "UID=1001\nSTATE=active\nTYPE=tty\nREMOTE=1\nCLASS=user\n", encoding="utf-8"
    )
    (sessions_dir / "3").write_text(
        "UID=1002\nSTATE=closing\nTYPE=x11\nREMOTE=0\nCLASS=user\n", encoding="utf-8"
    )
    (sessions_dir / "4").write_text(
        "UID=120\nSTATE=active\nTYPE=wayland\nREMOTE=0\nCLASS=greeter\n", encoding="utf-8"
    )
    allowed = parse_logind_active_graphical_uids(sessions_dir)
    assert allowed == {1000}
    assert verify_linux_daemon_peer_uid(0)[0] is True
    assert verify_linux_daemon_peer_uid(1000)[0] is False

    ok_root, _ = verify_linux_peer_cred(1, 0, 0, active_session_uids_fn=lambda: allowed)
    ok_gui, _ = verify_linux_peer_cred(42, 1000, 1000, active_session_uids_fn=lambda: allowed)
    ok_ssh, reason_ssh = verify_linux_peer_cred(
        43, 1001, 1001, active_session_uids_fn=lambda: allowed
    )
    ok_daemon, _ = verify_linux_peer_cred(44, 999, 999, active_session_uids_fn=lambda: allowed)
    assert ok_root is True
    assert ok_gui is True
    assert ok_ssh is False and "Rejected UID 1001" in reason_ssh
    assert ok_daemon is False

    # End-to-end framed RPC dispatch via LinuxUdsClient <-> LinuxUdsServer in-memory exchange
    be, _ = _make_linux_backend(tmp_path / "rpc")
    srv = LinuxUdsServer(be)

    def _in_mem_exchange(_path: Path, frame: bytes, _timeout: float) -> bytes:
        pos = 0

        def _read_exact(n: int) -> bytes:
            nonlocal pos
            out = frame[pos : pos + n]
            pos += n
            return out

        req = decode_frame(_read_exact)
        resp = srv.dispatch_request(req)
        return encode_frame(resp)

    client = LinuxUdsClient(exchange_fn=_in_mem_exchange)
    st = client.get_status()
    assert st["firewall"]["engine"] == "nftables"
    assert client.set_kill_switch(True, vpn_interface="wg0")["enabled"] is True


def test_linux_session_adapter_electron_autostart_proxy_and_recovery(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    runner = _FakeLinuxRunner()
    now = datetime.now(UTC)
    started_old = now - timedelta(minutes=10)
    procs: list[dict[str, object]] = [
        {
            "pid": 1234,
            "exe_name": "claude-desktop",
            "exe_path": "/usr/bin/claude-desktop",
            "aumid": None,
            "started_at_utc": started_old,
        }
    ]
    adapter = LinuxUserSessionAdapter(
        runner=runner,
        user_store=StateStore(tmp_path / "user_state.json"),
        autostart_dir=tmp_path / "autostart",
        lock_file=tmp_path / "tray.lock",
        proc_lister=lambda: procs,
    )
    assert isinstance(adapter, UserSessionAdapter)

    # XDG autostart
    assert adapter.is_user_startup_enabled() is False
    adapter.enable_user_startup(minimized=True)
    assert adapter.is_user_startup_enabled() is True
    assert "--minimized" in (tmp_path / "autostart" / "veil-tray.desktop").read_text(
        encoding="utf-8"
    )
    adapter.disable_user_startup()
    assert adapter.is_user_startup_enabled() is False

    # GNOME proxy enable + restore
    adapter.enable_system_proxy("socks5://127.0.0.1:10808")
    assert adapter.get_system_proxy_status() == (True, "socks5://127.0.0.1:10808")
    adapter.restore_system_proxy()
    assert adapter.get_system_proxy_status() == (False, "")

    # /proc stat parser & Electron confirmation gate
    dt = parse_proc_stat_start_utc("1234 (claude) S " + "0 " * 18 + "500 0", boot_time_epoch=1000.0)
    assert dt == datetime.fromtimestamp(1005.0, tz=UTC)
    assert (
        parse_logind_prepare_for_sleep_line(
            "/org/freedesktop/login1: org.freedesktop.login1.Manager.PrepareForSleep (false,)"
        )
        is False
    )
    assert (
        parse_logind_prepare_for_sleep_line(
            "/org/freedesktop/login1: org.freedesktop.login1.Manager.PrepareForSleep (true,)"
        )
        is True
    )
    stale = adapter.find_stale_electron_apps(["Claude"], now)
    assert len(stale) == 1 and stale[0].needs_restart is True
    with pytest.raises(PermissionError):
        adapter.soft_restart_electron_app(stale[0], confirmed=False)
    killed: list[tuple[int, int]] = []
    launched: list[list[str]] = []
    adapter.soft_restart_electron_app(
        stale[0],
        confirmed=True,
        kill_fn=lambda pid, sig: killed.append((pid, sig)),
        launch_fn=launched.append,
    )
    assert killed == [(1234, int(signal.SIGTERM))]
    assert launched == [["/usr/bin/claude-desktop"]]

    # /proc/net/route default adapter detection & VPN detection
    route_file = tmp_path / "route"
    route_file.write_text(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\n"
        "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\n"
        "wg0\t00000000\t00000000\t0001\t0\t0\t10\n",
        encoding="utf-8",
    )
    assert parse_proc_net_route_default_ifaces(route_file.read_text(encoding="utf-8")) == [
        "wg0",
        "eth0",
    ]
    assert get_linux_default_adapter_key(proc_net_route=route_file) == "if-wg0"
    assert detect_active_vpn_interfaces(
        proc_net_route=route_file, list_ifaces_fn=lambda: ["eth0", "wg0"]
    ) == ["wg0"]

    # Net monitor stops cleanly without OS hooks
    mon = LinuxNetworkMonitor(lambda _r: None, enable_os_hooks=False)
    mon.start()
    mon.stop()

    # Startup crash reconciliation (including corrupt state.json quarantine) + daemon_main CLI
    be, _ = _make_linux_backend(tmp_path / "recover")
    be.store.begin_transaction("crashed_apply")
    rec = be.reconcile_on_startup()
    assert any("cleaned_dirty_tx" in a for a in rec["actions"])

    be.store.path.write_text("{corrupt-json", encoding="utf-8")
    assert daemon_main.main(["--help"], platform="linux") == 0
    assert "--emergency-restore" in capsys.readouterr().out
    assert daemon_main.main(["--emergency-restore"], platform="linux", backend_override=be) == 0


def test_linux_hosts_rejects_symlink(tmp_path: Path) -> None:
    target = tmp_path / "real_hosts"
    target.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    link = tmp_path / "hosts_link"
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        return
    blocker = LinuxHostsBlocker(hosts_path=link, store=StateStore(tmp_path / "st.json"))
    with pytest.raises(HostsSecurityError):
        blocker.enable()
