"""Comprehensive mocked unit, contract, plist/pf, and Apple-constraint tests for backends/macos/."""

from __future__ import annotations

import os
import plistlib
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from backends.macos.backend import MacosPlatformBackend
from backends.macos.browser_policies import (
    MacosBrowserPolicyManager,
    MacosPolicySecurityError,
    _assert_safe_plist_path,
    export_mobileconfig,
)
from backends.macos.dns import MacosDnsManager, parse_scutil_dns_resolvers
from backends.macos.firewall import (
    MacosPfEngine,
    build_ipv6_guard_pf_rules,
    build_kill_switch_pf_rules,
    build_webrtc_block_pf_rules,
    parse_pf_enable_token,
)
from backends.macos.hosts import MacosHostsBlocker
from backends.macos.ipc import (
    MacosIPCError,
    MacosUdsClient,
    MacosUdsServer,
    parse_macos_xucred,
    verify_macos_daemon_peer_uid,
    verify_macos_peer_cred,
)
from backends.macos.net_events import MacosNetworkMonitor, get_macos_default_adapter_key
from backends.macos.runner import (
    MacCommandResult,
    MacosSecurityError,
    parse_active_vpn_utuns,
    parse_default_route_interface,
    resolve_trusted_macos_binary,
    validate_macos_interface_name,
)
from backends.macos.session import (
    MACOS_LOCATION_SETTINGS_URL,
    MacosUserSessionAdapter,
    parse_macos_ps_output,
    validate_safe_macos_app_name,
)
from backends.macos.timezone import TIMED_PLIST, MacosTimezoneManager
from core.hosts_common import START_MARKER, HostsSecurityError
from core.ipc_common import decode_frame, encode_frame
from core.platform_protocol import UserSessionAdapter
from core.state_store import StateStore
from service import daemon_main
from tests.test_platform_backend_contract import assert_platform_backend_contract


class _FakeMacRunner:
    """In-memory MacCommandRunner recording every command and simulating macOS system tools."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, list[str]]] = []
        self.current_tz = "America/Los_Angeles"
        self.auto_tz = "1"
        self.pf_anchors_out = ""
        self.pf_token_counter = 90001
        self.socks_enabled = False
        self.socks_host = ""
        self.socks_port = 0
        self.web_enabled = False
        self.web_host = ""
        self.web_port = 0
        self.default_iface = "utun4"

    def run(
        self,
        tool: str,
        args: Sequence[str],
        *,
        stdin_text: str | None = None,
        timeout: float = 15.0,
        env: dict[str, str] | None = None,
    ) -> MacCommandResult:
        del stdin_text, timeout, env
        argv = list(args)
        self.calls.append((tool, argv))

        if tool == "pfctl":
            if argv == ["-E"]:
                tok = self.pf_token_counter
                self.pf_token_counter += 1
                return MacCommandResult(0, stderr=f"pf enabled\nToken : {tok}\n")
            if argv == ["-s", "Anchors"]:
                return MacCommandResult(0, stdout=self.pf_anchors_out)
            return MacCommandResult(0)
        if tool == "scutil" and argv == ["--dns"]:
            return MacCommandResult(
                0,
                stdout=(
                    "DNS configuration\n"
                    "resolver #1\n"
                    "  nameserver[0] : 10.64.0.1\n"
                    "  if_index : 14 (utun4)\n"
                    "DNS configuration (for scoped queries)\n"
                    "resolver #1\n"
                    "  nameserver[0] : 192.168.1.1\n"
                    "  if_index : 6 (en0)\n"
                ),
            )
        if tool == "systemsetup":
            if argv == ["-gettimezone"]:
                return MacCommandResult(0, stdout=f"Time Zone: {self.current_tz}\n")
            if len(argv) == 2 and argv[0] == "-settimezone":
                self.current_tz = argv[1]
                return MacCommandResult(0)
        if tool == "defaults":
            if argv[:2] == ["read", TIMED_PLIST]:
                return MacCommandResult(0, stdout=f"{self.auto_tz}\n")
            if argv[:2] == ["write", TIMED_PLIST]:
                self.auto_tz = "1" if argv[-1] == "true" else "0"
                return MacCommandResult(0)
        if tool == "route":
            return MacCommandResult(0, stdout=f"   interface: {self.default_iface}\n")
        if tool == "ifconfig":
            return MacCommandResult(
                0,
                stdout=(
                    "utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n"
                    "\tinet6 fe80::1%utun0 prefixlen 64 scopeid 0x10\n"
                    "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420\n"
                    "\tinet 10.64.0.2 --> 10.64.0.1 netmask 0xffffffff\n"
                ),
            )
        if tool == "networksetup":
            flag = argv[0]
            if flag == "-getsocksfirewallproxy":
                return MacCommandResult(
                    0,
                    stdout=(
                        f"Enabled: {'Yes' if self.socks_enabled else 'No'}\n"
                        f"Server: {self.socks_host}\n"
                        f"Port: {self.socks_port}\n"
                    ),
                )
            if flag == "-getwebproxy":
                return MacCommandResult(
                    0,
                    stdout=(
                        f"Enabled: {'Yes' if self.web_enabled else 'No'}\n"
                        f"Server: {self.web_host}\n"
                        f"Port: {self.web_port}\n"
                    ),
                )
            if flag == "-getsecurewebproxy":
                return MacCommandResult(
                    0,
                    stdout=(
                        f"Enabled: {'Yes' if self.web_enabled else 'No'}\n"
                        f"Server: {self.web_host}\n"
                        f"Port: {self.web_port}\n"
                    ),
                )
            if flag == "-setsocksfirewallproxy":
                self.socks_host = argv[2]
                self.socks_port = int(argv[3])
            elif flag == "-setsocksfirewallproxystate":
                self.socks_enabled = argv[2] == "on"
            elif flag == "-setwebproxy":
                self.web_host = argv[2]
                self.web_port = int(argv[3])
            elif flag == "-setwebproxystate":
                self.web_enabled = argv[2] == "on"
        return MacCommandResult(0)


def _make_macos_backend(
    tmp_path: Path,
    *,
    runner: _FakeMacRunner | None = None,
    utuns: list[str] | None = None,
) -> tuple[MacosPlatformBackend, _FakeMacRunner]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    r = runner if runner is not None else _FakeMacRunner()
    store = StateStore(tmp_path / "app_support" / "state.json")
    hosts_file = tmp_path / "private_etc" / "hosts"
    hosts_file.parent.mkdir(parents=True, exist_ok=True)
    hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    ifaces = ["utun4"] if utuns is None else list(utuns)
    pf_conf = tmp_path / "private_etc" / "pf.conf"
    pf_conf.write_text('anchor "com.apple/*"\n', encoding="utf-8")
    fw = MacosPfEngine(
        store=store,
        runner=r,
        anchors_dir=tmp_path / "pf.anchors",
        pf_conf_path=pf_conf,
        detect_vpn_fn=lambda: list(ifaces),
    )
    dns = MacosDnsManager(runner=r)
    tz = MacosTimezoneManager(
        store=store,
        runner=r,
        localtime_path=tmp_path / "private_etc" / "localtime",
        zoneinfo_dir=tmp_path / "zoneinfo",
    )
    hosts = MacosHostsBlocker(hosts_path=hosts_file, store=store, flush_dns_fn=dns.flush_dns)
    apps_dir = tmp_path / "Applications"
    (apps_dir / "Google Chrome.app").mkdir(parents=True, exist_ok=True)
    (apps_dir / "Firefox.app").mkdir(parents=True, exist_ok=True)
    bp = MacosBrowserPolicyManager(
        prefs_dir=tmp_path / "Library" / "Preferences",
        applications_dirs=(apps_dir,),
        runner=r,
        store=store,
    )
    be = MacosPlatformBackend(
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


def test_macos_platform_backend_satisfies_shared_contract(tmp_path: Path) -> None:
    backend, runner = _make_macos_backend(tmp_path)
    assert_platform_backend_contract(backend)
    # Verify pfctl -d is NEVER called anywhere during full contract lifecycle!
    assert not any(t == "pfctl" and "-d" in a for t, a in runner.calls)


def test_macos_pf_rules_token_refcounting_and_injection_guards(tmp_path: Path) -> None:
    ks = build_kill_switch_pf_rules(
        vpn_interface="utun4",
        lan_exclusion=True,
        lan_mdns_allow=True,
        custom_lan_cidrs=["10.99.0.0/16", "100.64.0.0/10", "fd12::/64"],
        vpn_endpoints=["198.51.100.10"],
    )
    assert "pass quick on lo0 all" in ks
    assert "pass out quick inet from any to {" in ks
    assert "pass out quick inet6 from any to {" in ks
    assert "198.51.100.10" in ks
    assert "10.0.0.0/8" in ks and "172.16.0.0/12" in ks and "192.168.0.0/16" in ks
    assert "10.99.0.0/16" not in ks and "100.64.0.0/10" in ks
    assert "fe80::/10" in ks and "fc00::/7" in ks and "fd12::/64" not in ks
    assert "from any port { 67, 68 } to any port { 67, 68 }" in ks
    assert "from any port { 546, 547 } to any port { 546, 547 }" in ks
    assert "routersol, routeradv, neighbrsol, neighbradv" in ks
    assert "224.0.0.251" in ks and "ff02::fb" in ks
    assert "pass out quick on utun4 all keep state" in ks
    assert "block drop out quick all" in ks

    v6 = build_ipv6_guard_pf_rules(allow_tunneled_v6=True, vpn_interface="utun4")
    assert "block drop out quick inet6 from any to 2000::/3" in v6
    assert "pass out quick on utun4 inet6 all keep state" in v6

    wrtc = build_webrtc_block_pf_rules()
    assert "from any to any port { 3478, 3479, 5349 }" in wrtc
    assert "from any to any port 19302:19309" in wrtc

    # Verify anchor "com.veil/*" is wired non-destructively into pf.conf and cleaned on disable
    be_hook, _ = _make_macos_backend(tmp_path / "pfhook")
    be_hook.set_kill_switch(True)
    pf_txt_on = be_hook.firewall.pf_conf_path.read_text(encoding="utf-8")
    assert 'anchor "com.apple/*"' in pf_txt_on and 'anchor "com.veil/*"' in pf_txt_on
    be_hook.set_kill_switch(False)
    pf_txt_off = be_hook.firewall.pf_conf_path.read_text(encoding="utf-8")
    assert 'anchor "com.apple/*"' in pf_txt_off and 'anchor "com.veil/*"' not in pf_txt_off

    assert parse_pf_enable_token("pf enabled\nToken : 123456789\n") == "123456789"
    with pytest.raises(ValueError, match="default-route CIDR"):
        build_kill_switch_pf_rules(vpn_interface="utun4", custom_lan_cidrs=["0.0.0.0/0"])
    with pytest.raises(MacosSecurityError):
        validate_macos_interface_name("utun4; block all")
    with pytest.raises(MacosSecurityError):
        resolve_trusted_macos_binary("sh")

    # Token ref-counting: KS + IPv6 -> 1 token; disable KS -> kept; disable IPv6 -> pfctl -X.
    be, runner = _make_macos_backend(tmp_path / "tok")
    be.set_kill_switch(True)
    be.set_ipv6_guard(True)
    assert sum(1 for t, a in runner.calls if t == "pfctl" and a == ["-E"]) == 1
    be.set_kill_switch(False)
    assert not any(t == "pfctl" and a[:1] == ["-X"] for t, a in runner.calls)
    be.set_ipv6_guard(False)
    x_calls = [a for t, a in runner.calls if t == "pfctl" and a[:1] == ["-X"]]
    assert x_calls == [["-X", "90001"]]
    assert not any(t == "pfctl" and "-d" in a for t, a in runner.calls)

    # Anti-blackhole deferral when no VPN utun is active
    be_no_vpn, _ = _make_macos_backend(tmp_path / "novpn", utuns=[])
    res_def = be_no_vpn.set_kill_switch(True)
    assert res_def["enabled"] is False and res_def["deferred"] is True

    # VPN anchor coexistence deferral
    r_mull = _FakeMacRunner()
    r_mull.pf_anchors_out = "  com.apple\n  mullvad\n"
    be_mull, _ = _make_macos_backend(tmp_path / "mull", runner=r_mull)
    res_mull = be_mull.set_kill_switch(True)
    assert res_mull["deferred"] is True and res_mull["vpn_coexistence"]["managed_by"] == "Mullvad"


def test_macos_utun_detection_ignores_system_utun0() -> None:
    ifcfg = (
        "utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n"
        "\tinet6 fe80::1%utun0 prefixlen 64 scopeid 0x10\n"
        "utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420\n"
        "\tinet 10.64.0.2 --> 10.64.0.1 netmask 0xffffffff\n"
    )
    assert parse_active_vpn_utuns(ifcfg, default_iface="en0") == ["utun3"]
    assert parse_default_route_interface("   route to: default\n   interface: utun3\n") == "utun3"


def test_macos_plist_policies_mobileconfig_and_zero_app_bundle_mutation(tmp_path: Path) -> None:
    be, runner = _make_macos_backend(tmp_path)
    prefs_dir = be.browser_policies.prefs_dir
    prefs_dir.mkdir(parents=True, exist_ok=True)

    # Seed pre-existing Firefox plist with enterprise Camera permission + custom key
    ff_plist = prefs_dir / "org.mozilla.firefox.plist"
    ff_plist.write_bytes(
        plistlib.dumps(
            {
                "CustomEnterpriseKey": "preserve_me",
                "Permissions": {"Camera": {"BlockNewRequests": True}},
            },
            fmt=plistlib.FMT_XML,
        )
    )

    res_on = be.set_browser_policies(
        True, {"webrtc_block": True, "disable_quic": True, "only_installed": True}
    )
    assert "Chrome" in res_on["applied"] and "Firefox" in res_on["applied"]
    assert any(t == "killall" and a == ["cfprefsd"] for t, a in runner.calls)

    chrome_doc = plistlib.loads((prefs_dir / "com.google.Chrome.plist").read_bytes())
    assert chrome_doc["WebRtcIPHandling"] == "disable_non_proxied_udp"
    assert chrome_doc["QuicAllowed"] is False

    ff_doc = plistlib.loads(ff_plist.read_bytes())
    assert ff_doc["EnterprisePoliciesEnabled"] is True
    assert ff_doc["CustomEnterpriseKey"] == "preserve_me"
    assert ff_doc["Permissions"]["Camera"] == {"BlockNewRequests": True}
    assert ff_doc["Permissions"]["Location"]["BlockNewRequests"] is True
    assert ff_doc["Preferences"]["network.http.http3.enable"]["Value"] is False

    # Verify ZERO writes inside .app bundles
    for app_dir in be.browser_policies.applications_dirs:
        assert list(app_dir.rglob("*.plist")) == []
        assert list(app_dir.rglob("*.json")) == []

    # Restore cleanly preserves CustomEnterpriseKey & Camera, removes newly created Chrome plist
    be.set_browser_policies(False)
    assert not (prefs_dir / "com.google.Chrome.plist").exists()
    ff_after = plistlib.loads(ff_plist.read_bytes())
    assert ff_after == {
        "CustomEnterpriseKey": "preserve_me",
        "Permissions": {"Camera": {"BlockNewRequests": True}},
    }

    # Export valid XML .mobileconfig Configuration Profile
    mc_path = export_mobileconfig(tmp_path / "veil_browser_policies.mobileconfig")
    mc = plistlib.loads(mc_path.read_bytes())
    assert mc["PayloadType"] == "Configuration"
    payload_types = {p["PayloadType"] for p in mc["PayloadContent"]}
    assert {
        "com.google.Chrome",
        "com.microsoft.Edge",
        "com.brave.Browser",
        "org.mozilla.firefox",
    } <= payload_types

    # Guard against any .app bundle path mutation
    with pytest.raises(MacosPolicySecurityError, match=r"\.app bundle"):
        _assert_safe_plist_path(
            Path("/Applications/Firefox.app/Contents/Resources/distribution/policies.json"),
            stop_at=Path("/Applications"),
        )


def test_macos_dns_timezone_hosts_ipc_session_and_recovery(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    be, runner = _make_macos_backend(tmp_path)

    # DNS audit & flush
    audit = be.dns.audit_dns_state()
    assert audit["ok"] is True
    assert "10.64.0.1" in audit["nameservers"]
    resolvers = parse_scutil_dns_resolvers(
        "resolver #1\n  nameserver[0] : 1.1.1.1\n  if_index : 4 (utun4)\n"
    )
    assert resolvers[0]["interface"] == "utun4"
    assert be.flush_dns()["ok"] is True
    assert any(t == "dscacheutil" and a == ["-flushcache"] for t, a in runner.calls)
    assert any(t == "killall" and a == ["-HUP", "mDNSResponder"] for t, a in runner.calls)

    # Timezone sync + auto-TZ disable + restore
    assert be.sync_timezone("Europe/Berlin")["active_tz"] == "Europe/Berlin"
    assert runner.auto_tz == "0"
    assert be.restore_timezone()["restored_tz"] == "America/Los_Angeles"
    assert runner.auto_tz == "1"

    # Hosts apply + restore + symlink refusal
    assert be.set_hosts_blocker(True)["enabled"] is True
    assert START_MARKER in be.hosts.hosts_path.read_text(encoding="utf-8")
    assert be.set_hosts_blocker(False)["enabled"] is False
    assert START_MARKER not in be.hosts.hosts_path.read_text(encoding="utf-8")

    # LOCAL_PEERCRED verification (root + /dev/console UID allowed; remote/other UID rejected)
    assert verify_macos_peer_cred(0, 1, console_uid_fn=lambda: 501)[0] is True
    assert verify_macos_peer_cred(501, 200, console_uid_fn=lambda: 501)[0] is True
    ok_other, reason = verify_macos_peer_cred(502, 201, console_uid_fn=lambda: 501)
    assert ok_other is False and "Rejected UID 502" in reason
    assert verify_macos_daemon_peer_uid(0)[0] is True
    assert verify_macos_daemon_peer_uid(501)[0] is False
    with pytest.raises(MacosIPCError, match="Short LOCAL_PEERCRED"):
        parse_macos_xucred(b"\x00" * 8, b"\x01\x00\x00\x00")
    with pytest.raises(MacosIPCError, match="Unsupported macOS xucred version"):
        parse_macos_xucred(b"\x01\x00\x00\x00" + b"\x00" * 72, b"\x01\x00\x00\x00")

    # Framed RPC roundtrip via MacosUdsClient <-> MacosUdsServer
    srv = MacosUdsServer(be)

    def _in_mem_exchange(_path: Path, frame: bytes, _timeout: float) -> bytes:
        pos = 0

        def _read_exact(n: int) -> bytes:
            nonlocal pos
            out = frame[pos : pos + n]
            pos += n
            return out

        return encode_frame(srv.dispatch_request(decode_frame(_read_exact)))

    client = MacosUdsClient(exchange_fn=_in_mem_exchange)
    assert client.get_status()["firewall"]["engine"] == "pf"
    assert client.set_dns_leak_guard(True)["supported"] is False
    assert client.set_location_guard(True)["supported"] is False

    # Session adapter: LaunchAgent plist, networksetup proxy, read-only TCC, ps/osascript
    now = datetime.now(UTC)
    ps_out = "1234 Mon Jan  1 10:00:00 2024 /Applications/Claude.app/Contents/MacOS/Claude\n"
    parsed_ps = parse_macos_ps_output(ps_out)
    assert len(parsed_ps) == 1 and parsed_ps[0]["exe_name"] == "Claude"

    session = MacosUserSessionAdapter(
        runner=runner,
        user_store=StateStore(tmp_path / "user_state.json"),
        launch_agents_dir=tmp_path / "LaunchAgents",
        lock_file=tmp_path / "tray.lock",
        proc_lister=lambda: parsed_ps,
    )
    assert isinstance(session, UserSessionAdapter)
    assert session.audit_user_location()["status"] == "read_only_tcc"
    assert session.open_location_settings() is True
    assert any(t == "open" and a == [MACOS_LOCATION_SETTINGS_URL] for t, a in runner.calls)

    # LaunchAgent XML plist validity
    assert session.is_user_startup_enabled() is False
    session.enable_user_startup(minimized=True)
    la = plistlib.loads((tmp_path / "LaunchAgents" / "com.veil.tray.plist").read_bytes())
    assert la["Label"] == "com.veil.tray" and "--minimized" in la["ProgramArguments"]
    session.disable_user_startup()
    assert session.is_user_startup_enabled() is False

    # networksetup proxy enable + restore
    session.enable_system_proxy("socks5://127.0.0.1:10808")
    assert session.get_system_proxy_status() == (True, "socks5://127.0.0.1:10808")
    session.restore_system_proxy()
    assert session.get_system_proxy_status() == (False, "")

    # Electron staleness + AppleScript injection refusal
    stale = session.find_stale_electron_apps(["Claude"], now + timedelta(minutes=1))
    assert len(stale) == 1 and stale[0].needs_restart is True
    with pytest.raises(PermissionError):
        session.soft_restart_electron_app(stale[0], confirmed=False)
    cmd = session.soft_restart_electron_app(stale[0], confirmed=True)
    assert cmd == ["/usr/bin/open", "-a", "Claude"]
    with pytest.raises(MacosSecurityError):
        validate_safe_macos_app_name('Claude" to quit\ndo shell script "id')

    assert get_macos_default_adapter_key(runner=runner) == "if-utun4"
    mon = MacosNetworkMonitor(lambda _r: None, enable_os_hooks=False)
    mon.start()
    mon.stop()

    # Startup crash recovery + corrupt state quarantine + daemon_main CLI
    be.store.path.write_text("{corrupt", encoding="utf-8")
    rec = be.reconcile_on_startup()
    assert "quarantined_corrupt_state_and_flushed_pf" in rec["actions"]
    assert daemon_main.main(["--help"], platform="darwin") == 0
    assert "--emergency-restore" in capsys.readouterr().out
    assert daemon_main.main(["--emergency-restore"], platform="darwin", backend_override=be) == 0


def test_macos_hosts_rejects_symlink(tmp_path: Path) -> None:
    real = tmp_path / "real_hosts"
    real.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    link = tmp_path / "hosts_symlink"
    try:
        os.symlink(real, link)
    except (OSError, NotImplementedError):
        return
    blocker = MacosHostsBlocker(hosts_path=link, store=StateStore(tmp_path / "st.json"))
    with pytest.raises(HostsSecurityError):
        blocker.enable()
