"""Offline deterministic tests for SystemTunnelManager, exact-endpoint Kill Switch & IPC."""

from __future__ import annotations

from pathlib import Path

import pytest

from backends.linux.firewall import build_kill_switch_nft_script
from backends.macos.firewall import build_kill_switch_pf_rules
from core.ipc_common import IPCValidationError, validate_rpc_request
from core.state_store import StateStore
from core.vpn_tunnel import (
    TUN_DNS_IPV4,
    TUN_IPV4,
    CmdResult,
    SystemTunnelManager,
    build_linux_cleanup_commands,
    build_linux_setup_commands,
    build_macos_cleanup_commands,
    build_macos_setup_commands,
    build_windows_setup_commands,
    parse_linux_default_route,
    parse_macos_default_route,
    parse_macos_utun_list,
    validate_endpoint_ips,
    validate_tun_binary_path,
)


class _DummyProc:
    def __init__(self, pid: int = 43210) -> None:
        self.pid = pid
        self._terminated = False

    def poll(self) -> int | None:
        return 0 if self._terminated else None

    def terminate(self) -> None:
        self._terminated = True

    def kill(self) -> None:
        self._terminated = True

    def wait(self, timeout: float | None = None) -> int:
        self._terminated = True
        return 0


def test_validate_tun_binary_path_and_endpoints() -> None:
    assert validate_tun_binary_path(r"C:\Program Files\Veil\bin\tun2socks.exe", target_os="win32")
    assert validate_tun_binary_path("/opt/veil/bin/tun2socks", target_os="linux")
    with pytest.raises(ValueError):
        validate_tun_binary_path("relative/tun2socks.exe", target_os="win32")
    with pytest.raises(ValueError):
        validate_tun_binary_path(r"C:\Program Files\Veil\..\tun2socks.exe", target_os="win32")
    with pytest.raises(ValueError):
        validate_tun_binary_path(r"C:\Program Files\Veil\tun2socks.bat", target_os="win32")
    with pytest.raises(ValueError):
        validate_tun_binary_path("tun2socks", target_os="linux")

    assert validate_endpoint_ips(["198.51.100.10", "198.51.100.10", "2001:db8::1"]) == [
        "198.51.100.10",
        "2001:db8::1",
    ]
    with pytest.raises(ValueError):
        validate_endpoint_ips(["not-an-ip"])


def test_route_and_utun_parsers() -> None:
    linux_out = "default via 192.168.1.1 dev eth0 proto dhcp metric 100\ndefault dev veil0\n"
    assert parse_linux_default_route(linux_out) == ("192.168.1.1", "eth0")

    mac_out = "   route to: default\n    gateway: 10.0.0.1\n  interface: en0\n"
    assert parse_macos_default_route(mac_out) == ("10.0.0.1", "en0")

    utuns = parse_macos_utun_list("lo0: flags=...\nutun0: flags=...\nutun3: flags=...\n")
    assert utuns == ["utun0", "utun3"]


def test_windows_linux_macos_tunnel_command_builders() -> None:
    win_cmds = build_windows_setup_commands(
        tun_name="VeilVPN",
        uplink_if_index=12,
        uplink_gw="192.168.1.1",
        pinned_ipv4=["198.51.100.10"],
    )
    flat_win = " ".join(" ".join(c) for c in win_cmds)
    assert "dadtransmits=0" in flat_win
    assert "metric=1" in flat_win
    assert f"address={TUN_IPV4}" in flat_win
    assert "198.51.100.10" in flat_win
    assert TUN_DNS_IPV4 in flat_win
    assert "Add-DnsClientNrptRule" in flat_win

    lin_setup = build_linux_setup_commands(
        tun_name="veil0",
        uplink_gw="192.168.1.1",
        uplink_dev="eth0",
        pinned_ipv4=["198.51.100.10"],
        use_systemd_resolved=True,
    )
    assert ["ip", "route", "replace", "0.0.0.0/1", "dev", "veil0"] in lin_setup
    assert ["resolvectl", "dns", "veil0", TUN_DNS_IPV4] in lin_setup
    lin_clean = build_linux_cleanup_commands(
        tun_name="veil0", pinned_ipv4=["198.51.100.10"], use_systemd_resolved=True
    )
    assert ["resolvectl", "revert", "veil0"] in lin_clean

    mac_setup = build_macos_setup_commands(
        utun_name="utun4",
        uplink_gw="10.0.0.1",
        pinned_ipv4=["198.51.100.10"],
        services=["Wi-Fi"],
        block_ipv6=True,
    )
    assert ["ifconfig", "utun4", "inet", TUN_IPV4, TUN_DNS_IPV4, "up"] in mac_setup
    assert ["networksetup", "-setdnsservers", "Wi-Fi", TUN_DNS_IPV4] in mac_setup
    mac_clean = build_macos_cleanup_commands(
        pinned_ipv4=["198.51.100.10"], saved_dns={"Wi-Fi": []}, block_ipv6=True
    )
    assert ["networksetup", "-setdnsservers", "Wi-Fi", "Empty"] in mac_clean


def test_system_tunnel_manager_linux_lifecycle_and_crash_recovery(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    executed: list[list[str]] = []
    spawned: list[list[str]] = []

    def fake_exec(argv: list[str], timeout: float = 15.0) -> CmdResult:
        executed.append(argv)
        if argv[:4] == ["ip", "-4", "route", "show"]:
            return CmdResult(0, "default via 192.168.1.1 dev eth0\n", "")
        if argv[:3] == ["ip", "link", "show"]:
            return CmdResult(0, "veil0: <UP>\n", "")
        if argv[:2] == ["resolvectl", "status"]:
            return CmdResult(0, "Global\n", "")
        return CmdResult(0, "", "")

    def fake_spawn(argv: list[str]) -> _DummyProc:
        spawned.append(argv)
        return _DummyProc()

    mgr = SystemTunnelManager(
        store=store,
        platform_name="linux",
        exec_fn=fake_exec,
        spawn_fn=fake_spawn,
        resolv_conf_path=tmp_path / "resolv.conf",
    )
    res = mgr.start(
        proxy_host="127.0.0.1",
        proxy_port=1080,
        pinned_endpoints=["198.51.100.10"],
        tun_binary_path="/opt/veil/bin/tun2socks",
    )
    assert res["active"] is True
    assert res["interface"] == "veil0"
    assert spawned and "--device" in spawned[0] and "--proxy" in spawned[0]
    assert "-device" not in spawned[0] and "-proxy" not in spawned[0]
    assert "socks5://127.0.0.1:1080" in spawned[0]
    entry = store.get_subsystem("vpn_tunnel")
    assert entry is not None and entry.get("veil_owned") is True

    # Simulate fresh daemon startup after crash: cleanup_stale_tunnel removes leftover routes/DNS
    executed.clear()
    mgr2 = SystemTunnelManager(
        store=store,
        platform_name="linux",
        exec_fn=fake_exec,
        spawn_fn=fake_spawn,
        resolv_conf_path=tmp_path / "resolv.conf",
    )
    mgr2.cleanup_stale_tunnel()
    assert store.get_subsystem("vpn_tunnel") is None
    assert any(cmd[:3] == ["ip", "route", "del"] for cmd in executed)


def test_kill_switch_exact_vpn_endpoints_nft_and_pf() -> None:
    nft = build_kill_switch_nft_script(
        vpn_interface="veil0",
        lan_exclusion=True,
        lan_mdns_allow=True,
        custom_lan_cidrs=[],
        vpn_endpoints=["198.51.100.10", "2001:db8::42"],
        use_owner_flag=False,
    )
    assert "ip daddr { 198.51.100.10 } accept" in nft
    assert "ip6 daddr { 2001:db8::42 } accept" in nft
    assert 'oifname "veil0" accept' in nft
    assert 'oifname "lo" accept' in nft

    pf = build_kill_switch_pf_rules(
        vpn_interface="utun4",
        lan_exclusion=True,
        lan_mdns_allow=True,
        custom_lan_cidrs=[],
        vpn_endpoints=["198.51.100.10", "2001:db8::42"],
    )
    assert "pass out quick inet from any to { 198.51.100.10 } keep state" in pf
    assert "pass out quick inet6 from any to { 2001:db8::42 } keep state" in pf
    assert "on utun4 all" in pf


def test_ipc_allowlist_for_vpn_tunnel_and_kill_switch() -> None:
    req = validate_rpc_request(
        {
            "id": "req-1",
            "method": "start_vpn_tunnel",
            "params": {
                "proxy_host": "127.0.0.1",
                "proxy_port": 1080,
                "pinned_endpoints": ["198.51.100.10"],
                "tun_binary_path": "/opt/veil/bin/tun2socks",
                "block_ipv6": True,
            },
        },
        target_os="linux",
    )
    assert req.method == "start_vpn_tunnel"
    assert req.params["proxy_port"] == 1080

    req2 = validate_rpc_request(
        {
            "id": "req-2",
            "method": "set_kill_switch",
            "params": {"enabled": True, "vpn_endpoints": ["198.51.100.10"]},
        },
        target_os="linux",
    )
    assert req2.method == "set_kill_switch"
    assert req2.params["vpn_endpoints"] == ["198.51.100.10"]

    req3 = validate_rpc_request({"id": "req-3", "method": "stop_vpn_tunnel", "params": {}})
    assert req3.method == "stop_vpn_tunnel"
    assert req3.params == {"keep_kill_switch": False}

    req4 = validate_rpc_request({"id": "req-4", "method": "get_vpn_tunnel_status", "params": {}})
    assert req4.method == "get_vpn_tunnel_status"
    assert req4.params == {}

    with pytest.raises(IPCValidationError):
        validate_rpc_request(
            {
                "id": "bad-1",
                "method": "start_vpn_tunnel",
                "params": {
                    "proxy_host": "0.0.0.0",  # noqa: S104
                    "proxy_port": 1080,
                    "pinned_endpoints": [],
                    "tun_binary_path": "/opt/veil/bin/tun2socks",
                },
            },
            target_os="linux",
        )
    with pytest.raises(IPCValidationError):
        validate_rpc_request(
            {
                "id": "bad-2",
                "method": "start_vpn_tunnel",
                "params": {
                    "proxy_host": "127.0.0.1",
                    "proxy_port": 80,  # below 1024
                    "pinned_endpoints": [],
                    "tun_binary_path": "/opt/veil/bin/tun2socks",
                },
            },
            target_os="linux",
        )
    with pytest.raises(IPCValidationError):
        validate_rpc_request(
            {
                "id": "bad-3",
                "method": "start_vpn_tunnel",
                "params": {
                    "proxy_host": "127.0.0.1",
                    "proxy_port": 1080,
                    "pinned_endpoints": ["not-an-ip"],
                    "tun_binary_path": "/opt/veil/bin/tun2socks",
                },
            },
            target_os="linux",
        )
    with pytest.raises(IPCValidationError):
        validate_rpc_request(
            {
                "id": "bad-4",
                "method": "start_vpn_tunnel",
                "params": {
                    "proxy_host": "127.0.0.1",
                    "proxy_port": 1080,
                    "pinned_endpoints": [],
                    "tun_binary_path": "/opt/veil/../../bin/sh",
                },
            },
            target_os="linux",
        )
