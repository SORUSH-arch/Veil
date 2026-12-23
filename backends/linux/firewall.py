"""Linux nftables Kill Switch, IPv6 Guard, and WebRTC UDP block using isolated tables.

Uses dedicated tables (`inet veil_ks`, `inet veil_ipv6`, `inet veil_webrtc`) and NEVER runs
`flush ruleset`. Supports kernel >= 5.17 persistent Netlink `flags owner` auto-cleanup on
daemon SIGKILL with automatic fallback to atomic `nft -f -` + systemd `ExecStopPost`.
"""

from __future__ import annotations

import ipaddress
import platform
import re
from collections.abc import Callable, Sequence
from typing import Any, Protocol

from backends.linux.runner import (
    CommandRunner,
    SubprocessCommandRunner,
    detect_active_vpn_interfaces,
    validate_interface_name,
)
from core.paths import get_service_state_file
from core.state_store import StateStore

TABLE_KILL_SWITCH = "veil_ks"
TABLE_IPV6_GUARD = "veil_ipv6"
TABLE_WEBRTC_BLOCK = "veil_webrtc"

RFC1918_AND_LINK_LOCAL_V4: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
)
LOCAL_V6_CIDRS: tuple[str, ...] = (
    "fe80::/10",
    "fc00::/7",
)
WEBRTC_UDP_PORTS: tuple[str, ...] = ("3478", "3479", "5349", "19302-19309")

_KERNEL_VER_RE = re.compile(r"^(\d+)\.(\d+)")


class NetlinkOwnerSession(Protocol):
    """Optional persistent AF_NETLINK session owning `flags owner` nftables tables."""

    def is_available(self) -> bool: ...
    def apply_table(self, table_name: str, ruleset: str) -> bool: ...
    def delete_table(self, table_name: str) -> None: ...
    def close(self) -> None: ...


def kernel_supports_nft_owner(release: str | None = None) -> bool:
    """Return True if the Linux kernel release is >= 5.17 (nftables `flags owner` support)."""
    raw = release if release is not None else platform.release()
    match = _KERNEL_VER_RE.match(raw.strip())
    if not match:
        return False
    major, minor = int(match.group(1)), int(match.group(2))
    return (major, minor) >= (5, 17)


def _split_validated_cidrs(
    custom_lan_cidrs: Sequence[str] | None,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for raw in custom_lan_cidrs or ():
        net = ipaddress.ip_network(raw.strip(), strict=False)
        if net.prefixlen == 0:
            raise ValueError(f"Refusing default-route CIDR {raw!r} in LAN exclusion list")
        if isinstance(net, ipaddress.IPv4Network):
            v4.append(net)
        else:
            v6.append(net)
    return v4, v6


def _collapse_v4(nets: Sequence[ipaddress.IPv4Network]) -> list[str]:
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def _collapse_v6(nets: Sequence[ipaddress.IPv6Network]) -> list[str]:
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def _split_validated_endpoints(
    vpn_endpoints: Sequence[str] | None,
) -> tuple[list[str], list[str]]:
    v4: list[str] = []
    v6: list[str] = []
    seen: set[str] = set()
    for raw in vpn_endpoints or ():
        addr = ipaddress.ip_address(raw.strip())
        key = str(addr)
        if key in seen:
            continue
        seen.add(key)
        if isinstance(addr, ipaddress.IPv4Address):
            v4.append(key)
        else:
            v6.append(key)
    return v4, v6


def build_kill_switch_nft_script(
    *,
    vpn_interface: str,
    lan_exclusion: bool = True,
    lan_mdns_allow: bool = False,
    custom_lan_cidrs: Sequence[str] | None = None,
    vpn_endpoints: Sequence[str] | None = None,
    use_owner_flag: bool = False,
    allow_fwmark_bypass: bool = True,
) -> str:
    """Generate an atomic, isolated `table inet veil_ks` nftables script."""
    safe_iface = validate_interface_name(vpn_interface)
    custom_v4, custom_v6 = _split_validated_cidrs(custom_lan_cidrs)
    ep_v4, ep_v6 = _split_validated_endpoints(vpn_endpoints)

    lines: list[str] = [
        f"add table inet {TABLE_KILL_SWITCH}",
        f"delete table inet {TABLE_KILL_SWITCH}",
        f"table inet {TABLE_KILL_SWITCH} {{",
    ]
    if use_owner_flag:
        lines.append("    flags owner;")
    lines.extend(
        [
            "    chain output {",
            "        type filter hook output priority 0; policy drop;",
            '        oifname "lo" accept',
            "        udp sport { 67, 68 } udp dport { 67, 68 } accept",
            "        udp sport { 546, 547 } udp dport { 546, 547 } accept",
            "        icmpv6 type { nd-router-solicit, nd-router-advert, "
            "nd-neighbor-solicit, nd-neighbor-advert } accept",
        ]
    )
    if lan_exclusion:
        base_v4 = [ipaddress.IPv4Network(c) for c in RFC1918_AND_LINK_LOCAL_V4]
        base_v6 = [ipaddress.IPv6Network(c) for c in LOCAL_V6_CIDRS]
        v4_nets = ", ".join(_collapse_v4([*base_v4, *custom_v4]))
        v6_nets = ", ".join(_collapse_v6([*base_v6, *custom_v6]))
        lines.append(f"        ip daddr {{ {v4_nets} }} accept")
        lines.append(f"        ip6 daddr {{ {v6_nets} }} accept")
        if lan_mdns_allow:
            lines.append("        ip daddr 224.0.0.251 udp dport 5353 accept")
            lines.append("        ip6 daddr ff02::fb udp dport 5353 accept")
    if ep_v4:
        lines.append(f"        ip daddr {{ {', '.join(ep_v4)} }} accept")
    if ep_v6:
        lines.append(f"        ip6 daddr {{ {', '.join(ep_v6)} }} accept")
    if allow_fwmark_bypass:
        # Allow fwmark-tagged outer VPN tunnel handshakes/rekeys (WireGuard/wg-quick/Tailscale).
        lines.append("        meta mark != 0 accept")
    lines.append(f'        oifname "{safe_iface}" accept')
    lines.extend(["    }", "}"])
    return "\n".join(lines) + "\n"


def build_ipv6_guard_nft_script(
    *,
    allow_tunneled_v6: bool = True,
    vpn_interface: str | None = None,
    use_owner_flag: bool = False,
) -> str:
    """Generate an atomic `table inet veil_ipv6` script blocking non-tunnel 2000::/3 egress."""
    safe_iface = validate_interface_name(vpn_interface) if vpn_interface else None
    lines: list[str] = [
        f"add table inet {TABLE_IPV6_GUARD}",
        f"delete table inet {TABLE_IPV6_GUARD}",
        f"table inet {TABLE_IPV6_GUARD} {{",
    ]
    if use_owner_flag:
        lines.append("    flags owner;")
    lines.extend(
        [
            "    chain output {",
            "        type filter hook output priority 0; policy accept;",
            '        oifname "lo" accept',
            "        ip6 daddr { fe80::/10, fc00::/7 } accept",
            "        udp sport { 546, 547 } udp dport { 546, 547 } accept",
            "        icmpv6 type { nd-router-solicit, nd-router-advert, "
            "nd-neighbor-solicit, nd-neighbor-advert } accept",
        ]
    )
    if allow_tunneled_v6 and safe_iface:
        lines.append(f'        oifname "{safe_iface}" accept')
    lines.append("        ip6 daddr 2000::/3 drop")
    lines.extend(["    }", "}"])
    return "\n".join(lines) + "\n"


def build_webrtc_block_nft_script(*, use_owner_flag: bool = False) -> str:
    """Generate an atomic `table inet veil_webrtc` script dropping STUN/TURN UDP ports."""
    ports = ", ".join(WEBRTC_UDP_PORTS)
    lines: list[str] = [
        f"add table inet {TABLE_WEBRTC_BLOCK}",
        f"delete table inet {TABLE_WEBRTC_BLOCK}",
        f"table inet {TABLE_WEBRTC_BLOCK} {{",
    ]
    if use_owner_flag:
        lines.append("    flags owner;")
    lines.extend(
        [
            "    chain output {",
            "        type filter hook output priority 0; policy accept;",
            '        oifname "lo" accept',
            f"        udp dport {{ {ports} }} drop",
            "    }",
            "}",
        ]
    )
    return "\n".join(lines) + "\n"


class LinuxNftablesEngine:
    """Manages isolated Linux nftables Kill Switch, IPv6 Guard, and WebRTC UDP tables."""

    def __init__(
        self,
        *,
        store: StateStore | None = None,
        runner: CommandRunner | None = None,
        netlink_owner: NetlinkOwnerSession | None = None,
        detect_vpn_fn: Callable[[], list[str]] | None = None,
        kernel_release: str | None = None,
        crash_mode: str = "persistent_netlink_owner_with_nft_cli_fallback",
    ) -> None:
        self.store = store if store is not None else StateStore(get_service_state_file())
        self.runner: CommandRunner = runner if runner is not None else SubprocessCommandRunner()
        self.netlink_owner = netlink_owner
        self._detect_vpn = (
            detect_vpn_fn if detect_vpn_fn is not None else detect_active_vpn_interfaces
        )
        self._kernel_release = kernel_release
        self.crash_mode = crash_mode

        self.kill_switch_active = False
        self.ipv6_guard_active = False
        self.webrtc_block_active = False
        self.active_kill_switch_iface: str | None = None
        self.active_crash_cleanup_mode: str = "nft_cli_execstoppost"
        self._last_ruleset_counts: dict[str, int] = {}

    @property
    def supports_persistent_owner(self) -> bool:
        return self._use_persistent_owner()

    def _use_persistent_owner(self) -> bool:
        return (
            self.crash_mode == "persistent_netlink_owner_with_nft_cli_fallback"
            and kernel_supports_nft_owner(self._kernel_release)
            and self.netlink_owner is not None
            and self.netlink_owner.is_available()
        )

    def _apply_nft(self, table_name: str, ruleset_owner: str, ruleset_cli: str) -> str:
        if (
            self._use_persistent_owner()
            and self.netlink_owner is not None
            and self.netlink_owner.apply_table(table_name, ruleset_owner)
        ):
            self.active_crash_cleanup_mode = "persistent_netlink_owner"
            return "persistent_netlink_owner"
        res = self.runner.run("nft", ["-f", "-"], stdin_text=ruleset_cli)
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or res.stdout.strip() or "nft -f failed")
        self.active_crash_cleanup_mode = "nft_cli_execstoppost"
        return "nft_cli_execstoppost"

    def _delete_nft_table(self, table_name: str) -> None:
        if self.netlink_owner is not None:
            self.netlink_owner.delete_table(table_name)
        res = self.runner.run("nft", ["delete", "table", "inet", table_name])
        if res.returncode != 0:
            msg = (res.stderr + res.stdout).lower()
            if "no such file or directory" not in msg and "does not exist" not in msg:
                raise RuntimeError(
                    res.stderr.strip() or res.stdout.strip() or f"nft delete {table_name} failed"
                )

    def detect_firewall_coexistence(self) -> dict[str, Any]:
        """Detect active ufw, firewalld, or third-party VPN firewall managers."""
        active_managers: list[str] = []
        for svc, label in (
            ("mullvad-daemon", "Mullvad"),
            ("nordvpnd", "NordVPN"),
            ("firewalld", "firewalld"),
            ("ufw", "UFW"),
        ):
            try:
                res = self.runner.run("systemctl", ["is-active", "--quiet", svc], timeout=5.0)
                if res.returncode == 0:
                    active_managers.append(label)
            except (OSError, FileNotFoundError):
                continue
        conflict_vpns = [m for m in active_managers if m in ("Mullvad", "NordVPN")]
        return {
            "conflict": bool(conflict_vpns),
            "managed_by": conflict_vpns[0] if conflict_vpns else None,
            "coexisting_firewalls": [m for m in active_managers if m in ("firewalld", "UFW")],
        }

    def enable_kill_switch(
        self,
        *,
        lan_exclusion: bool = True,
        vpn_interface: str | int | None = None,
        lan_mdns_allow: bool = False,
        custom_lan_cidrs: Sequence[str] | None = None,
        vpn_endpoints: Sequence[str] | None = None,
        mode: str = "tunnel",
    ) -> dict[str, Any]:
        if mode != "tunnel":
            return {
                "enabled": False,
                "supported": False,
                "deferred": True,
                "reason": (
                    f"Linux nftables kill switch supports 'tunnel' mode only (got {mode!r}); "
                    "per-app allowlist requires cgroup/UID scoping."
                ),
            }
        coexistence = self.detect_firewall_coexistence()
        if coexistence["conflict"]:
            return {
                "enabled": False,
                "deferred": True,
                "reason": (
                    f"VPN client firewall ({coexistence['managed_by']}) is active; "
                    "Veil deferred kill switch to avoid conflicting nftables drops."
                ),
                "vpn_coexistence": coexistence,
            }

        iface: str | None = None
        if isinstance(vpn_interface, str) and vpn_interface.strip():
            iface = validate_interface_name(vpn_interface)
        else:
            detected = self._detect_vpn()
            iface = validate_interface_name(detected[0]) if detected else None

        if mode == "tunnel" and not iface:
            return {
                "enabled": False,
                "deferred": True,
                "reason": (
                    "No active Linux VPN tunnel interface (wg*/tun*/tailscale*) detected; "
                    "refusing to blackhole outbound traffic."
                ),
            }

        if not iface:
            raise ValueError("Kill switch requires an active VPN interface name.")

        script_owner = build_kill_switch_nft_script(
            vpn_interface=iface,
            lan_exclusion=lan_exclusion,
            lan_mdns_allow=lan_mdns_allow,
            custom_lan_cidrs=custom_lan_cidrs,
            vpn_endpoints=vpn_endpoints,
            use_owner_flag=True,
        )
        script_cli = build_kill_switch_nft_script(
            vpn_interface=iface,
            lan_exclusion=lan_exclusion,
            lan_mdns_allow=lan_mdns_allow,
            custom_lan_cidrs=custom_lan_cidrs,
            vpn_endpoints=vpn_endpoints,
            use_owner_flag=False,
        )
        self.store.record_apply(
            "kill_switch",
            {"table": TABLE_KILL_SWITCH, "vpn_interface": iface},
            veil_owned=True,
            metadata={
                "kwargs": {
                    "lan_exclusion": lan_exclusion,
                    "vpn_interface": iface,
                    "lan_mdns_allow": lan_mdns_allow,
                    "custom_lan_cidrs": list(custom_lan_cidrs or ()),
                    "vpn_endpoints": list(vpn_endpoints or ()),
                    "mode": mode,
                }
            },
        )
        applied_mode = self._apply_nft(TABLE_KILL_SWITCH, script_owner, script_cli)
        self.kill_switch_active = True
        self.active_kill_switch_iface = iface
        rule_count = sum(1 for ln in script_cli.splitlines() if "accept" in ln or "drop" in ln)
        self._last_ruleset_counts[TABLE_KILL_SWITCH] = rule_count
        return {
            "enabled": True,
            "deferred": False,
            "vpn_interface": iface,
            "crash_cleanup_mode": applied_mode,
            "filters": rule_count,
        }

    def disable_kill_switch(self) -> dict[str, Any]:
        self._delete_nft_table(TABLE_KILL_SWITCH)
        self.kill_switch_active = False
        self.active_kill_switch_iface = None
        self._last_ruleset_counts[TABLE_KILL_SWITCH] = 0
        self.store.clear_after_restore("kill_switch")
        return {"enabled": False}

    def enable_ipv6_guard(
        self,
        *,
        allow_tunneled_v6: bool = True,
        vpn_interface: str | int | None = None,
    ) -> dict[str, Any]:
        iface: str | None = None
        if isinstance(vpn_interface, str) and vpn_interface.strip():
            iface = validate_interface_name(vpn_interface)
        elif allow_tunneled_v6:
            detected = self._detect_vpn()
            iface = validate_interface_name(detected[0]) if detected else None

        script_owner = build_ipv6_guard_nft_script(
            allow_tunneled_v6=allow_tunneled_v6,
            vpn_interface=iface,
            use_owner_flag=True,
        )
        script_cli = build_ipv6_guard_nft_script(
            allow_tunneled_v6=allow_tunneled_v6,
            vpn_interface=iface,
            use_owner_flag=False,
        )
        self.store.record_apply(
            "ipv6_guard",
            {"table": TABLE_IPV6_GUARD},
            veil_owned=True,
            metadata={
                "kwargs": {
                    "allow_tunneled_v6": allow_tunneled_v6,
                    "vpn_interface": iface,
                }
            },
        )
        applied_mode = self._apply_nft(TABLE_IPV6_GUARD, script_owner, script_cli)
        self.ipv6_guard_active = True
        self._last_ruleset_counts[TABLE_IPV6_GUARD] = sum(
            1 for ln in script_cli.splitlines() if "accept" in ln or "drop" in ln
        )
        return {"enabled": True, "crash_cleanup_mode": applied_mode, "vpn_interface": iface}

    def disable_ipv6_guard(self) -> dict[str, Any]:
        self._delete_nft_table(TABLE_IPV6_GUARD)
        self.ipv6_guard_active = False
        self._last_ruleset_counts[TABLE_IPV6_GUARD] = 0
        self.store.clear_after_restore("ipv6_guard")
        return {"enabled": False}

    def enable_webrtc_block(self) -> dict[str, Any]:
        script_owner = build_webrtc_block_nft_script(use_owner_flag=True)
        script_cli = build_webrtc_block_nft_script(use_owner_flag=False)
        self.store.record_apply("webrtc_firewall", {"table": TABLE_WEBRTC_BLOCK}, veil_owned=True)
        self._apply_nft(TABLE_WEBRTC_BLOCK, script_owner, script_cli)
        self.webrtc_block_active = True
        return {"enabled": True}

    def disable_webrtc_block(self) -> dict[str, Any]:
        self._delete_nft_table(TABLE_WEBRTC_BLOCK)
        self.webrtc_block_active = False
        self.store.clear_after_restore("webrtc_firewall")
        return {"enabled": False}

    def cleanup_orphaned_tables(self) -> list[str]:
        """Remove any leftover Veil nftables tables after an unclean daemon crash."""
        cleaned: list[str] = []
        for table in (TABLE_KILL_SWITCH, TABLE_IPV6_GUARD, TABLE_WEBRTC_BLOCK):
            self._delete_nft_table(table)
            cleaned.append(table)
        self.kill_switch_active = False
        self.ipv6_guard_active = False
        self.webrtc_block_active = False
        return cleaned

    def status(self) -> dict[str, Any]:
        return {
            "engine": "nftables",
            "kill_switch_active": self.kill_switch_active,
            "ipv6_guard_active": self.ipv6_guard_active,
            "kill_switch_filters": self._last_ruleset_counts.get(TABLE_KILL_SWITCH, 0),
            "crash_cleanup_mode": self.active_crash_cleanup_mode,
            "vpn_interface": self.active_kill_switch_iface,
            "vpn_coexistence": self.detect_firewall_coexistence(),
        }
