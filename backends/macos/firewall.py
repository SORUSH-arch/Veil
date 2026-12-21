"""macOS pf scoped-anchor Kill Switch, IPv6 Guard, and WebRTC UDP block.

Uses marker-scoped `anchor "com.veil/*"` wired non-destructively into `/private/etc/pf.conf`,
child anchors `com.veil/killswitch`, `com.veil/ipv6`, `com.veil/webrtc`, valid macOS `pfctl`
syntax (`from any to ...`), and reference-counted `pfctl -E` / `pfctl -X <token>` (NEVER
calls `pfctl -d`).
"""

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import stat
import sys
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from backends.macos.runner import (
    MacCommandRunner,
    SubprocessMacCommandRunner,
    detect_active_utun_interfaces,
    validate_macos_interface_name,
)
from core.paths import get_service_state_file
from core.state_store import StateStore

PF_ANCHOR_NAMESPACE = "com.veil"
ANCHOR_KILL_SWITCH = "com.veil/killswitch"
ANCHOR_IPV6_GUARD = "com.veil/ipv6"
ANCHOR_WEBRTC_BLOCK = "com.veil/webrtc"

PF_CONF_START_MARKER = "# >>> VEIL PF ANCHOR START"
PF_CONF_END_MARKER = "# <<< VEIL PF ANCHOR END"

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

_PF_TOKEN_RE = re.compile(r"Token\s*:\s*(\d+)")
_COMPETING_VPN_ANCHORS: tuple[tuple[str, str], ...] = (
    ("mullvad", "Mullvad"),
    ("nordvpn", "NordVPN"),
    ("proton", "ProtonVPN"),
    ("ivpn", "IVPN"),
    ("windscribe", "Windscribe"),
    ("surfshark", "Surfshark"),
    ("pia", "PIA"),
    ("expressvpn", "ExpressVPN"),
)


class PfSecurityError(RuntimeError):
    """Raised when a pf anchor path or input violates security invariants."""


def _split_and_collapse_cidrs(
    custom_lan_cidrs: Sequence[str] | None,
) -> tuple[list[str], list[str]]:
    base_v4 = [ipaddress.IPv4Network(c) for c in RFC1918_AND_LINK_LOCAL_V4]
    base_v6 = [ipaddress.IPv6Network(c) for c in LOCAL_V6_CIDRS]
    for raw in custom_lan_cidrs or ():
        net = ipaddress.ip_network(raw.strip(), strict=False)
        if net.prefixlen == 0:
            raise ValueError(f"Refusing default-route CIDR {raw!r} in LAN exclusion list")
        if isinstance(net, ipaddress.IPv4Network):
            base_v4.append(net)
        else:
            base_v6.append(net)
    return (
        [str(n) for n in ipaddress.collapse_addresses(base_v4)],
        [str(n) for n in ipaddress.collapse_addresses(base_v6)],
    )


def _validate_vpn_endpoints(endpoints: Sequence[str] | None) -> tuple[list[str], list[str]]:
    v4: list[str] = []
    v6: list[str] = []
    for raw in endpoints or ():
        addr = ipaddress.ip_address(raw.strip())
        if isinstance(addr, ipaddress.IPv4Address):
            v4.append(str(addr))
        else:
            v6.append(str(addr))
    return v4, v6


def parse_pf_enable_token(output: str) -> str | None:
    """Extract reference-counted PF token from `pfctl -E` stdout/stderr."""
    match = _PF_TOKEN_RE.search(output)
    return match.group(1) if match else None


def build_kill_switch_pf_rules(
    *,
    vpn_interface: str,
    lan_exclusion: bool = True,
    lan_mdns_allow: bool = False,
    custom_lan_cidrs: Sequence[str] | None = None,
    vpn_endpoints: Sequence[str] | None = None,
) -> str:
    """Build valid macOS `pfctl` anchor rules (`from any to ...`) preserving lo0/DHCP/NDP/LAN."""
    safe_iface = validate_macos_interface_name(vpn_interface)
    ep_v4, ep_v6 = _validate_vpn_endpoints(vpn_endpoints)
    lines: list[str] = [
        "# Veil macOS pf Kill Switch Anchor (scoped under com.veil/*)",
        "pass quick on lo0 all",
        "pass out quick inet proto udp from any port { 67, 68 } to any port { 67, 68 }",
        "pass out quick inet6 proto udp from any port { 546, 547 } to any port { 546, 547 }",
        "pass quick inet6 proto icmp6 from any to any "
        "icmp6-type { routersol, routeradv, neighbrsol, neighbradv }",
    ]
    if lan_exclusion:
        v4_nets, v6_nets = _split_and_collapse_cidrs(custom_lan_cidrs)
        lines.append(f"pass out quick inet from any to {{ {', '.join(v4_nets)} }}")
        lines.append(f"pass out quick inet6 from any to {{ {', '.join(v6_nets)} }}")
        if lan_mdns_allow:
            lines.append("pass out quick inet proto udp from any to 224.0.0.251 port 5353")
            lines.append("pass out quick inet6 proto udp from any to ff02::fb port 5353")
    if ep_v4:
        lines.append(f"pass out quick inet from any to {{ {', '.join(ep_v4)} }} keep state")
    if ep_v6:
        lines.append(f"pass out quick inet6 from any to {{ {', '.join(ep_v6)} }} keep state")
    lines.append(f"pass out quick on {safe_iface} all keep state")
    lines.append("block drop out quick all")
    return "\n".join(lines) + "\n"


def build_ipv6_guard_pf_rules(
    *,
    allow_tunneled_v6: bool = True,
    vpn_interface: str | None = None,
) -> str:
    """Build valid macOS `pfctl` anchor rules blocking non-tunnel IPv6 2000::/3 egress."""
    safe_iface = validate_macos_interface_name(vpn_interface) if vpn_interface else None
    lines: list[str] = [
        "# Veil macOS pf IPv6 Guard Anchor",
        "pass quick on lo0 inet6 all",
        "pass out quick inet6 from any to { fe80::/10, fc00::/7 }",
        "pass out quick inet6 proto udp from any port { 546, 547 } to any port { 546, 547 }",
        "pass quick inet6 proto icmp6 from any to any "
        "icmp6-type { routersol, routeradv, neighbrsol, neighbradv }",
    ]
    if allow_tunneled_v6 and safe_iface:
        lines.append(f"pass out quick on {safe_iface} inet6 all keep state")
    lines.append("block drop out quick inet6 from any to 2000::/3")
    return "\n".join(lines) + "\n"


def build_webrtc_block_pf_rules() -> str:
    """Build valid macOS `pfctl` anchor rules dropping outbound WebRTC STUN/TURN UDP ports."""
    return (
        "# Veil macOS pf WebRTC STUN/TURN UDP Block Anchor\n"
        "pass quick on lo0 all\n"
        "block drop out quick proto udp from any to any port { 3478, 3479, 5349 }\n"
        "block drop out quick proto udp from any to any port 19302:19309\n"
    )


def _assert_safe_pf_path(pf_file: Path) -> None:
    if pf_file.parent.is_symlink():
        raise PfSecurityError(f"Refusing symlinked pf directory: {pf_file.parent}")
    if pf_file.is_symlink():
        raise PfSecurityError(f"Refusing symlinked pf file: {pf_file}")
    if pf_file.exists():
        st = os.lstat(pf_file)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise PfSecurityError(f"Refusing non-regular pf file: {pf_file}")


def _write_pf_file_atomic(pf_file: Path, text: str) -> None:
    _assert_safe_pf_path(pf_file)
    pf_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            dir=str(pf_file.parent),
            prefix=f".{pf_file.name}.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            if sys.platform != "win32":
                os.fchmod(fh.fileno(), 0o644)
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        _assert_safe_pf_path(pf_file)
        os.replace(tmp_path, pf_file)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


def _strip_veil_pf_conf_block(text: str) -> str:
    pattern = re.compile(
        rf"(?:\r?\n)?{re.escape(PF_CONF_START_MARKER)}.*?{re.escape(PF_CONF_END_MARKER)}(?:\r?\n)?",
        flags=re.DOTALL,
    )
    cleaned = re.sub(pattern, "\n", text).rstrip("\r\n")
    return (cleaned + "\n") if cleaned else ""


class MacosPfEngine:
    """Manages scoped macOS pf anchors (`com.veil/*`) and reference-counted `pfctl -E`/`-X`."""

    def __init__(
        self,
        *,
        store: StateStore | None = None,
        runner: MacCommandRunner | None = None,
        anchors_dir: Path = Path("/private/etc/pf.anchors"),
        pf_conf_path: Path = Path("/private/etc/pf.conf"),
        detect_vpn_fn: Callable[[], list[str]] | None = None,
    ) -> None:
        self.store = store if store is not None else StateStore(get_service_state_file())
        self.runner: MacCommandRunner = (
            runner if runner is not None else SubprocessMacCommandRunner()
        )
        self.anchors_dir = anchors_dir
        self.pf_conf_path = pf_conf_path
        self._detect_vpn = (
            detect_vpn_fn
            if detect_vpn_fn is not None
            else (lambda: detect_active_utun_interfaces(self.runner))
        )
        self.kill_switch_active = False
        self.ipv6_guard_active = False
        self.webrtc_block_active = False
        self.active_kill_switch_iface: str | None = None
        self._rule_counts: dict[str, int] = {}

    def _anchor_filename(self, anchor_name: str) -> Path:
        return self.anchors_dir / anchor_name.replace("/", ".")

    def _ensure_pf_conf_anchor_wired(self) -> None:
        """Non-destructively wire `anchor "com.veil/*"` into pf.conf so child anchors evaluate."""
        _assert_safe_pf_path(self.pf_conf_path)
        original = (
            self.pf_conf_path.read_text(encoding="utf-8", errors="replace")
            if self.pf_conf_path.exists()
            else ""
        )
        if f'anchor "{PF_ANCHOR_NAMESPACE}/*"' in original:
            return
        base = _strip_veil_pf_conf_block(original)
        block = f'{PF_CONF_START_MARKER}\nanchor "{PF_ANCHOR_NAMESPACE}/*"\n{PF_CONF_END_MARKER}\n'
        updated = (base + "\n" + block) if base else block
        self.store.record_apply(
            "pf_conf_hook",
            {"pf_conf": str(self.pf_conf_path), "had_file": self.pf_conf_path.exists()},
            veil_owned=True,
        )
        _write_pf_file_atomic(self.pf_conf_path, updated)
        res = self.runner.run("pfctl", ["-f", str(self.pf_conf_path)])
        if res.returncode != 0:
            raise RuntimeError(
                res.stderr.strip() or res.stdout.strip() or "pfctl -f pf.conf reload failed"
            )

    def _remove_pf_conf_anchor_if_idle(self) -> None:
        if self.kill_switch_active or self.ipv6_guard_active or self.webrtc_block_active:
            return
        entry = self.store.get_subsystem("pf_conf_hook")
        if not entry or not entry.get("veil_owned"):
            return
        if self.pf_conf_path.exists():
            _assert_safe_pf_path(self.pf_conf_path)
            cur = self.pf_conf_path.read_text(encoding="utf-8", errors="replace")
            if PF_CONF_START_MARKER in cur:
                cleaned = _strip_veil_pf_conf_block(cur)
                _write_pf_file_atomic(self.pf_conf_path, cleaned)
                with contextlib.suppress(OSError, FileNotFoundError):
                    self.runner.run("pfctl", ["-f", str(self.pf_conf_path)])
        self.store.clear_after_restore("pf_conf_hook")

    def _ensure_pf_enabled_token(self) -> str | None:
        entry = self.store.get_subsystem("pf_token")
        if entry and isinstance((entry.get("baseline") or {}).get("token"), str):
            return str(entry["baseline"]["token"])
        res = self.runner.run("pfctl", ["-E"])
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or res.stdout.strip() or "pfctl -E failed")
        token = parse_pf_enable_token(f"{res.stdout}\n{res.stderr}")
        if token:
            self.store.record_apply("pf_token", {"token": token}, veil_owned=True)
        return token

    def _release_pf_token_if_idle(self) -> None:
        if self.kill_switch_active or self.ipv6_guard_active or self.webrtc_block_active:
            return
        entry = self.store.get_subsystem("pf_token")
        if not entry:
            return
        token = (entry.get("baseline") or {}).get("token")
        if isinstance(token, str) and token.isdigit():
            res = self.runner.run("pfctl", ["-X", token])
            if res.returncode != 0:
                msg = (res.stderr + res.stdout).lower()
                if "no such" not in msg and "invalid" not in msg:
                    raise RuntimeError(
                        res.stderr.strip() or res.stdout.strip() or f"pfctl -X {token} failed"
                    )
        self.store.clear_after_restore("pf_token")

    def _load_anchor(self, anchor_name: str, rules_text: str) -> None:
        self._ensure_pf_conf_anchor_wired()
        anchor_file = self._anchor_filename(anchor_name)
        _write_pf_file_atomic(anchor_file, rules_text)
        res = self.runner.run("pfctl", ["-a", anchor_name, "-f", str(anchor_file)])
        if res.returncode != 0:
            raise RuntimeError(
                res.stderr.strip() or res.stdout.strip() or f"pfctl load {anchor_name} failed"
            )
        self._ensure_pf_enabled_token()

    def _flush_anchor(self, anchor_name: str) -> None:
        res = self.runner.run("pfctl", ["-a", anchor_name, "-F", "all"])
        if res.returncode != 0:
            msg = (res.stderr + res.stdout).lower()
            if "no such" not in msg and "not found" not in msg:
                raise RuntimeError(
                    res.stderr.strip() or res.stdout.strip() or f"pfctl flush {anchor_name} failed"
                )
        anchor_file = self._anchor_filename(anchor_name)
        _assert_safe_pf_path(anchor_file)
        if anchor_file.exists():
            anchor_file.unlink()

    def detect_vpn_coexistence(self) -> dict[str, Any]:
        """Detect competing macOS VPN pf anchors (Mullvad, NordVPN, Proton, IVPN, etc.)."""
        try:
            res = self.runner.run("pfctl", ["-s", "Anchors"], timeout=5.0)
            if res.returncode == 0:
                low = res.stdout.lower()
                for token, label in _COMPETING_VPN_ANCHORS:
                    if token in low:
                        return {"conflict": True, "managed_by": label}
        except (OSError, FileNotFoundError):
            pass
        return {"conflict": False, "managed_by": None}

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
                    f"macOS pf kill switch supports 'tunnel' mode only (got {mode!r}); "
                    "per-app filtering requires a signed NEFilterDataProvider extension."
                ),
            }
        coexistence = self.detect_vpn_coexistence()
        if coexistence["conflict"]:
            return {
                "enabled": False,
                "deferred": True,
                "reason": (
                    f"VPN client pf anchor ({coexistence['managed_by']}) is active; "
                    "Veil deferred kill switch to avoid conflicting pf blocks."
                ),
                "vpn_coexistence": coexistence,
            }

        iface: str | None = None
        if isinstance(vpn_interface, str) and vpn_interface.strip():
            iface = validate_macos_interface_name(vpn_interface)
        else:
            detected = self._detect_vpn()
            iface = validate_macos_interface_name(detected[0]) if detected else None

        if not iface:
            return {
                "enabled": False,
                "deferred": True,
                "reason": (
                    "No active macOS VPN tunnel interface (utun*) detected; "
                    "refusing to blackhole outbound traffic."
                ),
            }

        rules = build_kill_switch_pf_rules(
            vpn_interface=iface,
            lan_exclusion=lan_exclusion,
            lan_mdns_allow=lan_mdns_allow,
            custom_lan_cidrs=custom_lan_cidrs,
            vpn_endpoints=vpn_endpoints,
        )
        self.store.record_apply(
            "kill_switch",
            {"anchor": ANCHOR_KILL_SWITCH, "vpn_interface": iface},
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
        self._load_anchor(ANCHOR_KILL_SWITCH, rules)
        self.kill_switch_active = True
        self.active_kill_switch_iface = iface
        count = sum(
            1 for ln in rules.splitlines() if ln.startswith("pass ") or ln.startswith("block ")
        )
        self._rule_counts[ANCHOR_KILL_SWITCH] = count
        return {"enabled": True, "deferred": False, "vpn_interface": iface, "filters": count}

    def disable_kill_switch(self) -> dict[str, Any]:
        self._flush_anchor(ANCHOR_KILL_SWITCH)
        self.kill_switch_active = False
        self.active_kill_switch_iface = None
        self._rule_counts[ANCHOR_KILL_SWITCH] = 0
        self.store.clear_after_restore("kill_switch")
        self._remove_pf_conf_anchor_if_idle()
        self._release_pf_token_if_idle()
        return {"enabled": False}

    def enable_ipv6_guard(
        self,
        *,
        allow_tunneled_v6: bool = True,
        vpn_interface: str | int | None = None,
    ) -> dict[str, Any]:
        iface: str | None = None
        if isinstance(vpn_interface, str) and vpn_interface.strip():
            iface = validate_macos_interface_name(vpn_interface)
        elif allow_tunneled_v6:
            detected = self._detect_vpn()
            iface = validate_macos_interface_name(detected[0]) if detected else None

        rules = build_ipv6_guard_pf_rules(
            allow_tunneled_v6=allow_tunneled_v6,
            vpn_interface=iface,
        )
        self.store.record_apply(
            "ipv6_guard",
            {"anchor": ANCHOR_IPV6_GUARD},
            veil_owned=True,
            metadata={"kwargs": {"allow_tunneled_v6": allow_tunneled_v6, "vpn_interface": iface}},
        )
        self._load_anchor(ANCHOR_IPV6_GUARD, rules)
        self.ipv6_guard_active = True
        self._rule_counts[ANCHOR_IPV6_GUARD] = sum(
            1 for ln in rules.splitlines() if ln.startswith("pass ") or ln.startswith("block ")
        )
        return {"enabled": True, "vpn_interface": iface}

    def disable_ipv6_guard(self) -> dict[str, Any]:
        self._flush_anchor(ANCHOR_IPV6_GUARD)
        self.ipv6_guard_active = False
        self._rule_counts[ANCHOR_IPV6_GUARD] = 0
        self.store.clear_after_restore("ipv6_guard")
        self._remove_pf_conf_anchor_if_idle()
        self._release_pf_token_if_idle()
        return {"enabled": False}

    def enable_webrtc_block(self) -> dict[str, Any]:
        rules = build_webrtc_block_pf_rules()
        self.store.record_apply("webrtc_firewall", {"anchor": ANCHOR_WEBRTC_BLOCK}, veil_owned=True)
        self._load_anchor(ANCHOR_WEBRTC_BLOCK, rules)
        self.webrtc_block_active = True
        return {"enabled": True}

    def disable_webrtc_block(self) -> dict[str, Any]:
        self._flush_anchor(ANCHOR_WEBRTC_BLOCK)
        self.webrtc_block_active = False
        self.store.clear_after_restore("webrtc_firewall")
        self._remove_pf_conf_anchor_if_idle()
        self._release_pf_token_if_idle()
        return {"enabled": False}

    def cleanup_orphaned_anchors(self) -> list[str]:
        """Flush all Veil pf anchors, remove pf.conf hook, and release any stale pfctl -E token."""
        cleaned: list[str] = []
        for anchor in (ANCHOR_KILL_SWITCH, ANCHOR_IPV6_GUARD, ANCHOR_WEBRTC_BLOCK):
            self._flush_anchor(anchor)
            cleaned.append(anchor)
        self.kill_switch_active = False
        self.ipv6_guard_active = False
        self.webrtc_block_active = False
        self._remove_pf_conf_anchor_if_idle()
        self._release_pf_token_if_idle()
        return cleaned

    def status(self) -> dict[str, Any]:
        return {
            "engine": "pf",
            "kill_switch_active": self.kill_switch_active,
            "ipv6_guard_active": self.ipv6_guard_active,
            "kill_switch_filters": self._rule_counts.get(ANCHOR_KILL_SWITCH, 0),
            "vpn_interface": self.active_kill_switch_iface,
            "vpn_coexistence": self.detect_vpn_coexistence(),
        }
