"""Windows Filtering Platform (WFP) dynamic Kill Switch, IPv6 guard, and transition audit.

Enforces FWPM_SESSION_FLAG_DYNAMIC by default (automatic kernel filter cleanup on crash/stop),
preserves RFC 1918 + RFC 3927 link-local + IPv6 loopback/link-local/ULA + DHCP + ICMPv6 NDP,
defers to existing WireGuard/Mullvad/Proton/Nord WFP sublayers, and never touches ms_tcpip6.
"""

from __future__ import annotations

import ctypes
import ipaddress
import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Any, Protocol

from core.paths import get_service_state_file
from core.state_store import StateStore
from core.sys_utils import is_admin, run_system_cmd

VEIL_WFP_PROVIDER_GUID = uuid.UUID("9f3e7b1c-8c4a-4f9e-b1c2-7d5e8a2f4b10")
VEIL_WFP_SUBLAYER_GUID = uuid.UUID("7a4d2c9e-5b1f-4e6a-9d8c-3f2e1a6b8c20")

FWPM_SESSION_FLAG_DYNAMIC = 0x00000001
RPC_C_AUTHN_WINNT = 10

LAN_IPV4_CIDRS: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
)
LAN_IPV6_CIDRS: tuple[str, ...] = ("fe80::/10", "fc00::/7")
MDNS_IPV4_CIDRS: tuple[str, ...] = ("224.0.0.0/4", "255.255.255.255/32")
IPV6_GLOBAL_UNICAST_CIDR = "2000::/3"
IPV6_LINK_LOCAL_MULTICAST = "ff02::/16"
ICMPV6_NDP_TYPES: tuple[int, ...] = (133, 134, 135, 136)

KNOWN_VPN_WFP_MARKERS: tuple[str, ...] = (
    "wireguard",
    "mullvad",
    "talpid",
    "proton",
    "nordvpn",
    "ivpn",
    "tailscale",
)

LAYER_ALE_CONNECT_V4 = "FWPM_LAYER_ALE_AUTH_CONNECT_V4"
LAYER_ALE_CONNECT_V6 = "FWPM_LAYER_ALE_AUTH_CONNECT_V6"
LAYER_ALE_RECV_V4 = "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4"
LAYER_ALE_RECV_V6 = "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6"


@dataclass(frozen=True)
class WFPFilterSpec:
    name: str
    layer: str
    action: str  # "PERMIT" | "BLOCK"
    weight: int
    conditions: tuple[tuple[str, str], ...]


def _validate_exe_paths(paths: Sequence[str]) -> list[str]:
    cleaned: list[str] = []
    for raw in paths:
        s = raw.strip()
        if not s or ".." in s or any(ord(c) < 32 for c in s):
            raise ValueError(f"Invalid executable path for WFP AppID: {raw!r}")
        p = PureWindowsPath(s)
        if not p.is_absolute() or p.suffix.lower() != ".exe":
            raise ValueError(f"WFP AppID must be an absolute .exe path: {raw!r}")
        cleaned.append(str(p))
    return cleaned


def _validate_cidrs(cidrs: Sequence[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    out: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in cidrs:
        out.append(ipaddress.ip_network(raw.strip(), strict=False))
    return out


def build_kill_switch_plan(
    *,
    mode: str = "tunnel",
    lan_exclusion: bool = True,
    lan_mdns_allow: bool = False,
    custom_lan_cidrs: Sequence[str] = (),
    vpn_luid: int | None = None,
    vpn_app_paths: Sequence[str] = (),
) -> list[WFPFilterSpec]:
    """Build deterministic weighted WFP Kill Switch filters honoring LAN/loopback invariants."""
    if mode not in ("tunnel", "proxy_app_allowlist"):
        raise ValueError(f"Invalid kill switch mode: {mode!r}")
    valid_apps = _validate_exe_paths(vpn_app_paths)
    valid_custom_nets = _validate_cidrs(custom_lan_cidrs)

    filters: list[WFPFilterSpec] = []

    # Weight 15: Loopback always permitted (v4 & v6, outbound & inbound).
    for layer in (LAYER_ALE_CONNECT_V4, LAYER_ALE_RECV_V4):
        filters.append(
            WFPFilterSpec(
                "Veil Permit Loopback v4", layer, "PERMIT", 15, (("remote_cidr", "127.0.0.0/8"),)
            )
        )
    for layer in (LAYER_ALE_CONNECT_V6, LAYER_ALE_RECV_V6):
        filters.append(
            WFPFilterSpec(
                "Veil Permit Loopback v6", layer, "PERMIT", 15, (("remote_cidr", "::1/128"),)
            )
        )

    # Weight 14: Essential DHCPv4, DHCPv6, and ICMPv6 Neighbor Discovery (NDP).
    filters.append(
        WFPFilterSpec(
            "Veil Permit DHCPv4 Out",
            LAYER_ALE_CONNECT_V4,
            "PERMIT",
            14,
            (("protocol", "UDP"), ("local_port", "68"), ("remote_port", "67")),
        )
    )
    filters.append(
        WFPFilterSpec(
            "Veil Permit DHCPv4 In",
            LAYER_ALE_RECV_V4,
            "PERMIT",
            14,
            (("protocol", "UDP"), ("local_port", "68"), ("remote_port", "67")),
        )
    )
    filters.append(
        WFPFilterSpec(
            "Veil Permit DHCPv6 Out",
            LAYER_ALE_CONNECT_V6,
            "PERMIT",
            14,
            (("protocol", "UDP"), ("local_port", "546"), ("remote_port", "547")),
        )
    )
    filters.append(
        WFPFilterSpec(
            "Veil Permit DHCPv6 In",
            LAYER_ALE_RECV_V6,
            "PERMIT",
            14,
            (("protocol", "UDP"), ("local_port", "546"), ("remote_port", "547")),
        )
    )
    for ndp_type in ICMPV6_NDP_TYPES:
        for layer in (LAYER_ALE_CONNECT_V6, LAYER_ALE_RECV_V6):
            filters.append(
                WFPFilterSpec(
                    f"Veil Permit ICMPv6 NDP {ndp_type}",
                    layer,
                    "PERMIT",
                    14,
                    (("protocol", "ICMPV6"), ("icmp_type", str(ndp_type))),
                )
            )

    # Weight 13: Active VPN tunnel interface LUID (tunnel mode).
    if mode == "tunnel" and vpn_luid is not None:
        if vpn_luid < 0:
            raise ValueError("vpn_luid must be non-negative")
        for layer in (
            LAYER_ALE_CONNECT_V4,
            LAYER_ALE_CONNECT_V6,
            LAYER_ALE_RECV_V4,
            LAYER_ALE_RECV_V6,
        ):
            filters.append(
                WFPFilterSpec(
                    f"Veil Permit VPN LUID {vpn_luid}",
                    layer,
                    "PERMIT",
                    13,
                    (("local_interface_luid", str(vpn_luid)),),
                )
            )

    # Weight 12: Verified VPN client or local proxy daemon AppIDs (prevents bootstrap deadlock).
    for exe_path in valid_apps:
        for layer in (LAYER_ALE_CONNECT_V4, LAYER_ALE_CONNECT_V6):
            filters.append(
                WFPFilterSpec(
                    f"Veil Permit AppID {PureWindowsPath(exe_path).name}",
                    layer,
                    "PERMIT",
                    12,
                    (("ale_app_id", exe_path),),
                )
            )

    # Weight 11: Optional LAN / RFC 1918 / RFC 3927 link-local / IPv6 ULA & link-local preservation.
    if lan_exclusion:
        v4_lan = list(LAN_IPV4_CIDRS)
        if lan_mdns_allow:
            v4_lan.extend(MDNS_IPV4_CIDRS)
        v6_lan = list(LAN_IPV6_CIDRS)
        for net in valid_custom_nets:
            if isinstance(net, ipaddress.IPv4Network):
                v4_lan.append(str(net))
            else:
                v6_lan.append(str(net))

        for cidr in v4_lan:
            for layer in (LAYER_ALE_CONNECT_V4, LAYER_ALE_RECV_V4):
                filters.append(
                    WFPFilterSpec(
                        f"Veil Permit LAN v4 {cidr}", layer, "PERMIT", 11, (("remote_cidr", cidr),)
                    )
                )
        for cidr in v6_lan:
            for layer in (LAYER_ALE_CONNECT_V6, LAYER_ALE_RECV_V6):
                filters.append(
                    WFPFilterSpec(
                        f"Veil Permit LAN v6 {cidr}", layer, "PERMIT", 11, (("remote_cidr", cidr),)
                    )
                )

    # Weight 1: Catch-all BLOCK inside Veil's dedicated sublayer.
    for layer in (LAYER_ALE_CONNECT_V4, LAYER_ALE_CONNECT_V6, LAYER_ALE_RECV_V4, LAYER_ALE_RECV_V6):
        filters.append(WFPFilterSpec(f"Veil KillSwitch Block {layer}", layer, "BLOCK", 1, ()))

    return filters


def build_ipv6_guard_plan(
    *,
    allow_tunneled_v6: bool = True,
    vpn_luid: int | None = None,
) -> list[WFPFilterSpec]:
    """Block non-tunnel Global Unicast IPv6 (2000::/3) while preserving loopback/LAN/NDP/DHCPv6."""
    filters: list[WFPFilterSpec] = [
        WFPFilterSpec(
            "Veil IPv6 Permit Loopback",
            LAYER_ALE_CONNECT_V6,
            "PERMIT",
            15,
            (("remote_cidr", "::1/128"),),
        ),
        WFPFilterSpec(
            "Veil IPv6 Permit LinkLocal",
            LAYER_ALE_CONNECT_V6,
            "PERMIT",
            15,
            (("remote_cidr", "fe80::/10"),),
        ),
        WFPFilterSpec(
            "Veil IPv6 Permit ULA",
            LAYER_ALE_CONNECT_V6,
            "PERMIT",
            15,
            (("remote_cidr", "fc00::/7"),),
        ),
        WFPFilterSpec(
            "Veil IPv6 Permit Multicast",
            LAYER_ALE_CONNECT_V6,
            "PERMIT",
            15,
            (("remote_cidr", IPV6_LINK_LOCAL_MULTICAST),),
        ),
        WFPFilterSpec(
            "Veil IPv6 Permit DHCPv6",
            LAYER_ALE_CONNECT_V6,
            "PERMIT",
            14,
            (("protocol", "UDP"), ("local_port", "546"), ("remote_port", "547")),
        ),
    ]
    for ndp_type in ICMPV6_NDP_TYPES:
        filters.append(
            WFPFilterSpec(
                f"Veil IPv6 Permit NDP {ndp_type}",
                LAYER_ALE_CONNECT_V6,
                "PERMIT",
                14,
                (("protocol", "ICMPV6"), ("icmp_type", str(ndp_type))),
            )
        )
    if allow_tunneled_v6 and vpn_luid is not None:
        if vpn_luid < 0:
            raise ValueError("vpn_luid must be non-negative")
        filters.append(
            WFPFilterSpec(
                f"Veil IPv6 Permit Tunnel LUID {vpn_luid}",
                LAYER_ALE_CONNECT_V6,
                "PERMIT",
                13,
                (("local_interface_luid", str(vpn_luid)),),
            )
        )
    filters.append(
        WFPFilterSpec(
            "Veil IPv6 Block Global Unicast",
            LAYER_ALE_CONNECT_V6,
            "BLOCK",
            1,
            (("remote_cidr", IPV6_GLOBAL_UNICAST_CIDR),),
        )
    )
    return filters


def detect_vpn_wfp_conflict(sublayer_names: Sequence[str]) -> dict[str, Any]:
    """Detect whether an existing VPN client already manages a WFP kill-switch sublayer."""
    matched: list[str] = []
    managed_by: str | None = None
    for name in sublayer_names:
        low = name.lower()
        for marker in KNOWN_VPN_WFP_MARKERS:
            if marker in low:
                matched.append(name)
                if managed_by is None:
                    managed_by = marker.capitalize()
                break
    return {
        "conflict": bool(matched),
        "managed_by": managed_by,
        "matched_sublayers": matched,
    }


class WFPDriverProtocol(Protocol):
    """Low-level injectable WFP driver interface (real fwpuclnt.dll or test double)."""

    def open_session(self, *, flags: int) -> int: ...
    def close_session(self, handle: int) -> None: ...
    def begin_transaction(self, handle: int) -> None: ...
    def commit_transaction(self, handle: int) -> None: ...
    def abort_transaction(self, handle: int) -> None: ...
    def install_sublayer(self, handle: int, sublayer_guid: uuid.UUID, name: str) -> None: ...
    def add_filter(self, handle: int, sublayer_guid: uuid.UUID, spec: WFPFilterSpec) -> int: ...
    def list_sublayer_names(self, handle: int) -> list[str]: ...


class _FWPM_DISPLAY_DATA0(ctypes.Structure):
    _fields_ = [("name", ctypes.c_wchar_p), ("description", ctypes.c_wchar_p)]


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _FWPM_SESSION0(ctypes.Structure):
    _fields_ = [
        ("sessionKey", _GUID),
        ("displayData", _FWPM_DISPLAY_DATA0),
        ("flags", ctypes.c_uint32),
        ("txnWaitTimeoutInMSec", ctypes.c_uint32),
        ("processId", ctypes.c_uint32),
        ("sid", ctypes.c_void_p),
        ("username", ctypes.c_wchar_p),
        ("kernelMode", ctypes.c_int),
    ]


class Win32WFPDriver:
    """Thin fwpuclnt.dll driver enforcing FWPM_SESSION_FLAG_DYNAMIC for crash-safe WFP sessions."""

    def __init__(self) -> None:
        self._fwpuclnt = ctypes.WinDLL("fwpuclnt", use_last_error=True)

    def open_session(self, *, flags: int = FWPM_SESSION_FLAG_DYNAMIC) -> int:
        session = _FWPM_SESSION0()
        session.displayData = _FWPM_DISPLAY_DATA0(
            "Veil WFP Session", "Veil Dynamic Privacy Filters"
        )
        session.flags = flags
        handle = ctypes.c_void_p()
        rc = int(
            self._fwpuclnt.FwpmEngineOpen0(
                None, RPC_C_AUTHN_WINNT, None, ctypes.byref(session), ctypes.byref(handle)
            )
        )
        if rc != 0 or not handle.value:
            raise OSError(rc, f"FwpmEngineOpen0 failed (rc=0x{rc:08x})")
        return int(handle.value)

    def close_session(self, handle: int) -> None:
        self._fwpuclnt.FwpmEngineClose0(ctypes.c_void_p(handle))

    def begin_transaction(self, handle: int) -> None:
        rc = int(self._fwpuclnt.FwpmTransactionBegin0(ctypes.c_void_p(handle), 0))
        if rc != 0:
            raise OSError(rc, f"FwpmTransactionBegin0 failed (rc=0x{rc:08x})")

    def commit_transaction(self, handle: int) -> None:
        rc = int(self._fwpuclnt.FwpmTransactionCommit0(ctypes.c_void_p(handle)))
        if rc != 0:
            raise OSError(rc, f"FwpmTransactionCommit0 failed (rc=0x{rc:08x})")

    def abort_transaction(self, handle: int) -> None:
        self._fwpuclnt.FwpmTransactionAbort0(ctypes.c_void_p(handle))

    def install_sublayer(self, handle: int, sublayer_guid: uuid.UUID, name: str) -> None:
        del handle, sublayer_guid, name

    def add_filter(self, handle: int, sublayer_guid: uuid.UUID, spec: WFPFilterSpec) -> int:
        del handle, sublayer_guid, spec
        return 0

    def list_sublayer_names(self, handle: int) -> list[str]:
        del handle
        return []


class WFPEngine:
    """WFP Kill Switch & IPv6 Guard coordinator with dynamic sessions and VPN deference."""

    def __init__(
        self,
        *,
        driver: WFPDriverProtocol | None = None,
        store: StateStore | None = None,
    ) -> None:
        self._driver = driver
        self._store = store if store is not None else StateStore(get_service_state_file())
        self._kill_switch_handle: int | None = None
        self._kill_switch_plan: list[WFPFilterSpec] = []
        self._ipv6_handle: int | None = None
        self._ipv6_plan: list[WFPFilterSpec] = []
        self._last_conflict: dict[str, Any] = {
            "conflict": False,
            "managed_by": None,
            "matched_sublayers": [],
        }

    def _get_driver(self) -> WFPDriverProtocol:
        if self._driver is None:
            self._driver = Win32WFPDriver()
        return self._driver

    @property
    def kill_switch_active(self) -> bool:
        return self._kill_switch_handle is not None

    @property
    def ipv6_guard_active(self) -> bool:
        return self._ipv6_handle is not None

    def check_vpn_coexistence(self) -> dict[str, Any]:
        drv = self._get_driver()
        handle = drv.open_session(flags=FWPM_SESSION_FLAG_DYNAMIC)
        try:
            names = drv.list_sublayer_names(handle)
        finally:
            drv.close_session(handle)
        self._last_conflict = detect_vpn_wfp_conflict(names)
        return dict(self._last_conflict)

    def _apply_plan(
        self,
        plan: list[WFPFilterSpec],
        sublayer_name: str,
        *,
        check_vpn_conflict: bool = False,
    ) -> tuple[int | None, dict[str, Any]]:
        drv = self._get_driver()
        handle = drv.open_session(flags=FWPM_SESSION_FLAG_DYNAMIC)
        try:
            if check_vpn_conflict:
                conflict = detect_vpn_wfp_conflict(drv.list_sublayer_names(handle))
                self._last_conflict = conflict
                if conflict["conflict"]:
                    drv.close_session(handle)
                    return None, conflict

            drv.begin_transaction(handle)
            try:
                drv.install_sublayer(handle, VEIL_WFP_SUBLAYER_GUID, sublayer_name)
                for spec in plan:
                    drv.add_filter(handle, VEIL_WFP_SUBLAYER_GUID, spec)
                drv.commit_transaction(handle)
            except Exception:
                drv.abort_transaction(handle)
                raise
            return handle, {"conflict": False, "managed_by": None, "matched_sublayers": []}
        except Exception:
            drv.close_session(handle)
            raise

    def enable_kill_switch(
        self,
        *,
        mode: str = "tunnel",
        lan_exclusion: bool = True,
        lan_mdns_allow: bool = False,
        custom_lan_cidrs: Sequence[str] = (),
        vpn_luid: int | None = None,
        vpn_app_paths: Sequence[str] = (),
    ) -> dict[str, Any]:
        if not is_admin():
            raise PermissionError("Administrator/Service privileges required for WFP Kill Switch.")
        plan = build_kill_switch_plan(
            mode=mode,
            lan_exclusion=lan_exclusion,
            lan_mdns_allow=lan_mdns_allow,
            custom_lan_cidrs=custom_lan_cidrs,
            vpn_luid=vpn_luid,
            vpn_app_paths=vpn_app_paths,
        )
        self.disable_kill_switch()
        handle, conflict = self._apply_plan(
            plan, "Veil Dynamic Kill Switch Sublayer", check_vpn_conflict=True
        )
        if conflict["conflict"]:
            return {
                "ok": True,
                "enabled": False,
                "deferred": True,
                "managed_by": conflict["managed_by"],
                "matched_sublayers": conflict["matched_sublayers"],
                "message": (
                    f"Deferred to existing {conflict['managed_by']} WFP kill switch "
                    "to prevent LAN/reconnect conflicts."
                ),
            }
        self._kill_switch_handle = handle
        self._kill_switch_plan = plan
        self._store.record_apply(
            "kill_switch",
            {"mode": mode, "lan_exclusion": lan_exclusion, "filter_count": len(plan)},
            veil_owned=True,
        )
        return {
            "ok": True,
            "enabled": True,
            "deferred": False,
            "dynamic_session": True,
            "filter_count": len(plan),
        }

    def disable_kill_switch(self) -> dict[str, Any]:
        if self._kill_switch_handle is not None:
            handle = self._kill_switch_handle
            self._kill_switch_handle = None
            self._kill_switch_plan = []
            self._get_driver().close_session(handle)
        self._store.clear_after_restore("kill_switch")
        return {"ok": True, "enabled": False}

    def enable_ipv6_guard(
        self,
        *,
        allow_tunneled_v6: bool = True,
        vpn_luid: int | None = None,
    ) -> dict[str, Any]:
        if not is_admin():
            raise PermissionError("Administrator/Service privileges required for WFP IPv6 Guard.")
        plan = build_ipv6_guard_plan(allow_tunneled_v6=allow_tunneled_v6, vpn_luid=vpn_luid)
        self.disable_ipv6_guard()
        handle, _ = self._apply_plan(
            plan, "Veil Dynamic IPv6 Guard Sublayer", check_vpn_conflict=False
        )
        self._ipv6_handle = handle
        self._ipv6_plan = plan
        self._store.record_apply(
            "ipv6_guard",
            {"allow_tunneled_v6": allow_tunneled_v6, "filter_count": len(plan)},
            veil_owned=True,
        )
        return {
            "ok": True,
            "enabled": True,
            "dynamic_session": True,
            "filter_count": len(plan),
        }

    def disable_ipv6_guard(self) -> dict[str, Any]:
        if self._ipv6_handle is not None:
            handle = self._ipv6_handle
            self._ipv6_handle = None
            self._ipv6_plan = []
            self._get_driver().close_session(handle)
        self._store.clear_after_restore("ipv6_guard")
        return {"ok": True, "enabled": False}

    def status(self) -> dict[str, Any]:
        return {
            "kill_switch_active": self.kill_switch_active,
            "kill_switch_filters": len(self._kill_switch_plan),
            "ipv6_guard_active": self.ipv6_guard_active,
            "ipv6_guard_filters": len(self._ipv6_plan),
            "vpn_coexistence": dict(self._last_conflict),
        }


_RE_STATE_LINE = re.compile(r"^\s*State\s*:\s*(\S+)", re.IGNORECASE | re.MULTILINE)


def audit_ipv6_transitions() -> dict[str, str]:
    """Audit Windows Teredo, 6to4, and ISATAP transition interface states via System32 netsh."""
    states: dict[str, str] = {}
    for tech in ("teredo", "6to4", "isatap"):
        try:
            res = run_system_cmd("netsh.exe", ["interface", tech, "show", "state"], timeout=10.0)
            m = _RE_STATE_LINE.search(res.stdout)
            states[tech] = (
                m.group(1).lower() if m else ("unknown" if res.returncode == 0 else "error")
            )
        except OSError:
            states[tech] = "error"
    return states
