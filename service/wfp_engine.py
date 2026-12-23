"""Windows Filtering Platform (WFP) dynamic Kill Switch, IPv6 guard, and transition audit.

Enforces FWPM_SESSION_FLAG_DYNAMIC by default (automatic kernel filter cleanup on crash/stop),
preserves RFC 1918 + RFC 3927 link-local + IPv6 loopback/link-local/ULA + DHCP + ICMPv6 NDP,
defers to existing WireGuard/Mullvad/Proton/Nord WFP sublayers, and never touches ms_tcpip6.
"""

from __future__ import annotations

import ctypes
import ipaddress
import re
import socket
import struct
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Any, Protocol

from core.paths import get_service_state_file
from core.state_store import StateStore
from core.sys_utils import is_admin, run_system_cmd

VEIL_WFP_PROVIDER_GUID = uuid.UUID("9f3e7b1c-8c4a-4f9e-b1c2-7d5e8a2f4b10")
VEIL_WFP_SUBLAYER_GUID = uuid.UUID("7a4d2c9e-5b1f-4e6a-9d8c-3f2e1a6b8c20")
VEIL_WFP_IPV6_SUBLAYER_GUID = uuid.UUID("8b5e3daf-6c2a-4f7b-ae9d-403f2b7c9d31")

IF_TYPE_PPP = 23
IF_TYPE_PROP_VIRTUAL = 53
IF_TYPE_TUNNEL = 131
_VPN_TUNNEL_IF_TYPES: frozenset[int] = frozenset(
    {IF_TYPE_PPP, IF_TYPE_PROP_VIRTUAL, IF_TYPE_TUNNEL}
)
_VPN_ALIAS_KEYWORDS: tuple[str, ...] = (
    "veilvpn",
    "wintun",
    "wireguard",
    "wg",
    "tun",
    "tap",
    "vpn",
    "mullvad",
    "proton",
    "nord",
    "warp",
    "tailscale",
    "sing-box",
    "clash",
    "xray",
    "hiddify",
    "nekoray",
    "v2ray",
    "openvpn",
    "outline",
    "cloudflare",
    "ivpn",
)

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

LAYER_GUIDS: dict[str, uuid.UUID] = {
    LAYER_ALE_CONNECT_V4: uuid.UUID("c38d57d1-05a7-4c33-904f-7fbceee60e82"),
    LAYER_ALE_CONNECT_V6: uuid.UUID("4a72393b-319f-44bc-84c3-ba54dcb3b6b4"),
    LAYER_ALE_RECV_V4: uuid.UUID("e1cd9fe7-f4b5-4273-96c0-592e487b8650"),
    LAYER_ALE_RECV_V6: uuid.UUID("a3b42c97-9f04-4672-b87e-cee9c483257f"),
}

COND_IP_REMOTE_ADDRESS = uuid.UUID("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
COND_IP_PROTOCOL = uuid.UUID("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7")
COND_IP_LOCAL_PORT = uuid.UUID("0c1ba1af-5765-453f-af22-a8f791ac775b")
COND_IP_REMOTE_PORT = uuid.UUID("c35a604d-d22b-4e1a-91b4-68f674ee674b")
COND_ICMP_TYPE = uuid.UUID("0c1ba1af-5765-453f-af22-a8f791ac775b")
COND_IP_LOCAL_INTERFACE = uuid.UUID("4cd62a49-59c3-4969-b7f3-bda5d32890a4")
COND_ALE_APP_ID = uuid.UUID("d78e1e87-8644-4ea5-9437-d809ecefc971")

FWP_ACTION_BLOCK = 0x00001001
FWP_ACTION_PERMIT = 0x00001002
FWP_MATCH_EQUAL = 0
FWP_UINT8 = 1
FWP_UINT16 = 2
FWP_UINT64 = 4
FWP_BYTE_BLOB_TYPE = 12
FWP_V4_ADDR_MASK = 0x100
FWP_V6_ADDR_MASK = 0x101
FWP_E_ALREADY_EXISTS = 0x80320009
IPPROTO_NUMBERS: dict[str, int] = {"ICMP": 1, "TCP": 6, "UDP": 17, "ICMPV6": 58}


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


def _validate_endpoints(
    endpoints: Sequence[str],
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    out: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen: set[str] = set()
    for raw in endpoints:
        addr = ipaddress.ip_address(raw.strip())
        if str(addr) not in seen:
            seen.add(str(addr))
            out.append(addr)
    return out


def build_kill_switch_plan(
    *,
    mode: str = "tunnel",
    lan_exclusion: bool = True,
    lan_mdns_allow: bool = False,
    custom_lan_cidrs: Sequence[str] = (),
    vpn_luid: int | None = None,
    vpn_app_paths: Sequence[str] = (),
    vpn_endpoints: Sequence[str] = (),
) -> list[WFPFilterSpec]:
    """Build deterministic weighted WFP Kill Switch filters honoring LAN/loopback invariants."""
    if mode not in ("tunnel", "proxy_app_allowlist"):
        raise ValueError(f"Invalid kill switch mode: {mode!r}")
    valid_apps = _validate_exe_paths(vpn_app_paths)
    valid_custom_nets = _validate_cidrs(custom_lan_cidrs)
    valid_endpoints = _validate_endpoints(vpn_endpoints)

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

    # Weight 12: Exact pinned VPN upstream endpoint IPs (/32 or /128) for built-in tunnel mode.
    for ep in valid_endpoints:
        if isinstance(ep, ipaddress.IPv4Address):
            cidr = f"{ep}/32"
            for layer in (LAYER_ALE_CONNECT_V4, LAYER_ALE_RECV_V4):
                filters.append(
                    WFPFilterSpec(
                        f"Veil Permit VPN Endpoint v4 {ep}",
                        layer,
                        "PERMIT",
                        12,
                        (("remote_cidr", cidr),),
                    )
                )
        else:
            cidr = f"{ep}/128"
            for layer in (LAYER_ALE_CONNECT_V6, LAYER_ALE_RECV_V6):
                filters.append(
                    WFPFilterSpec(
                        f"Veil Permit VPN Endpoint v6 {ep}",
                        layer,
                        "PERMIT",
                        12,
                        (("remote_cidr", cidr),),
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


class _SOCKADDR_IN(ctypes.Structure):
    _fields_ = [
        ("sin_family", ctypes.c_uint16),
        ("sin_port", ctypes.c_uint16),
        ("sin_addr", ctypes.c_uint32),
        ("sin_zero", ctypes.c_char * 8),
    ]


def detect_active_vpn_tunnel_luid() -> int | None:
    """Detect the active default-route VPN tunnel interface LUID via iphlpapi (read-only)."""
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
        iphlpapi.GetBestInterfaceEx.argtypes = [
            ctypes.POINTER(_SOCKADDR_IN),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        iphlpapi.GetBestInterfaceEx.restype = ctypes.c_uint32
        iphlpapi.ConvertInterfaceIndexToLuid.argtypes = [
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint64),
        ]
        iphlpapi.ConvertInterfaceIndexToLuid.restype = ctypes.c_uint32
        iphlpapi.ConvertInterfaceLuidToAlias.argtypes = [
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.c_wchar_p,
            ctypes.c_size_t,
        ]
        iphlpapi.ConvertInterfaceLuidToAlias.restype = ctypes.c_uint32

        addr = _SOCKADDR_IN()
        addr.sin_family = 2  # AF_INET
        addr.sin_port = 0
        addr.sin_addr = struct.unpack("<I", socket.inet_aton("1.1.1.1"))[0]
        if_idx = ctypes.c_uint32(0)
        if int(iphlpapi.GetBestInterfaceEx(ctypes.byref(addr), ctypes.byref(if_idx))) != 0:
            return None
        if if_idx.value == 0:
            return None

        luid = ctypes.c_uint64(0)
        if int(iphlpapi.ConvertInterfaceIndexToLuid(if_idx, ctypes.byref(luid))) != 0:
            return None
        if luid.value == 0:
            return None

        if_type = (int(luid.value) >> 48) & 0xFFFF
        if if_type in _VPN_TUNNEL_IF_TYPES:
            return int(luid.value)

        alias_buf = ctypes.create_unicode_buffer(257)
        if (
            int(iphlpapi.ConvertInterfaceLuidToAlias(ctypes.byref(luid), alias_buf, len(alias_buf)))
            == 0
        ):
            low_alias = alias_buf.value.lower()
            if any(kw in low_alias for kw in _VPN_ALIAS_KEYWORDS):
                return int(luid.value)
    except (OSError, AttributeError):
        return None
    return None


class WFPDriverProtocol(Protocol):
    """Low-level injectable WFP driver interface (real fwpuclnt.dll or test double)."""

    def open_session(self, *, flags: int) -> int: ...
    def close_session(self, handle: int) -> None: ...
    def begin_transaction(self, handle: int) -> None: ...
    def commit_transaction(self, handle: int) -> None: ...
    def abort_transaction(self, handle: int) -> None: ...
    def install_sublayer(
        self, handle: int, sublayer_guid: uuid.UUID, name: str, *, weight: int = 0xFFFF
    ) -> None: ...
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


def _guid_from_uuid(u: uuid.UUID) -> _GUID:
    """Convert a Python UUID into a Win32 mixed-endian GUID ctypes structure."""
    return _GUID.from_buffer_copy(u.bytes_le)


def ipv4_cidr_to_addr_mask(cidr: str) -> tuple[int, int]:
    """Convert an IPv4 CIDR string into host-order (addr, mask) uint32 tuple for WFP."""
    net = ipaddress.IPv4Network(cidr.strip(), strict=False)
    return int(net.network_address), int(net.netmask)


def ipv6_cidr_to_addr_prefix(cidr: str) -> tuple[bytes, int]:
    """Convert an IPv6 CIDR string into (16-byte address, prefix_length) for WFP."""
    net = ipaddress.IPv6Network(cidr.strip(), strict=False)
    return net.network_address.packed, int(net.prefixlen)


def build_wfp_condition_descriptors(spec: WFPFilterSpec) -> list[dict[str, Any]]:
    """Marshal a WFPFilterSpec into typed Win32 WFP condition descriptors."""
    out: list[dict[str, Any]] = []
    for cond_key, cond_val in spec.conditions:
        if cond_key == "remote_cidr":
            net = ipaddress.ip_network(cond_val, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                addr, mask = ipv4_cidr_to_addr_mask(cond_val)
                out.append(
                    {
                        "field_guid": COND_IP_REMOTE_ADDRESS,
                        "value_type": FWP_V4_ADDR_MASK,
                        "addr": addr,
                        "mask": mask,
                    }
                )
            else:
                addr_bytes, prefix_len = ipv6_cidr_to_addr_prefix(cond_val)
                out.append(
                    {
                        "field_guid": COND_IP_REMOTE_ADDRESS,
                        "value_type": FWP_V6_ADDR_MASK,
                        "addr_bytes": addr_bytes,
                        "prefix_len": prefix_len,
                    }
                )
        elif cond_key == "protocol":
            proto_num = IPPROTO_NUMBERS.get(cond_val.upper())
            if proto_num is None:
                raise ValueError(f"Unsupported WFP protocol: {cond_val!r}")
            out.append(
                {
                    "field_guid": COND_IP_PROTOCOL,
                    "value_type": FWP_UINT8,
                    "uint8": proto_num,
                }
            )
        elif cond_key == "local_port":
            out.append(
                {
                    "field_guid": COND_IP_LOCAL_PORT,
                    "value_type": FWP_UINT16,
                    "uint16": int(cond_val),
                }
            )
        elif cond_key == "remote_port":
            out.append(
                {
                    "field_guid": COND_IP_REMOTE_PORT,
                    "value_type": FWP_UINT16,
                    "uint16": int(cond_val),
                }
            )
        elif cond_key == "icmp_type":
            out.append(
                {
                    "field_guid": COND_ICMP_TYPE,
                    "value_type": FWP_UINT16,
                    "uint16": int(cond_val),
                }
            )
        elif cond_key == "local_interface_luid":
            out.append(
                {
                    "field_guid": COND_IP_LOCAL_INTERFACE,
                    "value_type": FWP_UINT64,
                    "uint64": int(cond_val),
                }
            )
        elif cond_key == "ale_app_id":
            out.append(
                {
                    "field_guid": COND_ALE_APP_ID,
                    "value_type": FWP_BYTE_BLOB_TYPE,
                    "app_path": cond_val,
                }
            )
        else:
            raise ValueError(f"Unsupported WFP condition key: {cond_key!r}")
    return out


class _FWP_BYTE_BLOB(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]


class _FWP_V4_ADDR_AND_MASK(ctypes.Structure):
    _fields_ = [("addr", ctypes.c_uint32), ("mask", ctypes.c_uint32)]


class _FWP_V6_ADDR_AND_MASK(ctypes.Structure):
    _fields_ = [("addr", ctypes.c_ubyte * 16), ("prefixLength", ctypes.c_uint8)]


class _FWP_VALUE_UNION(ctypes.Union):
    _fields_ = [
        ("uint8", ctypes.c_uint8),
        ("uint16", ctypes.c_uint16),
        ("uint32", ctypes.c_uint32),
        ("uint64", ctypes.POINTER(ctypes.c_uint64)),
        ("byteBlob", ctypes.POINTER(_FWP_BYTE_BLOB)),
        ("v4AddrMask", ctypes.POINTER(_FWP_V4_ADDR_AND_MASK)),
        ("v6AddrMask", ctypes.POINTER(_FWP_V6_ADDR_AND_MASK)),
    ]


class _FWP_VALUE0(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint32), ("value", _FWP_VALUE_UNION)]


class _FWPM_SUBLAYER0(ctypes.Structure):
    _fields_ = [
        ("subLayerKey", _GUID),
        ("displayData", _FWPM_DISPLAY_DATA0),
        ("flags", ctypes.c_uint32),
        ("providerKey", ctypes.POINTER(_GUID)),
        ("providerData", _FWP_BYTE_BLOB),
        ("weight", ctypes.c_uint16),
    ]


class _FWPM_ACTION0(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint32), ("filterType", _GUID)]


class _FWPM_FILTER_CONDITION0(ctypes.Structure):
    _fields_ = [
        ("fieldKey", _GUID),
        ("matchType", ctypes.c_uint32),
        ("conditionValue", _FWP_VALUE0),
    ]


class _FWPM_FILTER_CONTEXT_UNION(ctypes.Union):
    _fields_ = [
        ("rawContext", ctypes.c_uint64),
        ("providerContextKey", _GUID),
    ]


class _FWPM_FILTER0(ctypes.Structure):
    _fields_ = [
        ("filterKey", _GUID),
        ("displayData", _FWPM_DISPLAY_DATA0),
        ("flags", ctypes.c_uint32),
        ("providerKey", ctypes.POINTER(_GUID)),
        ("providerData", _FWP_BYTE_BLOB),
        ("layerKey", _GUID),
        ("subLayerKey", _GUID),
        ("weight", _FWP_VALUE0),
        ("numFilterConditions", ctypes.c_uint32),
        ("filterCondition", ctypes.POINTER(_FWPM_FILTER_CONDITION0)),
        ("action", _FWPM_ACTION0),
        ("context", _FWPM_FILTER_CONTEXT_UNION),
        ("reserved", ctypes.POINTER(_GUID)),
        ("filterId", ctypes.c_uint64),
        ("effectiveWeight", _FWP_VALUE0),
    ]


class Win32WFPDriver:
    """Real fwpuclnt.dll driver enforcing FWPM_SESSION_FLAG_DYNAMIC for crash-safe WFP sessions."""

    _SIGNATURES: dict[str, tuple[list[Any], Any]] = {
        "FwpmEngineOpen0": (
            [
                ctypes.c_wchar_p,
                ctypes.c_uint32,
                ctypes.c_void_p,
                ctypes.POINTER(_FWPM_SESSION0),
                ctypes.POINTER(ctypes.c_void_p),
            ],
            ctypes.c_uint32,
        ),
        "FwpmEngineClose0": ([ctypes.c_void_p], ctypes.c_uint32),
        "FwpmTransactionBegin0": ([ctypes.c_void_p, ctypes.c_uint32], ctypes.c_uint32),
        "FwpmTransactionCommit0": ([ctypes.c_void_p], ctypes.c_uint32),
        "FwpmTransactionAbort0": ([ctypes.c_void_p], ctypes.c_uint32),
        "FwpmSubLayerAdd0": (
            [ctypes.c_void_p, ctypes.POINTER(_FWPM_SUBLAYER0), ctypes.c_void_p],
            ctypes.c_uint32,
        ),
        "FwpmFilterAdd0": (
            [
                ctypes.c_void_p,
                ctypes.POINTER(_FWPM_FILTER0),
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_uint64),
            ],
            ctypes.c_uint32,
        ),
        "FwpmGetAppIdFromFileName0": (
            [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p)],
            ctypes.c_uint32,
        ),
        "FwpmSubLayerCreateEnumHandle0": (
            [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)],
            ctypes.c_uint32,
        ),
        "FwpmSubLayerEnum0": (
            [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.POINTER(ctypes.POINTER(ctypes.POINTER(_FWPM_SUBLAYER0))),
                ctypes.POINTER(ctypes.c_uint32),
            ],
            ctypes.c_uint32,
        ),
        "FwpmSubLayerDestroyEnumHandle0": ([ctypes.c_void_p, ctypes.c_void_p], ctypes.c_uint32),
        "FwpmFreeMemory0": ([ctypes.POINTER(ctypes.c_void_p)], None),
    }

    _DWORD_FUNCS: tuple[str, ...] = tuple(
        name for name, (_args, res) in _SIGNATURES.items() if res is ctypes.c_uint32
    )

    def __init__(self, *, fwpuclnt: Any | None = None) -> None:
        self._fwpuclnt = (
            fwpuclnt if fwpuclnt is not None else ctypes.WinDLL("fwpuclnt", use_last_error=True)
        )
        if isinstance(self._fwpuclnt, ctypes.CDLL):
            for fn_name, (argtypes, restype) in self._SIGNATURES.items():
                fn = getattr(self._fwpuclnt, fn_name)
                fn.argtypes = argtypes
                fn.restype = restype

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

    def install_sublayer(
        self, handle: int, sublayer_guid: uuid.UUID, name: str, *, weight: int = 0xFFFF
    ) -> None:
        sublayer = _FWPM_SUBLAYER0()
        sublayer.subLayerKey = _guid_from_uuid(sublayer_guid)
        sublayer.displayData = _FWPM_DISPLAY_DATA0(name, "Veil Dynamic WFP Sublayer")
        sublayer.flags = 0
        sublayer.weight = max(0, min(0xFFFF, int(weight)))
        rc = int(
            self._fwpuclnt.FwpmSubLayerAdd0(ctypes.c_void_p(handle), ctypes.byref(sublayer), None)
        )
        if rc not in (0, FWP_E_ALREADY_EXISTS):
            raise OSError(rc, f"FwpmSubLayerAdd0 failed (rc=0x{rc:08x})")

    def add_filter(self, handle: int, sublayer_guid: uuid.UUID, spec: WFPFilterSpec) -> int:
        layer_uuid = LAYER_GUIDS.get(spec.layer)
        if layer_uuid is None:
            raise ValueError(f"Unknown WFP layer: {spec.layer!r}")

        descriptors = build_wfp_condition_descriptors(spec)
        keepalive: list[Any] = []
        app_id_blobs: list[ctypes.c_void_p] = []

        try:
            cond_array = (_FWPM_FILTER_CONDITION0 * len(descriptors))()
            for idx, desc in enumerate(descriptors):
                cond = cond_array[idx]
                cond.fieldKey = _guid_from_uuid(desc["field_guid"])
                cond.matchType = FWP_MATCH_EQUAL
                vtype = int(desc["value_type"])
                cond.conditionValue.type = vtype
                if vtype == FWP_V4_ADDR_MASK:
                    v4 = _FWP_V4_ADDR_AND_MASK(int(desc["addr"]), int(desc["mask"]))
                    keepalive.append(v4)
                    cond.conditionValue.value.v4AddrMask = ctypes.pointer(v4)
                elif vtype == FWP_V6_ADDR_MASK:
                    v6_arr = (ctypes.c_ubyte * 16).from_buffer_copy(desc["addr_bytes"])
                    v6 = _FWP_V6_ADDR_AND_MASK(v6_arr, int(desc["prefix_len"]))
                    keepalive.append(v6)
                    cond.conditionValue.value.v6AddrMask = ctypes.pointer(v6)
                elif vtype == FWP_UINT8:
                    cond.conditionValue.value.uint8 = int(desc["uint8"])
                elif vtype == FWP_UINT16:
                    cond.conditionValue.value.uint16 = int(desc["uint16"])
                elif vtype == FWP_UINT64:
                    u64 = ctypes.c_uint64(int(desc["uint64"]))
                    keepalive.append(u64)
                    cond.conditionValue.value.uint64 = ctypes.pointer(u64)
                elif vtype == FWP_BYTE_BLOB_TYPE:
                    blob_ptr = ctypes.c_void_p()
                    rc_app = int(
                        self._fwpuclnt.FwpmGetAppIdFromFileName0(
                            ctypes.c_wchar_p(str(desc["app_path"])),
                            ctypes.byref(blob_ptr),
                        )
                    )
                    if rc_app != 0 or not blob_ptr.value:
                        raise OSError(
                            rc_app, f"FwpmGetAppIdFromFileName0 failed for {desc['app_path']!r}"
                        )
                    app_id_blobs.append(blob_ptr)
                    cond.conditionValue.value.byteBlob = ctypes.cast(
                        blob_ptr, ctypes.POINTER(_FWP_BYTE_BLOB)
                    )

            flt = _FWPM_FILTER0()
            flt.displayData = _FWPM_DISPLAY_DATA0(spec.name, "Veil WFP Filter")
            flt.layerKey = _guid_from_uuid(layer_uuid)
            flt.subLayerKey = _guid_from_uuid(sublayer_guid)
            flt.weight.type = FWP_UINT8
            flt.weight.value.uint8 = max(0, min(15, int(spec.weight)))
            flt.numFilterConditions = len(descriptors)
            if descriptors:
                flt.filterCondition = cond_array
            flt.action.type = FWP_ACTION_PERMIT if spec.action == "PERMIT" else FWP_ACTION_BLOCK

            filter_id = ctypes.c_uint64(0)
            rc = int(
                self._fwpuclnt.FwpmFilterAdd0(
                    ctypes.c_void_p(handle), ctypes.byref(flt), None, ctypes.byref(filter_id)
                )
            )
            if rc != 0:
                raise OSError(rc, f"FwpmFilterAdd0 failed for {spec.name!r} (rc=0x{rc:08x})")
            return int(filter_id.value)
        finally:
            for blob_ptr in app_id_blobs:
                self._fwpuclnt.FwpmFreeMemory0(ctypes.byref(blob_ptr))

    def list_sublayer_names(self, handle: int) -> list[str]:
        enum_handle = ctypes.c_void_p()
        rc = int(
            self._fwpuclnt.FwpmSubLayerCreateEnumHandle0(
                ctypes.c_void_p(handle), None, ctypes.byref(enum_handle)
            )
        )
        if rc != 0 or not enum_handle.value:
            return []

        names: list[str] = []
        try:
            entries_ptr = ctypes.POINTER(ctypes.POINTER(_FWPM_SUBLAYER0))()
            num_returned = ctypes.c_uint32(0)
            rc_enum = int(
                self._fwpuclnt.FwpmSubLayerEnum0(
                    ctypes.c_void_p(handle),
                    enum_handle,
                    ctypes.c_uint32(256),
                    ctypes.byref(entries_ptr),
                    ctypes.byref(num_returned),
                )
            )
            if rc_enum == 0 and entries_ptr:
                try:
                    for i in range(int(num_returned.value)):
                        sub_ptr = entries_ptr[i]
                        if sub_ptr and sub_ptr.contents.displayData.name:
                            names.append(str(sub_ptr.contents.displayData.name))
                finally:
                    raw_ptr = ctypes.cast(entries_ptr, ctypes.c_void_p)
                    self._fwpuclnt.FwpmFreeMemory0(ctypes.byref(raw_ptr))
        finally:
            self._fwpuclnt.FwpmSubLayerDestroyEnumHandle0(ctypes.c_void_p(handle), enum_handle)
        return names


class WFPEngine:
    """WFP Kill Switch & IPv6 Guard coordinator with dynamic sessions and VPN deference."""

    def __init__(
        self,
        *,
        driver: WFPDriverProtocol | None = None,
        store: StateStore | None = None,
        detect_vpn_luid: Callable[[], int | None] | None = None,
    ) -> None:
        self._driver = driver
        self._store = store if store is not None else StateStore(get_service_state_file())
        if detect_vpn_luid is not None:
            self._detect_vpn_luid: Callable[[], int | None] = detect_vpn_luid
        elif driver is None:
            self._detect_vpn_luid = detect_active_vpn_tunnel_luid
        else:
            self._detect_vpn_luid = lambda: None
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
        sublayer_guid: uuid.UUID,
        sublayer_name: str,
        *,
        sublayer_weight: int = 0xFFFF,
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
                drv.install_sublayer(handle, sublayer_guid, sublayer_name, weight=sublayer_weight)
                for spec in plan:
                    drv.add_filter(handle, sublayer_guid, spec)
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
        vpn_endpoints: Sequence[str] = (),
    ) -> dict[str, Any]:
        if not is_admin():
            raise PermissionError("Administrator/Service privileges required for WFP Kill Switch.")
        effective_luid = vpn_luid
        if mode == "tunnel" and effective_luid is None:
            effective_luid = self._detect_vpn_luid()
        app_list = list(vpn_app_paths)
        endpoint_list = list(vpn_endpoints)
        if mode == "tunnel" and effective_luid is None and not app_list and not endpoint_list:
            raise RuntimeError(
                "No active VPN tunnel interface or allowlisted VPN executable detected. "
                "Connect your VPN first or add your VPN executable under Advanced to avoid "
                "locking out internet access."
            )
        if mode == "proxy_app_allowlist" and not app_list:
            raise RuntimeError(
                "Proxy Kill Switch requires at least one allowlisted proxy executable (.exe) "
                "under Advanced to avoid locking out internet access."
            )
        plan = build_kill_switch_plan(
            mode=mode,
            lan_exclusion=lan_exclusion,
            lan_mdns_allow=lan_mdns_allow,
            custom_lan_cidrs=custom_lan_cidrs,
            vpn_luid=effective_luid,
            vpn_app_paths=app_list,
            vpn_endpoints=endpoint_list,
        )
        self.disable_kill_switch()
        handle, conflict = self._apply_plan(
            plan,
            VEIL_WFP_SUBLAYER_GUID,
            "Veil Dynamic Kill Switch Sublayer",
            sublayer_weight=0xFFFF,
            check_vpn_conflict=True,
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
            metadata={
                "kwargs": {
                    "mode": mode,
                    "lan_exclusion": lan_exclusion,
                    "lan_mdns_allow": lan_mdns_allow,
                    "custom_lan_cidrs": list(custom_lan_cidrs),
                    "vpn_luid": effective_luid,
                    "vpn_app_paths": app_list,
                    "vpn_endpoints": endpoint_list,
                }
            },
        )
        return {
            "ok": True,
            "enabled": True,
            "deferred": False,
            "dynamic_session": True,
            "vpn_luid": effective_luid,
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
        effective_luid = vpn_luid
        if allow_tunneled_v6 and effective_luid is None:
            effective_luid = self._detect_vpn_luid()
        plan = build_ipv6_guard_plan(allow_tunneled_v6=allow_tunneled_v6, vpn_luid=effective_luid)
        self.disable_ipv6_guard()
        handle, _ = self._apply_plan(
            plan,
            VEIL_WFP_IPV6_SUBLAYER_GUID,
            "Veil Dynamic IPv6 Guard Sublayer",
            sublayer_weight=0xFFFE,
            check_vpn_conflict=False,
        )
        self._ipv6_handle = handle
        self._ipv6_plan = plan
        self._store.record_apply(
            "ipv6_guard",
            {"allow_tunneled_v6": allow_tunneled_v6, "filter_count": len(plan)},
            veil_owned=True,
            metadata={
                "kwargs": {
                    "allow_tunneled_v6": allow_tunneled_v6,
                    "vpn_luid": effective_luid,
                }
            },
        )
        return {
            "ok": True,
            "enabled": True,
            "dynamic_session": True,
            "vpn_luid": effective_luid,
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
