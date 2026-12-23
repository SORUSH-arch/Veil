"""Shared cross-OS allowlisted length-prefixed JSON-RPC protocol for Veil IPC."""

from __future__ import annotations

import ipaddress
import json
import re
import struct
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

MAX_IPC_FRAME_BYTES = 65_536
_MAX_UINT64 = (1 << 64) - 1

_IFACE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}$")
_COUNTRY_CODE_RE = re.compile(r"^[A-Za-z]{2,3}$")

ALLOWED_METHODS: frozenset[str] = frozenset(
    {
        "get_status",
        "sync_timezone",
        "restore_timezone",
        "set_hosts_blocker",
        "set_browser_policies",
        "set_smhnr",
        "set_dns_leak_guard",
        "set_location_guard",
        "set_webrtc_udp_block",
        "set_ipv6_guard",
        "set_kill_switch",
        "start_vpn_tunnel",
        "stop_vpn_tunnel",
        "get_vpn_tunnel_status",
        "pause_network_layers",
        "resume_network_layers",
        "flush_dns",
        "restore_all_defaults",
    }
)

_BROWSER_POLICY_BOOL_KEYS: frozenset[str] = frozenset(
    {
        "webrtc_block",
        "disable_network_prediction",
        "disable_doh",
        "disable_quic",
        "block_geolocation",
        "disable_telemetry",
        "only_installed",
    }
)


class IPCValidationError(ValueError):
    """Raised when an IPC frame or RPC request violates the allowlisted schema."""


@dataclass(frozen=True)
class RPCRequest:
    request_id: str
    method: str
    params: dict[str, Any]


def _require_keys(params: dict[str, Any], *, allowed: frozenset[str]) -> None:
    extra = set(params) - allowed
    if extra:
        raise IPCValidationError(f"Unexpected RPC parameter(s): {sorted(extra)}")


def _require_bool(params: dict[str, Any], key: str, *, default: bool | None = None) -> bool:
    if key not in params:
        if default is not None:
            return default
        raise IPCValidationError(f"Missing required boolean parameter: {key!r}")
    val = params[key]
    if not isinstance(val, bool):
        raise IPCValidationError(f"Parameter {key!r} must be a boolean")
    return val


def _require_strict_int(val: Any, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise IPCValidationError(f"Parameter {name!r} must be an integer")
    return val


def _validate_abs_exe_paths(raw: Any, *, target_os: str | None = None) -> list[str]:
    if not isinstance(raw, list):
        raise IPCValidationError("vpn_app_paths must be a list of strings")
    if len(raw) > 16:
        raise IPCValidationError("vpn_app_paths exceeds maximum of 16 entries")
    plat = (target_os or sys.platform).lower()
    is_windows = plat.startswith("win")
    validated: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise IPCValidationError("Each vpn_app_paths entry must be a non-empty string")
        cleaned = item.strip()
        if any(ord(c) < 32 for c in cleaned) or ".." in cleaned:
            raise IPCValidationError(f"Invalid path characters in vpn_app_paths: {cleaned!r}")
        if is_windows:
            p_win = PureWindowsPath(cleaned)
            if not p_win.is_absolute() or p_win.suffix.lower() != ".exe":
                raise IPCValidationError(
                    f"vpn_app_paths entries must be absolute .exe paths: {cleaned!r}"
                )
            validated.append(str(p_win))
        else:
            p_posix = PurePosixPath(cleaned)
            if not p_posix.is_absolute() or not p_posix.name:
                raise IPCValidationError(
                    f"vpn_app_paths entries must be absolute POSIX paths: {cleaned!r}"
                )
            validated.append(str(p_posix))
    return validated


def _validate_cidrs(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        raise IPCValidationError("custom_lan_cidrs must be a list of strings")
    if len(raw) > 32:
        raise IPCValidationError("custom_lan_cidrs exceeds maximum of 32 entries")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise IPCValidationError("Each CIDR entry must be a string")
        try:
            net = ipaddress.ip_network(item.strip(), strict=False)
        except ValueError as exc:
            raise IPCValidationError(f"Invalid CIDR {item!r}: {exc}") from exc
        out.append(str(net))
    return out


def _validate_endpoint_ips(raw: Any, field_name: str = "vpn_endpoints") -> list[str]:
    if not isinstance(raw, list):
        raise IPCValidationError(f"{field_name} must be a list of IP strings")
    if len(raw) > 32:
        raise IPCValidationError(f"{field_name} exceeds maximum of 32 entries")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise IPCValidationError(f"Each {field_name} entry must be an IP string")
        try:
            addr = ipaddress.ip_address(item.strip())
        except ValueError as exc:
            raise IPCValidationError(f"Invalid IP in {field_name} {item!r}: {exc}") from exc
        out.append(str(addr))
    return out


def _validate_single_abs_binary(raw: Any, *, target_os: str | None = None) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise IPCValidationError("tun_binary_path must be a non-empty absolute path string")
    return _validate_abs_exe_paths([raw], target_os=target_os)[0]


def _validate_vpn_interface(val: Any) -> str | int:
    if isinstance(val, bool):
        raise IPCValidationError("vpn_interface must be an interface name or non-negative integer")
    if isinstance(val, int):
        if val < 0 or val > _MAX_UINT64:
            raise IPCValidationError("vpn_interface integer must be in range 0..2^64-1")
        return val
    if isinstance(val, str):
        cleaned = val.strip()
        if not _IFACE_NAME_RE.match(cleaned) or ".." in cleaned:
            raise IPCValidationError(f"Invalid vpn_interface name: {val!r}")
        return cleaned
    raise IPCValidationError("vpn_interface must be an interface name or non-negative integer")


def _validate_tz_string(val: Any, field_name: str) -> str:
    if not isinstance(val, str):
        raise IPCValidationError(f"Invalid {field_name}: {val!r}")
    cleaned = val.strip()
    if (
        not cleaned
        or len(cleaned) > 128
        or cleaned.startswith(("/", "-"))
        or ".." in cleaned
        or "\\" in cleaned
        or any(ord(c) < 32 or ord(c) == 127 for c in val)
    ):
        raise IPCValidationError(f"Invalid {field_name}: {val!r}")
    return cleaned


def validate_rpc_request(raw: Any, *, target_os: str | None = None) -> RPCRequest:
    """Validate an untrusted decoded JSON RPC payload against strict per-method allowlists."""
    if not isinstance(raw, dict):
        raise IPCValidationError("RPC payload must be a JSON object")

    req_id = raw.get("id")
    if not isinstance(req_id, str) or not req_id.strip() or len(req_id) > 64:
        raise IPCValidationError("RPC 'id' must be a non-empty string (<= 64 chars)")

    method = raw.get("method")
    if not isinstance(method, str) or method not in ALLOWED_METHODS:
        raise IPCValidationError(f"RPC method not allowed: {method!r}")

    params = raw.get("params", {})
    if not isinstance(params, dict):
        raise IPCValidationError("RPC 'params' must be a JSON object")

    clean: dict[str, Any] = {}

    if method in (
        "get_status",
        "restore_timezone",
        "resume_network_layers",
        "flush_dns",
        "restore_all_defaults",
        "get_vpn_tunnel_status",
    ):
        _require_keys(params, allowed=frozenset())

    elif method == "sync_timezone":
        _require_keys(params, allowed=frozenset({"win_tz_id", "tz_id", "country_code"}))
        has_win = "win_tz_id" in params and params["win_tz_id"] is not None
        has_tz = "tz_id" in params and params["tz_id"] is not None
        if not has_win and not has_tz:
            raise IPCValidationError("sync_timezone requires 'tz_id' or 'win_tz_id'")
        if has_win and has_tz:
            raise IPCValidationError("Specify either 'tz_id' or 'win_tz_id', not both")
        if has_win:
            clean["win_tz_id"] = _validate_tz_string(params["win_tz_id"], "win_tz_id")
        if has_tz:
            clean["tz_id"] = _validate_tz_string(params["tz_id"], "tz_id")
        if "country_code" in params and params["country_code"] is not None:
            cc = params["country_code"]
            if not isinstance(cc, str) or len(cc) > 8:
                raise IPCValidationError(f"Invalid country_code: {cc!r}")
            cc_clean = cc.strip().upper()
            if cc_clean and not _COUNTRY_CODE_RE.match(cc_clean):
                raise IPCValidationError(f"Invalid country_code: {cc!r}")
            clean["country_code"] = cc_clean

    elif method in ("set_hosts_blocker", "set_smhnr", "set_dns_leak_guard", "set_webrtc_udp_block"):
        _require_keys(params, allowed=frozenset({"enabled"}))
        clean["enabled"] = _require_bool(params, "enabled")

    elif method == "set_location_guard":
        _require_keys(
            params,
            allowed=frozenset({"enabled", "disable_tzautoupdate", "disable_auto_timezone"}),
        )
        clean["enabled"] = _require_bool(params, "enabled")
        if "disable_auto_timezone" in params and "disable_tzautoupdate" in params:
            raise IPCValidationError(
                "Specify either 'disable_auto_timezone' or 'disable_tzautoupdate', not both"
            )
        if "disable_auto_timezone" in params:
            clean["disable_auto_timezone"] = _require_bool(params, "disable_auto_timezone")
        elif "disable_tzautoupdate" in params:
            clean["disable_tzautoupdate"] = _require_bool(params, "disable_tzautoupdate")

    elif method == "set_browser_policies":
        _require_keys(params, allowed=frozenset({"enabled", "options"}))
        clean["enabled"] = _require_bool(params, "enabled")
        opts = params.get("options")
        if opts is not None:
            if not isinstance(opts, dict):
                raise IPCValidationError("options must be a JSON object")
            _require_keys(opts, allowed=_BROWSER_POLICY_BOOL_KEYS)
            clean_opts: dict[str, bool] = {}
            for k, v in opts.items():
                if not isinstance(v, bool):
                    raise IPCValidationError(f"Browser policy option {k!r} must be a boolean")
                clean_opts[k] = v
            clean["options"] = clean_opts
        else:
            clean["options"] = None

    elif method == "set_ipv6_guard":
        _require_keys(
            params,
            allowed=frozenset({"enabled", "allow_tunneled_v6", "vpn_luid", "vpn_interface"}),
        )
        clean["enabled"] = _require_bool(params, "enabled")
        clean["allow_tunneled_v6"] = _require_bool(params, "allow_tunneled_v6", default=True)
        vpn_luid = params.get("vpn_luid")
        vpn_iface = params.get("vpn_interface")
        if vpn_luid is not None and vpn_iface is not None:
            raise IPCValidationError("Specify either 'vpn_luid' or 'vpn_interface', not both")
        if vpn_luid is not None:
            luid_int = _require_strict_int(vpn_luid, "vpn_luid")
            if luid_int < 0 or luid_int > _MAX_UINT64:
                raise IPCValidationError("vpn_luid must be in range 0..2^64-1")
            clean["vpn_luid"] = luid_int
        if vpn_iface is not None:
            clean["vpn_interface"] = _validate_vpn_interface(vpn_iface)

    elif method == "set_kill_switch":
        _require_keys(
            params,
            allowed=frozenset(
                {
                    "enabled",
                    "lan_exclusion",
                    "lan_mdns_allow",
                    "custom_lan_cidrs",
                    "vpn_luid",
                    "vpn_interface",
                    "vpn_app_paths",
                    "vpn_endpoints",
                    "mode",
                }
            ),
        )
        clean["enabled"] = _require_bool(params, "enabled")
        clean["lan_exclusion"] = _require_bool(params, "lan_exclusion", default=True)
        if "lan_mdns_allow" in params:
            clean["lan_mdns_allow"] = _require_bool(params, "lan_mdns_allow")
        if "custom_lan_cidrs" in params:
            clean["custom_lan_cidrs"] = _validate_cidrs(params["custom_lan_cidrs"])
        vpn_luid = params.get("vpn_luid")
        vpn_iface = params.get("vpn_interface")
        if vpn_luid is not None and vpn_iface is not None:
            raise IPCValidationError("Specify either 'vpn_luid' or 'vpn_interface', not both")
        if vpn_luid is not None:
            luid_int = _require_strict_int(vpn_luid, "vpn_luid")
            if luid_int < 0 or luid_int > _MAX_UINT64:
                raise IPCValidationError("vpn_luid must be in range 0..2^64-1")
            clean["vpn_luid"] = luid_int
        if vpn_iface is not None:
            clean["vpn_interface"] = _validate_vpn_interface(vpn_iface)
        if "vpn_app_paths" in params and params["vpn_app_paths"] is not None:
            clean["vpn_app_paths"] = _validate_abs_exe_paths(
                params["vpn_app_paths"], target_os=target_os
            )
        if "vpn_endpoints" in params and params["vpn_endpoints"] is not None:
            clean["vpn_endpoints"] = _validate_endpoint_ips(
                params["vpn_endpoints"], "vpn_endpoints"
            )
        if "mode" in params:
            mode = params["mode"]
            if mode not in ("tunnel", "proxy_app_allowlist"):
                raise IPCValidationError(f"Invalid kill switch mode: {mode!r}")
            clean["mode"] = mode

    elif method == "start_vpn_tunnel":
        _require_keys(
            params,
            allowed=frozenset(
                {
                    "proxy_host",
                    "proxy_port",
                    "pinned_endpoints",
                    "tun_binary_path",
                    "enable_kill_switch",
                    "lan_exclusion",
                    "lan_mdns_allow",
                    "custom_lan_cidrs",
                    "block_ipv6",
                }
            ),
        )
        host = params.get("proxy_host", "127.0.0.1")
        if not isinstance(host, str) or host.strip() != "127.0.0.1":
            raise IPCValidationError("start_vpn_tunnel proxy_host must be '127.0.0.1'")
        clean["proxy_host"] = "127.0.0.1"
        port = _require_strict_int(params.get("proxy_port"), "proxy_port")
        if not (1024 <= port <= 65535):
            raise IPCValidationError("start_vpn_tunnel proxy_port must be in 1024..65535")
        clean["proxy_port"] = port
        clean["pinned_endpoints"] = _validate_endpoint_ips(
            params.get("pinned_endpoints", []), "pinned_endpoints"
        )
        clean["tun_binary_path"] = _validate_single_abs_binary(
            params.get("tun_binary_path"), target_os=target_os
        )
        clean["enable_kill_switch"] = _require_bool(params, "enable_kill_switch", default=True)
        clean["lan_exclusion"] = _require_bool(params, "lan_exclusion", default=True)
        clean["lan_mdns_allow"] = _require_bool(params, "lan_mdns_allow", default=False)
        if "custom_lan_cidrs" in params and params["custom_lan_cidrs"] is not None:
            clean["custom_lan_cidrs"] = _validate_cidrs(params["custom_lan_cidrs"])
        clean["block_ipv6"] = _require_bool(params, "block_ipv6", default=True)

    elif method == "stop_vpn_tunnel":
        _require_keys(params, allowed=frozenset({"keep_kill_switch"}))
        clean["keep_kill_switch"] = _require_bool(params, "keep_kill_switch", default=False)

    elif method == "pause_network_layers":
        _require_keys(params, allowed=frozenset({"duration_sec"}))
        dur = _require_strict_int(params.get("duration_sec"), "duration_sec")
        if not (60 <= dur <= 7200):
            raise IPCValidationError("duration_sec must be between 60 and 7200 seconds")
        clean["duration_sec"] = dur

    return RPCRequest(request_id=req_id.strip(), method=method, params=clean)


def encode_frame(payload: dict[str, Any]) -> bytes:
    """Serialize a dict as a 4-byte length-prefixed UTF-8 JSON frame."""
    try:
        body = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise IPCValidationError(f"Cannot encode IPC payload: {exc}") from exc
    if not body or len(body) > MAX_IPC_FRAME_BYTES:
        raise IPCValidationError(
            f"IPC frame size {len(body)} exceeds max {MAX_IPC_FRAME_BYTES} bytes"
        )
    return struct.pack(">I", len(body)) + body


def decode_frame(read_exact: Callable[[int], bytes]) -> dict[str, Any]:
    """Read and decode one length-prefixed UTF-8 JSON dict frame."""
    header = read_exact(4)
    if len(header) != 4:
        raise EOFError("Incomplete IPC frame header")
    (length,) = struct.unpack(">I", header)
    if length == 0 or length > MAX_IPC_FRAME_BYTES:
        raise IPCValidationError(f"Invalid IPC frame length {length} (max {MAX_IPC_FRAME_BYTES})")
    body = read_exact(length)
    if len(body) != length:
        raise EOFError("Truncated IPC frame body")
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IPCValidationError(f"Malformed JSON in IPC frame: {exc}") from exc
    if not isinstance(parsed, dict):
        raise IPCValidationError("Decoded IPC frame must be a JSON object")
    return parsed
