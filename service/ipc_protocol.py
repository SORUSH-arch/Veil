"""Allowlisted length-prefixed JSON-RPC protocol for VeilTray <-> VeilService IPC."""

from __future__ import annotations

import ipaddress
import json
import struct
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Any

PIPE_NAME = r"\\.\pipe\VeilService.v1"
MAX_IPC_FRAME_BYTES = 65_536

ALLOWED_METHODS: frozenset[str] = frozenset(
    {
        "get_status",
        "sync_timezone",
        "restore_timezone",
        "set_hosts_blocker",
        "set_browser_policies",
        "set_smhnr",
        "set_location_guard",
        "set_webrtc_udp_block",
        "set_ipv6_guard",
        "set_kill_switch",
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


def _validate_abs_exe_paths(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        raise IPCValidationError("vpn_app_paths must be a list of strings")
    if len(raw) > 16:
        raise IPCValidationError("vpn_app_paths exceeds maximum of 16 entries")
    validated: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise IPCValidationError("Each vpn_app_paths entry must be a non-empty string")
        cleaned = item.strip()
        if any(ord(c) < 32 for c in cleaned) or ".." in cleaned:
            raise IPCValidationError(f"Invalid path characters in vpn_app_paths: {cleaned!r}")
        p = PureWindowsPath(cleaned)
        if not p.is_absolute() or p.suffix.lower() != ".exe":
            raise IPCValidationError(
                f"vpn_app_paths entries must be absolute .exe paths: {cleaned!r}"
            )
        validated.append(str(p))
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


def validate_rpc_request(raw: Any) -> RPCRequest:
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
    ):
        _require_keys(params, allowed=frozenset())

    elif method == "sync_timezone":
        _require_keys(params, allowed=frozenset({"win_tz_id"}))
        tz_id = params.get("win_tz_id")
        if (
            not isinstance(tz_id, str)
            or not tz_id.strip()
            or len(tz_id) > 128
            or tz_id.startswith("/")
            or any(ord(c) < 32 for c in tz_id)
        ):
            raise IPCValidationError(f"Invalid win_tz_id: {tz_id!r}")
        clean["win_tz_id"] = tz_id.strip()

    elif method in ("set_hosts_blocker", "set_smhnr", "set_webrtc_udp_block"):
        _require_keys(params, allowed=frozenset({"enabled"}))
        clean["enabled"] = _require_bool(params, "enabled")

    elif method == "set_location_guard":
        _require_keys(params, allowed=frozenset({"enabled", "disable_tzautoupdate"}))
        clean["enabled"] = _require_bool(params, "enabled")
        clean["disable_tzautoupdate"] = _require_bool(params, "disable_tzautoupdate", default=False)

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
        _require_keys(params, allowed=frozenset({"enabled", "allow_tunneled_v6", "vpn_luid"}))
        clean["enabled"] = _require_bool(params, "enabled")
        clean["allow_tunneled_v6"] = _require_bool(params, "allow_tunneled_v6", default=True)
        vpn_luid = params.get("vpn_luid")
        if vpn_luid is not None:
            luid_int = _require_strict_int(vpn_luid, "vpn_luid")
            if luid_int < 0:
                raise IPCValidationError("vpn_luid must be non-negative")
            clean["vpn_luid"] = luid_int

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
                    "vpn_app_paths",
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
        if vpn_luid is not None:
            luid_int = _require_strict_int(vpn_luid, "vpn_luid")
            if luid_int < 0:
                raise IPCValidationError("vpn_luid must be non-negative")
            clean["vpn_luid"] = luid_int
        if "vpn_app_paths" in params and params["vpn_app_paths"] is not None:
            clean["vpn_app_paths"] = _validate_abs_exe_paths(params["vpn_app_paths"])
        if "mode" in params:
            mode = params["mode"]
            if mode not in ("tunnel", "proxy_app_allowlist"):
                raise IPCValidationError(f"Invalid kill switch mode: {mode!r}")
            clean["mode"] = mode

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
