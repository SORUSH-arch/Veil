"""Cross-platform 1-click Desktop <-> Android VPN pairing bundle codec (veil-pair:v1:...)."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any

from core.vpn.bridge import parse_bridge_url

PAIRING_PREFIX = "veil-pair:v1:"


@dataclass(frozen=True)
class PairingBundle:
    """Portable bundle transferring Mozilla Firefox VPN credentials + optional Bridge URL."""

    email: str | None = None
    session_token: str | None = None
    access_token: str | None = None
    access_expires_ms: int | None = None
    bridge_url: str | None = None


def _is_valid_session_hex(val: str) -> bool:
    return len(val) == 64 and all(c in "0123456789abcdefABCDEF" for c in val)


def _is_valid_jwt(val: str) -> bool:
    return val.count(".") == 2 and len(val) > 40 and not any(ch.isspace() for ch in val)


def encode_pairing_bundle(bundle: PairingBundle) -> str:
    """Serialize a PairingBundle into a compact veil-pair:v1:<base64url> transfer code."""
    payload: dict[str, Any] = {"v": 1}
    if bundle.email and bundle.email.strip():
        payload["email"] = bundle.email.strip()
    if bundle.session_token and bundle.session_token.strip():
        tok = bundle.session_token.strip().lower()
        if not _is_valid_session_hex(tok):
            raise ValueError("Invalid Mozilla session_token in pairing bundle.")
        payload["session_token"] = tok
    if bundle.access_token and bundle.access_token.strip():
        jwt = bundle.access_token.strip()
        if not _is_valid_jwt(jwt):
            raise ValueError("Invalid Mozilla access_token in pairing bundle.")
        payload["access_token"] = jwt
        if bundle.access_expires_ms is not None and bundle.access_expires_ms > 0:
            payload["access_expires_ms"] = int(bundle.access_expires_ms)
    if bundle.bridge_url and bundle.bridge_url.strip():
        norm = parse_bridge_url(bundle.bridge_url)
        if not norm:
            raise ValueError("Invalid Cloudflare Bridge URL in pairing bundle.")
        payload["bridge_url"] = norm

    if not any(k in payload for k in ("session_token", "access_token", "bridge_url")):
        raise ValueError("Pairing bundle must contain Mozilla credentials or a Bridge URL.")

    raw_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw_json).decode("ascii").rstrip("=")
    return f"{PAIRING_PREFIX}{encoded}"


def decode_pairing_bundle(raw: str) -> PairingBundle:
    """Decode and validate a veil-pair:v1:<base64url> transfer code."""
    cleaned = "".join(raw.split())
    if not cleaned.startswith(PAIRING_PREFIX):
        raise ValueError("Pairing code must start with 'veil-pair:v1:'.")
    b64_part = cleaned[len(PAIRING_PREFIX) :]
    if not b64_part:
        raise ValueError("Pairing code payload is empty.")
    pad = "=" * ((4 - len(b64_part) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(b64_part + pad)
        obj = json.loads(decoded.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Corrupted or invalid pairing code.") from exc

    if not isinstance(obj, dict) or obj.get("v") != 1:
        raise ValueError("Unsupported pairing code version.")

    email = obj.get("email")
    email_str = email.strip() if isinstance(email, str) and email.strip() else None

    session_raw = obj.get("session_token")
    session_str: str | None = None
    if isinstance(session_raw, str) and session_raw.strip():
        cand = session_raw.strip().lower()
        if not _is_valid_session_hex(cand):
            raise ValueError("Invalid session_token inside pairing code.")
        session_str = cand

    access_raw = obj.get("access_token")
    access_str: str | None = None
    if isinstance(access_raw, str) and access_raw.strip():
        cand = access_raw.strip()
        if not _is_valid_jwt(cand):
            raise ValueError("Invalid access_token inside pairing code.")
        access_str = cand

    exp_raw = obj.get("access_expires_ms")
    exp_ms: int | None = None
    if isinstance(exp_raw, int) and not isinstance(exp_raw, bool) and exp_raw > 0:
        exp_ms = exp_raw

    bridge_raw = obj.get("bridge_url")
    bridge_str: str | None = None
    if isinstance(bridge_raw, str) and bridge_raw.strip():
        norm = parse_bridge_url(bridge_raw)
        if not norm:
            raise ValueError("Invalid bridge_url inside pairing code.")
        bridge_str = norm

    if not (session_str or access_str or bridge_str):
        raise ValueError("Pairing code did not contain usable credentials or a Bridge URL.")

    return PairingBundle(
        email=email_str,
        session_token=session_str,
        access_token=access_str,
        access_expires_ms=exp_ms,
        bridge_url=bridge_str,
    )
