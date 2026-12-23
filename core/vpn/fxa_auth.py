"""Mozilla FxA onepw HKDF-SHA256 + HAWK OAuth authentication & 0600 token cache."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from core.paths import get_user_config_dir
from core.vpn.models import VpnAccount

FIREFOX_CLIENT_ID = "5882386c6d801776"
FXA_API_BASE = "https://api.accounts.firefox.com/v1"
VPN_OAUTH_SCOPE = "profile https://identity.mozilla.com/apps/vpn"
TOKEN_TTL_SECONDS = 86_400
_ONEPW_SESSION_INFO = b"identity.mozilla.com/picl/v1/sessionToken"


class FxaAuthError(RuntimeError):
    """Raised when Mozilla FxA rejects a session token or OAuth exchange fails."""

    def __init__(
        self, message: str, *, errno: int | None = None, status: int | None = None
    ) -> None:
        super().__init__(message)
        self.errno = errno
        self.status = status


@dataclass(frozen=True)
class HawkCredentials:
    token_id: str  # 64-char hex (first 32 bytes of HKDF)
    mac_key: bytes  # 32 raw bytes (last 32 bytes of HKDF)


@dataclass(frozen=True)
class CachedAccessToken:
    token: str
    expires_at: float  # epoch seconds

    def is_fresh(self, now: float | None = None, margin_s: float = 300.0) -> bool:
        t = time.time() if now is None else now
        return self.expires_at - t > margin_s

    def needs_background_refresh(self, now: float | None = None) -> bool:
        t = time.time() if now is None else now
        return (self.expires_at - t) < (TOKEN_TTL_SECONDS * 0.5)


def hkdf_sha256(ikm: bytes, *, salt: bytes = b"", info: bytes = b"", length: int = 64) -> bytes:
    """RFC 5869 HKDF-SHA256 using Python stdlib hmac/hashlib."""
    if length <= 0 or length > 255 * 32:
        raise ValueError(f"Invalid HKDF output length: {length}")
    actual_salt = salt if salt else (b"\x00" * 32)
    prk = hmac.new(actual_salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    prev = b""
    counter = 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(prev)
        counter += 1
    return bytes(okm[:length])


def derive_session_credentials(session_token_hex: str) -> HawkCredentials:
    """Derive FxA HAWK id & MAC key from a 32-byte hex sessionToken (onepw scheme)."""
    cleaned = session_token_hex.strip().lower()
    if len(cleaned) != 64 or any(c not in "0123456789abcdef" for c in cleaned):
        raise ValueError("FxA sessionToken must be a 64-character hex string (32 bytes)")
    ikm = bytes.fromhex(cleaned)
    derived = hkdf_sha256(ikm, salt=b"", info=_ONEPW_SESSION_INFO, length=64)
    return HawkCredentials(token_id=derived[:32].hex(), mac_key=derived[32:])


def build_hawk_header(
    method: str,
    url: str,
    creds: HawkCredentials,
    *,
    body: bytes | None = None,
    content_type: str = "application/json",
    ts: int | None = None,
    nonce: str | None = None,
) -> str:
    """Build a HAWK v1 Authorization header with optional SHA-256 payload hash."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    resource = parsed.path or "/"
    if parsed.query:
        resource = f"{resource}?{parsed.query}"

    timestamp = int(time.time()) if ts is None else int(ts)
    use_nonce = nonce if nonce is not None else secrets.token_hex(6)

    payload_hash = ""
    if body is not None:
        ct = content_type.split(";", 1)[0].strip().lower()
        normalized_payload = f"hawk.1.payload\n{ct}\n".encode() + body + b"\n"
        payload_hash = base64.b64encode(hashlib.sha256(normalized_payload).digest()).decode("ascii")

    normalized_header = (
        f"hawk.1.header\n"
        f"{timestamp}\n"
        f"{use_nonce}\n"
        f"{method.upper()}\n"
        f"{resource}\n"
        f"{host}\n"
        f"{port}\n"
        f"{payload_hash}\n"
        f"\n"
    ).encode()
    mac = base64.b64encode(
        hmac.new(creds.mac_key, normalized_header, hashlib.sha256).digest()
    ).decode("ascii")

    parts = [
        f'id="{creds.token_id}"',
        f'ts="{timestamp}"',
        f'nonce="{use_nonce}"',
    ]
    if payload_hash:
        parts.append(f'hash="{payload_hash}"')
    parts.append(f'mac="{mac}"')
    return "Hawk " + ", ".join(parts)


def _atomic_write_secret_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        with contextlib.suppress(OSError):
            os.chmod(path.parent, 0o700)
    raw = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.stem}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            if sys.platform != "win32":
                with contextlib.suppress(OSError):
                    os.fchmod(fh.fileno(), 0o600)
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        if sys.platform != "win32":
            with contextlib.suppress(OSError):
                os.chmod(path, 0o600)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _account_cache_key(session_token: str) -> str:
    return hashlib.sha256(session_token.encode("utf-8")).hexdigest()[:32]


class FxaTokenStore:
    """Secure 0600 on-disk store for saved account metadata and cached 24h access tokens."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path if path is not None else (get_user_config_dir() / "vpn_tokens.json")

    def _read_all(self) -> dict[str, Any]:
        if not self.path.is_file() or self.path.is_symlink():
            return {"tokens": {}, "account": None}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            pass
        return {"tokens": {}, "account": None}

    def get_cached_token(
        self, session_token: str, *, now: float | None = None
    ) -> CachedAccessToken | None:
        data = self._read_all()
        tokens = data.get("tokens")
        if not isinstance(tokens, dict):
            return None
        entry = tokens.get(_account_cache_key(session_token))
        if not isinstance(entry, dict):
            return None
        tok = entry.get("token")
        exp = entry.get("expires_at")
        if not isinstance(tok, str) or not isinstance(exp, (int, float)):
            return None
        cached = CachedAccessToken(token=tok, expires_at=float(exp))
        return cached if cached.is_fresh(now=now) else None

    def put_cached_token(self, session_token: str, cached: CachedAccessToken) -> None:
        data = self._read_all()
        tokens = data.get("tokens")
        if not isinstance(tokens, dict):
            tokens = {}
        now = time.time()
        # Prune expired tokens on every write.
        cleaned = {
            k: v
            for k, v in tokens.items()
            if isinstance(v, dict)
            and isinstance(v.get("expires_at"), (int, float))
            and float(v["expires_at"]) > now
        }
        cleaned[_account_cache_key(session_token)] = {
            "token": cached.token,
            "expires_at": cached.expires_at,
        }
        data["tokens"] = cleaned
        _atomic_write_secret_json(self.path, data)

    def clear_cached_token(self, session_token: str) -> None:
        data = self._read_all()
        tokens = data.get("tokens")
        if isinstance(tokens, dict):
            tokens.pop(_account_cache_key(session_token), None)
            data["tokens"] = tokens
            _atomic_write_secret_json(self.path, data)

    def save_account(self, account: VpnAccount | None) -> None:
        data = self._read_all()
        if account is None:
            data["account"] = None
        else:
            data["account"] = {
                "email": account.email,
                "uid": account.uid,
                "session_token": account.session_token,
                "static_access_token": account.static_access_token,
                "source": account.source,
                "profile_dir": account.profile_dir,
                "verified": account.verified,
            }
        _atomic_write_secret_json(self.path, data)

    def load_account(self) -> VpnAccount | None:
        data = self._read_all()
        raw = data.get("account")
        if not isinstance(raw, dict):
            return None
        acct = VpnAccount(
            email=raw.get("email") if isinstance(raw.get("email"), str) else None,
            uid=raw.get("uid") if isinstance(raw.get("uid"), str) else None,
            session_token=raw.get("session_token")
            if isinstance(raw.get("session_token"), str)
            else None,
            static_access_token=(
                raw.get("static_access_token")
                if isinstance(raw.get("static_access_token"), str)
                else None
            ),
            source=str(raw.get("source") or "imported"),
            profile_dir=raw.get("profile_dir") if isinstance(raw.get("profile_dir"), str) else None,
            verified=bool(raw.get("verified", True)),
        )
        return acct if acct.is_authenticated else None


class FxaAuthClient:
    """Mints and caches FxA VPN-scoped OAuth access tokens from a Mozilla sessionToken."""

    def __init__(
        self,
        *,
        token_store: FxaTokenStore | None = None,
        api_base: str = FXA_API_BASE,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 12.0,
    ) -> None:
        self.token_store = token_store if token_store is not None else FxaTokenStore()
        self.api_base = api_base.rstrip("/")
        self._transport = transport
        self.timeout = timeout

    def get_access_token(
        self,
        account: VpnAccount,
        *,
        proxy_url: str | None = None,
        force_refresh: bool = False,
    ) -> CachedAccessToken:
        """Return a valid 24h FxA OAuth access token for Guardian, refreshing if needed."""
        if account.static_access_token:
            return CachedAccessToken(
                token=account.static_access_token,
                expires_at=time.time() + TOKEN_TTL_SECONDS,
            )
        if not account.session_token:
            raise FxaAuthError("No Mozilla session token available. Please sign in first.")

        if not force_refresh:
            cached = self.token_store.get_cached_token(account.session_token)
            if cached is not None:
                return cached

        token = self._exchange_session_token(account.session_token, proxy_url=proxy_url)
        self.token_store.put_cached_token(account.session_token, token)
        return token

    def forget_token(self, account: VpnAccount) -> None:
        if account.session_token:
            self.token_store.clear_cached_token(account.session_token)

    def _exchange_session_token(
        self,
        session_token: str,
        *,
        proxy_url: str | None = None,
    ) -> CachedAccessToken:
        creds = derive_session_credentials(session_token)
        url = f"{self.api_base}/oauth/token"
        body_bytes = json.dumps(
            {
                "client_id": FIREFOX_CLIENT_ID,
                "grant_type": "fxa-credentials",
                "scope": VPN_OAUTH_SCOPE,
                "ttl": TOKEN_TTL_SECONDS,
            },
            separators=(",", ":"),
        ).encode("utf-8")

        ts_override: int | None = None
        for attempt in range(2):
            hawk = build_hawk_header(
                "POST",
                url,
                creds,
                body=body_bytes,
                content_type="application/json",
                ts=ts_override,
            )
            client_kwargs: dict[str, Any] = {
                "timeout": self.timeout,
                "trust_env": False,
                "follow_redirects": False,
            }
            if self._transport is not None:
                client_kwargs["transport"] = self._transport
            elif proxy_url:
                client_kwargs["proxy"] = proxy_url

            try:
                with httpx.Client(**client_kwargs) as client:
                    resp = client.post(
                        url,
                        content=body_bytes,
                        headers={
                            "Content-Type": "application/json",
                            "Authorization": hawk,
                        },
                    )
            except httpx.HTTPError as exc:
                raise FxaAuthError(f"Could not reach Mozilla account server: {exc}") from exc

            payload: dict[str, Any] = {}
            with contextlib.suppress(ValueError):
                parsed = resp.json()
                if isinstance(parsed, dict):
                    payload = parsed

            if resp.status_code == 200 and isinstance(payload.get("access_token"), str):
                ttl = int(payload.get("expires_in", TOKEN_TTL_SECONDS))
                return CachedAccessToken(
                    token=payload["access_token"],
                    expires_at=time.time() + max(60, ttl),
                )

            errno = payload.get("errno")
            if (
                errno == 111
                and attempt == 0
                and isinstance(payload.get("serverTime"), (int, float))
            ):
                ts_override = int(payload["serverTime"])
                continue
            if errno == 110:
                raise FxaAuthError(
                    "Mozilla session expired or signed out. "
                    "Please sign in to Firefox/Mozilla again.",
                    errno=110,
                    status=resp.status_code,
                )
            if resp.status_code == 406:
                raise FxaAuthError(
                    "Mozilla account server rejected the request (HTTP 406). "
                    "If on a restricted network or relay, configure a Cloudflare Bridge.",
                    errno=int(errno) if isinstance(errno, int) else None,
                    status=406,
                )
            msg = str(payload.get("message") or f"HTTP {resp.status_code}")
            raise FxaAuthError(
                f"Mozilla OAuth token exchange failed ({msg})",
                errno=int(errno) if isinstance(errno, int) else None,
                status=resp.status_code,
            )

        raise FxaAuthError("Mozilla OAuth token exchange failed after clock-skew retry.")
