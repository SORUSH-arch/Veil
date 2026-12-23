"""Mozilla Guardian proxy-pass client, Remote Settings serverlist, Fastly fallback & RTT probing."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import functools
import ipaddress
import json
import socket
import ssl
import time
from pathlib import Path
from typing import Any

import httpx

from core.paths import get_user_data_dir
from core.vpn.models import FREE_LOCATION_CODES, ProxyPass, QuotaUsage, VpnLocation, VpnServer


@functools.lru_cache(maxsize=8)
def get_vpn_ssl_context(alpn: tuple[str, ...] = ("http/1.1",)) -> ssl.SSLContext:
    """Return a cached verifying SSLContext backed by Mozilla's certifi CA bundle.

    Fastly's *.m1.fastly-masque.net servers chain to GlobalSign GCC E46 OV TLS CA 2025,
    whose root is present in certifi/Mozilla NSS even when Windows' local cert store has
    not cached it yet.
    """
    cafile: str | None = None
    with contextlib.suppress(ImportError):
        import certifi

        cafile = certifi.where()
    ctx = ssl.create_default_context(cafile=cafile)
    if alpn:
        ctx.set_alpn_protocols(list(alpn))
    return ctx


GUARDIAN_HOST = "vpn.mozilla.org"
GUARDIAN_BASE_URL = f"https://{GUARDIAN_HOST}"
SERVERLIST_URL = "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records"

# Fastly 146.75.0.0/16 -> 151.101.{1,65,129,193}.<last> anycast fallback for restricted networks.
_FASTLY_ANYCAST_PREFIXES: tuple[str, ...] = (
    "151.101.1.",
    "151.101.65.",
    "151.101.129.",
    "151.101.193.",
)
_MOZILLA_DOMAINS: tuple[str, ...] = ("firefox.com", "mozilla.org", "mozilla.com", "mozilla.net")

# Static fallback free server catalog used if Remote Settings is temporarily unreachable.
FALLBACK_LOCATIONS: tuple[VpnLocation, ...] = (
    VpnLocation(
        code="REC",
        name="Nearest Hub (Anycast)",
        servers=(VpnServer(hostname="p.m1.fastly-masque.net", port=2499, country_code="REC"),),
        free=True,
    ),
    VpnLocation(
        code="US",
        name="United States",
        servers=(VpnServer(hostname="us.m1.fastly-masque.net", port=2499, country_code="US"),),
        free=True,
    ),
    VpnLocation(
        code="DE",
        name="Germany",
        servers=(VpnServer(hostname="muc139.m1.fastly-masque.net", port=2499, country_code="DE"),),
        free=True,
    ),
    VpnLocation(
        code="JP",
        name="Japan",
        servers=(VpnServer(hostname="rjtf770.m1.fastly-masque.net", port=2499, country_code="JP"),),
        free=True,
    ),
    VpnLocation(
        code="AU",
        name="Australia",
        servers=(VpnServer(hostname="ysbk106.m1.fastly-masque.net", port=2499, country_code="AU"),),
        free=True,
    ),
    VpnLocation(
        code="AR",
        name="Argentina",
        servers=(VpnServer(hostname="eze223.m1.fastly-masque.net", port=2499, country_code="AR"),),
        free=True,
    ),
    VpnLocation(
        code="ZA",
        name="South Africa",
        servers=(VpnServer(hostname="faor73.m1.fastly-masque.net", port=2499, country_code="ZA"),),
        free=True,
    ),
)


class GuardianError(RuntimeError):
    """Raised on non-200 or blocked responses from Mozilla Guardian."""

    def __init__(
        self, message: str, *, status: int | None = None, region_blocked: bool = False
    ) -> None:
        super().__init__(message)
        self.status = status
        self.region_blocked = region_blocked


def fastly_fallback_ips(ip_addr: str) -> list[str]:
    """Return Fastly 151.101.* anycast alternatives for a Fastly 146.75.* or 151.101.* IPv4."""
    try:
        parsed = ipaddress.IPv4Address(ip_addr.strip())
    except ValueError:
        return []
    text = str(parsed)
    if not (text.startswith("146.75.") or text.startswith("151.101.")):
        return []
    last_octet = text.rsplit(".", 1)[-1]
    out: list[str] = []
    for prefix in _FASTLY_ANYCAST_PREFIXES:
        cand = f"{prefix}{last_octet}"
        if cand != text:
            out.append(cand)
    return out


def is_mozilla_host(hostname: str) -> bool:
    low = hostname.strip().lower().rstrip(".")
    return any(low == d or low.endswith("." + d) for d in _MOZILLA_DOMAINS)


def resolve_with_fastly_fallback(hostname: str) -> list[str]:
    """Resolve IPv4 addresses for hostname, appending Fastly anycast fallbacks for Mozilla hosts."""
    try:
        ipaddress.ip_address(hostname)
        return [hostname]
    except ValueError:
        pass
    found: list[str] = []
    with contextlib.suppress(OSError):
        infos = socket.getaddrinfo(hostname, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
        for info in infos:
            addr = str(info[4][0])
            if addr not in found:
                found.append(addr)
    if is_mozilla_host(hostname):
        extras: list[str] = []
        for addr in found:
            for alt in fastly_fallback_ips(addr):
                if alt not in found and alt not in extras:
                    extras.append(alt)
        found.extend(extras)
    return found


def parse_jwt_times(jwt_token: str) -> tuple[float, float]:
    """Extract (nbf, exp) epoch seconds from an unverified JWT payload for rotation scheduling."""
    parts = jwt_token.split(".")
    now = time.time()
    if len(parts) < 2:
        return now, now + 600.0
    payload_b64 = parts[1]
    padding = "=" * (-len(payload_b64) % 4)
    try:
        decoded = base64.urlsafe_b64decode(payload_b64 + padding)
        obj = json.loads(decoded.decode("utf-8"))
        if isinstance(obj, dict):
            nbf_raw = obj.get("nbf", obj.get("iat", now))
            exp_raw = obj.get("exp")
            nbf = float(nbf_raw) if isinstance(nbf_raw, (int, float)) else now
            exp = float(exp_raw) if isinstance(exp_raw, (int, float)) else (nbf + 600.0)
            if exp > nbf:
                return nbf, exp
    except (ValueError, UnicodeDecodeError):
        pass
    return now, now + 600.0


def parse_usage_headers(headers: httpx.Headers | dict[str, str]) -> QuotaUsage | None:
    """Parse Mozilla Guardian monthly bandwidth quota headers (case-insensitive)."""
    low = {k.lower(): v for k, v in headers.items()}
    rem_raw = low.get("x-quota-remaining") or low.get("x-bandwidth-remaining")
    lim_raw = low.get("x-quota-limit") or low.get("x-bandwidth-limit")
    if rem_raw is None or lim_raw is None:
        return None
    try:
        rem = max(0, int(rem_raw.strip()))
        lim = max(0, int(lim_raw.strip()))
    except ValueError:
        return None
    if lim <= 0:
        return None
    reset_iso = (low.get("x-quota-reset") or low.get("x-bandwidth-reset") or "").strip()
    return QuotaUsage(remaining_bytes=min(rem, lim), limit_bytes=lim, reset_iso=reset_iso)


def _guardian_status_message(status: int) -> str:
    return {
        401: "Mozilla login rejected (token invalid or expired)",
        403: "Account not entitled to Firefox VPN (enable IP Protection once in Firefox)",
        429: "Monthly free VPN data quota exceeded (50 GB/month)",
        451: "Firefox VPN is not offered in this region — configure a Cloudflare Bridge",
    }.get(status, f"Guardian error (HTTP {status})")


class GuardianClient:
    """Client for Mozilla Guardian proxy passes, quota usage, and account entitlement."""

    def __init__(
        self,
        *,
        base_url: str = GUARDIAN_BASE_URL,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 12.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._transport = transport
        self.timeout = timeout
        self._refused_token: str | None = None

    def mark_pass_refused(self, token: str) -> None:
        """Mark a proxy pass JWT as refused by Fastly so it rotates immediately."""
        self._refused_token = token

    def should_rotate(self, proxy_pass: ProxyPass, *, now: float | None = None) -> bool:
        t = time.time() if now is None else now
        return proxy_pass.token == self._refused_token or proxy_pass.should_rotate(t)

    def _request(
        self,
        method: str,
        path: str,
        access_token: str,
        *,
        proxy_url: str | None = None,
    ) -> httpx.Response:
        kwargs: dict[str, Any] = {
            "timeout": self.timeout,
            "trust_env": False,
            "follow_redirects": False,
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        elif proxy_url:
            kwargs["proxy"] = proxy_url

        url = f"{self.base_url}{path}"
        try:
            with httpx.Client(**kwargs) as client:
                return client.request(
                    method,
                    url,
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                    },
                )
        except httpx.HTTPError as exc:
            raise GuardianError(
                f"Cannot reach Mozilla Guardian ({exc}). "
                "If blocked on your network, add a Cloudflare Bridge."
            ) from exc

    def fetch_pass(
        self,
        access_token: str,
        *,
        proxy_url: str | None = None,
    ) -> tuple[ProxyPass, QuotaUsage | None]:
        """Fetch a fresh ~10-minute JWT proxy pass and current quota usage."""
        resp = self._request("GET", "/api/v1/fpn/token", access_token, proxy_url=proxy_url)
        usage = parse_usage_headers(resp.headers)
        if resp.status_code != 200:
            raise GuardianError(
                _guardian_status_message(resp.status_code),
                status=resp.status_code,
                region_blocked=(resp.status_code == 451),
            )
        try:
            data = resp.json()
        except ValueError as exc:
            raise GuardianError("Guardian returned invalid JSON for proxy pass.") from exc
        token = data.get("token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token.strip():
            raise GuardianError("Guardian response did not include a proxy pass token.")

        nbf, exp = parse_jwt_times(token)
        # Anchor lifetime to local clock to avoid false expiry under clock skew.
        now = time.time()
        lifetime = max(60.0, exp - nbf)
        return ProxyPass(token=token.strip(), not_before=now, expires_at=now + lifetime), usage

    def fetch_usage(
        self,
        access_token: str,
        *,
        proxy_url: str | None = None,
    ) -> QuotaUsage | None:
        resp = self._request("HEAD", "/api/v1/fpn/token", access_token, proxy_url=proxy_url)
        if resp.status_code != 200:
            return None
        return parse_usage_headers(resp.headers)

    def fetch_entitlement(
        self,
        access_token: str,
        *,
        proxy_url: str | None = None,
    ) -> dict[str, Any] | None:
        resp = self._request("GET", "/api/v1/fpn/status", access_token, proxy_url=proxy_url)
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            raise GuardianError(
                _guardian_status_message(resp.status_code),
                status=resp.status_code,
                region_blocked=(resp.status_code == 451),
            )
        data = resp.json()
        if not isinstance(data, dict):
            return None
        return {
            "subscribed": bool(data.get("subscribed", False)),
            "uid": int(data.get("uid", 0) or 0),
            "max_bytes": int(data.get("maxBytes", 0) or 0),
            "limited_bandwidth": bool(data.get("limited_bandwidth", True)),
        }


def parse_serverlist_records(payload: dict[str, Any]) -> list[VpnLocation]:
    """Parse Mozilla Remote Settings vpn-serverlist JSON into VpnLocation objects."""
    records = payload.get("data")
    if not isinstance(records, list):
        return []

    by_code: dict[str, tuple[str, list[VpnServer], bool]] = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        code = str(rec.get("code") or rec.get("country_code") or "").strip().upper()
        if not code:
            continue
        name = str(rec.get("name") or rec.get("country") or code).strip()
        if code == "REC":
            name = "Nearest Hub (Anycast)"
        is_free = (
            True
            if code == "REC"
            else (
                (not bool(rec["locked"]))
                if isinstance(rec.get("locked"), bool)
                else (code in FREE_LOCATION_CODES)
            )
        )

        servers_out: list[VpnServer] = []
        cities = rec.get("cities")
        if isinstance(cities, list):
            for city_obj in cities:
                if not isinstance(city_obj, dict):
                    continue
                city_name = str(city_obj.get("name") or "").strip()
                raw_servers = city_obj.get("servers")
                if isinstance(raw_servers, list):
                    for s in raw_servers:
                        srv = _parse_server_entry(s, city=city_name, country_code=code)
                        if srv is not None:
                            servers_out.append(srv)
        raw_top = rec.get("servers")
        if isinstance(raw_top, list):
            for s in raw_top:
                srv = _parse_server_entry(s, city="", country_code=code)
                if srv is not None:
                    servers_out.append(srv)

        if not servers_out:
            continue
        if code in by_code:
            existing_name, existing_list, existing_free = by_code[code]
            existing_hosts = {(x.hostname, x.port) for x in existing_list}
            for srv in servers_out:
                if (srv.hostname, srv.port) not in existing_hosts:
                    existing_list.append(srv)
            by_code[code] = (existing_name, existing_list, existing_free or is_free)
        else:
            by_code[code] = (name, servers_out, is_free)

    locations: list[VpnLocation] = []
    for code, (name, servers, is_free) in by_code.items():
        non_quarantined = [s for s in servers if not s.quarantined] or servers
        locations.append(
            VpnLocation(
                code=code,
                name=name,
                servers=tuple(non_quarantined),
                free=is_free,
            )
        )

    # Sort: REC first, then free locations alphabetically, then paid locations alphabetically.
    locations.sort(key=lambda loc: (0 if loc.code == "REC" else (1 if loc.free else 2), loc.name))
    return locations


def _parse_server_entry(raw: Any, *, city: str, country_code: str) -> VpnServer | None:
    if not isinstance(raw, dict):
        return None
    host = str(raw.get("hostname") or raw.get("host") or "").strip()
    if not host:
        return None
    port = int(raw.get("port", 443) or 443)
    if not (1 <= port <= 65535):
        port = 443
    quarantined = bool(raw.get("quarantined", False))
    return VpnServer(
        hostname=host,
        port=port,
        quarantined=quarantined,
        city=city,
        country_code=country_code,
    )


class ServerListClient:
    """Fetches, caches, and probes Mozilla Remote Settings VPN locations."""

    def __init__(
        self,
        *,
        url: str = SERVERLIST_URL,
        cache_path: Path | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.url = url
        self.cache_path = (
            cache_path if cache_path is not None else (get_user_data_dir() / "vpn_servers.json")
        )
        self._transport = transport
        self.timeout = timeout

    def fetch_locations(self, *, proxy_url: str | None = None) -> list[VpnLocation]:
        """Fetch live Remote Settings server list, falling back to cache or static defaults."""
        kwargs: dict[str, Any] = {
            "timeout": self.timeout,
            "trust_env": False,
            "follow_redirects": False,
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        elif proxy_url:
            kwargs["proxy"] = proxy_url

        try:
            with httpx.Client(**kwargs) as client:
                resp = client.get(self.url, headers={"Accept": "application/json"})
            if resp.status_code == 200:
                raw_json = resp.json()
                if isinstance(raw_json, dict):
                    parsed = parse_serverlist_records(raw_json)
                    if parsed:
                        self._save_cache(raw_json)
                        return parsed
        except (httpx.HTTPError, ValueError):
            pass

        cached = self._load_cache()
        if cached:
            return cached
        return list(FALLBACK_LOCATIONS)

    def _save_cache(self, payload: dict[str, Any]) -> None:
        with contextlib.suppress(OSError):
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(payload), encoding="utf-8")

    def _load_cache(self) -> list[VpnLocation]:
        if not self.cache_path.is_file():
            return []
        try:
            raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return parse_serverlist_records(raw)
        except (OSError, ValueError):
            pass
        return []


async def probe_server_tls_rtt(server: VpnServer, *, timeout_s: float = 6.0) -> int | None:
    """Measure zero-data TLS handshake RTT in milliseconds to a VPN server; None if blocked."""
    ssl_ctx = get_vpn_ssl_context(alpn=("http/1.1",))
    target_host = server.resolved_ip or server.hostname
    family = socket.AF_UNSPEC if ":" in target_host else socket.AF_INET
    t0 = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host=target_host,
                port=server.port,
                ssl=ssl_ctx,
                server_hostname=server.hostname,
                family=family,
            ),
            timeout=timeout_s,
        )
        rtt_ms = max(1, int((time.monotonic() - t0) * 1000))
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        del reader
        return rtt_ms
    except Exception:
        return None


async def probe_locations_concurrent(
    locations: list[VpnLocation],
    *,
    timeout_s: float = 6.0,
) -> list[VpnLocation]:
    """Concurrently probe locations via zero-data TLS handshakes and attach RTT/reachability."""

    async def _probe_one(loc: VpnLocation) -> VpnLocation:
        if not loc.servers:
            return loc
        rtt = await probe_server_tls_rtt(loc.servers[0], timeout_s=timeout_s)
        return VpnLocation(
            code=loc.code,
            name=loc.name,
            servers=loc.servers,
            free=loc.free,
            rtt_ms=rtt,
            reachable=(rtt is not None),
            via_bridge=loc.via_bridge,
        )

    results = await asyncio.gather(*(_probe_one(loc) for loc in locations))
    return list(results)
