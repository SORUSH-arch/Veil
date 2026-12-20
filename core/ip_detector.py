"""HTTPS-only resilient Exit IP detector with 429 cooldowns, backoff, and strict validation."""

from __future__ import annotations

import ipaddress
import logging
import math
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo, available_timezones

import httpx

MAX_RESPONSE_BYTES = 65_536
DEFAULT_PROVIDER_ORDER: tuple[str, ...] = ("geojs", "ipwho", "ipapi", "ipinfo")
_VALID_IANA_ZONES: frozenset[str] = frozenset(available_timezones())

_BASE_COOLDOWN_SEC = 30.0
_MAX_COOLDOWN_SEC = 300.0
_MAX_RETRY_AFTER_SEC = 600.0


@dataclass(frozen=True)
class ExitInfo:
    ip: str
    country_code: str
    country_name: str
    city: str
    iana_tz: str
    utc_offset: str
    lat: float | None
    lon: float | None
    isp: str
    provider: str


@dataclass(frozen=True)
class ProviderHealth:
    name: str
    in_cooldown: bool
    cooldown_remaining_sec: float
    consecutive_failures: int
    last_error: str


def _parse_finite_coord(val: Any, *, min_val: float, max_val: float) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num) or not (min_val <= num <= max_val):
        return None
    return num


def _clean_str(val: Any, *, max_len: int = 128) -> str:
    if not isinstance(val, str):
        return ""
    cleaned = "".join(ch for ch in val if ord(ch) >= 32 and ch != "\x7f").strip()
    return cleaned[:max_len]


def _validate_ip(raw_ip: Any) -> str:
    if not isinstance(raw_ip, str):
        raise ValueError("Missing or non-string IP address")
    ip_str = raw_ip.strip()
    ipaddress.ip_address(ip_str)
    return ip_str


def _validate_country_code(raw_cc: Any) -> str:
    cc = _clean_str(raw_cc, max_len=8).upper()
    if len(cc) != 2 or not cc.isascii() or not cc.isalpha():
        return ""
    return cc


def _validate_iana_tz(raw_tz: Any) -> str:
    tz = _clean_str(raw_tz, max_len=64)
    if not tz or tz not in _VALID_IANA_ZONES:
        raise ValueError(f"Missing or invalid IANA timezone: {raw_tz!r}")
    return tz


def _offset_from_seconds(seconds: int | None) -> str:
    if seconds is None:
        return ""
    sign = "+" if seconds >= 0 else "-"
    total_mins = abs(int(seconds)) // 60
    hh, mm = divmod(total_mins, 60)
    return f"UTC{sign}{hh:02d}:{mm:02d}"


def _offset_from_iana(iana_tz: str) -> str:
    if not iana_tz:
        return ""
    try:
        off = datetime.now(ZoneInfo(iana_tz)).utcoffset()
        if off is not None:
            return _offset_from_seconds(int(off.total_seconds()))
    except (KeyError, ValueError):
        pass
    return ""


def _read_bounded_bytes(resp: httpx.Response, max_bytes: int = MAX_RESPONSE_BYTES) -> bytes:
    cl_header = resp.headers.get("content-length")
    if cl_header is not None:
        try:
            if int(cl_header) > max_bytes:
                raise ValueError(f"Response Content-Length exceeds {max_bytes} bytes")
        except ValueError as exc:
            if "exceeds" in str(exc):
                raise
    content = resp.content
    if len(content) > max_bytes:
        raise ValueError(f"Response body exceeds {max_bytes} bytes")
    return content


def _parse_json_dict(resp: httpx.Response) -> dict[str, Any]:
    raw = _read_bounded_bytes(resp)
    import json

    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object from provider, got {type(parsed).__name__}")
    return parsed


def _parse_retry_after(headers: httpx.Headers) -> float | None:
    raw = headers.get("retry-after")
    if not raw:
        return None
    try:
        sec = float(raw.strip())
    except ValueError:
        return None
    if not math.isfinite(sec) or sec <= 0:
        return None
    return min(sec, _MAX_RETRY_AFTER_SEC)


class ExitIPDetector:
    """HTTPS-only exit IP/geo detector with per-provider cooldowns and (proxy, adapter) caching."""

    def __init__(
        self,
        *,
        cache_ttl: float = 90.0,
        timeout: float = 4.5,
        trace_timeout: float = 2.5,
        provider_order: Sequence[str] = DEFAULT_PROVIDER_ORDER,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.cache_ttl = cache_ttl
        self.timeout = timeout
        self.trace_timeout = trace_timeout
        self.provider_order = tuple(provider_order) or DEFAULT_PROVIDER_ORDER
        self._transport = transport
        self._clock = clock

        self._cache: dict[tuple[str, str], tuple[ExitInfo, float]] = {}
        self._cooldown_until: dict[str, float] = {}
        self._failures: dict[str, int] = {}
        self._last_errors: dict[str, str] = {}
        self._rate_limited: bool = False

    @property
    def rate_limited(self) -> bool:
        return self._rate_limited

    def provider_health(self) -> list[ProviderHealth]:
        now = self._clock()
        out: list[ProviderHealth] = []
        for name in self.provider_order:
            until = self._cooldown_until.get(name, 0.0)
            rem = max(0.0, until - now)
            out.append(
                ProviderHealth(
                    name=name,
                    in_cooldown=rem > 0.0,
                    cooldown_remaining_sec=rem,
                    consecutive_failures=self._failures.get(name, 0),
                    last_error=self._last_errors.get(name, ""),
                )
            )
        return out

    def clear_cache(self) -> None:
        self._cache.clear()

    def _record_success(self, name: str) -> None:
        self._failures[name] = 0
        self._cooldown_until.pop(name, None)
        self._last_errors.pop(name, None)

    def _record_failure(
        self, name: str, exc: Exception, *, retry_after: float | None = None
    ) -> None:
        fails = self._failures.get(name, 0) + 1
        self._failures[name] = fails
        self._last_errors[name] = str(exc)
        if retry_after is not None:
            delay = retry_after
        else:
            delay = min(_BASE_COOLDOWN_SEC * (2 ** (fails - 1)), _MAX_COOLDOWN_SEC)
        self._cooldown_until[name] = self._clock() + delay

    def _make_client(self, proxy: str | None) -> httpx.Client:
        kwargs: dict[str, Any] = {
            "timeout": self.timeout,
            "follow_redirects": False,
            "trust_env": False,
            "headers": {"User-Agent": "Veil/2.0"},
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        elif proxy:
            kwargs["proxy"] = proxy
        return httpx.Client(**kwargs)

    def detect(
        self,
        *,
        proxy: str | None = None,
        adapter_key: str = "default",
        force: bool = False,
    ) -> ExitInfo:
        now = self._clock()
        cache_key = (proxy or "", adapter_key)
        cached_entry = self._cache.get(cache_key)
        if not force and cached_entry is not None:
            cached_info, cached_at = cached_entry
            if (now - cached_at) < self.cache_ttl:
                return cached_info

        provider_map: dict[str, Callable[[httpx.Client], ExitInfo]] = {
            "geojs": self._from_geojs,
            "ipwho": self._from_ipwho,
            "ipapi": self._from_ipapi,
            "ipinfo": self._from_ipinfo,
        }

        with self._make_client(proxy) as client:
            if not force and cached_entry is not None:
                cached_info, _ = cached_entry
                live_ip = self._check_ip_only(client)
                if live_ip and live_ip == cached_info.ip:
                    self._cache[cache_key] = (cached_info, self._clock())
                    self._rate_limited = False
                    return cached_info

            errors: list[str] = []
            saw_429 = False
            candidates = [name for name in self.provider_order if name in provider_map]
            # Try non-cooled providers first; if all are in cooldown on forced refresh, try oldest.
            ready = [n for n in candidates if self._cooldown_until.get(n, 0.0) <= now]
            if not ready and force:
                ready = sorted(candidates, key=lambda n: self._cooldown_until.get(n, 0.0))

            for name in ready:
                fn = provider_map[name]
                try:
                    info = fn(client)
                    self._record_success(name)
                    self._cache[cache_key] = (info, self._clock())
                    self._rate_limited = False
                    return info
                except httpx.HTTPStatusError as exc:
                    retry_after = (
                        _parse_retry_after(exc.response.headers)
                        if exc.response.status_code == 429
                        else None
                    )
                    if exc.response.status_code == 429:
                        saw_429 = True
                    self._record_failure(name, exc, retry_after=retry_after)
                    errors.append(f"{name}: HTTP {exc.response.status_code}")
                except Exception as exc:
                    self._record_failure(name, exc)
                    errors.append(f"{name}: {exc}")

        if not ready:
            self._rate_limited = True
            raise RuntimeError("All IP providers are currently in cooldown; retry shortly.")
        self._rate_limited = saw_429
        raise RuntimeError("All IP providers failed: " + " | ".join(errors))

    def _check_ip_only(self, client: httpx.Client) -> str | None:
        for url in ("https://1.1.1.1/cdn-cgi/trace", "https://cloudflare.com/cdn-cgi/trace"):
            try:
                r = client.get(url, timeout=self.trace_timeout)
                if r.status_code != 200:
                    continue
                body = _read_bounded_bytes(r).decode("utf-8", errors="replace")
                for line in body.splitlines():
                    if line.startswith("ip="):
                        return _validate_ip(line.split("=", 1)[1])
            except (httpx.HTTPError, ValueError, OSError) as exc:
                logging.getLogger(__name__).debug("Trace probe %s failed: %s", url, exc)
        return None

    def _from_geojs(self, client: httpx.Client) -> ExitInfo:
        r = client.get("https://get.geojs.io/v1/ip/geo.json")
        r.raise_for_status()
        d = _parse_json_dict(r)
        iana = _validate_iana_tz(d.get("timezone"))
        return ExitInfo(
            ip=_validate_ip(d.get("ip")),
            country_code=_validate_country_code(d.get("country_code")),
            country_name=_clean_str(d.get("country")),
            city=_clean_str(d.get("city")),
            iana_tz=iana,
            utc_offset=_offset_from_iana(iana),
            lat=_parse_finite_coord(d.get("latitude"), min_val=-90.0, max_val=90.0),
            lon=_parse_finite_coord(d.get("longitude"), min_val=-180.0, max_val=180.0),
            isp=_clean_str(d.get("organization_name") or d.get("organization")),
            provider="get.geojs.io",
        )

    def _from_ipwho(self, client: httpx.Client) -> ExitInfo:
        r = client.get("https://ipwho.is/")
        r.raise_for_status()
        d = _parse_json_dict(r)
        if not d.get("success", False):
            raise ValueError(_clean_str(d.get("message")) or "unsuccessful lookup")
        tz_raw = d.get("timezone")
        tz: dict[str, Any] = tz_raw if isinstance(tz_raw, dict) else {}
        conn_raw = d.get("connection")
        conn: dict[str, Any] = conn_raw if isinstance(conn_raw, dict) else {}
        iana = _validate_iana_tz(tz.get("id"))
        utc_raw = _clean_str(tz.get("utc"), max_len=16)
        return ExitInfo(
            ip=_validate_ip(d.get("ip")),
            country_code=_validate_country_code(d.get("country_code")),
            country_name=_clean_str(d.get("country")),
            city=_clean_str(d.get("city")),
            iana_tz=iana,
            utc_offset=utc_raw or _offset_from_iana(iana),
            lat=_parse_finite_coord(d.get("latitude"), min_val=-90.0, max_val=90.0),
            lon=_parse_finite_coord(d.get("longitude"), min_val=-180.0, max_val=180.0),
            isp=_clean_str(conn.get("isp") or conn.get("org")),
            provider="ipwho.is",
        )

    def _from_ipapi(self, client: httpx.Client) -> ExitInfo:
        r = client.get("https://ipapi.co/json/")
        r.raise_for_status()
        d = _parse_json_dict(r)
        if d.get("error"):
            raise ValueError(_clean_str(d.get("reason")) or "ipapi error")
        iana = _validate_iana_tz(d.get("timezone"))
        raw_offset = _clean_str(d.get("utc_offset"), max_len=16)
        utc_offset = (
            f"UTC{raw_offset[:3]}:{raw_offset[3:]}"
            if len(raw_offset) == 5 and raw_offset[0] in "+-"
            else _offset_from_iana(iana)
        )
        return ExitInfo(
            ip=_validate_ip(d.get("ip")),
            country_code=_validate_country_code(d.get("country_code")),
            country_name=_clean_str(d.get("country_name")),
            city=_clean_str(d.get("city")),
            iana_tz=iana,
            utc_offset=utc_offset,
            lat=_parse_finite_coord(d.get("latitude"), min_val=-90.0, max_val=90.0),
            lon=_parse_finite_coord(d.get("longitude"), min_val=-180.0, max_val=180.0),
            isp=_clean_str(d.get("org")),
            provider="ipapi.co",
        )

    def _from_ipinfo(self, client: httpx.Client) -> ExitInfo:
        r = client.get("https://ipinfo.io/json")
        r.raise_for_status()
        d = _parse_json_dict(r)
        iana = _validate_iana_tz(d.get("timezone"))
        lat: float | None = None
        lon: float | None = None
        loc_raw = d.get("loc")
        if isinstance(loc_raw, str) and "," in loc_raw:
            parts = loc_raw.split(",", 1)
            lat = _parse_finite_coord(parts[0], min_val=-90.0, max_val=90.0)
            lon = _parse_finite_coord(parts[1], min_val=-180.0, max_val=180.0)
        cc = _validate_country_code(d.get("country"))
        return ExitInfo(
            ip=_validate_ip(d.get("ip")),
            country_code=cc,
            country_name=cc,
            city=_clean_str(d.get("city")),
            iana_tz=iana,
            utc_offset=_offset_from_iana(iana),
            lat=lat,
            lon=lon,
            isp=_clean_str(d.get("org")),
            provider="ipinfo.io",
        )
