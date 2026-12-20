from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime
import time
from zoneinfo import ZoneInfo
import httpx


@dataclass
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


def _to_float(val) -> float | None:
    if val is None:
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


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
    except Exception:
        pass
    return ""


class ExitIPDetector:
    def __init__(self, cache_ttl: float = 45.0, timeout: float = 7.5) -> None:
        self.cache_ttl = cache_ttl
        self.timeout = timeout
        self._cached: ExitInfo | None = None
        self._cached_at: float = 0.0

    def detect(self, proxy: str | None = None, force: bool = False) -> ExitInfo:
        now = time.monotonic()
        if not force and self._cached and (now - self._cached_at) < self.cache_ttl:
            return self._cached

        headers = {"User-Agent": "Veil/1.0"}
        with httpx.Client(
            timeout=self.timeout,
            proxy=proxy or None,
            follow_redirects=True,
            headers=headers,
        ) as client:
            # Fast IP-only check on background polls: skip geo APIs if exit IP is unchanged
            if not force and self._cached:
                live_ip = self._check_ip_only(client)
                if live_ip and live_ip == self._cached.ip:
                    self._cached_at = time.monotonic()
                    return self._cached

            errors: list[str] = []
            providers = (
                self._from_geojs,
                self._from_ipwho,
                self._from_ip_api,
                self._from_ipapi,
                self._from_ipinfo,
            )

            for fn in providers:
                try:
                    info = fn(client)
                    self._cached = info
                    self._cached_at = time.monotonic()
                    return info
                except Exception as exc:
                    errors.append(f"{fn.__name__}: {exc}")

        raise RuntimeError("All IP providers failed: " + " | ".join(errors))

    def _check_ip_only(self, client: httpx.Client) -> str | None:
        for url in ("https://1.1.1.1/cdn-cgi/trace", "https://cloudflare.com/cdn-cgi/trace"):
            try:
                r = client.get(url, timeout=3.0)
                if r.status_code == 200:
                    for line in r.text.splitlines():
                        if line.startswith("ip="):
                            return line.split("=", 1)[1].strip()
            except Exception:
                continue
        return None

    def _from_geojs(self, client: httpx.Client) -> ExitInfo:
        r = client.get("https://get.geojs.io/v1/ip/geo.json")
        r.raise_for_status()
        d = r.json()
        iana = d.get("timezone", "")
        return ExitInfo(
            ip=d["ip"],
            country_code=d.get("country_code", ""),
            country_name=d.get("country", ""),
            city=d.get("city", ""),
            iana_tz=iana,
            utc_offset=_offset_from_iana(iana),
            lat=_to_float(d.get("latitude")),
            lon=_to_float(d.get("longitude")),
            isp=d.get("organization_name") or d.get("organization") or "",
            provider="get.geojs.io",
        )

    def _from_ipwho(self, client: httpx.Client) -> ExitInfo:
        r = client.get("https://ipwho.is/")
        r.raise_for_status()
        d = r.json()
        if not d.get("success", False):
            raise ValueError(d.get("message", "unsuccessful lookup"))
        tz = d.get("timezone") or {}
        conn = d.get("connection") or {}
        return ExitInfo(
            ip=d["ip"],
            country_code=d.get("country_code", ""),
            country_name=d.get("country", ""),
            city=d.get("city", ""),
            iana_tz=tz.get("id", ""),
            utc_offset=tz.get("utc", ""),
            lat=_to_float(d.get("latitude")),
            lon=_to_float(d.get("longitude")),
            isp=conn.get("isp") or conn.get("org") or "",
            provider="ipwho.is",
        )

    def _from_ip_api(self, client: httpx.Client) -> ExitInfo:
        r = client.get(
            "http://ip-api.com/json/?fields=status,message,country,countryCode,city,lat,lon,timezone,offset,isp,org,query"
        )
        r.raise_for_status()
        d = r.json()
        if d.get("status") != "success":
            raise ValueError(d.get("message", "ip-api error"))
        return ExitInfo(
            ip=d["query"],
            country_code=d.get("countryCode", ""),
            country_name=d.get("country", ""),
            city=d.get("city", ""),
            iana_tz=d.get("timezone", ""),
            utc_offset=_offset_from_seconds(d.get("offset")),
            lat=_to_float(d.get("lat")),
            lon=_to_float(d.get("lon")),
            isp=d.get("isp") or d.get("org") or "",
            provider="ip-api.com",
        )

    def _from_ipapi(self, client: httpx.Client) -> ExitInfo:
        r = client.get("https://ipapi.co/json/")
        r.raise_for_status()
        d = r.json()
        if d.get("error"):
            raise ValueError(d.get("reason", "ipapi error"))
        raw_offset = d.get("utc_offset", "")
        utc_offset = f"UTC{raw_offset[:3]}:{raw_offset[3:]}" if len(raw_offset) == 5 else raw_offset
        return ExitInfo(
            ip=d["ip"],
            country_code=d.get("country_code", ""),
            country_name=d.get("country_name", ""),
            city=d.get("city", ""),
            iana_tz=d.get("timezone", ""),
            utc_offset=utc_offset,
            lat=_to_float(d.get("latitude")),
            lon=_to_float(d.get("longitude")),
            isp=d.get("org", ""),
            provider="ipapi.co",
        )

    def _from_ipinfo(self, client: httpx.Client) -> ExitInfo:
        r = client.get("https://ipinfo.io/json")
        r.raise_for_status()
        d = r.json()
        lat, lon = None, None
        if "," in d.get("loc", ""):
            parts = d["loc"].split(",", 1)
            lat, lon = _to_float(parts[0]), _to_float(parts[1])
        iana = d.get("timezone", "")
        return ExitInfo(
            ip=d["ip"],
            country_code=d.get("country", ""),
            country_name=d.get("country", ""),
            city=d.get("city", ""),
            iana_tz=iana,
            utc_offset=_offset_from_iana(iana),
            lat=lat,
            lon=lon,
            isp=d.get("org", ""),
            provider="ipinfo.io",
        )