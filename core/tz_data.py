"""Pure-Python IANA & CLDR timezone helpers (zero OS-specific imports)."""

from __future__ import annotations

import json
from datetime import datetime
from functools import lru_cache
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

from core.paths import resource_path

FALLBACK_IANA_TO_WIN: dict[str, str] = {
    "America/New_York": "Eastern Standard Time",
    "America/Toronto": "Eastern Standard Time",
    "America/Chicago": "Central Standard Time",
    "America/Denver": "Mountain Standard Time",
    "America/Los_Angeles": "Pacific Standard Time",
    "America/Vancouver": "Pacific Standard Time",
    "Europe/London": "GMT Standard Time",
    "Europe/Dublin": "GMT Standard Time",
    "Europe/Berlin": "W. Europe Standard Time",
    "Europe/Amsterdam": "W. Europe Standard Time",
    "Europe/Stockholm": "W. Europe Standard Time",
    "Europe/Zurich": "W. Europe Standard Time",
    "Europe/Vienna": "W. Europe Standard Time",
    "Europe/Rome": "W. Europe Standard Time",
    "Europe/Paris": "Romance Standard Time",
    "Europe/Madrid": "Romance Standard Time",
    "Europe/Brussels": "Romance Standard Time",
    "Europe/Warsaw": "Central European Standard Time",
    "Europe/Prague": "Central European Standard Time",
    "Europe/Helsinki": "FLE Standard Time",
    "Europe/Bucharest": "GTB Standard Time",
    "Europe/Istanbul": "Turkey Standard Time",
    "Asia/Dubai": "Arabian Standard Time",
    "Asia/Singapore": "Singapore Standard Time",
    "Asia/Tokyo": "Tokyo Standard Time",
    "Asia/Seoul": "Korea Standard Time",
    "Asia/Hong_Kong": "China Standard Time",
    "Asia/Tehran": "Iran Standard Time",
    "Australia/Sydney": "AUS Eastern Standard Time",
    "UTC": "UTC",
    "Etc/UTC": "UTC",
}

IANA_ALIASES: dict[str, str] = {
    "UTC": "Etc/UTC",
    "GMT": "Etc/UTC",
    "Asia/Kolkata": "Asia/Calcutta",
    "Europe/Kyiv": "Europe/Kiev",
    "Asia/Ho_Chi_Minh": "Asia/Saigon",
    "Asia/Kathmandu": "Asia/Katmandu",
    "America/Nuuk": "America/Godthab",
    "Asia/Yangon": "Asia/Rangoon",
    "Pacific/Chuuk": "Pacific/Truk",
    "Pacific/Pohnpei": "Pacific/Ponape",
}


@lru_cache(maxsize=1)
def load_bundled_cldr_map() -> tuple[dict[str, str], dict[str, str]]:
    """Load bundled static assets/windows_zones.json into memory (zero network or XML parsing)."""
    zones_file = resource_path("assets/windows_zones.json")
    if not zones_file.exists():
        return {}, {}
    try:
        raw: dict[str, Any] = json.loads(zones_file.read_text(encoding="utf-8"))
        by_terr = raw.get("by_iana_territory")
        by_def = raw.get("by_iana_default")
        if isinstance(by_terr, dict) and isinstance(by_def, dict):
            return (
                {str(k): str(v) for k, v in by_terr.items()},
                {str(k): str(v) for k, v in by_def.items()},
            )
    except (OSError, json.JSONDecodeError, TypeError):
        return {}, {}
    return {}, {}


@lru_cache(maxsize=1)
def _cached_iana_zones() -> frozenset[str]:
    return frozenset(available_timezones())


def is_valid_iana_tz(tz_id: str) -> bool:
    """Validate that tz_id is a safe canonical IANA timezone name."""
    if (
        not isinstance(tz_id, str)
        or not tz_id.strip()
        or tz_id != tz_id.strip()
        or len(tz_id) > 128
        or tz_id.startswith("/")
        or ".." in tz_id
        or "\\" in tz_id
        or any(ord(c) < 32 for c in tz_id)
    ):
        return False
    zones = _cached_iana_zones()
    if zones:
        return tz_id in zones
    try:
        ZoneInfo(tz_id)
        return True
    except (ZoneInfoNotFoundError, KeyError, ValueError):
        return False


def iana_to_windows_tz(iana_id: str, country_code: str = "") -> str | None:
    """Map an IANA timezone ID (and optional ISO-3166 country code) to a Windows TimeZone ID."""
    if not iana_id:
        return None
    by_territory, by_default = load_bundled_cldr_map()
    cc = country_code.strip().upper()
    candidates = [iana_id]
    alias = IANA_ALIASES.get(iana_id)
    if alias:
        candidates.append(alias)
    for zone in candidates:
        if cc and f"{zone}|{cc}" in by_territory:
            return by_territory[f"{zone}|{cc}"]
        if f"{zone}|001" in by_territory:
            return by_territory[f"{zone}|001"]
        if zone in by_default:
            return by_default[zone]
        if zone in FALLBACK_IANA_TO_WIN:
            return FALLBACK_IANA_TO_WIN[zone]
    return None


def windows_tz_to_sample_iana(win_tz_id: str) -> str | None:
    """Map a Windows TimeZone ID back to its canonical (|001) representative IANA timezone ID."""
    if not win_tz_id:
        return None
    by_terr, by_def = load_bundled_cldr_map()
    for key, mapped in by_terr.items():
        if mapped == win_tz_id and key.endswith("|001"):
            return key[:-4]
    for iana, mapped in by_def.items():
        if mapped == win_tz_id:
            return iana
    for iana, mapped in FALLBACK_IANA_TO_WIN.items():
        if mapped == win_tz_id:
            return iana
    return None


def effective_utc_offset_minutes(iana_tz: str) -> int | None:
    """Return the current effective UTC offset (including DST) in minutes for an IANA timezone."""
    if not iana_tz or not is_valid_iana_tz(iana_tz):
        return None
    try:
        offset = datetime.now(ZoneInfo(iana_tz)).utcoffset()
    except (ZoneInfoNotFoundError, KeyError, ValueError):
        return None
    if offset is None:
        return None
    return int(offset.total_seconds() // 60)
