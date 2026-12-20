from __future__ import annotations
import ctypes
import json
import os
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET
import httpx

CLDR_URL = "https://raw.githubusercontent.com/unicode-org/cldr/main/common/supplemental/windowsZones.xml"
STATE_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Veil"
STATE_FILE = STATE_DIR / "state.json"
CLDR_CACHE = STATE_DIR / "windowsZones.xml"

FALLBACK_IANA_TO_WIN = {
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
    "Europe/Prague": "Central Europe Standard Time",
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
}


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run_tzutil(*args: str) -> str:
    res = subprocess.run(
        ["tzutil", *args],
        capture_output=True,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or res.stdout.strip() or f"tzutil exited {res.returncode}")
    return res.stdout.strip()


def get_current_windows_tz() -> str:
    return _run_tzutil("/g")


def _load_cldr_map(proxy: str | None = None) -> dict[tuple[str, str], str]:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    if not CLDR_CACHE.exists():
        try:
            with httpx.Client(timeout=8.0, proxy=proxy or None, follow_redirects=True) as client:
                resp = client.get(CLDR_URL)
                resp.raise_for_status()
                CLDR_CACHE.write_bytes(resp.content)
        except Exception:
            return {}

    mapping: dict[tuple[str, str], str] = {}
    try:
        root = ET.parse(CLDR_CACHE).getroot()
        for mz in root.findall(".//mapZone"):
            win_id = mz.attrib.get("other", "")
            territory = mz.attrib.get("territory", "")
            iana_list = mz.attrib.get("type", "").split()
            for iana in iana_list:
                mapping[(iana, territory)] = win_id
                mapping.setdefault((iana, "*"), win_id)
    except Exception:
        return {}
    return mapping


def iana_to_windows_tz(iana_id: str, country_code: str = "", proxy: str | None = None) -> str | None:
    if not iana_id:
        return None
    cldr = _load_cldr_map(proxy=proxy)
    cc = country_code.upper()
    if (iana_id, cc) in cldr:
        return cldr[(iana_id, cc)]
    if (iana_id, "001") in cldr:
        return cldr[(iana_id, "001")]
    if (iana_id, "*") in cldr:
        return cldr[(iana_id, "*")]
    return FALLBACK_IANA_TO_WIN.get(iana_id)


def _read_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def _write_state(data: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def backup_original_tz() -> str:
    state = _read_state()
    if "original_tz" not in state:
        current = get_current_windows_tz()
        state["original_tz"] = current
        _write_state(state)
    return state["original_tz"]


def apply_windows_tz(win_tz_id: str) -> str:
    if not is_admin():
        raise PermissionError("Administrator privileges required to change Windows timezone.")
    backup_original_tz()
    current = get_current_windows_tz()
    if current != win_tz_id:
        _run_tzutil("/s", win_tz_id)
    return get_current_windows_tz()


def restore_original_tz() -> str | None:
    state = _read_state()
    original = state.get("original_tz")
    if not original:
        return None
    if not is_admin():
        raise PermissionError("Administrator privileges required to restore Windows timezone.")
    _run_tzutil("/s", original)
    state.pop("original_tz", None)
    _write_state(state)
    return get_current_windows_tz()