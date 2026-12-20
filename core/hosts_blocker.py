from __future__ import annotations
import ctypes
import os
from pathlib import Path
import re
import subprocess
from core.win_timezone import STATE_DIR, is_admin

HOSTS_PATH = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
HOSTS_BACKUP = STATE_DIR / "hosts.backup"
START_MARKER = "# >>> VEIL-ADBLOCK-START"
END_MARKER = "# <<< VEIL-ADBLOCK-END"
FILE_ATTRIBUTE_NORMAL = 0x80

TRACKER_DOMAINS = [
    # Google Ads & Analytics
    "googleadservices.com",
    "www.googleadservices.com",
    "pagead2.googlesyndication.com",
    "tpc.googlesyndication.com",
    "adservice.google.com",
    "doubleclick.net",
    "ad.doubleclick.net",
    "stats.g.doubleclick.net",
    "cm.g.doubleclick.net",
    "google-analytics.com",
    "www.google-analytics.com",
    "ssl.google-analytics.com",
    "analytics.google.com",
    "googletagmanager.com",
    "www.googletagmanager.com",
    # Ad Networks & Trackers
    "scorecardresearch.com",
    "sb.scorecardresearch.com",
    "cdn.taboola.com",
    "trc.taboola.com",
    "widgets.outbrain.com",
    "log.outbrainimg.com",
    "static.criteo.net",
    "gum.criteo.com",
    "ib.adnxs.com",
    "acdn.adnxs.com",
    "pixel.advertising.com",
    "ads.pubmatic.com",
    "pixel.rubiconproject.com",
    "securepubads.g.doubleclick.net",
    "amazon-adsystem.com",
    "aax.amazon-adsystem.com",
    "c.amazon-adsystem.com",
    "bat.bing.com",
    "ads.yahoo.com",
    "analytics.yahoo.com",
    # Session Replay & Product Analytics
    "static.hotjar.com",
    "script.hotjar.com",
    "vars.hotjar.com",
    "api.mixpanel.com",
    "cdn.mxpnl.com",
    "api.segment.io",
    "cdn.segment.com",
    "api.amplitude.com",
    "cdn.amplitude.com",
    "rs.fullstory.com",
    "edge.fullstory.com",
    "clarity.ms",
    "www.clarity.ms",
    # Social & Browser Trackers
    "pixel.facebook.com",
    "an.facebook.com",
    "analytics.tiktok.com",
    "ads-api.twitter.com",
    "analytics.twitter.com",
    "px.ads.linkedin.com",
    "snap.licdn.com",
    "ct.pinterest.com",
    "telemetry.mozilla.org",
    "incoming.telemetry.mozilla.org",
]


def _make_hosts_writable() -> None:
    if HOSTS_PATH.exists():
        ctypes.windll.kernel32.SetFileAttributesW(str(HOSTS_PATH), FILE_ATTRIBUTE_NORMAL)


def _flush_dns() -> None:
    subprocess.run(
        ["ipconfig", "/flushdns"],
        capture_output=True,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )


def _strip_tardi_block(text: str) -> str:
    pattern = re.compile(
        rf"\r?\n?{re.escape(START_MARKER)}.*?{re.escape(END_MARKER)}\r?\n?",
        flags=re.DOTALL,
    )
    cleaned = re.sub(pattern, "\n", text)
    return cleaned.rstrip() + "\n"


def is_hosts_blocker_enabled() -> bool:
    try:
        return START_MARKER in HOSTS_PATH.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return False


def enable_hosts_blocker() -> int:
    if not is_admin():
        raise PermissionError("Administrator privileges required to modify Windows hosts file.")

    _make_hosts_writable()
    original = HOSTS_PATH.read_text(encoding="utf-8", errors="ignore") if HOSTS_PATH.exists() else ""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    if not HOSTS_BACKUP.exists() and START_MARKER not in original:
        HOSTS_BACKUP.write_text(original, encoding="utf-8")

    base = _strip_tardi_block(original)
    block_lines = [START_MARKER] + [f"0.0.0.0 {d}" for d in TRACKER_DOMAINS] + [END_MARKER]
    new_content = base + "\n" + "\n".join(block_lines) + "\n"

    try:
        HOSTS_PATH.write_text(new_content, encoding="utf-8")
    except PermissionError as exc:
        raise PermissionError(
            "Write blocked by Windows Security/Antivirus or NTFS lock on hosts. "
            "Check Controlled Folder Access / AV Hosts Protection."
        ) from exc

    _flush_dns()
    return len(TRACKER_DOMAINS)


def disable_hosts_blocker() -> None:
    if not is_admin():
        raise PermissionError("Administrator privileges required to modify Windows hosts file.")
    if not HOSTS_PATH.exists():
        return

    _make_hosts_writable()
    current = HOSTS_PATH.read_text(encoding="utf-8", errors="ignore")
    if START_MARKER not in current:
        return

    cleaned = _strip_tardi_block(current)
    HOSTS_PATH.write_text(cleaned, encoding="utf-8")
    _flush_dns()