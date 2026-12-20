"""Hardened marker-delimited Windows hosts blocker with IPv6 ::, reparse check, and ReplaceFileW."""

from __future__ import annotations

import contextlib
import os
import re
import tempfile
from pathlib import Path

from core.paths import get_service_state_file
from core.state_store import StateStore
from core.sys_utils import (
    FILE_ATTRIBUTE_READONLY,
    SecurityError,
    flush_dns_cache,
    get_file_attributes,
    get_system_directory,
    is_admin,
    is_reparse_point,
    replace_file_atomic,
    set_file_attributes,
)

LEGACY_START_MARKER = "# >>> VEIL-ADBLOCK-START"
LEGACY_END_MARKER = "# <<< VEIL-ADBLOCK-END"
START_MARKER = "# >>> VEIL START"
END_MARKER = "# <<< VEIL END"

TRACKER_DOMAINS: tuple[str, ...] = (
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
)


def get_hosts_path() -> Path:
    """Resolve Windows hosts path exclusively via GetSystemDirectoryW."""
    return get_system_directory() / "drivers" / "etc" / "hosts"


def _assert_safe_hosts_target(hosts_path: Path) -> None:
    if is_reparse_point(hosts_path.parent):
        raise SecurityError(f"Refusing to touch hosts: directory is a reparse point: {hosts_path}")
    if hosts_path.exists() and is_reparse_point(hosts_path):
        raise SecurityError(
            f"Refusing to touch hosts: target is a symlink/reparse point: {hosts_path}"
        )


def _detect_newline(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def strip_veil_blocks(text: str) -> str:
    """Strip both legacy VEIL-ADBLOCK-* and v2 VEIL * blocks, recovering truncated blocks."""
    newline = _detect_newline(text)
    cleaned = text
    for start, end in (
        (LEGACY_START_MARKER, LEGACY_END_MARKER),
        (START_MARKER, END_MARKER),
    ):
        paired = re.compile(
            rf"(?:\r?\n)?{re.escape(start)}.*?{re.escape(end)}(?:\r?\n)?",
            flags=re.DOTALL,
        )
        cleaned = re.sub(paired, newline, cleaned)
        # Recover truncated block where a crash left a start marker with no end marker.
        if start in cleaned:
            idx = cleaned.find(start)
            cleaned = cleaned[:idx]

    stripped = cleaned.rstrip("\r\n")
    return (stripped + newline) if stripped else ""


def _has_veil_marker(text: str) -> bool:
    return START_MARKER in text or LEGACY_START_MARKER in text


def is_hosts_blocker_enabled(*, hosts_path: Path | None = None) -> bool:
    """Return True if a Veil marker block is present in the hosts file."""
    target = hosts_path if hosts_path is not None else get_hosts_path()
    try:
        return _has_veil_marker(target.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return False


def _write_hosts_atomic(hosts_path: Path, content: str) -> None:
    _assert_safe_hosts_target(hosts_path)
    orig_attrs = get_file_attributes(hosts_path) if hosts_path.exists() else None
    cleared_readonly = False
    if orig_attrs is not None and (orig_attrs & FILE_ATTRIBUTE_READONLY):
        if not set_file_attributes(hosts_path, orig_attrs & ~FILE_ATTRIBUTE_READONLY):
            raise PermissionError(
                "Unable to clear read-only attribute on hosts file. "
                "Check Windows Security / Controlled Folder Access."
            )
        cleared_readonly = True

    hosts_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            dir=str(hosts_path.parent),
            prefix=".veil-hosts.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        replace_file_atomic(hosts_path, tmp_path)
        tmp_path = None
    except PermissionError as exc:
        raise PermissionError(
            "Write blocked by Windows Security/Antivirus or NTFS lock on hosts. "
            "Check Controlled Folder Access / AV Hosts Protection."
        ) from exc
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
        if cleared_readonly and orig_attrs is not None:
            set_file_attributes(hosts_path, orig_attrs)


def _get_store(store: StateStore | None) -> StateStore:
    return store if store is not None else StateStore(get_service_state_file())


def enable_hosts_blocker(
    *,
    hosts_path: Path | None = None,
    store: StateStore | None = None,
) -> int:
    """Write IPv4 (0.0.0.0) and IPv6 (::) tracker entries atomically and flush DNS."""
    if not is_admin():
        raise PermissionError("Administrator privileges required to modify Windows hosts file.")
    target = hosts_path if hosts_path is not None else get_hosts_path()
    _assert_safe_hosts_target(target)

    original = target.read_bytes().decode("utf-8", errors="replace") if target.exists() else ""
    newline = _detect_newline(original)
    base = strip_veil_blocks(original)

    block_lines = [START_MARKER]
    for domain in TRACKER_DOMAINS:
        block_lines.append(f"0.0.0.0 {domain}")
        block_lines.append(f":: {domain}")
    block_lines.append(END_MARKER)

    prefix = (base + newline) if base else ""
    new_content = prefix + newline.join(block_lines) + newline

    st = _get_store(store)
    st.record_apply(
        "hosts",
        {"had_veil_block": _has_veil_marker(original), "domain_count": len(TRACKER_DOMAINS)},
        veil_owned=True,
    )
    _write_hosts_atomic(target, new_content)
    flush_dns_cache()
    return len(TRACKER_DOMAINS)


def disable_hosts_blocker(
    *,
    hosts_path: Path | None = None,
    store: StateStore | None = None,
) -> None:
    """Remove all Veil hosts blocks atomically and flush DNS."""
    if not is_admin():
        raise PermissionError("Administrator privileges required to modify Windows hosts file.")
    target = hosts_path if hosts_path is not None else get_hosts_path()
    st = _get_store(store)
    if not target.exists():
        st.clear_after_restore("hosts")
        return

    _assert_safe_hosts_target(target)
    current = target.read_bytes().decode("utf-8", errors="replace")
    if _has_veil_marker(current):
        cleaned = strip_veil_blocks(current)
        _write_hosts_atomic(target, cleaned)
        flush_dns_cache()
    st.clear_after_restore("hosts")
