"""Shared cross-OS hosts blocker markers, tracker list, block builders, and atomic POSIX writer."""

from __future__ import annotations

import contextlib
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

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


class HostsSecurityError(RuntimeError):
    """Raised when a hosts target violates symlink/reparse/file-type safety invariants."""


def detect_newline(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def has_veil_marker(text: str) -> bool:
    return START_MARKER in text or LEGACY_START_MARKER in text


def strip_veil_blocks(text: str) -> str:
    """Strip both legacy VEIL-ADBLOCK-* and v2 VEIL * blocks, recovering truncated blocks."""
    newline = detect_newline(text)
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


def build_veil_hosts_block(
    *,
    domains: tuple[str, ...] = TRACKER_DOMAINS,
    newline: str = "\n",
) -> str:
    """Render IPv4 (0.0.0.0) and IPv6 (::) Veil marker block."""
    block_lines = [START_MARKER]
    for domain in domains:
        block_lines.append(f"0.0.0.0 {domain}")
        block_lines.append(f":: {domain}")
    block_lines.append(END_MARKER)
    return newline.join(block_lines) + newline


def build_enabled_hosts_content(
    original: str,
    *,
    domains: tuple[str, ...] = TRACKER_DOMAINS,
) -> str:
    """Return full hosts file text with Veil tracker block cleanly appended."""
    newline = detect_newline(original)
    base = strip_veil_blocks(original)
    prefix = (base + newline) if base else ""
    return prefix + build_veil_hosts_block(domains=domains, newline=newline)


def _normalize_macos_etc_path(hosts_path: Path) -> Path:
    """Canonicalize macOS /etc -> /private/etc (where /etc is an OS-owned symlink)."""
    if sys.platform == "darwin" and hosts_path == Path("/etc/hosts"):
        return Path("/private/etc/hosts")
    return hosts_path


def assert_safe_posix_hosts_target(hosts_path: Path) -> None:
    """Reject symlinked parent directory, symlinked target, or non-regular target file."""
    target = _normalize_macos_etc_path(hosts_path)
    parent = target.parent
    if parent.is_symlink():
        raise HostsSecurityError(f"Refusing to touch hosts: parent directory is symlink: {parent}")
    if target.is_symlink():
        raise HostsSecurityError(f"Refusing to touch hosts: target is symlink: {target}")
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise HostsSecurityError(f"Refusing to touch hosts: target is symlink: {target}")
    if not stat.S_ISREG(st.st_mode):
        raise HostsSecurityError(f"Refusing to touch hosts: target is not regular file: {target}")


def read_posix_hosts_safe(hosts_path: Path) -> str:
    """Read an existing hosts file safely using O_NOFOLLOW + O_NONBLOCK + fstat(S_ISREG)."""
    target = _normalize_macos_etc_path(hosts_path)
    assert_safe_posix_hosts_target(target)
    if not target.exists():
        return ""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(target), flags)
    except FileNotFoundError:
        return ""
    except OSError as exc:
        raise HostsSecurityError(f"Refusing unsafe open on hosts file {target}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise HostsSecurityError(f"Refusing to read non-regular hosts target: {target}")
    except Exception:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fh:
        return fh.read().decode("utf-8", errors="replace")


def write_posix_hosts_atomic(hosts_path: Path, content: str) -> None:
    """Atomically write hosts file with O_NOFOLLOW, fstat, fchmod(0644), fsync, and dir fsync."""
    target = _normalize_macos_etc_path(hosts_path)
    assert_safe_posix_hosts_target(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and sys.platform != "win32":
        o_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            check_fd = os.open(str(target), o_flags)
        except OSError as exc:
            raise HostsSecurityError(
                f"Refusing to replace hosts target (O_NOFOLLOW failed): {target}"
            ) from exc
        try:
            if not stat.S_ISREG(os.fstat(check_fd).st_mode):
                raise HostsSecurityError(f"Refusing to replace non-regular hosts target: {target}")
        finally:
            os.close(check_fd)

    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            dir=str(target.parent),
            prefix=".veil-hosts.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            if sys.platform != "win32":
                os.fchmod(fh.fileno(), 0o644)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        assert_safe_posix_hosts_target(target)
        os.replace(tmp_path, target)
        tmp_path = None
        if sys.platform != "win32":
            o_dir = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
            with contextlib.suppress(OSError):
                dir_fd = os.open(str(target.parent), o_dir)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
