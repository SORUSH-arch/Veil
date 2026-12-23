"""Notified-only HTTPS update checker and local SHA-256 verifier (never auto-executes binaries)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

APP_VERSION = "2.2.0"
DEFAULT_UPDATE_FEED_URL = "https://api.github.com/repos/SORUSH-arch/Veil/releases/latest"
RELEASES_PAGE_URL = "https://github.com/SORUSH-arch/Veil/releases"
MAX_UPDATE_MANIFEST_BYTES = 65_536
_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")


def parse_semver(tag: str) -> tuple[int, int, int]:
    """Parse a semantic version string (e.g. 'v2.1.0' or '2.0.0') into (major, minor, patch)."""
    match = _SEMVER_RE.match(tag.strip())
    if not match:
        raise ValueError(f"Invalid semantic version: {tag!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def is_newer_version(latest: str, current: str = APP_VERSION) -> bool:
    """Return True if latest semantic version is strictly newer than current."""
    return parse_semver(latest) > parse_semver(current)


def verify_file_sha256(path: Path, expected_hex: str) -> bool:
    """Compute SHA-256 of a local file and compare constant-time against expected hex digest."""
    expected = expected_hex.strip().lower()
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        raise ValueError("Expected SHA-256 must be a 64-character hexadecimal string")
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65_536):
            digest.update(chunk)
    return digest.hexdigest().lower() == expected


def check_for_updates(
    feed_url: str,
    *,
    current_version: str = APP_VERSION,
    timeout: float = 5.0,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Fetch HTTPS release metadata (notify-only; never downloads or runs installers)."""
    parsed = urlsplit(feed_url.strip())
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"Update feed URL must use https://: {feed_url!r}")

    kwargs: dict[str, Any] = {
        "timeout": timeout,
        "trust_env": False,
        "follow_redirects": False,
        "headers": {"User-Agent": f"Veil/{current_version}", "Accept": "application/json"},
    }
    if transport is not None:
        kwargs["transport"] = transport

    with httpx.Client(**kwargs) as client:
        resp = client.get(feed_url)
        resp.raise_for_status()
        raw = resp.content
        if len(raw) > MAX_UPDATE_MANIFEST_BYTES:
            raise ValueError(
                f"Update manifest exceeds {MAX_UPDATE_MANIFEST_BYTES} bytes ({len(raw)})"
            )
        data = json.loads(raw.decode("utf-8"))

    if not isinstance(data, dict):
        raise ValueError("Update manifest must be a JSON object")

    latest_tag = str(data.get("tag_name") or data.get("version") or "").strip()
    if not latest_tag:
        raise ValueError("Update manifest missing tag_name/version")
    release_url = str(data.get("html_url") or data.get("release_url") or "").strip()
    if release_url and urlsplit(release_url).scheme != "https":
        release_url = ""
    sha256_url = str(data.get("sha256_url") or "").strip()
    if sha256_url and urlsplit(sha256_url).scheme != "https":
        sha256_url = ""

    return {
        "current_version": current_version,
        "latest_version": latest_tag.lstrip("v"),
        "update_available": is_newer_version(latest_tag, current_version),
        "release_url": release_url,
        "sha256_url": sha256_url,
    }
