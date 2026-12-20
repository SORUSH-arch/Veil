"""Unit tests for core.updater (notified-only HTTPS checker & SHA-256 verification)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import httpx
import pytest

from core.updater import (
    MAX_UPDATE_MANIFEST_BYTES,
    check_for_updates,
    is_newer_version,
    parse_semver,
    verify_file_sha256,
)


def test_semver_parsing_and_comparison() -> None:
    assert parse_semver("v2.1.3") == (2, 1, 3)
    assert parse_semver("2.0.0-beta.1") == (2, 0, 0)
    assert is_newer_version("v2.1.0", "2.0.0") is True
    assert is_newer_version("2.0.0", "2.0.0") is False
    assert is_newer_version("1.9.9", "2.0.0") is False
    with pytest.raises(ValueError, match="Invalid semantic version"):
        parse_semver("not-a-version")


def test_verify_file_sha256(tmp_path: Path) -> None:
    sample = tmp_path / "VeilTray.exe"
    payload = b"veil-v2-release-binary-bytes"
    sample.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()

    assert verify_file_sha256(sample, digest) is True
    assert verify_file_sha256(sample, "0" * 64) is False
    with pytest.raises(ValueError, match="64-character hexadecimal"):
        verify_file_sha256(sample, "short")


def test_check_for_updates_enforces_https_and_size_cap() -> None:
    with pytest.raises(ValueError, match="https://"):
        check_for_updates("http://example.com/releases/latest.json")

    oversized_transport = httpx.MockTransport(
        lambda _req: httpx.Response(200, content=b"x" * (MAX_UPDATE_MANIFEST_BYTES + 10))
    )
    with pytest.raises(ValueError, match="exceeds"):
        check_for_updates(
            "https://api.github.com/repos/veil/veil/releases/latest",
            transport=oversized_transport,
        )

    valid_payload = json.dumps(
        {
            "tag_name": "v2.1.0",
            "html_url": "https://github.com/veil/veil/releases/tag/v2.1.0",
            "sha256_url": "http://insecure.example.com/SHA256SUMS.txt",
        }
    ).encode("utf-8")
    ok_transport = httpx.MockTransport(lambda _req: httpx.Response(200, content=valid_payload))
    res = check_for_updates(
        "https://api.github.com/repos/veil/veil/releases/latest",
        current_version="2.0.0",
        transport=ok_transport,
    )
    assert res["update_available"] is True
    assert res["latest_version"] == "2.1.0"
    assert res["release_url"] == "https://github.com/veil/veil/releases/tag/v2.1.0"
    # Non-HTTPS sha256_url stripped cleanly
    assert res["sha256_url"] == ""
