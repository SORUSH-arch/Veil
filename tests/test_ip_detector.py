"""Unit tests for core.ip_detector (HTTPS-only, 429 cooldowns, validation, cache keying)."""

from __future__ import annotations

import httpx
import pytest

from core.ip_detector import DEFAULT_PROVIDER_ORDER, ExitIPDetector


def test_no_plaintext_http_providers_exist() -> None:
    assert "ip-api" not in DEFAULT_PROVIDER_ORDER
    assert not hasattr(ExitIPDetector, "_from_ip_api")


def test_429_retry_after_triggers_cooldown_and_falls_back() -> None:
    now = [1000.0]
    seen_hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.scheme == "https"
        seen_hosts.append(request.url.host)
        if request.url.host == "get.geojs.io":
            return httpx.Response(429, headers={"Retry-After": "120"}, text="rate limited")
        if request.url.host == "ipwho.is":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "ip": "203.0.113.10",
                    "country_code": "DE",
                    "country": "Germany",
                    "city": "Frankfurt",
                    "latitude": 50.1109,
                    "longitude": 8.6821,
                    "timezone": {"id": "Europe/Berlin", "utc": "+01:00"},
                    "connection": {"isp": "TestVPN"},
                },
            )
        return httpx.Response(500)

    detector = ExitIPDetector(
        transport=httpx.MockTransport(handler),
        clock=lambda: now[0],
        cache_ttl=60.0,
    )
    info = detector.detect(force=True)
    assert info.ip == "203.0.113.10"
    assert info.provider == "ipwho.is"

    health = {h.name: h for h in detector.provider_health()}
    assert health["geojs"].in_cooldown is True
    assert health["geojs"].cooldown_remaining_sec == pytest.approx(120.0)
    assert health["ipwho"].in_cooldown is False

    # Next forced call within 120s skips geojs completely and hits ipwho directly!
    seen_hosts.clear()
    now[0] += 10.0
    detector.detect(force=True)
    assert seen_hosts == ["ipwho.is"]


def test_cache_is_keyed_by_proxy_and_adapter_key() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        ip = f"198.51.100.{calls['n']}"
        return httpx.Response(
            200,
            json={
                "ip": ip,
                "country_code": "NL",
                "country": "Netherlands",
                "city": "Amsterdam",
                "timezone": "Europe/Amsterdam",
                "latitude": "52.3676",
                "longitude": "4.9041",
                "organization_name": "VPN",
            },
        )

    detector = ExitIPDetector(
        transport=httpx.MockTransport(handler),
        provider_order=("geojs",),
        cache_ttl=90.0,
    )
    a = detector.detect(proxy=None, adapter_key="eth0")
    b = detector.detect(proxy="socks5://127.0.0.1:10808", adapter_key="eth0")
    c = detector.detect(proxy=None, adapter_key="wg0")
    assert a.ip != b.ip
    assert a.ip != c.ip
    # Cached hit returns identical info without extra HTTP call.
    assert detector.detect(proxy=None, adapter_key="eth0").ip == a.ip
    assert calls["n"] == 3


def test_rejects_nan_coords_null_fields_empty_tz_and_oversized_response() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "get.geojs.io":
            # Empty timezone must fail and fall through!
            return httpx.Response(200, json={"ip": "203.0.113.1", "timezone": ""})
        if request.url.host == "ipwho.is":
            # Oversized body (>64 KiB) must be rejected!
            return httpx.Response(200, content=b"{" + b" " * 70_000 + b"}")
        if request.url.host == "ipapi.co":
            # Null utc_offset & NaN/out-of-range coords must NOT crash!
            return httpx.Response(
                200,
                json={
                    "ip": "203.0.113.42",
                    "country_code": "JP",
                    "country_name": "Japan",
                    "city": "Tokyo",
                    "timezone": "Asia/Tokyo",
                    "utc_offset": None,
                    "latitude": "nan",
                    "longitude": 999.0,
                    "org": "TokyoNet",
                },
            )
        return httpx.Response(500)

    detector = ExitIPDetector(transport=httpx.MockTransport(handler))
    info = detector.detect(force=True)
    assert info.provider == "ipapi.co"
    assert info.ip == "203.0.113.42"
    assert info.lat is None
    assert info.lon is None
    assert info.utc_offset == "UTC+09:00"
