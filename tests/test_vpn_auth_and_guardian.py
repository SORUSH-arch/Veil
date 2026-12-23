"""Offline deterministic tests for Mozilla FxA auth, Guardian client, Fastly fallback & profiles."""

from __future__ import annotations

import json
import os
import ssl
import sys
from pathlib import Path

import httpx
import pytest

from core.vpn.firefox_profile import (
    candidate_firefox_roots,
    discover_firefox_accounts,
    read_signed_in_user,
)
from core.vpn.fxa_auth import (
    FxaAuthClient,
    FxaAuthError,
    FxaTokenStore,
    build_hawk_header,
    derive_session_credentials,
    hkdf_sha256,
)
from core.vpn.guardian import (
    FALLBACK_LOCATIONS,
    GuardianClient,
    GuardianError,
    fastly_fallback_ips,
    get_vpn_ssl_context,
    parse_jwt_times,
    parse_serverlist_records,
    parse_usage_headers,
)
from core.vpn.models import VpnAccount


def test_fxa_onepw_hkdf_and_hawk_vector() -> None:
    tok = "a1b2c3d4" * 8
    creds = derive_session_credentials(tok)
    assert creds.token_id == "c39eba29d01cc32682da06f85ff64c12e020867ca7ed59bdc9cb283ecd0200bf"
    assert creds.mac_key.hex() == "8be2982e6b2b94a7f446e2955369edb0b273efe2e28549e9e1d05b453e63d35c"

    body = json.dumps({"grant_type": "fxa-credentials"}, separators=(",", ":")).encode("utf-8")
    hawk = build_hawk_header(
        "POST",
        "https://api.accounts.firefox.com/v1/oauth/token",
        creds,
        body=body,
        ts=1700000000,
        nonce="abc123",
    )
    assert hawk == (
        'Hawk id="c39eba29d01cc32682da06f85ff64c12e020867ca7ed59bdc9cb283ecd0200bf", '
        'ts="1700000000", nonce="abc123", '
        'hash="435CyyM9e9tNBANNWPHNYwl1V0vi8O30nJpnsQZM3qQ=", '
        'mac="LqCxk0FWdPN7vvbw+Ixq3C/CdWWKaTgJARVbgwcFrw8="'
    )

    # GET without body omits hash=
    hawk_get = build_hawk_header(
        "GET", "https://api.accounts.firefox.com/v1/account", creds, ts=1700000000, nonce="xyz"
    )
    assert "hash=" not in hawk_get
    assert 'ts="1700000000"' in hawk_get

    with pytest.raises(ValueError):
        derive_session_credentials("not-hex")
    with pytest.raises(ValueError):
        hkdf_sha256(b"key", length=0)


def test_fxa_auth_client_clock_skew_retry_and_cache(tmp_path: Path) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        # Must not spoof Firefox User-Agent (triggers Fastly Varnish HTTP 406).
        assert "Mozilla/5.0" not in request.headers.get("User-Agent", "")
        calls.append(request.headers.get("Authorization", ""))
        if len(calls) == 1:
            return httpx.Response(
                401,
                json={"errno": 111, "message": "Invalid timestamp", "serverTime": 1700000999},
            )
        return httpx.Response(200, json={"access_token": "oauth.jwt.token", "expires_in": 86400})

    store_file = tmp_path / "vpn_tokens.json"
    store = FxaTokenStore(store_file)
    client = FxaAuthClient(token_store=store, transport=httpx.MockTransport(handler))
    acct = VpnAccount(
        email="user@example.com",
        uid="uid-1",
        session_token="a1b2c3d4" * 8,
        verified=True,
    )

    tok = client.get_access_token(acct)
    assert tok.token == "oauth.jwt.token"
    assert len(calls) == 2
    assert 'ts="1700000999"' in calls[1]
    assert store_file.is_file()
    if sys.platform != "win32":
        assert (os.stat(store_file).st_mode & 0o777) == 0o600

    # Second call hits disk cache without HTTP request
    tok2 = client.get_access_token(acct)
    assert tok2.token == "oauth.jwt.token"
    assert len(calls) == 2

    # Forget token clears cache
    client.forget_token(acct)
    assert store.get_cached_token(acct.session_token or "") is None


def test_fxa_auth_client_expired_session_raises(tmp_path: Path) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"errno": 110, "message": "Invalid authentication token"})

    client = FxaAuthClient(
        token_store=FxaTokenStore(tmp_path / "t.json"),
        transport=httpx.MockTransport(handler),
    )
    acct = VpnAccount(email=None, uid=None, session_token="b2" * 32, verified=True)
    with pytest.raises(FxaAuthError) as ei:
        client.get_access_token(acct)
    assert ei.value.errno == 110


def test_guardian_client_pass_quota_rotation_and_region_block() -> None:
    # JWT payload: {"nbf": 1700000000, "exp": 1700003600}
    sample_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJuYmYiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMzYwMH0.sig"
    nbf, exp = parse_jwt_times(sample_jwt)
    assert nbf == 1700000000.0
    assert exp == 1700003600.0

    def handler(request: httpx.Request) -> httpx.Response:
        # Must not spoof Firefox User-Agent (triggers Fastly Varnish HTTP 406).
        assert "Mozilla/5.0" not in request.headers.get("User-Agent", "")
        if request.url.path == "/api/v1/fpn/token":
            return httpx.Response(
                200,
                headers={
                    "X-Quota-Limit": "53687091200",
                    "X-Quota-Remaining": "40000000000",
                    "X-Quota-Reset": "2027-01-01T00:00:00Z",
                },
                json={"token": sample_jwt},
            )
        return httpx.Response(451, json={"error": "Unavailable for legal reasons"})

    gc = GuardianClient(transport=httpx.MockTransport(handler))
    proxy_pass, quota = gc.fetch_pass("access-tok")
    assert proxy_pass.token == sample_jwt
    assert quota is not None
    assert quota.limit_bytes == 53_687_091_200
    assert quota.remaining_bytes == 40_000_000_000
    assert quota.used_bytes == 13_687_091_200

    assert not gc.should_rotate(proxy_pass)
    gc.mark_pass_refused(sample_jwt)
    assert gc.should_rotate(proxy_pass)

    # 451 region block raises GuardianError with region_blocked=True
    with pytest.raises(GuardianError) as ei:
        gc.fetch_entitlement("access-tok")
    assert ei.value.status == 451
    assert ei.value.region_blocked is True

    assert (
        parse_usage_headers({"x-bandwidth-limit": "1000", "x-bandwidth-remaining": "250"})
        is not None
    )
    assert parse_usage_headers({}) is None


def test_fastly_anycast_fallback_and_serverlist_parsing() -> None:
    alts = fastly_fallback_ips("146.75.42.99")
    assert alts == ["151.101.1.99", "151.101.65.99", "151.101.129.99", "151.101.193.99"]
    assert fastly_fallback_ips("8.8.8.8") == []
    assert fastly_fallback_ips("not-an-ip") == []

    payload = {
        "data": [
            {
                "code": "DE",
                "name": "Germany",
                "locked": False,
                "cities": [
                    {
                        "name": "Frankfurt",
                        "servers": [
                            {"hostname": "muc139.m1.fastly-masque.net", "port": 2499},
                        ],
                    }
                ],
            },
            {
                "code": "NL",
                "name": "Netherlands",
                "locked": True,
                "servers": [{"hostname": "ams123.m1.fastly-masque.net", "port": 2499}],
            },
            {
                "code": "REC",
                "name": "Recommended",
                "locked": True,
                "servers": [{"hostname": "p.m1.fastly-masque.net", "port": 2499}],
            },
        ]
    }
    locs = parse_serverlist_records(payload)
    by_code = {loc.code: loc for loc in locs}
    assert {"DE", "NL", "REC"}.issubset(by_code)
    assert by_code["DE"].free is True
    assert by_code["NL"].free is False
    assert by_code["REC"].free is True
    assert len(FALLBACK_LOCATIONS) >= 6
    assert all(
        srv.hostname.endswith(".m1.fastly-masque.net") and srv.port == 2499
        for loc in FALLBACK_LOCATIONS
        for srv in loc.servers
    )
    ssl_ctx = get_vpn_ssl_context(alpn=("http/1.1",))
    assert ssl_ctx.verify_mode == ssl.CERT_REQUIRED


def test_firefox_profile_discovery_across_os(tmp_path: Path) -> None:
    # Windows layout
    appdata = tmp_path / "AppData" / "Roaming"
    win_prof = appdata / "Mozilla" / "Firefox" / "Profiles" / "abc.default-release"
    win_prof.mkdir(parents=True)
    (win_prof / "signedInUser.json").write_text(
        json.dumps(
            {
                "accountData": {
                    "email": "alice@example.org",
                    "uid": "uid123",
                    "sessionToken": "0f" * 32,
                    "verified": True,
                }
            }
        ),
        encoding="utf-8",
    )
    accts_win = discover_firefox_accounts(platform="win32", home=tmp_path, appdata=str(appdata))
    assert len(accts_win) == 1
    assert accts_win[0].email == "alice@example.org"
    assert accts_win[0].verified is True

    # Linux layout (including snap & flatpak roots)
    lin_roots = candidate_firefox_roots(platform="linux", home=tmp_path)
    assert any("snap" in str(r) for r in lin_roots)
    assert any("org.mozilla.firefox" in str(r) for r in lin_roots)

    # macOS layout
    mac_prof = tmp_path / "Library" / "Application Support" / "Firefox" / "Profiles" / "mac.default"
    mac_prof.mkdir(parents=True)
    (mac_prof / "signedInUser.json").write_text(
        json.dumps(
            {
                "accountData": {
                    "email": "bob@example.org",
                    "sessionToken": "aa" * 32,
                    "verified": False,
                }
            }
        ),
        encoding="utf-8",
    )
    acct_mac = read_signed_in_user(mac_prof)
    assert acct_mac is not None
    assert acct_mac.email == "bob@example.org"
    assert acct_mac.verified is False
