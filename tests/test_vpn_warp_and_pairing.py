"""Tests for Unlimited WARP MASQUE runner, SOCKS5 chaining, pairing codec, and usque binaries."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import struct
import time
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest

from core.config_store import ConfigStore, UserConfig
from core.vpn.binaries import USQUE_ARTIFACTS, ensure_usque_binary
from core.vpn.fxa_auth import CachedAccessToken, FxaAuthClient, FxaTokenStore
from core.vpn.manager import VeilVpnManager
from core.vpn.models import VpnAccount, VpnServer
from core.vpn.pairing import (
    PAIRING_PREFIX,
    PairingBundle,
    decode_pairing_bundle,
    encode_pairing_bundle,
)
from core.vpn.socks_proxy import VeilLocalProxyServer
from core.vpn.warp_masque import WarpMasqueRunner, parse_custom_endpoint


def test_pairing_bundle_encode_decode_roundtrip_and_validation() -> None:
    session_hex = "a1b2c3d4" * 8
    jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signature_payload_token_1234567890"
    bundle = PairingBundle(
        email="alice@example.org",
        session_token=session_hex,
        access_token=jwt,
        access_expires_ms=1798150000000,
        bridge_url="https://veil.example.workers.dev/SecretKey_12345678",
    )
    code = encode_pairing_bundle(bundle)
    assert code.startswith(PAIRING_PREFIX)
    # Tolerate embedded whitespace/newlines from messaging apps
    decoded = decode_pairing_bundle(f"  {code[:20]}\n  {code[20:]}  ")
    assert decoded == bundle

    # Minimal bridge-only bundle
    minimal = PairingBundle(bridge_url="https://veil.example.workers.dev/SecretKey_12345678")
    assert decode_pairing_bundle(encode_pairing_bundle(minimal)) == minimal

    with pytest.raises(ValueError, match="veil-pair:v1:"):
        decode_pairing_bundle("not-a-pairing-code")
    with pytest.raises(ValueError, match="Corrupted"):
        decode_pairing_bundle("veil-pair:v1:!!!not-base64!!!")
    with pytest.raises(ValueError, match="session_token"):
        encode_pairing_bundle(PairingBundle(session_token="short"))
    with pytest.raises(ValueError, match="must contain"):
        encode_pairing_bundle(PairingBundle(email="only@email.org"))


def test_usque_artifacts_checksums_and_verified_downloader(tmp_path: Path) -> None:
    expected_targets = {
        "windows-amd64",
        "linux-amd64",
        "linux-arm64",
        "darwin-arm64",
        "darwin-amd64",
    }
    assert set(USQUE_ARTIFACTS.keys()) == expected_targets
    for art in USQUE_ARTIFACTS.values():
        assert len(art.sha256) == 64
        assert all(c in "0123456789abcdef" for c in art.sha256.lower())
        assert art.url.startswith("https://github.com/Diniboy1123/usque/releases/download/v5.0.0/")

    # Build a synthetic zip and patch expected sha256 temporarily via MockTransport
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("README.md", "docs")
        zf.writestr("usque.exe", b"MZ-fake-usque-binary")
    zip_bytes = buf.getvalue()
    real_sha = hashlib.sha256(zip_bytes).hexdigest()

    # Mismatch must fail closed
    bad_transport = httpx.MockTransport(lambda _req: httpx.Response(200, content=zip_bytes))
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        ensure_usque_binary(
            dest_dir=tmp_path / "bad",
            target="windows-amd64",
            transport=bad_transport,
        )

    # Matching checksum extracts cleanly
    orig = USQUE_ARTIFACTS["windows-amd64"]
    try:
        from dataclasses import replace

        USQUE_ARTIFACTS["windows-amd64"] = replace(orig, sha256=real_sha)
        out = ensure_usque_binary(
            dest_dir=tmp_path / "good",
            target="windows-amd64",
            transport=bad_transport,
        )
        assert out.is_file()
        assert out.name == "usque.exe"
        assert out.read_bytes() == b"MZ-fake-usque-binary"
    finally:
        USQUE_ARTIFACTS["windows-amd64"] = orig


def test_warp_masque_runner_config_endpoints_and_custom_override(tmp_path: Path) -> None:
    cfg_path = tmp_path / "vpn_warp_config.json"
    sample_cfg = {
        "private_key": "fake-priv-b64",
        "endpoint_pub_key": "-----BEGIN PUBLIC KEY-----\nfake\n-----END PUBLIC KEY-----",
        "endpoint_v4": "162.159.198.1",
        "endpoint_h2_v4": "162.159.198.2",
        "id": "device-1",
        "access_token": "tok",
    }
    cfg_path.write_text(json.dumps(sample_cfg), encoding="utf-8")

    runner = WarpMasqueRunner(config_path=cfg_path)
    # Must skip spawning binary when valid config already exists
    loaded = runner.ensure_registered(tmp_path / "nonexistent-usque")
    assert loaded["endpoint_v4"] == "162.159.198.1"

    assert parse_custom_endpoint("162.159.193.5:2408") == ("162.159.193.5", 2408)
    assert parse_custom_endpoint("162.159.193.5") == ("162.159.193.5", None)
    with pytest.raises(ValueError):
        parse_custom_endpoint("not-an-ip")

    pinned = runner.extract_pinned_endpoints(loaded, custom_endpoint="162.159.193.5:2408")
    assert pinned[0] == "162.159.193.5"
    assert "162.159.198.1" in pinned
    assert "162.159.198.2" in pinned

    rt_path, rt_port = runner._prepare_runtime_config(loaded, "162.159.193.5:2408")
    try:
        assert rt_path != cfg_path
        assert rt_port == 2408
        rt_data = json.loads(rt_path.read_text(encoding="utf-8"))
        assert rt_data["endpoint_v4"] == "162.159.193.5"
        assert rt_data["endpoint_h2_v4"] == "162.159.193.5"
        # Saved config must remain untouched
        assert json.loads(cfg_path.read_text(encoding="utf-8"))["endpoint_v4"] == "162.159.198.1"
    finally:
        runner.stop()
    assert not rt_path.exists()


def test_local_proxy_chains_to_socks5_upstream_and_blocks_trackers() -> None:
    """Verify VeilLocalProxyServer fronts a SOCKS5 upstream (usque) with tracker blocking."""

    async def _run() -> None:
        received_targets: list[tuple[str, int]] = []

        async def _mock_socks5_server(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            try:
                greet = await reader.readexactly(3)
                assert greet == b"\x05\x01\x00"
                writer.write(b"\x05\x00")
                await writer.drain()

                hdr = await reader.readexactly(4)
                atyp = hdr[3]
                if atyp == 0x03:
                    dlen = (await reader.readexactly(1))[0]
                    host = (await reader.readexactly(dlen)).decode("utf-8")
                elif atyp == 0x01:
                    import socket

                    host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
                else:
                    return
                port = struct.unpack("!H", await reader.readexactly(2))[0]
                received_targets.append((host, port))
                writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                await writer.drain()

                payload = await reader.read(1024)
                if payload:
                    writer.write(b"WARP:" + payload)
                    await writer.drain()
            finally:
                writer.close()

        mock_srv = await asyncio.start_server(_mock_socks5_server, "127.0.0.1", 0)
        mock_port = int(mock_srv.sockets[0].getsockname()[1])

        async def _noop_pass() -> str:
            return ""

        proxy = VeilLocalProxyServer(
            server=VpnServer("162.159.198.1", 443),
            get_pass_token=_noop_pass,
            listen_host="127.0.0.1",
            listen_port=0,
            block_trackers=True,
            socks5_upstream=("127.0.0.1", mock_port),
        )
        proxy_port = await proxy.start()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", proxy_port)
            w.write(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            await w.drain()
            resp = await r.readuntil(b"\r\n\r\n")
            assert b"200 Connection Established" in resp
            w.write(b"hello")
            await w.drain()
            echoed = await r.read(64)
            assert echoed == b"WARP:hello"
            w.close()

            r2, w2 = await asyncio.open_connection("127.0.0.1", proxy_port)
            w2.write(b"CONNECT doubleclick.net:443 HTTP/1.1\r\nHost: doubleclick.net:443\r\n\r\n")
            await w2.drain()
            resp2 = await r2.readuntil(b"\r\n\r\n")
            assert b"403 Forbidden" in resp2
            w2.close()

            assert ("example.com", 443) in received_targets
            assert all(h != "doubleclick.net" for h, _ in received_targets)
            assert proxy.counters.blocked_trackers == 1
            assert proxy.counters.bytes_up >= 5
            assert proxy.counters.bytes_down >= 10
        finally:
            await proxy.stop()
            mock_srv.close()
            await mock_srv.wait_closed()

    asyncio.run(_run())


def test_manager_warp_auto_http2_fallback_and_pairing_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _FakeWarpRunner(WarpMasqueRunner):
        def __init__(self) -> None:
            super().__init__(config_path=tmp_path / "warp.json")
            self.http2_calls: list[bool] = []
            self.stopped = 0

        def ensure_registered(
            self, binary_path: Path, *, timeout_s: float = 25.0
        ) -> dict[str, Any]:
            return {"endpoint_v4": "162.159.198.1", "endpoint_h2_v4": "162.159.198.2"}

        def start_socks(
            self,
            binary_path: Path,
            *,
            force_http2: bool = False,
            custom_endpoint: str = "",
            startup_timeout_s: float = 5.0,
        ) -> tuple[int, str, tuple[str, ...]]:
            self.http2_calls.append(force_http2)
            return (
                49123,
                "HTTP/2 TCP" if force_http2 else "HTTP/3 QUIC",
                ("162.159.198.1", "162.159.198.2"),
            )

        def stop(self) -> None:
            self.stopped += 1

    fake_warp = _FakeWarpRunner()
    probe_attempts = {"n": 0}

    async def _fake_egress(
        _self: VeilLocalProxyServer, *, timeout_s: float = 8.0
    ) -> tuple[str | None, str]:
        probe_attempts["n"] += 1
        if probe_attempts["n"] == 1:
            return None, ""  # Simulate ISP blocking UDP/QUIC
        return "104.28.200.10", "FRA"

    monkeypatch.setattr("core.vpn.manager.ensure_usque_binary", lambda: tmp_path / "usque.exe")
    monkeypatch.setattr(VeilLocalProxyServer, "verify_tunnel_egress_info", _fake_egress)

    store = FxaTokenStore(tmp_path / "tokens.json")
    mgr = VeilVpnManager(
        token_store=store,
        fxa_client=FxaAuthClient(token_store=store),
        warp_runner=fake_warp,
    )
    try:
        st = mgr.connect(engine="warp_unlimited", mode="proxy_only", proxy_port=0)
        assert st.state == "connected"
        assert st.engine == "warp_unlimited"
        assert st.unlimited is True
        assert st.exit_ip == "104.28.200.10"
        assert st.location_name == "Unlimited WARP (FRA)"
        assert st.transport_label == "HTTP/2 TCP"
        assert fake_warp.http2_calls == [False, True]

        disc = mgr.disconnect()
        assert disc.state == "disconnected"
        assert fake_warp.stopped >= 2

        # Pairing bundle export includes cached 24h access token + bridge URL
        session_hex = "a1b2c3d4" * 8
        jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signature_payload_token_1234567890"
        acct = VpnAccount(
            email="user@example.org", uid="u1", session_token=session_hex, source="imported"
        )
        store.save_account(acct)
        store.put_cached_token(
            session_hex, CachedAccessToken(token=jwt, expires_at=time.time() + 3600)
        )
        mgr._account = acct

        code = mgr.export_pairing_bundle(
            bridge_url="https://veil.example.workers.dev/SecretKey_12345678"
        )
        parsed = decode_pairing_bundle(code)
        assert parsed.email == "user@example.org"
        assert parsed.session_token == session_hex
        assert parsed.access_token == jwt
        assert parsed.bridge_url == "https://veil.example.workers.dev/SecretKey_12345678"
    finally:
        mgr.shutdown()


def test_user_config_persists_dual_engine_fields(tmp_path: Path) -> None:
    store = ConfigStore(tmp_path / "cfg.json")
    cfg = UserConfig(
        vpn_engine="firefox_vpn",
        vpn_warp_force_http2=True,
        vpn_warp_endpoint="162.159.198.2:443",
    )
    store.save(cfg)
    reloaded = store.load()
    assert reloaded.vpn_engine == "firefox_vpn"
    assert reloaded.vpn_warp_force_http2 is True
    assert reloaded.vpn_warp_endpoint == "162.159.198.2:443"

    with pytest.raises(ValueError, match="vpn_engine"):
        UserConfig(vpn_engine="unknown_engine").validate()
