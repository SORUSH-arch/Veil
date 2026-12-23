"""Offline deterministic tests for MASQUE UDP, Cloudflare Bridge, and VeilSocksProxy."""

from __future__ import annotations

import asyncio
import struct

import pytest

from core.vpn.bridge import bridge_host, bridge_ws_url, generate_worker_js, parse_bridge_url
from core.vpn.masque_udp import (
    build_socks5_udp,
    decode_datagram_capsules,
    decode_varint,
    encode_datagram_capsule,
    encode_varint,
    is_masque_udp_port_allowed,
    parse_socks5_udp,
)
from core.vpn.models import VpnServer
from core.vpn.socks_proxy import (
    VeilLocalProxyServer,
    build_dns_nxdomain_response,
    domain_matches_set,
    is_private_or_loopback,
    parse_dns_query_name,
)


def _build_dns_query(domain: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def test_quic_varint_roundtrip_all_boundaries() -> None:
    values = [0, 1, 63, 64, 16383, 16384, 1073741823, 1073741824, (1 << 62) - 1]
    for val in values:
        enc = encode_varint(val)
        dec = decode_varint(enc, 0)
        assert dec == (val, len(enc))
    assert decode_varint(b"", 0) is None
    assert decode_varint(b"\x40", 0) is None  # truncated 2-byte varint
    with pytest.raises(ValueError):
        encode_varint(-1)
    with pytest.raises(ValueError):
        encode_varint(1 << 62)


def test_masque_datagram_capsule_roundtrip_and_partial_trailing() -> None:
    c1 = encode_datagram_capsule(b"hello-udp")
    c2 = encode_datagram_capsule(b"second-packet")
    combined = c1 + c2 + c1[:3]
    payloads, leftover = decode_datagram_capsules(combined)
    assert payloads == [b"hello-udp", b"second-packet"]
    assert leftover == c1[:3]


def test_socks5_udp_codec_ipv4_domain_ipv6() -> None:
    for host, port, body in [
        ("1.1.1.1", 53, b"\x01\x02\x03"),
        ("example.org", 3478, b"stun-ping"),
        ("2001:4860:4860::8888", 53, b"\xaa\xbb"),
    ]:
        pkt = build_socks5_udp(host, port, body)
        parsed = parse_socks5_udp(pkt)
        assert parsed == (host, port, body)
    assert parse_socks5_udp(b"\x00\x00\x01\x01\x01\x01\x01\x01\x00\x35") is None  # FRAG != 0


def test_masque_udp_port_policy() -> None:
    assert not is_masque_udp_port_allowed(443, drop_quic=True)
    assert not is_masque_udp_port_allowed(80, drop_quic=True)
    assert is_masque_udp_port_allowed(443, drop_quic=False)
    assert is_masque_udp_port_allowed(3478, drop_quic=True, block_webrtc=False)
    assert not is_masque_udp_port_allowed(3478, drop_quic=True, block_webrtc=True)
    assert not is_masque_udp_port_allowed(19302, drop_quic=True, block_webrtc=True)
    assert is_masque_udp_port_allowed(50000, drop_quic=True, block_webrtc=True)
    assert not is_masque_udp_port_allowed(0)


def test_cloudflare_bridge_url_validation_and_worker_js() -> None:
    valid = parse_bridge_url("https://veil-bridge.example.workers.dev/SecretKey_12345678")
    assert valid == "https://veil-bridge.example.workers.dev/SecretKey_12345678"
    assert bridge_host(valid) == "veil-bridge.example.workers.dev"
    assert (
        bridge_ws_url(valid, "de.ppm.mozilla.org", 443)
        == "wss://veil-bridge.example.workers.dev/SecretKey_12345678/de.ppm.mozilla.org:443"
    )
    assert (
        bridge_ws_url(valid, "2001:db8::1", 443)
        == "wss://veil-bridge.example.workers.dev/SecretKey_12345678/[2001:db8::1]:443"
    )

    for bad in [
        "",
        "http://veil.workers.dev/SecretKey_12345678",
        "https://user:pass@veil.workers.dev/SecretKey_12345678",
        "https://veil.workers.dev/short",
        "https://veil.workers.dev/SecretKey_12345678/extra",
        "https://veil.workers.dev/SecretKey_12345678?x=1",
    ]:
        assert parse_bridge_url(bad) is None

    key, script = generate_worker_js("VeilTestKey_98765432")
    assert key == "VeilTestKey_98765432"
    assert 'const KEY = "VeilTestKey_98765432";' in script
    assert 'import { connect } from "cloudflare:sockets";' in script
    assert "new WebSocketPair()" in script


def test_dns_wire_parsing_and_nxdomain_builder() -> None:
    q = _build_dns_query("ads.doubleclick.net", qtype=1, txid=0xABCD)
    assert parse_dns_query_name(q) == ("ads.doubleclick.net", 1)
    resp = build_dns_nxdomain_response(q)
    assert resp[:2] == b"\xab\xcd"
    flags = struct.unpack("!H", resp[2:4])[0]
    assert (flags & 0x8000) == 0x8000  # QR=1
    assert (flags & 0x000F) == 3  # RCODE=NXDOMAIN
    assert parse_dns_query_name(resp) == ("ads.doubleclick.net", 1)


def test_private_and_domain_matching_helpers() -> None:
    assert is_private_or_loopback("127.0.0.1")
    assert is_private_or_loopback("192.168.1.5")
    assert is_private_or_loopback("::1")
    assert is_private_or_loopback("printer.local")
    assert not is_private_or_loopback("1.1.1.1")
    assert domain_matches_set("sub.doubleclick.net", {"doubleclick.net"})
    assert not domain_matches_set("notdoubleclick.net", {"doubleclick.net"})


def test_socks5_and_http_connect_tracker_blocking_and_loopback_bypass() -> None:
    async def _run() -> None:
        # Local TCP echo server to verify tunneled/bypassed stream forwarding
        async def _echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                data = await reader.read(1024)
                if data:
                    writer.write(b"ECHO:" + data)
                    await writer.drain()
            finally:
                writer.close()

        echo_srv = await asyncio.start_server(_echo, "127.0.0.1", 0)
        echo_port = echo_srv.sockets[0].getsockname()[1]

        async def _fake_pass() -> str:
            return "fake.jwt.pass"

        proxy = VeilLocalProxyServer(
            server=VpnServer(hostname="de.ppm.mozilla.org", port=443, country_code="DE"),
            get_pass_token=_fake_pass,
            listen_host="127.0.0.1",
            listen_port=0,
            block_trackers=True,
            bypass_domains={"local-bypass.test"},
        )
        proxy_port = await proxy.start()

        try:
            # 1. SOCKS5 CONNECT to tracker domain must be rejected (REP=0x02)
            r, w = await asyncio.open_connection("127.0.0.1", proxy_port)
            w.write(b"\x05\x01\x00")
            await w.drain()
            assert await r.readexactly(2) == b"\x05\x00"
            dom = b"doubleclick.net"
            w.write(b"\x05\x01\x00\x03" + bytes([len(dom)]) + dom + struct.pack("!H", 443))
            await w.drain()
            rep = await r.readexactly(10)
            assert rep[1] == 0x02  # Connection not allowed by ruleset
            w.close()
            assert proxy.counters.blocked_trackers >= 1

            # 2. SOCKS5 CONNECT to loopback echo server bypasses directly and echoes data
            r2, w2 = await asyncio.open_connection("127.0.0.1", proxy_port)
            w2.write(b"\x05\x01\x00")
            await w2.drain()
            assert await r2.readexactly(2) == b"\x05\x00"
            w2.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", echo_port))
            await w2.drain()
            rep2 = await r2.readexactly(10)
            assert rep2[1] == 0x00
            w2.write(b"ping-veil")
            await w2.drain()
            assert await r2.read(64) == b"ECHO:ping-veil"
            w2.close()

            # 3. HTTP CONNECT to tracker returns 403 Forbidden
            r3, w3 = await asyncio.open_connection("127.0.0.1", proxy_port)
            w3.write(b"CONNECT doubleclick.net:443 HTTP/1.1\r\nHost: doubleclick.net:443\r\n\r\n")
            await w3.drain()
            status_line = await r3.readline()
            assert b"403" in status_line
            w3.close()

            # 4. HTTP CONNECT to loopback echo server returns 200 and relays bytes
            r4, w4 = await asyncio.open_connection("127.0.0.1", proxy_port)
            req = (
                f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"
            ).encode()
            w4.write(req)
            await w4.drain()
            resp_head = await r4.readuntil(b"\r\n\r\n")
            assert b"200" in resp_head
            w4.write(b"http-tunnel")
            await w4.drain()
            assert await r4.read(64) == b"ECHO:http-tunnel"
            w4.close()
        finally:
            await proxy.stop()
            echo_srv.close()
            await echo_srv.wait_closed()

    asyncio.run(_run())


def test_proxy_stop_does_not_hang_with_open_keepalive_client() -> None:
    async def _run() -> None:
        async def _fake_pass() -> str:
            return "fake.jwt.pass"

        proxy = VeilLocalProxyServer(
            server=VpnServer(hostname="p.m1.fastly-masque.net", port=2499, country_code="REC"),
            get_pass_token=_fake_pass,
            listen_host="127.0.0.1",
            listen_port=0,
        )
        proxy_port = await proxy.start()
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        try:
            # Keep TCP client socket open without sending data; stop() must still finish fast.
            await asyncio.sleep(0.05)
            await asyncio.wait_for(proxy.stop(), timeout=1.0)
            assert not proxy.is_running
        finally:
            writer.close()
            _ = reader

    asyncio.run(_run())
