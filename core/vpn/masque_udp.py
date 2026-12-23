"""HTTP/2 MASQUE CONNECT-UDP (RFC 9298) + DATAGRAM capsules (RFC 9297) + SOCKS5 UDP codecs."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
import struct
from urllib.parse import quote

import h2.config
import h2.connection
import h2.events

from core.vpn.guardian import get_vpn_ssl_context

# Fastly Firefox VPN UDP port allowlist (WebRTC/STUN/TURN/media; QUIC 80/443 dropped by default).
ALLOWED_MASQUE_FIXED_PORTS: frozenset[int] = frozenset({3478, 8080, 8443})
WEBRTC_STUN_PORTS: frozenset[int] = frozenset({3478, 3479, 5349})


def is_masque_udp_port_allowed(
    port: int,
    *,
    drop_quic: bool = True,
    block_webrtc: bool = False,
) -> bool:
    """Return True if UDP destination port should be forwarded via Fastly MASQUE CONNECT-UDP."""
    if not (1 <= port <= 65535):
        return False
    if drop_quic and port in (80, 443):
        return False
    if block_webrtc and (port in WEBRTC_STUN_PORTS or 19302 <= port <= 19309):
        return False
    if port in ALLOWED_MASQUE_FIXED_PORTS or port >= 49152:
        return True
    return not drop_quic and port in (80, 443)


def encode_varint(n: int) -> bytes:
    """Encode a QUIC variable-length integer (RFC 9000 §16) up to 2^62 - 1."""
    if n < 0:
        raise ValueError(f"Varint must be non-negative: {n}")
    if n < 0x40:
        return bytes([n])
    if n < 0x4000:
        return struct.pack("!H", 0x4000 | n)
    if n < 0x40000000:
        return struct.pack("!I", 0x80000000 | n)
    if n < (1 << 62):
        return struct.pack("!Q", (0xC0 << 56) | n)
    raise ValueError(f"Varint exceeds 62-bit limit: {n}")


def decode_varint(buf: bytes | memoryview, offset: int = 0) -> tuple[int, int] | None:
    """Decode QUIC varint at offset; returns (value, next_offset) or None if truncated."""
    if offset >= len(buf):
        return None
    first = buf[offset]
    length = 1 << (first >> 6)
    if offset + length > len(buf):
        return None
    val = first & 0x3F
    for i in range(1, length):
        val = (val << 8) | buf[offset + i]
    return val, offset + length


def encode_datagram_capsule(payload: bytes) -> bytes:
    """Wrap a UDP datagram payload in an RFC 9297 DATAGRAM capsule (type=0, context_id=0)."""
    return encode_varint(0) + encode_varint(len(payload) + 1) + encode_varint(0) + payload


def decode_datagram_capsules(buf: bytes) -> tuple[list[bytes], bytes]:
    """Extract all complete DATAGRAM (type=0, ctx=0) payloads and return leftover trailing bytes."""
    payloads: list[bytes] = []
    pos = 0
    mv = memoryview(buf)
    total = len(buf)
    while pos < total:
        t_res = decode_varint(mv, pos)
        if t_res is None:
            break
        cap_type, after_type = t_res
        l_res = decode_varint(mv, after_type)
        if l_res is None:
            break
        cap_len, body_start = l_res
        body_end = body_start + cap_len
        if body_end > total:
            break
        if cap_type == 0:
            ctx_res = decode_varint(mv[:body_end], body_start)
            if ctx_res is not None and ctx_res[0] == 0:
                payloads.append(bytes(mv[ctx_res[1] : body_end]))
        pos = body_end
    return payloads, bytes(mv[pos:])


def parse_socks5_udp(packet: bytes) -> tuple[str, int, bytes] | None:
    """Parse an RFC 1928 §7 SOCKS5 UDP request datagram into (host, port, payload)."""
    if len(packet) < 10 or packet[2] != 0:
        return None  # Fragmented or malformed
    atyp = packet[3]
    if atyp == 0x01:
        if len(packet) < 10:
            return None
        host = socket.inet_ntop(socket.AF_INET, packet[4:8])
        pos = 8
    elif atyp == 0x03:
        dlen = packet[4]
        if len(packet) < 5 + dlen + 2:
            return None
        try:
            host = packet[5 : 5 + dlen].decode("utf-8")
        except UnicodeDecodeError:
            return None
        pos = 5 + dlen
    elif atyp == 0x04:
        if len(packet) < 22:
            return None
        host = socket.inet_ntop(socket.AF_INET6, packet[4:20])
        pos = 20
    else:
        return None
    port = struct.unpack("!H", packet[pos : pos + 2])[0]
    if not host or port == 0:
        return None
    return host, port, packet[pos + 2 :]


def build_socks5_udp(host: str, port: int, payload: bytes) -> bytes:
    """Build an RFC 1928 §7 SOCKS5 UDP response datagram."""
    header = bytearray(b"\x00\x00\x00")
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv4Address):
            header.append(0x01)
            header.extend(ip.packed)
        else:
            header.append(0x04)
            header.extend(ip.packed)
    except ValueError:
        enc = host.encode("utf-8")
        if len(enc) > 255:
            raise ValueError("Hostname exceeds 255 bytes for SOCKS5 UDP header") from None
        header.append(0x03)
        header.append(len(enc))
        header.extend(enc)
    header.extend(struct.pack("!H", port))
    header.extend(payload)
    return bytes(header)


class MasqueUdpStream:
    """Single HTTP/2 MASQUE CONNECT-UDP tunnel to target_host:target_port via Fastly."""

    def __init__(
        self,
        *,
        server_host: str,
        server_ip: str | None,
        server_port: int,
        pass_token: str,
        target_host: str,
        target_port: int,
        on_datagram: object,
    ) -> None:
        self.server_host = server_host
        self.server_ip = server_ip or server_host
        self.server_port = server_port
        self.pass_token = pass_token
        self.target_host = target_host
        self.target_port = target_port
        self._on_datagram = on_datagram
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._h2: h2.connection.H2Connection | None = None
        self._stream_id: int = 1
        self._rx_buf = b""
        self._ready = asyncio.Event()
        self._closed = False
        self._read_task: asyncio.Task[None] | None = None
        self.status_code: int | None = None

    async def open(self, *, timeout_s: float = 8.0) -> bool:
        """Establish TLS+HTTP/2 CONNECT-UDP stream and wait for 200 OK."""
        ssl_ctx = get_vpn_ssl_context(alpn=("h2",))
        family = socket.AF_UNSPEC if ":" in self.server_ip else socket.AF_INET
        self._reader, self._writer = await asyncio.wait_for(
            asyncio.open_connection(
                host=self.server_ip,
                port=self.server_port,
                ssl=ssl_ctx,
                server_hostname=self.server_host,
                family=family,
            ),
            timeout=timeout_s,
        )
        cfg = h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
        self._h2 = h2.connection.H2Connection(config=cfg)
        self._h2.initiate_connection()
        self._writer.write(self._h2.data_to_send())
        await self._writer.drain()

        encoded_host = quote(self.target_host, safe=".")
        headers = [
            (":method", "CONNECT"),
            (":protocol", "connect-udp"),
            (":scheme", "https"),
            (":authority", self.server_host),
            (":path", f"/.well-known/masque/udp/{encoded_host}/{self.target_port}/"),
            ("capsule-protocol", "?1"),
            ("proxy-authorization", f"Bearer {self.pass_token}"),
        ]
        self._stream_id = self._h2.get_next_available_stream_id()
        self._h2.send_headers(self._stream_id, headers, end_stream=False)
        self._writer.write(self._h2.data_to_send())
        await self._writer.drain()

        self._read_task = asyncio.create_task(self._read_loop())
        try:
            await asyncio.wait_for(self._ready.wait(), timeout=timeout_s)
        except TimeoutError:
            await self.close()
            return False
        return self.status_code == 200 and not self._closed

    async def send_datagram(self, payload: bytes) -> None:
        if self._closed or self._h2 is None or self._writer is None:
            return
        capsule = encode_datagram_capsule(payload)
        try:
            self._h2.send_data(self._stream_id, capsule, end_stream=False)
            out = self._h2.data_to_send()
            if out:
                self._writer.write(out)
                await self._writer.drain()
        except Exception:
            await self.close()

    async def _read_loop(self) -> None:
        if self._reader is None or self._writer is None or self._h2 is None:
            return
        try:
            while not self._closed:
                chunk = await self._reader.read(65_536)
                if not chunk:
                    break
                events = self._h2.receive_data(chunk)
                for ev in events:
                    if isinstance(ev, h2.events.ResponseReceived):
                        for k, v in ev.headers:
                            if k == ":status":
                                with contextlib.suppress(ValueError):
                                    self.status_code = int(v)
                        self._ready.set()
                    elif isinstance(ev, h2.events.DataReceived):
                        self._h2.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                        self._rx_buf += ev.data
                        dgrams, self._rx_buf = decode_datagram_capsules(self._rx_buf)
                        for dg in dgrams:
                            if callable(self._on_datagram):
                                self._on_datagram(dg)
                    elif isinstance(ev, (h2.events.StreamEnded, h2.events.StreamReset)):
                        self._closed = True
                        break
                out = self._h2.data_to_send()
                if out:
                    self._writer.write(out)
                    await self._writer.drain()
        except Exception:  # noqa: S110
            pass
        finally:
            self._ready.set()
            await self.close()

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._ready.set()
        if self._writer is not None:
            with contextlib.suppress(Exception):
                self._writer.close()
        if self._read_task is not None and not self._read_task.done():
            self._read_task.cancel()
