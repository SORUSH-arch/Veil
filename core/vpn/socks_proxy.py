"""Local SOCKS5 + HTTP CONNECT proxy with Fastly TLS, route racing, Bridge & in-tunnel DoH."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
import struct
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from core.hosts_common import TRACKER_DOMAINS
from core.vpn.bridge import open_bridge_tcp
from core.vpn.guardian import get_vpn_ssl_context, resolve_with_fastly_fallback
from core.vpn.masque_udp import (
    MasqueUdpStream,
    build_socks5_udp,
    is_masque_udp_port_allowed,
    parse_socks5_udp,
)
from core.vpn.models import VpnServer

ROUTE_RACE_COUNT = 4
TLS_HELLO_STALL_S = 2.0
UPSTREAM_TIMEOUT_S = 12.0
DOH_HOST = "cloudflare-dns.com"
DOH_PATH = "/dns-query"

_PRIVATE_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)

# Ports allowed by Firefox VPN Fastly servers (plus FCM 5228-5230 remapped to 443).
_FCM_PORTS = frozenset({5228, 5229, 5230})


def is_private_or_loopback(host: str) -> bool:
    """Return True if host is a private/LAN/loopback IP address or .local hostname."""
    cleaned = host.strip().lower().strip("[]")
    if cleaned in ("localhost", "localhost.localdomain") or cleaned.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return any(ip in net for net in _PRIVATE_NETS)


def domain_matches_set(domain: str, rules: set[str] | frozenset[str]) -> bool:
    """Return True if domain or any parent suffix matches a normalized rule entry."""
    clean = domain.strip().lower().rstrip(".")
    if not clean:
        return False
    parts = clean.split(".")
    for i in range(len(parts)):
        candidate = ".".join(parts[i:])
        if candidate in rules or ("." + candidate) in rules:
            return True
    return False


def parse_dns_query_name(wire: bytes) -> tuple[str, int] | None:
    """Extract (lowercase qname, qtype) from a standard RFC 1035 DNS query message."""
    if len(wire) < 17:
        return None
    qdcount = struct.unpack("!H", wire[4:6])[0]
    if qdcount < 1:
        return None
    pos = 12
    labels: list[str] = []
    while pos < len(wire):
        length = wire[pos]
        if length == 0:
            pos += 1
            break
        if (length & 0xC0) != 0 or pos + 1 + length > len(wire):
            return None
        try:
            labels.append(wire[pos + 1 : pos + 1 + length].decode("ascii").lower())
        except UnicodeDecodeError:
            return None
        pos += 1 + length
    if not labels or pos + 4 > len(wire):
        return None
    qtype = struct.unpack("!H", wire[pos : pos + 2])[0]
    return ".".join(labels), qtype


def build_dns_nxdomain_response(query: bytes) -> bytes:
    """Build a valid RFC 1035 NXDOMAIN response matching the query ID and question section."""
    if len(query) < 12:
        return b""
    pos = 12
    while pos < len(query):
        length = query[pos]
        if length == 0:
            pos += 1
            break
        if (length & 0xC0) != 0:
            pos += 2
            break
        pos += 1 + length
    q_end = min(len(query), pos + 4)
    txid = query[0:2]
    rd_flag = query[2] & 0x01
    flags = (0x80 | rd_flag) << 8 | 0x83  # QR=1, RD copied, RA=1, RCODE=3 (NXDOMAIN)
    header = txid + struct.pack("!HHHHH", flags, 1, 0, 0, 0)
    return header + query[12:q_end]


def _extract_dns_answer_ips(wire: bytes) -> list[str]:
    """Best-effort extraction of IPv4/IPv6 RDATA from a DNS wire response for IP->domain mapping."""
    if len(wire) < 12:
        return []
    qdcount, ancount = struct.unpack("!HH", wire[4:8])
    if ancount == 0:
        return []
    pos = 12

    def _skip_name(p: int) -> int:
        jumps = 0
        while p < len(wire) and jumps < 32:
            ln = wire[p]
            if ln == 0:
                return p + 1
            if (ln & 0xC0) == 0xC0:
                return p + 2
            p += 1 + ln
            jumps += 1
        return len(wire)

    for _ in range(qdcount):
        pos = _skip_name(pos) + 4
    ips: list[str] = []
    for _ in range(ancount):
        if pos >= len(wire):
            break
        pos = _skip_name(pos)
        if pos + 10 > len(wire):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", wire[pos : pos + 10])
        pos += 10
        if pos + rdlen > len(wire):
            break
        rdata = wire[pos : pos + rdlen]
        pos += rdlen
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == 28 and rdlen == 16:
            ips.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return ips


@dataclass
class ProxyCounters:
    bytes_up: int = 0
    bytes_down: int = 0
    blocked_trackers: int = 0
    active_connections: int = 0


UpstreamConnector = Callable[
    [str, int],
    Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]],
]


async def dial_fastly_tls(
    server: VpnServer,
    *,
    bridge_url: str | None = None,
    timeout_s: float = UPSTREAM_TIMEOUT_S,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, asyncio.Task[None] | None]:
    """Dial TLS 1.3 to a Fastly VPN server with 4-way route racing or Bridge fallback."""
    ssl_ctx = get_vpn_ssl_context(alpn=("http/1.1",))

    if bridge_url:
        raw_r, raw_w, pump = await open_bridge_tcp(
            bridge_url, server.hostname, server.port, timeout_s=timeout_s
        )
        try:
            loop = asyncio.get_running_loop()
            transport = raw_w.transport
            protocol = transport.get_protocol()
            new_transport = await asyncio.wait_for(
                loop.start_tls(
                    transport,
                    protocol,
                    ssl_ctx,
                    server_hostname=server.hostname,
                ),
                timeout=timeout_s,
            )
            raw_w._transport = new_transport  # type: ignore[attr-defined]
            return raw_r, raw_w, pump
        except Exception:
            pump.cancel()
            with contextlib.suppress(Exception):
                raw_w.close()
            raise

    addrs = (
        [server.resolved_ip]
        if server.resolved_ip
        else resolve_with_fastly_fallback(server.hostname)
    )
    if not addrs:
        addrs = [server.hostname]

    # Parallel route racing (up to ROUTE_RACE_COUNT sockets) to avoid throttled paths.
    targets: list[str] = []
    for ip in addrs[:2]:
        targets.extend([ip] * max(1, ROUTE_RACE_COUNT // min(2, len(addrs))))
    targets = targets[:ROUTE_RACE_COUNT]

    async def _attempt(host_ip: str) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        family = socket.AF_UNSPEC if ":" in host_ip else socket.AF_INET
        return await asyncio.wait_for(
            asyncio.open_connection(
                host=host_ip,
                port=server.port,
                ssl=ssl_ctx,
                server_hostname=server.hostname,
                family=family,
            ),
            timeout=timeout_s,
        )

    tasks = [asyncio.create_task(_attempt(ip)) for ip in targets]
    last_exc: Exception | None = None
    try:
        for done in asyncio.as_completed(tasks):
            try:
                reader, writer = await done
                for t in tasks:
                    if not t.done():
                        t.cancel()
                # Cleanly close any other task that raced and succeeded simultaneously.
                for t in tasks:
                    if t.done() and not t.cancelled() and t.exception() is None:
                        res_r, res_w = t.result()
                        if res_w is not writer:
                            with contextlib.suppress(Exception):
                                res_w.close()
                return reader, writer, None
            except Exception as exc:
                last_exc = exc
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()
    raise last_exc or OSError(f"Failed to dial TLS to {server.hostname}:{server.port}")


class UpstreamAuthRefusedError(RuntimeError):
    """Raised when Fastly returns 401/407 x-fastly-proxy-auth-failed."""


async def dial_socks5_tcp(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    *,
    timeout_s: float = UPSTREAM_TIMEOUT_S,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open a TCP stream to target_host:target_port through a local no-auth SOCKS5 upstream."""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy_host, proxy_port),
        timeout=timeout_s,
    )
    try:
        writer.write(b"\x05\x01\x00")
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)
        greet = await asyncio.wait_for(reader.readexactly(2), timeout=timeout_s)
        if greet != b"\x05\x00":
            raise ConnectionError(f"Upstream SOCKS5 auth handshake failed: {greet!r}")

        host_clean = target_host.strip().strip("[]")
        try:
            ip_obj = ipaddress.ip_address(host_clean)
            if isinstance(ip_obj, ipaddress.IPv4Address):
                addr_bytes = b"\x01" + ip_obj.packed
            else:
                addr_bytes = b"\x04" + ip_obj.packed
        except ValueError:
            enc = host_clean.encode("utf-8")
            if len(enc) > 255:
                raise ValueError(f"Hostname too long for SOCKS5: {target_host!r}") from None
            addr_bytes = b"\x03" + bytes([len(enc)]) + enc

        req = b"\x05\x01\x00" + addr_bytes + struct.pack("!H", target_port)
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)

        rep = await asyncio.wait_for(reader.readexactly(4), timeout=timeout_s)
        if rep[0] != 0x05 or rep[1] != 0x00:
            raise ConnectionError(f"Upstream SOCKS5 CONNECT refused (reply={rep[1]})")
        atyp = rep[3]
        if atyp == 0x01:
            await asyncio.wait_for(reader.readexactly(6), timeout=timeout_s)
        elif atyp == 0x04:
            await asyncio.wait_for(reader.readexactly(18), timeout=timeout_s)
        elif atyp == 0x03:
            dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout_s))[0]
            await asyncio.wait_for(reader.readexactly(dlen + 2), timeout=timeout_s)
        else:
            raise ConnectionError(f"Unsupported upstream SOCKS5 ATYP: {atyp}")
        return reader, writer
    except Exception:
        with contextlib.suppress(Exception):
            writer.close()
        raise


async def http_connect_over_tls(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    target_host: str,
    target_port: int,
    pass_token: str,
    timeout_s: float = UPSTREAM_TIMEOUT_S,
) -> None:
    """Issue HTTP/1.1 CONNECT with Proxy-Authorization: Bearer <pass> on an open TLS stream."""
    eff_port = 443 if target_port in _FCM_PORTS else target_port
    host_hdr = (
        f"[{target_host}]"
        if ":" in target_host and not target_host.startswith("[")
        else target_host
    )
    authority = f"{host_hdr}:{eff_port}"
    req = (
        f"CONNECT {authority} HTTP/1.1\r\n"
        f"Host: {authority}\r\n"
        f"Proxy-Authorization: Bearer {pass_token}\r\n"
        f"Proxy-Connection: Keep-Alive\r\n"
        f"\r\n"
    ).encode("ascii")
    writer.write(req)
    await asyncio.wait_for(writer.drain(), timeout=timeout_s)

    header_buf = bytearray()
    while b"\r\n\r\n" not in header_buf:
        chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout_s)
        if not chunk:
            raise ConnectionError("VPN server closed connection before CONNECT response")
        header_buf.extend(chunk)
        if len(header_buf) > 32_768:
            raise ConnectionError("Oversized CONNECT response from VPN server")

    head_end = header_buf.index(b"\r\n\r\n")
    head_text = header_buf[:head_end].decode("latin1", errors="replace")
    status_line = head_text.split("\r\n", 1)[0]
    parts = status_line.split(" ")
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    if code != 200:
        if "x-fastly-proxy-auth-failed" in head_text.lower() or code in (401, 407):
            raise UpstreamAuthRefusedError(f"VPN proxy pass refused ({status_line})")
        raise ConnectionError(f"VPN CONNECT rejected ({status_line})")


class VeilLocalProxyServer:
    """Async SOCKS5 + HTTP CONNECT local proxy tunneling through Firefox VPN Fastly servers."""

    def __init__(
        self,
        *,
        server: VpnServer,
        get_pass_token: Callable[[], Awaitable[str]],
        on_pass_refused: Callable[[str], None] | None = None,
        listen_host: str = "127.0.0.1",
        listen_port: int = 1080,
        bridge_url: str | None = None,
        block_trackers: bool = True,
        extra_blocked_domains: set[str] | None = None,
        allowed_domains: set[str] | None = None,
        bypass_domains: set[str] | None = None,
        enable_masque_udp: bool = True,
        block_webrtc_udp: bool = False,
        upstream_connector: UpstreamConnector | None = None,
        socks5_upstream: tuple[str, int] | None = None,
        doh_override: Callable[[bytes], Awaitable[bytes | None]] | None = None,
    ) -> None:
        self.server = server
        self._get_pass_token = get_pass_token
        self._on_pass_refused = on_pass_refused
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.bridge_url = bridge_url
        self.block_trackers = block_trackers
        self._blocked_set: set[str] = {d.lower() for d in TRACKER_DOMAINS} | {
            d.lower() for d in (extra_blocked_domains or set())
        }
        self._allowed_set: set[str] = {d.lower() for d in (allowed_domains or set())}
        self._bypass_set: set[str] = {d.lower() for d in (bypass_domains or set())}
        self.enable_masque_udp = enable_masque_udp
        self.block_webrtc_udp = block_webrtc_udp
        self._upstream_connector = upstream_connector
        self._socks5_upstream = socks5_upstream
        self._doh_override = doh_override

        self.counters = ProxyCounters()
        self._tcp_server: asyncio.AbstractServer | None = None
        self._bound_port: int = listen_port
        self._ip_to_domain: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self._udp_transports: set[asyncio.DatagramTransport] = set()
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._doh_client: Any = None
        self._running = False

    @property
    def port(self) -> int:
        return self._bound_port

    @property
    def is_running(self) -> bool:
        return self._running

    def is_domain_blocked(self, domain: str) -> bool:
        if not self.block_trackers:
            return False
        if domain_matches_set(domain, self._allowed_set):
            return False
        return domain_matches_set(domain, self._blocked_set)

    def should_bypass_direct(self, host: str) -> bool:
        if is_private_or_loopback(host):
            return True
        if domain_matches_set(host, self._bypass_set):
            return True
        mapped = self._lookup_domain_for_ip(host)
        return bool(mapped and domain_matches_set(mapped, self._bypass_set))

    def _record_ip_domain(self, ip: str, domain: str) -> None:
        now = time.monotonic()
        self._ip_to_domain[ip] = (domain, now + 600.0)
        self._ip_to_domain.move_to_end(ip)
        while len(self._ip_to_domain) > 4096:
            self._ip_to_domain.popitem(last=False)

    def _lookup_domain_for_ip(self, ip: str) -> str | None:
        entry = self._ip_to_domain.get(ip)
        if not entry:
            return None
        dom, exp = entry
        if time.monotonic() > exp:
            self._ip_to_domain.pop(ip, None)
            return None
        return dom

    async def start(self) -> int:
        """Start listening on listen_host:listen_port (or ephemeral port if 0)."""
        self._tcp_server = await asyncio.start_server(
            self._handle_client,
            host=self.listen_host,
            port=self.listen_port,
        )
        sockets = list(self._tcp_server.sockets or ())
        if sockets:
            self._bound_port = int(sockets[0].getsockname()[1])
        self._running = True
        return self._bound_port

    async def stop(self) -> None:
        self._running = False
        doh_client = self._doh_client
        self._doh_client = None
        if doh_client is not None:
            with contextlib.suppress(Exception):
                await doh_client.aclose()
        for writer in list(self._active_writers):
            with contextlib.suppress(Exception):
                writer.close()
        self._active_writers.clear()
        for tr in list(self._udp_transports):
            with contextlib.suppress(Exception):
                tr.close()
        self._udp_transports.clear()
        if self._tcp_server is not None:
            self._tcp_server.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._tcp_server.wait_closed(), timeout=2.0)
            self._tcp_server = None

    async def _dial_upstream(
        self, target_host: str, target_port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, asyncio.Task[None] | None]:
        if self._upstream_connector is not None:
            r, w = await self._upstream_connector(target_host, target_port)
            return r, w, None

        if self.should_bypass_direct(target_host):
            r, w = await asyncio.wait_for(
                asyncio.open_connection(target_host, target_port),
                timeout=UPSTREAM_TIMEOUT_S,
            )
            return r, w, None

        if self._socks5_upstream is not None:
            up_host, up_port = self._socks5_upstream
            r, w = await dial_socks5_tcp(
                up_host, up_port, target_host, target_port, timeout_s=UPSTREAM_TIMEOUT_S
            )
            return r, w, None

        last_err: Exception | None = None
        for attempt in range(2):
            token = await self._get_pass_token()
            use_bridge = self.bridge_url if (attempt == 1 or self.server.via_bridge) else None
            reader: asyncio.StreamReader | None = None
            writer: asyncio.StreamWriter | None = None
            pump: asyncio.Task[None] | None = None
            try:
                reader, writer, pump = await dial_fastly_tls(
                    self.server,
                    bridge_url=use_bridge,
                    timeout_s=UPSTREAM_TIMEOUT_S,
                )
                await http_connect_over_tls(
                    reader,
                    writer,
                    target_host=target_host,
                    target_port=target_port,
                    pass_token=token,
                )
                return reader, writer, pump
            except UpstreamAuthRefusedError as exc:
                last_err = exc
                if self._on_pass_refused is not None:
                    self._on_pass_refused(token)
                if pump is not None:
                    pump.cancel()
                if writer is not None:
                    with contextlib.suppress(Exception):
                        writer.close()
            except Exception as exc:
                last_err = exc
                if pump is not None:
                    pump.cancel()
                if writer is not None:
                    with contextlib.suppress(Exception):
                        writer.close()
                if not self.bridge_url:
                    break
        raise last_err or OSError(f"Failed to connect to {target_host}:{target_port}")

    async def resolve_dns_in_tunnel(self, dns_query: bytes) -> bytes | None:
        """Intercept a DNS query, block trackers with NXDOMAIN, or resolve via DoH inside VPN."""
        parsed = parse_dns_query_name(dns_query)
        qname = parsed[0] if parsed else ""
        if qname and self.is_domain_blocked(qname):
            self.counters.blocked_trackers += 1
            return build_dns_nxdomain_response(dns_query)

        if self._doh_override is not None:
            resp = await self._doh_override(dns_query)
            if resp and qname:
                for ip in _extract_dns_answer_ips(resp):
                    self._record_ip_domain(ip, qname)
            return resp

        try:
            import httpx

            if self._doh_client is None:
                self._doh_client = httpx.AsyncClient(
                    proxy=f"http://127.0.0.1:{self.port}",
                    verify=get_vpn_ssl_context(),
                    timeout=8.0,
                    trust_env=False,
                    follow_redirects=False,
                )
            resp = await self._doh_client.post(
                f"https://{DOH_HOST}{DOH_PATH}",
                content=dns_query,
                headers={
                    "Content-Type": "application/dns-message",
                    "Accept": "application/dns-message",
                },
            )
            if resp.status_code != 200 or len(resp.content) < 12:
                return None
            body = resp.content
            if qname:
                for ip in _extract_dns_answer_ips(body):
                    self._record_ip_domain(ip, qname)
            return body
        except Exception:
            return None

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self._active_writers.add(writer)
        self.counters.active_connections += 1
        try:
            first = await asyncio.wait_for(reader.read(1), timeout=10.0)
            if not first:
                return
            if first == b"\x05":
                await self._handle_socks5(reader, writer)
            else:
                await self._handle_http_proxy(first, reader, writer)
        except Exception:  # noqa: S110
            pass
        finally:
            self._active_writers.discard(writer)
            self.counters.active_connections = max(0, self.counters.active_connections - 1)
            with contextlib.suppress(Exception):
                writer.close()

    async def _handle_socks5(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        nmethods_b = await asyncio.wait_for(reader.readexactly(1), timeout=10.0)
        nmethods = nmethods_b[0]
        await asyncio.wait_for(reader.readexactly(nmethods), timeout=10.0)
        # No-auth (0x00)
        writer.write(b"\x05\x00")
        await writer.drain()

        req_hdr = await asyncio.wait_for(reader.readexactly(4), timeout=10.0)
        ver, cmd, _rsv, atyp = req_hdr
        if ver != 0x05:
            return
        if atyp == 0x01:
            addr_b = await asyncio.wait_for(reader.readexactly(4), timeout=10.0)
            host = socket.inet_ntop(socket.AF_INET, addr_b)
        elif atyp == 0x03:
            dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=10.0))[0]
            host = (await asyncio.wait_for(reader.readexactly(dlen), timeout=10.0)).decode("utf-8")
        elif atyp == 0x04:
            addr_b = await asyncio.wait_for(reader.readexactly(16), timeout=10.0)
            host = socket.inet_ntop(socket.AF_INET6, addr_b)
        else:
            writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            return
        port = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=10.0))[0]

        if cmd == 0x03:  # UDP ASSOCIATE
            await self._handle_socks5_udp_associate(reader, writer)
            return
        if cmd != 0x01:  # CONNECT only
            writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            return

        # Intercept TCP port 53 DNS queries directly into our in-tunnel DoH resolver!
        if port == 53:
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            await self._serve_tcp_dns(reader, writer)
            return

        effective_domain = host if not _is_ip(host) else (self._lookup_domain_for_ip(host) or "")
        if effective_domain and self.is_domain_blocked(effective_domain):
            self.counters.blocked_trackers += 1
            writer.write(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")  # Connection not allowed
            await writer.drain()
            return

        try:
            up_r, up_w, pump = await self._dial_upstream(host, port)
        except Exception:
            writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            return

        writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()
        await self._pipe_bidirectional(reader, writer, up_r, up_w, pump)

    async def _serve_tcp_dns(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            len_b = await asyncio.wait_for(reader.readexactly(2), timeout=8.0)
            qlen = struct.unpack("!H", len_b)[0]
            if not (12 <= qlen <= 4096):
                return
            query = await asyncio.wait_for(reader.readexactly(qlen), timeout=8.0)
            resp = await self.resolve_dns_in_tunnel(query)
            if resp:
                writer.write(struct.pack("!H", len(resp)) + resp)
                await writer.drain()
        except Exception:
            return

    async def _handle_socks5_udp_associate(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        loop = asyncio.get_running_loop()
        masque_sessions: dict[tuple[str, int], MasqueUdpStream] = {}
        proxy_self = self

        class _UdpRelayProto(asyncio.DatagramProtocol):
            def __init__(self) -> None:
                self.transport: asyncio.DatagramTransport | None = None

            def connection_made(self, transport: asyncio.BaseTransport) -> None:
                self.transport = transport  # type: ignore[assignment]

            def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
                parsed = parse_socks5_udp(data)
                if parsed is None or self.transport is None:
                    return
                dst_host, dst_port, payload = parsed
                # Always intercept UDP port 53 into our in-tunnel DoH + tracker sinkhole!
                if dst_port == 53:
                    asyncio.create_task(self._handle_udp_dns(dst_host, dst_port, payload, addr))
                    return
                if not proxy_self.enable_masque_udp:
                    return
                if not is_masque_udp_port_allowed(
                    dst_port,
                    drop_quic=True,
                    block_webrtc=proxy_self.block_webrtc_udp,
                ):
                    return
                asyncio.create_task(self._forward_masque(dst_host, dst_port, payload, addr))

            async def _handle_udp_dns(
                self, dst_host: str, dst_port: int, query: bytes, client_addr: tuple[str, int]
            ) -> None:
                resp = await proxy_self.resolve_dns_in_tunnel(query)
                if resp and self.transport is not None:
                    pkt = build_socks5_udp(dst_host, dst_port, resp)
                    with contextlib.suppress(Exception):
                        self.transport.sendto(pkt, client_addr)

            async def _forward_masque(
                self, dst_host: str, dst_port: int, payload: bytes, client_addr: tuple[str, int]
            ) -> None:
                key = (dst_host, dst_port)
                stream = masque_sessions.get(key)
                if stream is None:
                    try:
                        token = await proxy_self._get_pass_token()
                    except Exception:
                        return

                    def _on_reply(dg: bytes) -> None:
                        if self.transport is not None:
                            pkt = build_socks5_udp(dst_host, dst_port, dg)
                            with contextlib.suppress(Exception):
                                self.transport.sendto(pkt, client_addr)

                    stream = MasqueUdpStream(
                        server_host=proxy_self.server.hostname,
                        server_ip=proxy_self.server.resolved_ip,
                        server_port=proxy_self.server.port,
                        pass_token=token,
                        target_host=dst_host,
                        target_port=dst_port,
                        on_datagram=_on_reply,
                    )
                    masque_sessions[key] = stream
                    ok = await stream.open()
                    if not ok:
                        masque_sessions.pop(key, None)
                        return
                await stream.send_datagram(payload)

        transport, _proto = await loop.create_datagram_endpoint(
            _UdpRelayProto, local_addr=(self.listen_host, 0)
        )
        self._udp_transports.add(transport)
        bind_ip, bind_port = transport.get_extra_info("sockname")[:2]
        packed_ip = socket.inet_aton(bind_ip if bind_ip != "0.0.0.0" else "127.0.0.1")  # noqa: S104
        writer.write(b"\x05\x00\x00\x01" + packed_ip + struct.pack("!H", bind_port))
        await writer.drain()

        # Keep UDP relay alive until the controlling TCP connection closes.
        try:
            while await reader.read(1024):
                pass
        finally:
            self._udp_transports.discard(transport)
            with contextlib.suppress(Exception):
                transport.close()
            for sess in list(masque_sessions.values()):
                await sess.close()

    async def _handle_http_proxy(
        self,
        first_byte: bytes,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        buf = bytearray(first_byte)
        while b"\r\n\r\n" not in buf:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=10.0)
            if not chunk:
                return
            buf.extend(chunk)
            if len(buf) > 32_768:
                return
        head_end = buf.index(b"\r\n\r\n")
        head_text = buf[:head_end].decode("latin1", errors="replace")
        leftover = bytes(buf[head_end + 4 :])
        first_line = head_text.split("\r\n", 1)[0]
        parts = first_line.split(" ")
        if len(parts) < 3:
            return
        method, target, _version = parts[0].upper(), parts[1], parts[2]

        if method == "CONNECT":
            host, port = _parse_host_port(target, default_port=443)
            if not host:
                writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                await writer.drain()
                return
            if self.is_domain_blocked(host):
                self.counters.blocked_trackers += 1
                writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                await writer.drain()
                return
            try:
                up_r, up_w, pump = await self._dial_upstream(host, port)
            except Exception:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                await writer.drain()
                return
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            if leftover:
                up_w.write(leftover)
                await up_w.drain()
            await self._pipe_bidirectional(reader, writer, up_r, up_w, pump)
            return

        # Plain HTTP forward proxy (GET/POST http://host/path HTTP/1.1)
        from urllib.parse import urlsplit

        parsed = urlsplit(target)
        host = parsed.hostname or ""
        port = parsed.port or 80
        if not host:
            writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            await writer.drain()
            return
        if self.is_domain_blocked(host):
            self.counters.blocked_trackers += 1
            writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            await writer.drain()
            return
        try:
            up_r, up_w, pump = await self._dial_upstream(host, port)
        except Exception:
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await writer.drain()
            return
        rel_path = parsed.path or "/"
        if parsed.query:
            rel_path = f"{rel_path}?{parsed.query}"
        lines = head_text.split("\r\n")
        rebuilt = [f"{method} {rel_path} HTTP/1.1"]
        for line in lines[1:]:
            if line.lower().startswith("proxy-"):
                continue
            rebuilt.append(line)
        up_w.write(("\r\n".join(rebuilt) + "\r\n\r\n").encode("latin1") + leftover)
        await up_w.drain()
        await self._pipe_bidirectional(reader, writer, up_r, up_w, pump)

    async def _pipe_bidirectional(
        self,
        c_reader: asyncio.StreamReader,
        c_writer: asyncio.StreamWriter,
        u_reader: asyncio.StreamReader,
        u_writer: asyncio.StreamWriter,
        pump: asyncio.Task[None] | None,
    ) -> None:
        async def _copy(src: asyncio.StreamReader, dst: asyncio.StreamWriter, is_up: bool) -> None:
            try:
                while True:
                    data = await src.read(65_536)
                    if not data:
                        break
                    if is_up:
                        self.counters.bytes_up += len(data)
                    else:
                        self.counters.bytes_down += len(data)
                    dst.write(data)
                    await dst.drain()
            except Exception:  # noqa: S110
                pass
            finally:
                with contextlib.suppress(Exception):
                    if dst.can_write_eof():
                        dst.write_eof()

        try:
            await asyncio.gather(
                _copy(c_reader, u_writer, True),
                _copy(u_reader, c_writer, False),
                return_exceptions=True,
            )
        finally:
            if pump is not None:
                pump.cancel()
            with contextlib.suppress(Exception):
                u_writer.close()

    async def verify_tunnel_egress_info(self, *, timeout_s: float = 8.0) -> tuple[str | None, str]:
        """Pre-flight probe returning (exit_ip, colo_or_empty) through the local proxy."""
        import httpx

        proxy_url = f"http://127.0.0.1:{self.port}"
        ssl_ctx = get_vpn_ssl_context()
        urls = (
            ("https://1.1.1.1/cdn-cgi/trace", "https://api.ipify.org")
            if self._socks5_upstream is not None
            else ("https://api.ipify.org", "https://1.1.1.1/cdn-cgi/trace")
        )
        for probe_url in urls:
            try:
                async with httpx.AsyncClient(
                    proxy=proxy_url,
                    verify=ssl_ctx,
                    timeout=timeout_s,
                    trust_env=False,
                    follow_redirects=False,
                ) as client:
                    resp = await client.get(probe_url)
                if resp.status_code == 200:
                    text = resp.text.strip()
                    if "ip=" in text:
                        found_ip: str | None = None
                        found_colo = ""
                        for line in text.splitlines():
                            if line.startswith("ip="):
                                found_ip = line.split("=", 1)[1].strip()
                            elif line.startswith("colo="):
                                found_colo = line.split("=", 1)[1].strip()
                        if found_ip:
                            return found_ip, found_colo
                    if text:
                        return text.splitlines()[0].strip(), ""
            except Exception:  # noqa: S112
                continue
        return None, ""

    async def verify_tunnel_egress(self, *, timeout_s: float = 8.0) -> str | None:
        """Pre-flight probe through local proxy confirming live egress before TUN switch."""
        ip, _colo = await self.verify_tunnel_egress_info(timeout_s=timeout_s)
        return ip


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _parse_host_port(authority: str, *, default_port: int = 443) -> tuple[str, int]:
    text = authority.strip()
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return "", default_port
        host = text[1:end]
        rest = text[end + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            return host, int(rest[1:])
        return host, default_port
    if ":" in text:
        h, p = text.rsplit(":", 1)
        if p.isdigit():
            return h.strip(), int(p)
    return text, default_port


def _decode_chunked_body(raw: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(raw):
        nl = raw.find(b"\r\n", pos)
        if nl == -1:
            break
        size_hex = raw[pos:nl].split(b";", 1)[0].strip()
        try:
            size = int(size_hex, 16)
        except ValueError:
            break
        pos = nl + 2
        if size == 0:
            break
        out.extend(raw[pos : pos + size])
        pos += size + 2
    return bytes(out)
