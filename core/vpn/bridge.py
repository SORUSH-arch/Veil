"""Foxhole-compatible Cloudflare Worker Bridge (wss://<worker>/<key>/<host>:<port>)."""

from __future__ import annotations

import asyncio
import contextlib
import re
import secrets
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

_BRIDGE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
_BRIDGE_WINDOW_BYTES = 512 * 1024  # 512 KiB backpressure ack window matching worker.js


def parse_bridge_url(raw: str | None) -> str | None:
    """Validate and normalize a Cloudflare Worker Bridge URL (`https://<host>[:port]/<key>`)."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text or len(text) > 300:
        return None
    parsed = urlsplit(text)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return None
    key = parsed.path.strip("/")
    if "/" in key or not _BRIDGE_KEY_RE.match(key):
        return None
    host_port = parsed.hostname.lower()
    if parsed.port and parsed.port != 443:
        host_port = f"{host_port}:{parsed.port}"
    return f"https://{host_port}/{key}"


def bridge_host(bridge_url: str) -> str:
    """Return hostname portion of a validated bridge URL (for route pinning)."""
    norm = parse_bridge_url(bridge_url)
    if not norm:
        return ""
    return (urlsplit(norm).hostname or "").lower()


def bridge_ws_url(bridge_url: str, target_host: str, target_port: int) -> str:
    """Construct the WebSocket dial URL for tunneling TCP to target_host:target_port."""
    norm = parse_bridge_url(bridge_url)
    if not norm:
        raise ValueError("Invalid Cloudflare Worker Bridge URL")
    ws_base = "wss://" + norm[len("https://") :]
    host_fmt = (
        f"[{target_host}]"
        if ":" in target_host and not target_host.startswith("[")
        else target_host
    )
    dest = quote(f"{host_fmt}:{target_port}", safe=":[].-")
    return f"{ws_base}/{dest}"


def generate_bridge_key() -> str:
    """Generate a cryptographically random 32-char URL-safe bridge secret key."""
    return secrets.token_urlsafe(24)


def generate_worker_js(key: str | None = None) -> tuple[str, str]:
    """Generate a ready-to-deploy Cloudflare Worker script (Foxhole-compatible wire format)."""
    secret = key if (key and _BRIDGE_KEY_RE.match(key)) else generate_bridge_key()
    script = f"""// Veil / Foxhole-compatible Cloudflare Worker Bridge
// Deploy at https://dash.cloudflare.com -> Workers & Pages -> Create Worker -> Edit code
import {{ connect }} from "cloudflare:sockets";

const KEY = "{secret}";
const VERSION = "veil-bridge-1";
const WINDOW = 524288;
const ALLOWED_PORTS = new Set([80, 443, 3478, 8080, 8443]);

function isAllowedTarget(host, port) {{
  if (!host || host.length > 253) return false;
  if (!(ALLOWED_PORTS.has(port) || (port >= 1024 && port <= 65535))) return false;
  return /^[a-z0-9._:\\[\\]-]+$/i.test(host);
}}

export default {{
  async fetch(request) {{
    const url = new URL(request.url);
    const parts = url.pathname.split("/").filter(Boolean);
    if (parts.length < 1 || parts[0] !== KEY || parts.length > 2) {{
      return new Response("Not found", {{ status: 404 }});
    }}
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {{
      return new Response(`veil bridge ${{VERSION}}\\n`, {{ status: 200 }});
    }}
    const rawTarget = decodeURIComponent(parts[1] || "");
    const match = /^(.+):(\\d{{1,5}})$/.exec(rawTarget);
    if (!match || !isAllowedTarget(match[1], Number(match[2]))) {{
      return new Response("Forbidden target", {{ status: 403 }});
    }}
    let upstream;
    try {{
      upstream = connect({{ hostname: match[1], port: Number(match[2]) }});
      await upstream.opened;
    }} catch {{
      return new Response("Upstream unreachable", {{ status: 502 }});
    }}

    const [client, server] = Object.values(new WebSocketPair());
    server.binaryType = "arraybuffer";
    server.accept();
    const writer = upstream.writable.getWriter();
    let given = 0;
    let taken = 0;
    let wake = null;
    let closed = false;

    const closeAll = (code = 1000) => {{
      if (closed) return;
      closed = true;
      if (wake) {{ wake(); wake = null; }}
      writer.close().catch(() => {{}});
      upstream.close().catch(() => {{}});
      try {{ server.close(code); }} catch {{}}
    }};

    let chain = Promise.resolve();
    server.addEventListener("message", ({{ data }}) => {{
      if (typeof data === "string") {{
        const ack = Number(data);
        if (ack > taken && ack <= given) taken = ack;
        if (wake && given - taken < WINDOW) {{ wake(); wake = null; }}
        return;
      }}
      const bytes = new Uint8Array(data);
      chain = chain.then(() => writer.write(bytes)).catch(() => closeAll(1011));
    }});
    server.addEventListener("close", () => closeAll());
    server.addEventListener("error", () => closeAll(1011));

    (async () => {{
      const reader = upstream.readable.getReader();
      try {{
        while (!closed) {{
          while (given - taken >= WINDOW && !closed) {{
            await new Promise((r) => {{ wake = r; }});
          }}
          if (closed) break;
          const {{ value, done }} = await reader.read();
          if (done) break;
          if (value && value.byteLength) {{
            server.send(value);
            given += value.byteLength;
          }}
        }}
      }} catch {{}} finally {{
        closeAll();
      }}
    }})();

    return new Response(null, {{ status: 101, webSocket: client }});
  }},
}};
"""
    return secret, script


def test_bridge_url(
    bridge_url: str,
    *,
    timeout: float = 8.0,
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, str]:
    """Verify that a Cloudflare Worker Bridge URL responds with HTTP 200."""
    norm = parse_bridge_url(bridge_url)
    if not norm:
        return False, "Invalid bridge URL. Expected https://<worker>.workers.dev/<key>"
    kwargs: dict[str, Any] = {"timeout": timeout, "trust_env": False, "follow_redirects": False}
    if transport is not None:
        kwargs["transport"] = transport
    try:
        with httpx.Client(**kwargs) as client:
            resp = client.get(norm)
        if resp.status_code == 200:
            banner = resp.text.strip().splitlines()[0] if resp.text.strip() else "Bridge OK"
            return True, f"Reachable ({banner[:48]})"
        if resp.status_code == 404:
            return False, "Bridge key rejected (HTTP 404 — check key in URL)"
        return False, f"Bridge returned HTTP {resp.status_code}"
    except httpx.HTTPError as exc:
        return False, f"Bridge unreachable: {exc}"


class BridgeWebSocketStream:
    """Async binary stream over a Cloudflare Worker WebSocket for raw TLS-over-WS tunneling."""

    def __init__(self, ws: Any) -> None:
        self._ws = ws
        self._buf = bytearray()
        self._received = 0
        self._acked = 0
        self._closed = False

    async def read(self, n: int = 65_536) -> bytes:
        if self._buf:
            out = bytes(self._buf[:n])
            del self._buf[:n]
            return out
        if self._closed:
            return b""
        while True:
            try:
                msg = await self._ws.recv()
            except Exception:
                self._closed = True
                return b""
            if isinstance(msg, bytes):
                if not msg:
                    continue
                self._received += len(msg)
                if self._received - self._acked >= _BRIDGE_WINDOW_BYTES // 2:
                    self._acked = self._received
                    with contextlib.suppress(Exception):
                        await self._ws.send(str(self._acked))
                if len(msg) <= n:
                    return msg
                self._buf.extend(msg[n:])
                return msg[:n]

    async def write(self, data: bytes) -> None:
        if not data or self._closed:
            return
        await self._ws.send(data)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        with contextlib.suppress(Exception):
            await self._ws.close()


async def open_bridge_tcp(
    bridge_url: str,
    target_host: str,
    target_port: int,
    *,
    timeout_s: float = 10.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, asyncio.Task[None]]:
    """Open a local socketpair bridged over a Cloudflare Worker WebSocket for TLS wrapping."""
    import socket

    import websockets

    ws_url = bridge_ws_url(bridge_url, target_host, target_port)
    ws = await asyncio.wait_for(
        websockets.connect(ws_url, max_size=None, open_timeout=timeout_s),
        timeout=timeout_s,
    )
    stream = BridgeWebSocketStream(ws)
    s_app, s_bridge = socket.socketpair()
    s_app.setblocking(False)
    s_bridge.setblocking(False)

    app_reader, app_writer = await asyncio.open_connection(sock=s_app)
    br_reader, br_writer = await asyncio.open_connection(sock=s_bridge)

    async def _pump() -> None:
        async def _ws_to_sock() -> None:
            with contextlib.suppress(Exception):
                while True:
                    chunk = await stream.read(65_536)
                    if not chunk:
                        break
                    br_writer.write(chunk)
                    await br_writer.drain()
            with contextlib.suppress(Exception):
                br_writer.close()

        async def _sock_to_ws() -> None:
            with contextlib.suppress(Exception):
                while True:
                    chunk = await br_reader.read(65_536)
                    if not chunk:
                        break
                    await stream.write(chunk)
            await stream.close()

        try:
            await asyncio.gather(_ws_to_sock(), _sock_to_ws(), return_exceptions=True)
        finally:
            await stream.close()
            with contextlib.suppress(Exception):
                br_writer.close()

    pump_task = asyncio.create_task(_pump())
    return app_reader, app_writer, pump_task
