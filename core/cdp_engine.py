from __future__ import annotations
import asyncio
import json
import os
from pathlib import Path
import subprocess
import threading
import httpx
import websockets
from core.ip_detector import ExitInfo
from core.win_timezone import STATE_DIR

CDP_PORT = 9222
CDP_PROFILE_DIR = STATE_DIR / "ShieldedChromeProfile"

COUNTRY_TO_LOCALE = {
    "US": "en-US", "GB": "en-GB", "CA": "en-CA", "AU": "en-AU", "NZ": "en-NZ",
    "IE": "en-IE", "DE": "de-DE", "AT": "de-AT", "CH": "de-CH", "NL": "nl-NL",
    "BE": "nl-BE", "FR": "fr-FR", "ES": "es-ES", "IT": "it-IT", "PT": "pt-PT",
    "SE": "sv-SE", "NO": "nb-NO", "DK": "da-DK", "FI": "fi-FI", "PL": "pl-PL",
    "CZ": "cs-CZ", "RO": "ro-RO", "HU": "hu-HU", "GR": "el-GR", "TR": "tr-TR",
    "AE": "ar-AE", "SG": "en-SG", "JP": "ja-JP", "KR": "ko-KR", "HK": "zh-HK",
    "TW": "zh-TW", "BR": "pt-BR", "MX": "es-MX", "IN": "en-IN", "IR": "fa-IR",
}


def _build_shield_js(lat: float | None, lon: float | None) -> str:
    lat_js = "null" if lat is None else f"{float(lat):.6f}"
    lon_js = "null" if lon is None else f"{float(lon):.6f}"
    return f"""
(() => {{
  const lat = {lat_js};
  const lon = {lon_js};
  try {{
    if (navigator.getBattery) {{
      Object.defineProperty(Navigator.prototype, 'getBattery', {{
        value: () => Promise.resolve({{
          charging: true, chargingTime: 0, dischargingTime: Infinity, level: 1.0,
          addEventListener: () => {{}}, removeEventListener: () => {{}}
        }}),
        configurable: true
      }});
    }}
    if ('connection' in navigator) {{
      Object.defineProperty(Navigator.prototype, 'connection', {{
        get: () => ({{
          effectiveType: '4g', rtt: 50, downlink: 10, saveData: false,
          addEventListener: () => {{}}, removeEventListener: () => {{}}
        }}),
        configurable: true
      }});
    }}
    if (lat !== null && lon !== null && navigator.geolocation) {{
      const makePos = () => ({{
        coords: {{
          latitude: lat,
          longitude: lon,
          accuracy: 42,
          altitude: null,
          altitudeAccuracy: null,
          heading: null,
          speed: null
        }},
        timestamp: Date.now()
      }});
      const proto = Object.getPrototypeOf(navigator.geolocation);
      Object.defineProperty(proto, 'getCurrentPosition', {{
        value: function(success) {{
          if (typeof success === 'function') {{
            setTimeout(() => success(makePos()), 25);
          }}
        }},
        configurable: true
      }});
      Object.defineProperty(proto, 'watchPosition', {{
        value: function(success) {{
          if (typeof success === 'function') {{
            setTimeout(() => success(makePos()), 25);
          }}
          return 1;
        }},
        configurable: true
      }});
      Object.defineProperty(proto, 'clearWatch', {{
        value: function() {{}},
        configurable: true
      }});
      if (navigator.permissions && navigator.permissions.query) {{
        const origQuery = navigator.permissions.query.bind(navigator.permissions);
        navigator.permissions.query = (desc) => {{
          if (desc && desc.name === 'geolocation') {{
            return Promise.resolve({{
              state: 'granted',
              name: 'geolocation',
              onchange: null,
              addEventListener: () => {{}},
              removeEventListener: () => {{}}
            }});
          }}
          return origQuery(desc);
        }};
      }}
    }}
  }} catch (_) {{}}
}})();
"""


def country_to_locale(country_code: str) -> str:
    return COUNTRY_TO_LOCALE.get(country_code.upper(), "en-US")


def find_chrome_exe() -> Path | None:
    candidates = [
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Google" / "Chrome" / "Application" / "chrome.exe",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Google" / "Chrome" / "Application" / "chrome.exe",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Google" / "Chrome" / "Application" / "chrome.exe",
    ]
    for p in candidates:
        if p.exists():
            return p
    return None


def launch_shielded_chrome(port: int = CDP_PORT) -> Path:
    exe = find_chrome_exe()
    if not exe:
        raise FileNotFoundError("Google Chrome executable not found in standard Windows locations.")
    CDP_PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    args = [
        str(exe),
        f"--remote-debugging-port={port}",
        f"--user-data-dir={CDP_PROFILE_DIR}",
        "--no-first-run",
        "--no-default-browser-check",
        "about:blank",
    ]
    subprocess.Popen(args, creationflags=subprocess.DETACHED_PROCESS)
    return exe


def _get_browser_ws_url(port: int = CDP_PORT) -> str | None:
    try:
        with httpx.Client(timeout=1.5) as client:
            r = client.get(f"http://127.0.0.1:{port}/json/version")
            r.raise_for_status()
            return r.json().get("webSocketDebuggerUrl")
    except Exception:
        return None


class CDPEngine:
    def __init__(self, port: int = CDP_PORT) -> None:
        self.port = port
        self._conn_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ready = threading.Event()
        self._ws = None
        self._connected = False
        self._next_id = 1
        self._pending: dict[int, asyncio.Future] = {}
        self._sessions: set[str] = set()
        self._script_ids: dict[str, str] = {}
        self._info: ExitInfo | None = None

    def _ensure_connected(self) -> bool:
        with self._conn_lock:
            if self._connected and self._loop and self._loop.is_running():
                return True

            ws_url = _get_browser_ws_url(self.port)
            if not ws_url:
                return False

            if self._thread and self._thread.is_alive():
                self._thread.join(timeout=1.0)

            self._ready.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                args=(ws_url,),
                name="veil-cdp-session",
                daemon=True,
            )
            self._thread.start()

        self._ready.wait(timeout=4.0)
        return self._connected

    def _run_loop(self, ws_url: str) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            loop.run_until_complete(self._session_main(ws_url))
        finally:
            self._connected = False
            self._ws = None
            self._sessions.clear()
            self._script_ids.clear()
            for fut in list(self._pending.values()):
                if not fut.done():
                    fut.set_exception(ConnectionError("CDP WebSocket closed"))
            self._pending.clear()
            self._ready.set()
            loop.close()
            self._loop = None

    async def _send(self, method: str, params: dict | None = None, session_id: str | None = None) -> dict:
        if not self._ws:
            raise ConnectionError("CDP WebSocket is not connected")
        msg_id = self._next_id
        self._next_id += 1
        payload: dict = {"id": msg_id, "method": method, "params": params or {}}
        if session_id:
            payload["sessionId"] = session_id

        fut = self._loop.create_future()
        self._pending[msg_id] = fut
        await self._ws.send(json.dumps(payload))
        try:
            return await asyncio.wait_for(fut, timeout=3.0)
        finally:
            self._pending.pop(msg_id, None)

    async def _session_main(self, ws_url: str) -> None:
        try:
            async with websockets.connect(ws_url, open_timeout=3.0, max_size=None) as ws:
                self._ws = ws
                reader = asyncio.create_task(self._reader_loop(ws))
                await self._send("Target.setDiscoverTargets", {"discover": True})
                await self._send(
                    "Target.setAutoAttach",
                    {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True},
                )
                self._connected = True
                self._ready.set()
                await reader
        except Exception:
            self._connected = False
            self._ready.set()

    async def _reader_loop(self, ws) -> None:
        async for raw in ws:
            msg = json.loads(raw)
            msg_id = msg.get("id")
            if msg_id is not None:
                fut = self._pending.get(msg_id)
                if fut and not fut.done():
                    fut.set_result(msg)
                continue

            method = msg.get("method")
            params = msg.get("params") or {}
            if method == "Target.attachedToTarget":
                sid = params.get("sessionId")
                ttype = (params.get("targetInfo") or {}).get("type")
                if sid and ttype == "page":
                    self._sessions.add(sid)
                    if self._info is not None:
                        asyncio.create_task(self._apply_to_session(sid, self._info))
            elif method == "Target.detachedFromTarget":
                sid = params.get("sessionId")
                if sid:
                    self._sessions.discard(sid)
                    self._script_ids.pop(sid, None)

    async def _apply_to_session(self, session_id: str, info: ExitInfo) -> bool:
        locale = country_to_locale(info.country_code)
        accept_lang = f"{locale},{locale.split('-')[0]};q=0.9"
        try:
            if info.iana_tz:
                await self._send("Emulation.setTimezoneOverride", {"timezoneId": info.iana_tz}, session_id)

            await self._send("Emulation.setLocaleOverride", {"locale": ""}, session_id)
            await self._send("Emulation.setLocaleOverride", {"locale": locale}, session_id)

            if info.lat is not None and info.lon is not None:
                await self._send(
                    "Emulation.setGeolocationOverride",
                    {"latitude": float(info.lat), "longitude": float(info.lon), "accuracy": 42},
                    session_id,
                )

            await self._send("Network.enable", {}, session_id)
            await self._send(
                "Network.setExtraHTTPHeaders",
                {"headers": {"Accept-Language": accept_lang}},
                session_id,
            )

            await self._send("Page.enable", {}, session_id)
            old_id = self._script_ids.get(session_id)
            if old_id:
                await self._send("Page.removeScriptToEvaluateOnNewDocument", {"identifier": old_id}, session_id)
            res = await self._send(
                "Page.addScriptToEvaluateOnNewDocument",
                {"source": _build_shield_js(info.lat, info.lon)},
                session_id,
            )
            new_id = (res.get("result") or {}).get("identifier")
            if new_id:
                self._script_ids[session_id] = new_id
            return True
        except Exception:
            return False

    async def _apply_to_all_sessions(self, info: ExitInfo) -> int:
        await asyncio.sleep(0.25)
        sessions = list(self._sessions)
        synced = 0
        for sid in sessions:
            if await self._apply_to_session(sid, info):
                synced += 1
        return synced

    def sync_all_tabs(self, info: ExitInfo) -> tuple[int, str]:
        self._info = info
        if not self._ensure_connected() or not self._loop:
            return 0, f"No CDP Chrome listening on port {self.port}."

        locale = country_to_locale(info.country_code)
        try:
            fut = asyncio.run_coroutine_threadsafe(self._apply_to_all_sessions(info), self._loop)
            count = fut.result(timeout=6.0)
            return count, f"CDP persistent shield active on {count} tab(s) -> {info.iana_tz} | {locale}"
        except Exception as exc:
            return 0, f"CDP sync error: {exc}"