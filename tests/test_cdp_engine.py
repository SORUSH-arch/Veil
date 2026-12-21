"""Unit tests for core.cdp_engine (JS safety, URL validation, pipe framing, concurrency)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from core import cdp_engine
from core.cdp_engine import (
    CDPEngine,
    _build_shield_js,
    build_chrome_launch_args,
    build_crt_fd_block,
    validate_cdp_ws_url,
)
from core.ip_detector import ExitInfo


def test_build_shield_js_rejects_nan_and_does_not_spoof_permissions_by_default() -> None:
    js = _build_shield_js(float("nan"), float("inf"))
    assert "const lat = null;" in js
    assert "const lon = null;" in js
    assert "const spoofGeoPerm = false;" in js
    # Ensure const declarations sit inside try { ... }.
    assert js.index("try {") < js.index("const lat = null;")


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1:9222/devtools/browser/abc",
        "ws://evil.com:9222/devtools/browser/abc",
        "ws://127.0.0.1:9999/devtools/browser/abc",
        "ws://127.0.0.1:9222/other/path",
    ],
)
def test_validate_cdp_ws_url_rejects_ssrf_and_wrong_port(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_cdp_ws_url(bad_url, expected_port=9222)


def test_validate_cdp_ws_url_accepts_valid_loopback_url() -> None:
    url = "ws://127.0.0.1:9222/devtools/browser/1234-5678"
    assert validate_cdp_ws_url(url, expected_port=9222) == url


def test_launch_args_include_pipe_custom_profile_and_lang(tmp_path: Path) -> None:
    exe = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    args = build_chrome_launch_args(exe, profile_dir=tmp_path, use_pipe=True, lang="de-DE")
    assert "--remote-debugging-pipe" in args
    assert f"--user-data-dir={tmp_path}" in args
    assert "--lang=de-DE" in args


def test_find_chrome_exe_ignores_empty_localappdata(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "pf"))
    monkeypatch.setenv("ProgramFiles(x86)", str(tmp_path / "pf86"))
    monkeypatch.setenv("LOCALAPPDATA", "")
    assert cdp_engine.find_chrome_exe() is None


def test_build_crt_fd_block_size() -> None:
    block = build_crt_fd_block(100, 200)
    assert len(block) in (29, 49)


class _FakeCDPTransport:
    """In-memory mock CDP transport recording commands and emitting attached target events."""

    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []
        self._incoming: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        self._script_counter = 0

    async def send_json(self, payload: dict[str, Any]) -> None:
        self.sent.append(payload)
        msg_id = payload.get("id")
        method = payload.get("method")
        if method == "Target.setAutoAttach":
            await self._incoming.put({"id": msg_id, "result": {}})
            await self._incoming.put(
                {
                    "method": "Target.attachedToTarget",
                    "params": {
                        "sessionId": "sid-1",
                        "targetInfo": {"type": "page", "targetId": "t-1"},
                    },
                }
            )
            await self._incoming.put(
                {
                    "method": "Target.attachedToTarget",
                    "params": {
                        "sessionId": "sid-worker",
                        "targetInfo": {"type": "service_worker", "targetId": "t-2"},
                    },
                }
            )
            return
        if method == "Page.addScriptToEvaluateOnNewDocument":
            self._script_counter += 1
            await self._incoming.put(
                {"id": msg_id, "result": {"identifier": f"scr-{self._script_counter}"}}
            )
            return
        await self._incoming.put({"id": msg_id, "result": {}})

    async def recv_json(self) -> dict[str, Any] | None:
        return await self._incoming.get()

    async def close(self) -> None:
        await self._incoming.put(None)


def test_cdp_engine_serializes_session_and_closes_cleanly() -> None:
    transport = _FakeCDPTransport()
    engine = CDPEngine(align_locale=True)
    assert engine.attach_transport(transport) is True

    info = ExitInfo(
        ip="203.0.113.5",
        country_code="DE",
        country_name="Germany",
        city="Berlin",
        iana_tz="Europe/Berlin",
        utc_offset="UTC+01:00",
        lat=52.52,
        lon=13.405,
        isp="TestVPN",
        provider="get.geojs.io",
    )
    count, msg = engine.sync_all_tabs(info)
    assert count == 2
    assert "de-DE" in msg

    # Syncing again must remove previous script ID before adding new one (no leaked scripts).
    count2, _ = engine.sync_all_tabs(info)
    assert count2 == 2
    removes = [
        m for m in transport.sent if m.get("method") == "Page.removeScriptToEvaluateOnNewDocument"
    ]
    assert len(removes) >= 1

    # Service worker session must receive TZ override without invalid Page.enable calls.
    worker_methods = [m.get("method") for m in transport.sent if m.get("sessionId") == "sid-worker"]
    assert "Emulation.setTimezoneOverride" in worker_methods
    assert "Page.enable" not in worker_methods

    engine.close()
    assert engine._connected is False
