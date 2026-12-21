"""Unit tests for Named Pipe IPC framing, allowlist validation, SDDL flags, and client session."""

from __future__ import annotations

import struct
import sys
from pathlib import Path
from typing import Any

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only module tests", allow_module_level=True)

from core.backend import LocalPrivilegedBackend
from core.ipc_client import PipePrivilegedBackend, ServiceRPCError
from core.state_store import StateStore
from service.ipc_protocol import (
    MAX_IPC_FRAME_BYTES,
    IPCValidationError,
    decode_frame,
    encode_frame,
    validate_rpc_request,
)
from service.pipe_server import NamedPipeServer
from service.security import (
    FILE_FLAG_FIRST_PIPE_INSTANCE,
    PIPE_REJECT_REMOTE_CLIENTS,
    SERVICE_PIPE_SDDL,
    verify_pipe_client_session,
)


def test_frame_round_trip_and_bounds() -> None:
    payload = {"id": "req-1", "method": "get_status", "params": {}}
    raw = encode_frame(payload)
    offset = 0

    def read_exact(n: int) -> bytes:
        nonlocal offset
        chunk = raw[offset : offset + n]
        offset += n
        return chunk

    assert decode_frame(read_exact) == payload

    # Oversized frame header must be rejected before reading body.
    bad_hdr = struct.pack(">I", MAX_IPC_FRAME_BYTES + 1)
    with pytest.raises(IPCValidationError, match="Invalid IPC frame length"):
        decode_frame(lambda _n: bad_hdr)

    # NaN must be rejected during encoding.
    with pytest.raises(IPCValidationError):
        encode_frame({"id": "1", "val": float("nan")})


@pytest.mark.parametrize(
    "bad_req",
    [
        {"id": "1", "method": "exec_shell", "params": {"cmd": "whoami"}},
        {"id": "1", "method": "get_status", "params": {"extra": True}},
        {"id": "1", "method": "sync_timezone", "params": {"win_tz_id": "/g"}},
        {"id": "1", "method": "set_hosts_blocker", "params": {"enabled": 1}},
        {"id": "1", "method": "pause_network_layers", "params": {"duration_sec": 5}},
        {"id": "1", "method": "pause_network_layers", "params": {"duration_sec": True}},
        {
            "id": "1",
            "method": "set_kill_switch",
            "params": {"enabled": True, "vpn_app_paths": [r"..\evil.exe"]},
        },
        {
            "id": "1",
            "method": "set_kill_switch",
            "params": {"enabled": True, "vpn_app_paths": [r"C:\Tools\not_exe.bat"]},
        },
        {
            "id": "1",
            "method": "set_browser_policies",
            "params": {"enabled": True, "options": {"arbitrary_reg_key": True}},
        },
    ],
)
def test_validate_rpc_request_rejects_unauthorized_or_malformed_inputs(
    bad_req: dict[str, Any],
) -> None:
    with pytest.raises(IPCValidationError):
        validate_rpc_request(bad_req)


def test_verify_pipe_client_session_blocks_session0_and_other_sessions() -> None:
    ok_s0, msg_s0 = verify_pipe_client_session(
        10,
        get_client_pid=lambda _h: 500,
        pid_to_session=lambda _p: 0,
        get_active_console_session=lambda: 1,
    )
    assert ok_s0 is False
    assert "Session 0" in msg_s0

    ok_wrong, _ = verify_pipe_client_session(
        10,
        get_client_pid=lambda _h: 501,
        pid_to_session=lambda _p: 2,
        get_active_console_session=lambda: 1,
    )
    assert ok_wrong is False

    ok_good, _ = verify_pipe_client_session(
        10,
        get_client_pid=lambda _h: 502,
        pid_to_session=lambda _p: 1,
        get_active_console_session=lambda: 1,
    )
    assert ok_good is True


def test_named_pipe_server_creates_with_first_instance_and_reject_remote_flags(
    tmp_path: Path,
) -> None:
    observed: dict[str, int] = {}

    class _FakeKernel32:
        def CreateNamedPipeW(
            self,
            name: Any,
            open_mode: Any,
            pipe_mode: Any,
            *rest: Any,
        ) -> int:
            del name, rest
            observed["open_mode"] = int(open_mode.value)
            observed["pipe_mode"] = int(pipe_mode.value)
            return 1234

    class _FakeSA:
        pass

    import ctypes

    sa = ctypes.c_int(0)
    server = NamedPipeServer(LocalPrivilegedBackend(store=StateStore(tmp_path / "state.json")))
    handle = server._create_pipe_instance(_FakeKernel32(), sa)
    assert handle == 1234
    assert observed["open_mode"] & FILE_FLAG_FIRST_PIPE_INSTANCE
    assert observed["pipe_mode"] & PIPE_REJECT_REMOTE_CLIENTS
    assert "S:(ML;;NW;;;ME)" in SERVICE_PIPE_SDDL
    assert "IU" in SERVICE_PIPE_SDDL


def test_pipe_client_and_server_end_to_end_dispatch(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    backend = LocalPrivilegedBackend(store=StateStore(tmp_path / "state.json"))
    monkeypatch.setattr("core.backend.flush_dns_cache", lambda: True)
    server = NamedPipeServer(backend)

    def _in_memory_exchange(_pipe: str, req_bytes: bytes, _timeout: int) -> bytes:
        off = 0

        def _read(n: int) -> bytes:
            nonlocal off
            chunk = req_bytes[off : off + n]
            off += n
            return chunk

        raw = decode_frame(_read)
        resp = server.dispatch_request(raw)
        return encode_frame(resp)

    client = PipePrivilegedBackend(exchange_fn=_in_memory_exchange)
    assert client.flush_dns() == {"ok": True}

    # Invalid parameter surfaces as structured ServiceRPCError.
    with pytest.raises(ServiceRPCError):
        client.pause_network_layers(10)
