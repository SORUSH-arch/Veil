"""Hardened Windows Named Pipe RPC server for VeilService."""

from __future__ import annotations

import contextlib
import ctypes
import logging
import threading
from collections.abc import Callable
from typing import Any

from core.backend import PrivilegedBackend
from service.ipc_protocol import (
    MAX_IPC_FRAME_BYTES,
    PIPE_NAME,
    IPCValidationError,
    decode_frame,
    encode_frame,
    validate_rpc_request,
)
from service.security import (
    FILE_FLAG_FIRST_PIPE_INSTANCE,
    PIPE_ACCESS_DUPLEX,
    PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE,
    PIPE_WAIT,
    SERVICE_PIPE_SDDL,
    sddl_security_attributes,
    verify_pipe_client_session,
)

INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_PIPE_CONNECTED = 535

logger = logging.getLogger(__name__)


class NamedPipeServer:
    """Hardened RPC pipe server enforcing SDDL ACLs, console session, and strict allowlist."""

    def __init__(
        self,
        backend: PrivilegedBackend,
        *,
        pipe_name: str = PIPE_NAME,
        sddl: str = SERVICE_PIPE_SDDL,
        verify_client: Callable[[int], tuple[bool, str]] = verify_pipe_client_session,
    ) -> None:
        self.backend = backend
        self.pipe_name = pipe_name
        self.sddl = sddl
        self._verify_client = verify_client
        self._stop_event = threading.Event()
        self._first_instance_created = False

    def dispatch_request(self, raw: Any) -> dict[str, Any]:
        """Validate and execute one allowlisted RPC call against the privileged backend."""
        req_id = raw.get("id", "") if isinstance(raw, dict) else ""
        try:
            req = validate_rpc_request(raw)
        except IPCValidationError as exc:
            return {
                "id": str(req_id),
                "ok": False,
                "error": str(exc),
                "error_type": "IPCValidationError",
            }

        try:
            method_fn = getattr(self.backend, req.method)
            result = method_fn(**req.params)
            return {"id": req.request_id, "ok": True, "result": result}
        except Exception as exc:
            return {
                "id": req.request_id,
                "ok": False,
                "error": str(exc),
                "error_type": type(exc).__name__,
            }

    @staticmethod
    def _bind_kernel32_pipe(kernel32: Any) -> None:
        kernel32.CreateNamedPipeW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        kernel32.CreateNamedPipeW.restype = ctypes.c_void_p
        kernel32.ConnectNamedPipe.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        kernel32.ConnectNamedPipe.restype = ctypes.c_bool
        kernel32.DisconnectNamedPipe.argtypes = [ctypes.c_void_p]
        kernel32.DisconnectNamedPipe.restype = ctypes.c_bool
        kernel32.ReadFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        ]
        kernel32.ReadFile.restype = ctypes.c_bool
        kernel32.WriteFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        ]
        kernel32.WriteFile.restype = ctypes.c_bool
        kernel32.FlushFileBuffers.argtypes = [ctypes.c_void_p]
        kernel32.FlushFileBuffers.restype = ctypes.c_bool
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_bool

    def _create_pipe_instance(self, kernel32: Any, sa: Any) -> int:
        if isinstance(kernel32, ctypes.CDLL):
            self._bind_kernel32_pipe(kernel32)
        open_mode = PIPE_ACCESS_DUPLEX
        if not self._first_instance_created:
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE
        pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
        handle = kernel32.CreateNamedPipeW(
            ctypes.c_wchar_p(self.pipe_name),
            ctypes.c_uint32(open_mode),
            ctypes.c_uint32(pipe_mode),
            ctypes.c_uint32(1),
            ctypes.c_uint32(MAX_IPC_FRAME_BYTES),
            ctypes.c_uint32(MAX_IPC_FRAME_BYTES),
            ctypes.c_uint32(3000),
            ctypes.byref(sa),
        )
        if handle == INVALID_HANDLE_VALUE or not handle:
            raise OSError(ctypes.get_last_error(), f"CreateNamedPipeW failed on {self.pipe_name}")
        self._first_instance_created = True
        return int(handle)

    @staticmethod
    def _read_exact(kernel32: Any, handle: int, count: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < count:
            remaining = count - len(chunks)
            buf = ctypes.create_string_buffer(remaining)
            read_bytes = ctypes.c_uint32(0)
            ok = kernel32.ReadFile(
                ctypes.c_void_p(handle),
                buf,
                ctypes.c_uint32(remaining),
                ctypes.byref(read_bytes),
                None,
            )
            if not ok or read_bytes.value == 0:
                break
            chunks.extend(buf.raw[: read_bytes.value])
        return bytes(chunks)

    @staticmethod
    def _write_all(kernel32: Any, handle: int, data: bytes) -> None:
        total = 0
        while total < len(data):
            chunk = data[total:]
            written = ctypes.c_uint32(0)
            ok = kernel32.WriteFile(
                ctypes.c_void_p(handle),
                chunk,
                ctypes.c_uint32(len(chunk)),
                ctypes.byref(written),
                None,
            )
            if not ok or written.value == 0:
                raise OSError(ctypes.get_last_error(), "WriteFile to Named Pipe failed")
            total += int(written.value)

    def _handle_client(self, kernel32: Any, handle: int) -> None:
        ok, reason = self._verify_client(handle)
        if not ok:
            logger.warning("NamedPipeServer rejected client: %s", reason)
            resp = {
                "id": "",
                "ok": False,
                "error": reason,
                "error_type": "PermissionError",
            }
            with contextlib.suppress(OSError):
                self._write_all(kernel32, handle, encode_frame(resp))
            return

        try:
            raw = decode_frame(lambda n: self._read_exact(kernel32, handle, n))
            resp = self.dispatch_request(raw)
        except EOFError:
            return
        except IPCValidationError as exc:
            resp = {
                "id": "",
                "ok": False,
                "error": str(exc),
                "error_type": "IPCValidationError",
            }
        self._write_all(kernel32, handle, encode_frame(resp))
        kernel32.FlushFileBuffers(ctypes.c_void_p(handle))

    def serve_forever(self) -> None:
        """Serve client RPC connections sequentially until stop() is called."""
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        with sddl_security_attributes(self.sddl) as sa:
            handle = self._create_pipe_instance(kernel32, sa)
        try:
            while not self._stop_event.is_set():
                connected = kernel32.ConnectNamedPipe(ctypes.c_void_p(handle), None)
                if not connected and ctypes.get_last_error() != ERROR_PIPE_CONNECTED:
                    if self._stop_event.is_set():
                        break
                    continue
                if self._stop_event.is_set():
                    break
                try:
                    self._handle_client(kernel32, handle)
                except OSError as exc:
                    logger.debug("Pipe client I/O error: %s", exc)
                finally:
                    kernel32.DisconnectNamedPipe(ctypes.c_void_p(handle))
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))

    def stop(self) -> None:
        """Signal the server loop to stop and wake a blocked ConnectNamedPipe."""
        self._stop_event.set()
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        kernel32.CreateFileW.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_bool
        with contextlib.suppress(OSError):
            h = kernel32.CreateFileW(
                ctypes.c_wchar_p(self.pipe_name),
                ctypes.c_uint32(0xC0000000),
                ctypes.c_uint32(0),
                None,
                ctypes.c_uint32(3),
                ctypes.c_uint32(0),
                None,
            )
            if h and h != INVALID_HANDLE_VALUE:
                kernel32.CloseHandle(ctypes.c_void_p(h))
