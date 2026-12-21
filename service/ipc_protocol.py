"""Allowlisted length-prefixed JSON-RPC protocol for VeilTray <-> VeilService IPC.

Re-exports shared cross-OS IPC framing & validation from core.ipc_common alongside PIPE_NAME.
"""

from __future__ import annotations

from core.ipc_common import (
    ALLOWED_METHODS,
    MAX_IPC_FRAME_BYTES,
    IPCValidationError,
    RPCRequest,
    decode_frame,
    encode_frame,
    validate_rpc_request,
)

PIPE_NAME = r"\\.\pipe\VeilService.v1"

__all__ = [
    "ALLOWED_METHODS",
    "MAX_IPC_FRAME_BYTES",
    "PIPE_NAME",
    "IPCValidationError",
    "RPCRequest",
    "decode_frame",
    "encode_frame",
    "validate_rpc_request",
]
