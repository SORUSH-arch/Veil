"""Veil privileged Windows Service (SCM, SERVICE_ACCEPT_PRESHUTDOWN, boot recovery, CLI)."""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import logging
import sys
from datetime import UTC, datetime
from typing import Any

from core.backend import LocalPrivilegedBackend
from core.paths import get_service_state_dir
from core.sys_utils import is_admin
from core.win_startup import is_legacy_startup_task_present, remove_legacy_startup_task
from service.pipe_server import NamedPipeServer
from service.security import apply_protected_dacl

SERVICE_NAME = "VeilService"
SERVICE_DISPLAY_NAME = "Veil System Privacy Service"

SERVICE_WIN32_OWN_PROCESS = 0x00000010
SERVICE_START_PENDING = 0x00000002
SERVICE_STOP_PENDING = 0x00000003
SERVICE_RUNNING = 0x00000004
SERVICE_STOPPED = 0x00000001

SERVICE_CONTROL_STOP = 0x00000001
SERVICE_CONTROL_PRESHUTDOWN = 0x0000000F

SERVICE_ACCEPT_STOP = 0x00000001
SERVICE_ACCEPT_PRESHUTDOWN = 0x00000100
SERVICE_ACCEPTED_CONTROLS = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN

logger = logging.getLogger(__name__)


class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", ctypes.c_uint32),
        ("dwCurrentState", ctypes.c_uint32),
        ("dwControlsAccepted", ctypes.c_uint32),
        ("dwWin32ExitCode", ctypes.c_uint32),
        ("dwServiceSpecificExitCode", ctypes.c_uint32),
        ("dwCheckPoint", ctypes.c_uint32),
        ("dwWaitHint", ctypes.c_uint32),
    ]


_SERVICE_MAIN_FUNC = ctypes.WINFUNCTYPE(None, ctypes.c_uint32, ctypes.POINTER(ctypes.c_wchar_p))
_HANDLER_EX_FUNC = ctypes.WINFUNCTYPE(
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_void_p,
    ctypes.c_void_p,
)


class _SERVICE_TABLE_ENTRYW(ctypes.Structure):
    _fields_ = [
        ("lpServiceName", ctypes.c_wchar_p),
        ("lpServiceProc", _SERVICE_MAIN_FUNC),
    ]


def reconcile_on_startup(
    backend: LocalPrivilegedBackend,
    *,
    harden_acl: bool = True,
) -> dict[str, Any]:
    """Perform boot/start crash recovery: harden ACL, reconcile dirty tx, resume expired pause."""
    actions: list[str] = []

    if harden_acl and is_admin():
        with contextlib.suppress(OSError):
            apply_protected_dacl(get_service_state_dir())
            actions.append("hardened_programdata_acl")

    dirty = backend.store.get_dirty_transaction()
    if dirty is not None:
        logger.warning("Found interrupted transaction on startup: %s", dirty)
        backend.store.commit_transaction()
        actions.append(f"cleared_dirty_tx:{dirty.get('name', 'unknown')}")

    if backend.store.get_subsystem("vpn_tunnel") is not None and not backend.tunnel.active:
        actions.extend(backend.tunnel.cleanup_stale_tunnel())

    pause_until = backend.store.get_pause_until()
    if pause_until:
        try:
            expiry = datetime.fromisoformat(pause_until)
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=UTC)
            if datetime.now(UTC) >= expiry:
                backend.resume_network_layers()
                actions.append("resumed_expired_pause")
        except (ValueError, NotImplementedError) as exc:
            logger.warning("Could not parse/resume pause_until_utc %r: %s", pause_until, exc)
            backend.store.set_pause_until(None)
            actions.append("cleared_invalid_pause")

    return {"ok": True, "actions": actions}


def run_emergency_restore(backend: LocalPrivilegedBackend | None = None) -> int:
    """Offline emergency CLI restoring all Veil-managed OS state and removing legacy v1 task."""
    be = backend if backend is not None else LocalPrivilegedBackend()
    res = be.restore_all_defaults()
    notes: list[str] = list(res.get("notes") or [])
    errors: list[str] = list(res.get("errors") or [])

    try:
        if is_legacy_startup_task_present():
            remove_legacy_startup_task()
            notes.append("Legacy startup task removed")
    except Exception as exc:
        errors.append(f"LegacyTask: {exc}")

    print("Veil Emergency Restore:")
    for note in notes:
        print(f"  [OK] {note}")
    for err in errors:
        print(f"  [ERR] {err}", file=sys.stderr)
    return 0 if not errors else 1


class VeilWindowsService:
    """Win32 SCM host managing NamedPipeServer with SERVICE_ACCEPT_PRESHUTDOWN."""

    def __init__(self, backend: LocalPrivilegedBackend | None = None) -> None:
        self.backend = backend if backend is not None else LocalPrivilegedBackend()
        self.server = NamedPipeServer(self.backend)
        self._status_handle: int = 0
        self._advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        self._advapi32.RegisterServiceCtrlHandlerExW.argtypes = [
            ctypes.c_wchar_p,
            _HANDLER_EX_FUNC,
            ctypes.c_void_p,
        ]
        self._advapi32.RegisterServiceCtrlHandlerExW.restype = ctypes.c_void_p
        self._advapi32.SetServiceStatus.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_SERVICE_STATUS),
        ]
        self._advapi32.SetServiceStatus.restype = ctypes.c_bool
        self._advapi32.StartServiceCtrlDispatcherW.argtypes = [
            ctypes.POINTER(_SERVICE_TABLE_ENTRYW)
        ]
        self._advapi32.StartServiceCtrlDispatcherW.restype = ctypes.c_bool
        self._handler_cb = _HANDLER_EX_FUNC(self._ctrl_handler)
        self._main_cb = _SERVICE_MAIN_FUNC(self._service_main)

    def _report_status(self, state: int, *, exit_code: int = 0, wait_hint: int = 0) -> None:
        if not self._status_handle:
            return
        controls = SERVICE_ACCEPTED_CONTROLS if state == SERVICE_RUNNING else 0
        status = _SERVICE_STATUS(
            SERVICE_WIN32_OWN_PROCESS,
            state,
            controls,
            exit_code,
            0,
            0,
            wait_hint,
        )
        self._advapi32.SetServiceStatus(ctypes.c_void_p(self._status_handle), ctypes.byref(status))

    def _ctrl_handler(
        self,
        control: int,
        event_type: int,
        event_data: int | None,
        context: int | None,
    ) -> int:
        del event_type, event_data, context
        if control in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_PRESHUTDOWN):
            self._report_status(SERVICE_STOP_PENDING, wait_hint=5000)
            with contextlib.suppress(Exception):
                self.backend.stop_vpn_tunnel(keep_kill_switch=False)
            self.server.stop()
            return 0
        return 120  # ERROR_CALL_NOT_IMPLEMENTED

    def _service_main(self, argc: int, argv: Any) -> None:
        del argc, argv
        self._status_handle = int(
            self._advapi32.RegisterServiceCtrlHandlerExW(
                ctypes.c_wchar_p(SERVICE_NAME),
                self._handler_cb,
                None,
            )
        )
        if not self._status_handle:
            return
        self._report_status(SERVICE_START_PENDING, wait_hint=5000)
        try:
            reconcile_on_startup(self.backend)
            self._report_status(SERVICE_RUNNING)
            self.server.serve_forever()
        finally:
            self._report_status(SERVICE_STOPPED)

    def run_under_scm(self) -> int:
        table = (_SERVICE_TABLE_ENTRYW * 2)(
            _SERVICE_TABLE_ENTRYW(SERVICE_NAME, self._main_cb),
            _SERVICE_TABLE_ENTRYW(None, _SERVICE_MAIN_FUNC(0)),
        )
        ok = self._advapi32.StartServiceCtrlDispatcherW(table)
        return 0 if ok else 1


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="VeilService",
        description="Veil privileged Windows Service host.",
        add_help=False,
    )
    parser.add_argument(
        "-h",
        "--help",
        action="store_true",
        help="Show this help message and exit.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--emergency-restore",
        action="store_true",
        help="Restore all Veil-managed OS state offline and remove legacy startup task.",
    )
    mode.add_argument(
        "--run-console",
        action="store_true",
        help="Run the Named Pipe RPC server in the foreground for debugging.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    raw_args = list(argv) if argv is not None else sys.argv[1:]
    parser = _build_arg_parser()
    try:
        ns = parser.parse_args(raw_args)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) and exc.code != 0 else 2

    if ns.help:
        parser.print_help(sys.stdout)
        return 0
    if ns.emergency_restore:
        return run_emergency_restore()
    if ns.run_console:
        backend = LocalPrivilegedBackend()
        reconcile_on_startup(backend)
        server = NamedPipeServer(backend)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.stop()
        return 0
    return VeilWindowsService().run_under_scm()


if __name__ == "__main__":
    raise SystemExit(main())
