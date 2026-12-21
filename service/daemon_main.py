"""Cross-OS privileged Veil daemon CLI entrypoint (systemd / launchd / Windows SCM)."""

from __future__ import annotations

import argparse
import signal
import sys
from pathlib import Path
from typing import Any


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="veil-daemon",
        description="Veil privileged cross-platform privacy daemon.",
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
        help="Restore all Veil-managed OS state offline and exit.",
    )
    mode.add_argument(
        "--run-console",
        action="store_true",
        help="Run the privileged IPC server in the foreground.",
    )
    parser.add_argument(
        "--socket",
        type=str,
        default=None,
        help="Override POSIX Unix Domain Socket path (Linux/macOS only).",
    )
    return parser


def run_posix_emergency_restore(backend: Any) -> int:
    """Execute offline emergency rollback on a Linux or macOS PlatformBackend."""
    res = backend.restore_all_defaults()
    notes: list[str] = list(res.get("notes") or [])
    errors: list[str] = list(res.get("errors") or [])
    print("Veil Emergency Restore:")
    for note in notes:
        print(f"  [OK] {note}")
    for err in errors:
        print(f"  [ERR] {err}", file=sys.stderr)
    return 0 if not errors else 1


def main(
    argv: list[str] | None = None,
    *,
    platform: str | None = None,
    backend_override: Any | None = None,
) -> int:
    raw_args = list(argv) if argv is not None else sys.argv[1:]
    parser = _build_arg_parser()
    try:
        ns = parser.parse_args(raw_args)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) and exc.code != 0 else 2

    if ns.help:
        parser.print_help(sys.stdout)
        return 0

    plat = (platform or sys.platform).lower()
    if plat.startswith("win"):
        if sys.platform == "win32" and backend_override is None:
            from service import veil_service

            return veil_service.main(raw_args)
        if backend_override is None:
            raise RuntimeError("Windows SCM daemon is only supported on Windows.")

    if ns.socket and not Path(ns.socket).is_absolute():
        print("Error: --socket must be an absolute path.", file=sys.stderr)
        return 2

    if plat == "darwin" or plat == "macos":
        if backend_override is not None:
            backend = backend_override
        else:
            from backends.macos.backend import MacosPlatformBackend

            backend = MacosPlatformBackend()
        if ns.emergency_restore:
            return run_posix_emergency_restore(backend)
        from backends.macos.ipc import MacosUdsServer

        sock_path = Path(ns.socket) if ns.socket else None
        backend.reconcile_on_startup()
        server: Any = MacosUdsServer(backend, socket_path=sock_path)
    else:
        if backend_override is not None:
            backend = backend_override
        else:
            from backends.linux.backend import LinuxPlatformBackend

            backend = LinuxPlatformBackend()
        if ns.emergency_restore:
            return run_posix_emergency_restore(backend)
        from backends.linux.ipc import LinuxUdsServer

        sock_path = Path(ns.socket) if ns.socket else None
        backend.reconcile_on_startup()
        server = LinuxUdsServer(backend, socket_path=sock_path)

    def _on_signal(_signum: int, _frame: Any) -> None:
        server.stop()

    for sig_name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            signal.signal(sig, _on_signal)

    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
