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
        "--cleanup-firewall",
        action="store_true",
        help="Remove only Veil-managed firewall tables/anchors after an abnormal daemon exit.",
    )
    mode.add_argument(
        "--check-imports",
        action="store_true",
        help="Verify daemon backend & IPC imports without touching host OS state and exit.",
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


def run_posix_firewall_cleanup(backend: Any) -> int:
    """Remove only Veil-managed firewall rules after a crash (preserves persistent policies)."""
    errors: list[str] = []
    if hasattr(backend, "tunnel"):
        try:
            backend.tunnel.cleanup_stale_tunnel()
        except Exception as exc:
            errors.append(f"vpn_tunnel: {exc}")
    for label, fn in (
        ("kill_switch", backend.firewall.disable_kill_switch),
        ("ipv6_guard", backend.firewall.disable_ipv6_guard),
        ("webrtc_block", backend.firewall.disable_webrtc_block),
    ):
        try:
            fn()
        except Exception as exc:
            errors.append(f"{label}: {exc}")
    if errors:
        for err in errors:
            print(f"  [ERR] {err}", file=sys.stderr)
        return 1
    print("Veil crash firewall cleanup completed.")
    return 0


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
        if ns.check_imports:
            if sys.platform == "win32":
                from service import veil_service

                _ = veil_service
                print("OK (windows)")
                return 0
            raise RuntimeError("Windows SCM daemon is only supported on Windows.")
        if sys.platform == "win32" and backend_override is None:
            from service import veil_service

            return veil_service.main(raw_args)
        if backend_override is None:
            raise RuntimeError("Windows SCM daemon is only supported on Windows.")

    if ns.socket and not Path(ns.socket).is_absolute():
        print("Error: --socket must be an absolute path.", file=sys.stderr)
        return 2

    if plat in ("darwin", "macos"):
        if ns.check_imports:
            from backends.macos.backend import MacosPlatformBackend
            from backends.macos.ipc import MacosUdsServer

            _ = (MacosPlatformBackend, MacosUdsServer)
            print("OK (macos)")
            return 0
        if backend_override is not None:
            backend = backend_override
        else:
            from backends.macos.backend import MacosPlatformBackend

            backend = MacosPlatformBackend()
        if ns.emergency_restore:
            return run_posix_emergency_restore(backend)
        if ns.cleanup_firewall:
            return run_posix_firewall_cleanup(backend)
        from backends.macos.ipc import MacosUdsServer

        sock_path = Path(ns.socket) if ns.socket else None
        backend.reconcile_on_startup()
        server: Any = MacosUdsServer(backend, socket_path=sock_path)
    else:
        if ns.check_imports:
            from backends.linux.backend import LinuxPlatformBackend
            from backends.linux.ipc import LinuxUdsServer

            _ = (LinuxPlatformBackend, LinuxUdsServer)
            print("OK (linux)")
            return 0
        if backend_override is not None:
            backend = backend_override
        else:
            from backends.linux.backend import LinuxPlatformBackend

            backend = LinuxPlatformBackend()
        if ns.emergency_restore:
            return run_posix_emergency_restore(backend)
        if ns.cleanup_firewall:
            return run_posix_firewall_cleanup(backend)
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
