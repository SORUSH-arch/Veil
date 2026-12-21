"""Platform backend and user-session adapter factories for Windows, Linux, and macOS."""

from __future__ import annotations

import sys

from core.platform_protocol import PlatformBackend, UserSessionAdapter


def _normalize_platform(platform: str | None) -> str:
    plat = (platform or sys.platform).lower()
    if plat.startswith("win"):
        return "win32"
    if plat in ("darwin", "macos"):
        return "darwin"
    return "linux"


def create_platform_backend(
    *,
    prefer_service: bool = True,
    platform: str | None = None,
) -> tuple[PlatformBackend, str]:
    """Create the active OS PlatformBackend and return (backend, mode_label)."""
    plat = _normalize_platform(platform)
    if plat == "win32":
        if sys.platform == "win32":
            from backends.windows.backend import create_windows_platform_backend

            return create_windows_platform_backend(prefer_service=prefer_service)
        raise RuntimeError("Windows PlatformBackend is only supported on Windows.")
    if plat == "linux":
        from backends.linux.backend import create_linux_platform_backend

        return create_linux_platform_backend(prefer_service=prefer_service)
    if plat == "darwin":
        from backends.macos.backend import create_macos_platform_backend

        return create_macos_platform_backend(prefer_service=prefer_service)
    raise NotImplementedError(f"Unsupported platform: {plat!r}")


def create_user_session_adapter(*, platform: str | None = None) -> UserSessionAdapter:
    """Create the active OS unprivileged UserSessionAdapter."""
    plat = _normalize_platform(platform)
    if plat == "win32":
        if sys.platform == "win32":
            from backends.windows.session import WindowsUserSessionAdapter

            return WindowsUserSessionAdapter()
        raise RuntimeError("Windows UserSessionAdapter is only supported on Windows.")
    if plat == "linux":
        from backends.linux.session import LinuxUserSessionAdapter

        return LinuxUserSessionAdapter()
    if plat == "darwin":
        from backends.macos.session import MacosUserSessionAdapter

        return MacosUserSessionAdapter()
    raise NotImplementedError(f"Unsupported platform: {plat!r}")
