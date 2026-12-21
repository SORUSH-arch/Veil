"""Native macOS platform backend (pf scoped anchors, CFPreferences/plist, LaunchDaemon UDS)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from backends.macos.backend import MacosPlatformBackend, create_macos_platform_backend

if TYPE_CHECKING:
    from backends.macos.session import MacosUserSessionAdapter

__all__ = [
    "MacosPlatformBackend",
    "MacosUserSessionAdapter",
    "create_macos_platform_backend",
]


def __getattr__(name: str) -> Any:
    """Lazy-load GUI/session helpers so frozen veil-daemon never imports httpx/websockets."""
    if name == "MacosUserSessionAdapter":
        from backends.macos.session import MacosUserSessionAdapter

        return MacosUserSessionAdapter
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
