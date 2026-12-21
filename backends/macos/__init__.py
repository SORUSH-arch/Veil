"""Native macOS platform backend (pf scoped anchors, CFPreferences/plist, LaunchDaemon UDS)."""

from __future__ import annotations

from backends.macos.backend import MacosPlatformBackend, create_macos_platform_backend
from backends.macos.session import MacosUserSessionAdapter

__all__ = [
    "MacosPlatformBackend",
    "MacosUserSessionAdapter",
    "create_macos_platform_backend",
]
