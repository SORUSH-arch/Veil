"""Windows v2 platform backend and user-session adapter wrappers."""

from __future__ import annotations

from backends.windows.backend import WindowsPlatformBackend, create_windows_platform_backend
from backends.windows.session import WindowsUserSessionAdapter

__all__ = [
    "WindowsPlatformBackend",
    "WindowsUserSessionAdapter",
    "create_windows_platform_backend",
]
