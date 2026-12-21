"""Native Linux platform backend (nftables, systemd-resolved, timedatectl, UDS SO_PEERCRED)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from backends.linux.backend import LinuxPlatformBackend, create_linux_platform_backend

if TYPE_CHECKING:
    from backends.linux.session import LinuxUserSessionAdapter

__all__ = [
    "LinuxPlatformBackend",
    "LinuxUserSessionAdapter",
    "create_linux_platform_backend",
]


def __getattr__(name: str) -> Any:
    """Lazy-load GUI/session helpers so frozen veil-daemon never imports httpx/websockets."""
    if name == "LinuxUserSessionAdapter":
        from backends.linux.session import LinuxUserSessionAdapter

        return LinuxUserSessionAdapter
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
