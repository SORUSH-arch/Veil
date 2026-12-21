"""Native Linux platform backend (nftables, systemd-resolved, timedatectl, UDS SO_PEERCRED)."""

from __future__ import annotations

from backends.linux.backend import LinuxPlatformBackend, create_linux_platform_backend
from backends.linux.session import LinuxUserSessionAdapter

__all__ = [
    "LinuxPlatformBackend",
    "LinuxUserSessionAdapter",
    "create_linux_platform_backend",
]
