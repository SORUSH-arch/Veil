"""Data models and pluggable provider protocol for Veil's built-in VPN engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Protocol, runtime_checkable

VpnEngineId = Literal["warp_unlimited", "firefox_vpn"]
VpnTunnelMode = Literal["whole_system", "proxy_only"]
VpnStateName = Literal["disconnected", "connecting", "connected", "reconnecting", "error"]

# Free Mozilla IP Protection locations plus anycast hub ("REC") and auto ("fastest").
FREE_LOCATION_CODES: frozenset[str] = frozenset({"REC", "US", "DE", "JP", "AU", "AR", "ZA"})


@dataclass(frozen=True)
class VpnServer:
    """Single upstream VPN proxy endpoint."""

    hostname: str
    port: int = 443
    quarantined: bool = False
    resolved_ip: str | None = None
    via_bridge: str | None = None
    city: str = ""
    country_code: str = ""


@dataclass(frozen=True)
class VpnLocation:
    """Selectable VPN exit location (country or anycast hub)."""

    code: str  # e.g. "fastest", "REC", "US", "DE", "JP", "AU", "AR", "ZA"
    name: str
    servers: tuple[VpnServer, ...] = ()
    free: bool = True
    rtt_ms: int | None = None
    reachable: bool | None = None
    via_bridge: bool = False


@dataclass(frozen=True)
class ProxyPass:
    """Short-lived Guardian JWT proxy pass with local-clock expiry."""

    token: str
    not_before: float
    expires_at: float

    def should_rotate(self, now: float, skew_seconds: float = 120.0) -> bool:
        return now >= (self.expires_at - skew_seconds)


@dataclass(frozen=True)
class QuotaUsage:
    """Monthly bandwidth quota reported by Mozilla Guardian."""

    remaining_bytes: int
    limit_bytes: int
    reset_iso: str = ""

    @property
    def used_bytes(self) -> int:
        return max(0, self.limit_bytes - self.remaining_bytes)

    @property
    def used_fraction(self) -> float:
        if self.limit_bytes <= 0:
            return 0.0
        return min(1.0, max(0.0, self.used_bytes / self.limit_bytes))


@dataclass(frozen=True)
class VpnAccount:
    """Authenticated Mozilla account reference (sessionToken never logged)."""

    email: str | None
    uid: str | None
    session_token: str | None = None
    static_access_token: str | None = None
    source: str = "firefox_profile"  # "firefox_profile" | "firefox_signin" | "imported"
    profile_dir: str | None = None
    verified: bool = True

    @property
    def is_authenticated(self) -> bool:
        return bool(self.session_token or self.static_access_token)

    def display_label(self) -> str:
        if not self.is_authenticated:
            return "Not signed in"
        who = self.email or self.uid or "Mozilla Account"
        src = {
            "firefox_profile": "Firefox",
            "firefox_signin": "Sign-in",
            "imported": "Token",
        }.get(self.source, self.source)
        return f"{who} ({src})"


@dataclass(frozen=True)
class VpnRuntimeStatus:
    """Snapshot of Veil built-in VPN state for UI, tray, and diagnostics."""

    state: VpnStateName = "disconnected"
    mode: VpnTunnelMode = "whole_system"
    location_code: str = "fastest"
    location_name: str = "Fastest Available"
    server_host: str = ""
    server_ip: str = ""
    exit_ip: str = ""
    rtt_ms: int | None = None
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 1080
    tun_interface: str = ""
    kill_switch_bound: bool = False
    ipv6_guard_bound: bool = False
    via_bridge: bool = False
    bytes_up: int = 0
    bytes_down: int = 0
    blocked_trackers: int = 0
    quota: QuotaUsage | None = None
    account_label: str = "Not signed in"
    authenticated: bool = False
    error: str = ""
    pinned_endpoints: tuple[str, ...] = field(default_factory=tuple)
    engine: VpnEngineId = "warp_unlimited"
    transport_label: str = ""
    unlimited: bool = False


@runtime_checkable
class VpnProvider(Protocol):
    """Pluggable VPN provider contract allowing future WireGuard / custom backends."""

    @property
    def provider_id(self) -> str: ...

    def status(self) -> VpnRuntimeStatus: ...
    def list_locations(self) -> list[VpnLocation]: ...
    def connect(
        self, location_code: str, *, mode: VpnTunnelMode = "whole_system"
    ) -> VpnRuntimeStatus: ...
    def disconnect(self, *, keep_kill_switch: bool = False) -> VpnRuntimeStatus: ...
