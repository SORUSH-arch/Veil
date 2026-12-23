"""Veil built-in unprivileged VPN protocol engine (Firefox VPN / Fastly / MASQUE / Bridge)."""

from __future__ import annotations

from core.vpn.binaries import TUN2SOCKS_ARTIFACTS, ensure_tun2socks_binary, locate_bundled_tun2socks
from core.vpn.bridge import generate_worker_js, parse_bridge_url, test_bridge_url
from core.vpn.firefox_profile import discover_firefox_accounts, find_firefox_binary
from core.vpn.fxa_auth import FxaAuthClient, FxaAuthError, FxaTokenStore
from core.vpn.guardian import GuardianClient, GuardianError, ServerListClient
from core.vpn.manager import VeilVpnManager
from core.vpn.models import (
    FREE_LOCATION_CODES,
    ProxyPass,
    QuotaUsage,
    VpnAccount,
    VpnLocation,
    VpnProvider,
    VpnRuntimeStatus,
    VpnServer,
    VpnTunnelMode,
)
from core.vpn.socks_proxy import VeilLocalProxyServer

__all__ = [
    "FREE_LOCATION_CODES",
    "TUN2SOCKS_ARTIFACTS",
    "FxaAuthClient",
    "FxaAuthError",
    "FxaTokenStore",
    "GuardianClient",
    "GuardianError",
    "ProxyPass",
    "QuotaUsage",
    "ServerListClient",
    "VeilLocalProxyServer",
    "VeilVpnManager",
    "VpnAccount",
    "VpnLocation",
    "VpnProvider",
    "VpnRuntimeStatus",
    "VpnServer",
    "VpnTunnelMode",
    "discover_firefox_accounts",
    "ensure_tun2socks_binary",
    "find_firefox_binary",
    "generate_worker_js",
    "locate_bundled_tun2socks",
    "parse_bridge_url",
    "test_bridge_url",
]
