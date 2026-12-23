"""High-level thread-safe VeilVpnManager orchestrating auth, servers, proxy, and daemon TUN."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
import time
from collections.abc import Callable
from typing import Any

from core.vpn.binaries import ensure_tun2socks_binary, ensure_usque_binary
from core.vpn.bridge import bridge_host, parse_bridge_url
from core.vpn.firefox_profile import discover_firefox_accounts, launch_isolated_firefox_signin
from core.vpn.fxa_auth import FxaAuthClient, FxaAuthError, FxaTokenStore
from core.vpn.guardian import (
    FALLBACK_LOCATIONS,
    GUARDIAN_HOST,
    GuardianClient,
    ServerListClient,
    probe_locations_concurrent,
    resolve_with_fastly_fallback,
)
from core.vpn.models import (
    ProxyPass,
    QuotaUsage,
    VpnAccount,
    VpnEngineId,
    VpnLocation,
    VpnRuntimeStatus,
    VpnServer,
    VpnTunnelMode,
)
from core.vpn.pairing import PairingBundle, encode_pairing_bundle
from core.vpn.socks_proxy import VeilLocalProxyServer
from core.vpn.warp_masque import WarpMasqueRunner

logger = logging.getLogger(__name__)


class VeilVpnManager:
    """Thread-safe controller for Veil's built-in Firefox VPN (unprivileged proxy + daemon TUN)."""

    provider_id = "firefox_vpn"

    def __init__(
        self,
        *,
        backend: Any | None = None,
        token_store: FxaTokenStore | None = None,
        fxa_client: FxaAuthClient | None = None,
        guardian_client: GuardianClient | None = None,
        serverlist_client: ServerListClient | None = None,
        warp_runner: WarpMasqueRunner | None = None,
        on_status_change: Callable[[VpnRuntimeStatus], None] | None = None,
    ) -> None:
        self._backend = backend
        self.token_store = token_store if token_store is not None else FxaTokenStore()
        self.fxa = (
            fxa_client if fxa_client is not None else FxaAuthClient(token_store=self.token_store)
        )
        self.guardian = guardian_client if guardian_client is not None else GuardianClient()
        self.serverlist = serverlist_client if serverlist_client is not None else ServerListClient()
        self._warp_runner = warp_runner if warp_runner is not None else WarpMasqueRunner()
        self._on_status_change = on_status_change

        self._lock = threading.RLock()
        self._loop = asyncio.new_event_loop()
        self._loop_thread = threading.Thread(
            target=self._run_loop, name="VeilVpnAsyncLoop", daemon=True
        )
        self._loop_thread.start()

        self._account: VpnAccount | None = self._load_initial_account()
        self._locations: list[VpnLocation] = list(FALLBACK_LOCATIONS)
        self._current_pass: ProxyPass | None = None
        self._quota: QuotaUsage | None = None
        self._proxy: VeilLocalProxyServer | None = None
        self._status = VpnRuntimeStatus(
            account_label=self._account.display_label() if self._account else "Not signed in",
            authenticated=bool(self._account and self._account.is_authenticated),
        )

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def _run_coro(self, coro: Any, timeout: float = 35.0) -> Any:
        fut = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return fut.result(timeout=timeout)

    def _emit_status(self, new_status: VpnRuntimeStatus) -> VpnRuntimeStatus:
        with self._lock:
            self._status = new_status
        if self._on_status_change is not None:
            with contextlib.suppress(Exception):
                self._on_status_change(new_status)
        return new_status

    def _load_initial_account(self) -> VpnAccount | None:
        saved = self.token_store.load_account()
        if saved is not None and saved.is_authenticated:
            return saved
        found = discover_firefox_accounts()
        if found:
            return found[0]
        return None

    def status(self) -> VpnRuntimeStatus:
        with self._lock:
            st = self._status
            if self._proxy is not None:
                return VpnRuntimeStatus(
                    state=st.state,
                    mode=st.mode,
                    location_code=st.location_code,
                    location_name=st.location_name,
                    server_host=st.server_host,
                    server_ip=st.server_ip,
                    exit_ip=st.exit_ip,
                    rtt_ms=st.rtt_ms,
                    proxy_host=st.proxy_host,
                    proxy_port=self._proxy.port,
                    tun_interface=st.tun_interface,
                    kill_switch_bound=st.kill_switch_bound,
                    ipv6_guard_bound=st.ipv6_guard_bound,
                    via_bridge=st.via_bridge,
                    bytes_up=self._proxy.counters.bytes_up,
                    bytes_down=self._proxy.counters.bytes_down,
                    blocked_trackers=self._proxy.counters.blocked_trackers,
                    quota=None if st.unlimited else self._quota,
                    account_label=self._account.display_label()
                    if self._account
                    else "Not signed in",
                    authenticated=bool(self._account and self._account.is_authenticated),
                    error=st.error,
                    pinned_endpoints=st.pinned_endpoints,
                    engine=st.engine,
                    transport_label=st.transport_label,
                    unlimited=st.unlimited,
                )
            return st

    def rescan_firefox_account(self) -> VpnAccount | None:
        """Scan local Firefox profiles for an active Mozilla account login."""
        found = discover_firefox_accounts()
        if found:
            self._account = found[0]
            self.token_store.save_account(self._account)
            self._emit_status(self._with_account_fields(self._status))
            return self._account
        return self._account

    def sign_in_via_firefox(self, *, timeout_s: float = 300.0) -> VpnAccount | None:
        """Launch disposable Firefox profile to sign in to Mozilla without touching user data."""
        acct = launch_isolated_firefox_signin(timeout_s=timeout_s)
        if acct is not None:
            self._account = acct
            self.token_store.save_account(acct)
            self._emit_status(self._with_account_fields(self._status))
        return acct

    def import_credentials(self, raw_token: str, *, email: str | None = None) -> VpnAccount:
        """Import either a 64-char hex FxA sessionToken or a Mozilla OAuth JWT access token."""
        cleaned = raw_token.strip()
        if not cleaned:
            raise ValueError("Token cannot be empty.")
        if len(cleaned) == 64 and all(c in "0123456789abcdefABCDEF" for c in cleaned):
            acct = VpnAccount(
                email=email,
                uid=None,
                session_token=cleaned.lower(),
                source="imported",
                verified=True,
            )
        elif cleaned.count(".") == 2 and len(cleaned) > 40:
            acct = VpnAccount(
                email=email,
                uid=None,
                static_access_token=cleaned,
                source="imported",
                verified=True,
            )
        else:
            raise ValueError(
                "Expected a 64-character hex Mozilla sessionToken (from signedInUser.json) "
                "or a valid Mozilla OAuth JWT access token."
            )
        self._account = acct
        self.token_store.save_account(acct)
        self._emit_status(self._with_account_fields(self._status))
        return acct

    def sign_out(self) -> None:
        if self._status.state in ("connected", "connecting", "reconnecting"):
            self.disconnect(keep_kill_switch=False)
        if self._account is not None:
            self.fxa.forget_token(self._account)
        self._account = None
        self._current_pass = None
        self._quota = None
        self.token_store.save_account(None)
        self._emit_status(self._with_account_fields(VpnRuntimeStatus()))

    def export_pairing_bundle(self, *, bridge_url: str = "") -> str:
        """Build a 1-tap Desktop->Android pairing code (account + fresh access token + bridge)."""
        if self._account is None or not self._account.is_authenticated:
            self.rescan_firefox_account()
        if self._account is None or not self._account.is_authenticated:
            raise FxaAuthError("Sign in to a Mozilla account on this PC before sharing to phone.")

        norm_bridge = parse_bridge_url(bridge_url) if bridge_url.strip() else None
        if bridge_url.strip() and not norm_bridge:
            raise ValueError(
                "Invalid Cloudflare Bridge URL. Expected https://<worker>.workers.dev/<key>"
            )

        access_tok: str | None = self._account.static_access_token
        access_exp_ms: int | None = None
        if not access_tok and self._account.session_token:
            with contextlib.suppress(Exception):
                cached = self.fxa.get_access_token(self._account)
                access_tok = cached.token
                access_exp_ms = int(cached.expires_at * 1000)

        bundle = PairingBundle(
            email=self._account.email,
            session_token=self._account.session_token,
            access_token=access_tok,
            access_expires_ms=access_exp_ms,
            bridge_url=norm_bridge,
        )
        return encode_pairing_bundle(bundle)

    def _with_account_fields(self, st: VpnRuntimeStatus) -> VpnRuntimeStatus:
        return VpnRuntimeStatus(
            state=st.state,
            mode=st.mode,
            location_code=st.location_code,
            location_name=st.location_name,
            server_host=st.server_host,
            server_ip=st.server_ip,
            exit_ip=st.exit_ip,
            rtt_ms=st.rtt_ms,
            proxy_host=st.proxy_host,
            proxy_port=st.proxy_port,
            tun_interface=st.tun_interface,
            kill_switch_bound=st.kill_switch_bound,
            ipv6_guard_bound=st.ipv6_guard_bound,
            via_bridge=st.via_bridge,
            bytes_up=st.bytes_up,
            bytes_down=st.bytes_down,
            blocked_trackers=st.blocked_trackers,
            quota=None if st.unlimited else self._quota,
            account_label=self._account.display_label() if self._account else "Not signed in",
            authenticated=bool(self._account and self._account.is_authenticated),
            error=st.error,
            pinned_endpoints=st.pinned_endpoints,
            engine=st.engine,
            transport_label=st.transport_label,
            unlimited=st.unlimited,
        )

    def list_locations(
        self, *, refresh: bool = False, probe_rtt: bool = False
    ) -> list[VpnLocation]:
        """Return available locations (optionally refreshing Remote Settings & probing TLS RTT)."""
        if refresh:
            proxy_url = (
                f"http://127.0.0.1:{self._proxy.port}"
                if (self._proxy is not None and self._proxy.is_running)
                else None
            )
            fetched = self.serverlist.fetch_locations(proxy_url=proxy_url)
            if fetched:
                self._locations = fetched
        if probe_rtt:
            probed = self._run_coro(probe_locations_concurrent(self._locations), timeout=20.0)
            self._locations = probed
        return list(self._locations)

    def _get_pass_sync(self, *, force_refresh: bool = False) -> str:
        if self._account is None or not self._account.is_authenticated:
            raise FxaAuthError("Sign in to a free Mozilla account first.")
        if (
            not force_refresh
            and self._current_pass is not None
            and not self.guardian.should_rotate(self._current_pass)
        ):
            return self._current_pass.token

        proxy_url = (
            f"http://127.0.0.1:{self._proxy.port}"
            if (
                self._proxy is not None
                and self._proxy.is_running
                and self._status.state == "connected"
            )
            else None
        )
        access = self.fxa.get_access_token(self._account, proxy_url=proxy_url)
        try:
            proxy_pass, usage = self.guardian.fetch_pass(access.token, proxy_url=proxy_url)
        except Exception as exc:
            if getattr(exc, "status", None) == 401:
                self.fxa.forget_token(self._account)
                access = self.fxa.get_access_token(
                    self._account, proxy_url=proxy_url, force_refresh=True
                )
                proxy_pass, usage = self.guardian.fetch_pass(access.token, proxy_url=proxy_url)
            else:
                raise
        self._current_pass = proxy_pass
        if usage is not None:
            self._quota = usage
        return proxy_pass.token

    async def _get_pass_async(self) -> str:
        return await asyncio.to_thread(self._get_pass_sync)

    def _pick_location_and_server(
        self, location_code: str, *, bridge_url: str | None
    ) -> tuple[VpnLocation, VpnServer]:
        code_norm = location_code.strip()
        if code_norm.lower() == "fastest":
            free_candidates = [loc for loc in self._locations if loc.free and loc.servers]
            to_probe = free_candidates if free_candidates else list(self._locations)
            probed = self._run_coro(probe_locations_concurrent(to_probe), timeout=20.0)
            probed_by_code = {loc.code: loc for loc in probed}
            self._locations = [probed_by_code.get(loc.code, loc) for loc in self._locations]
            free_reachable = [
                loc for loc in probed if loc.free and loc.reachable and loc.rtt_ms is not None
            ]
            free_reachable.sort(key=lambda loc: loc.rtt_ms or 99_999)
            if free_reachable:
                chosen = free_reachable[0]
                return chosen, chosen.servers[0]
            # Fallback to Nearest Hub (REC) or US if probe blocked (bridge will carry it).
            for fallback_code in ("REC", "US", "DE"):
                for loc in probed:
                    if loc.code == fallback_code and loc.servers:
                        srv = loc.servers[0]
                        if bridge_url:
                            srv = VpnServer(
                                hostname=srv.hostname,
                                port=srv.port,
                                via_bridge=bridge_url,
                                city=srv.city,
                                country_code=srv.country_code,
                            )
                        return loc, srv

        upper = code_norm.upper()
        for loc in self._locations:
            if loc.code.upper() == upper and loc.servers:
                srv = loc.servers[0]
                if bridge_url and loc.reachable is False:
                    srv = VpnServer(
                        hostname=srv.hostname,
                        port=srv.port,
                        via_bridge=bridge_url,
                        city=srv.city,
                        country_code=srv.country_code,
                    )
                return loc, srv

        # Fallback to first available location.
        fallback = self._locations[0]
        return fallback, fallback.servers[0]

    def connect(
        self,
        location_code: str = "fastest",
        *,
        engine: VpnEngineId = "firefox_vpn",
        mode: VpnTunnelMode = "whole_system",
        proxy_port: int = 1080,
        share_lan: bool = False,
        bridge_url: str = "",
        block_trackers: bool = True,
        bypass_domains: list[str] | None = None,
        enable_masque_udp: bool = True,
        block_webrtc_udp: bool = False,
        enable_kill_switch: bool = True,
        lan_exclusion: bool = True,
        lan_mdns_allow: bool = False,
        custom_lan_cidrs: list[str] | None = None,
        warp_force_http2: bool = False,
        warp_endpoint: str = "",
    ) -> VpnRuntimeStatus:
        """Connect Veil Built-in VPN (pre-flight verified before touching OS routes/DNS)."""
        with self._lock:
            if self._status.state in ("connected", "connecting"):
                self.disconnect(keep_kill_switch=False)

        if engine == "warp_unlimited":
            return self._connect_warp_unlimited(
                mode=mode,
                proxy_port=proxy_port,
                share_lan=share_lan,
                block_trackers=block_trackers,
                bypass_domains=bypass_domains,
                enable_kill_switch=enable_kill_switch,
                lan_exclusion=lan_exclusion,
                lan_mdns_allow=lan_mdns_allow,
                custom_lan_cidrs=custom_lan_cidrs,
                warp_force_http2=warp_force_http2,
                warp_endpoint=warp_endpoint,
            )

        norm_bridge = parse_bridge_url(bridge_url) if bridge_url.strip() else None
        if bridge_url.strip() and not norm_bridge:
            raise ValueError(
                "Invalid Cloudflare Bridge URL. Expected https://<worker>.workers.dev/<key>"
            )

        if self._account is None or not self._account.is_authenticated:
            self.rescan_firefox_account()
        if self._account is None or not self._account.is_authenticated:
            err_st = self._with_account_fields(
                VpnRuntimeStatus(
                    state="error",
                    mode=mode,
                    location_code=location_code,
                    engine="firefox_vpn",
                    error="No Mozilla account found. Sign in to Firefox or import a token.",
                )
            )
            return self._emit_status(err_st)

        self._emit_status(
            self._with_account_fields(
                VpnRuntimeStatus(
                    state="connecting",
                    mode=mode,
                    location_code=location_code,
                    location_name="Connecting...",
                    engine="firefox_vpn",
                )
            )
        )

        try:
            # 1. Refresh server list best-effort & obtain valid Guardian proxy pass.
            with contextlib.suppress(Exception):
                self.list_locations(refresh=True, probe_rtt=False)
            self._get_pass_sync(force_refresh=False)

            # 2. Choose server & resolve pinned upstream endpoints BEFORE modifying any OS routes.
            loc, base_server = self._pick_location_and_server(location_code, bridge_url=norm_bridge)
            resolved_ips = resolve_with_fastly_fallback(base_server.hostname)
            server_ip = resolved_ips[0] if resolved_ips else ""
            server = VpnServer(
                hostname=base_server.hostname,
                port=base_server.port,
                quarantined=base_server.quarantined,
                resolved_ip=server_ip or None,
                via_bridge=base_server.via_bridge or norm_bridge,
                city=base_server.city,
                country_code=loc.code,
            )

            # 3. Start local SOCKS5/HTTP proxy.
            listen_host = "0.0.0.0" if share_lan else "127.0.0.1"  # noqa: S104
            proxy = VeilLocalProxyServer(
                server=server,
                get_pass_token=self._get_pass_async,
                on_pass_refused=self.guardian.mark_pass_refused,
                listen_host=listen_host,
                listen_port=proxy_port,
                bridge_url=norm_bridge,
                block_trackers=block_trackers,
                bypass_domains={d.lower() for d in (bypass_domains or []) if d.strip()},
                enable_masque_udp=enable_masque_udp,
                block_webrtc_udp=block_webrtc_udp,
            )
            bound_port = self._run_coro(proxy.start(), timeout=10.0)
            self._proxy = proxy

            # 4. Pre-flight live tunnel verification BEFORE touching system routes or DNS!
            t0 = time.monotonic()
            exit_ip = self._run_coro(proxy.verify_tunnel_egress(timeout_s=10.0), timeout=15.0)
            if not exit_ip:
                self._run_coro(proxy.stop(), timeout=5.0)
                self._proxy = None
                raise RuntimeError(
                    f"Server {loc.name} ({server.hostname}) did not pass live connectivity probe. "
                    "Try another location or configure a Cloudflare Bridge."
                )
            rtt_ms = loc.rtt_ms or max(1, int((time.monotonic() - t0) * 1000))

            # 5. Collect exact pinned upstream IPs (Fastly + Guardian + Bridge if set).
            pinned: list[str] = []
            if server_ip:
                pinned.append(server_ip)
            for host_to_pin in [server.hostname, GUARDIAN_HOST, "api.accounts.firefox.com"]:
                for ip in resolve_with_fastly_fallback(host_to_pin):
                    if ":" not in ip and ip not in pinned:
                        pinned.append(ip)
            if norm_bridge:
                bhost = bridge_host(norm_bridge)
                for ip in resolve_with_fastly_fallback(bhost):
                    if ":" not in ip and ip not in pinned:
                        pinned.append(ip)

            tun_iface = ""
            ks_bound = False
            v6_bound = False

            # 6. If Whole-System TUN mode requested, invoke privileged daemon RPC!
            if mode == "whole_system":
                if self._backend is None or not hasattr(self._backend, "start_vpn_tunnel"):
                    raise RuntimeError(
                        "Whole-system TUN mode requires Veil privileged service/daemon. "
                        "Switch to 'Local Proxy Only' or start VeilService."
                    )
                tun_bin = ensure_tun2socks_binary(proxy_url=f"http://127.0.0.1:{bound_port}")
                res = self._backend.start_vpn_tunnel(
                    proxy_host="127.0.0.1",
                    proxy_port=bound_port,
                    pinned_endpoints=pinned,
                    tun_binary_path=str(tun_bin),
                    enable_kill_switch=enable_kill_switch,
                    lan_exclusion=lan_exclusion,
                    lan_mdns_allow=lan_mdns_allow,
                    custom_lan_cidrs=custom_lan_cidrs or [],
                    block_ipv6=True,
                )
                if not res.get("ok"):
                    raise RuntimeError(str(res.get("error") or "Failed to bring up system TUN"))
                tun_iface = str(res.get("interface") or "")
                ks_bound = bool(res.get("kill_switch_active", False))
                v6_bound = bool(res.get("ipv6_guard_active", False))

            connected = self._with_account_fields(
                VpnRuntimeStatus(
                    state="connected",
                    mode=mode,
                    location_code=loc.code,
                    location_name=loc.name,
                    server_host=server.hostname,
                    server_ip=server_ip,
                    exit_ip=exit_ip,
                    rtt_ms=rtt_ms,
                    proxy_host=listen_host,
                    proxy_port=bound_port,
                    tun_interface=tun_iface,
                    kill_switch_bound=ks_bound,
                    ipv6_guard_bound=v6_bound,
                    via_bridge=bool(server.via_bridge),
                    pinned_endpoints=tuple(pinned),
                    engine="firefox_vpn",
                    transport_label="Cloudflare Bridge" if server.via_bridge else "Fastly TLS",
                    unlimited=False,
                )
            )
            return self._emit_status(connected)
        except Exception as exc:
            logger.warning("Veil VPN connect failed: %s", exc)
            if self._proxy is not None:
                with contextlib.suppress(Exception):
                    self._run_coro(self._proxy.stop(), timeout=5.0)
                self._proxy = None
            err_st = self._with_account_fields(
                VpnRuntimeStatus(
                    state="error",
                    mode=mode,
                    location_code=location_code,
                    engine="firefox_vpn",
                    error=str(exc),
                )
            )
            return self._emit_status(err_st)

    def _connect_warp_unlimited(
        self,
        *,
        mode: VpnTunnelMode,
        proxy_port: int,
        share_lan: bool,
        block_trackers: bool,
        bypass_domains: list[str] | None,
        enable_kill_switch: bool,
        lan_exclusion: bool,
        lan_mdns_allow: bool,
        custom_lan_cidrs: list[str] | None,
        warp_force_http2: bool,
        warp_endpoint: str,
    ) -> VpnRuntimeStatus:
        """Connect Engine 1: Unlimited Cloudflare WARP MASQUE (zero sign-in, auto HTTP/2)."""
        self._emit_status(
            self._with_account_fields(
                VpnRuntimeStatus(
                    state="connecting",
                    mode=mode,
                    location_code="WARP",
                    location_name="Unlimited WARP",
                    engine="warp_unlimited",
                    unlimited=True,
                )
            )
        )

        async def _noop_pass() -> str:
            return ""

        try:
            usque_bin = ensure_usque_binary()
            self._warp_runner.ensure_registered(usque_bin)

            listen_host = "0.0.0.0" if share_lan else "127.0.0.1"  # noqa: S104
            attempts = [True] if warp_force_http2 else [False, True]
            exit_ip: str | None = None
            colo = ""
            transport_lbl = ""
            pinned_ips: tuple[str, ...] = ()
            bound_port = 0
            rtt_ms = 0
            last_err: Exception | None = None

            for use_http2 in attempts:
                try:
                    usque_port, transport_lbl, pinned_ips = self._warp_runner.start_socks(
                        usque_bin,
                        force_http2=use_http2,
                        custom_endpoint=warp_endpoint,
                    )
                    proxy = VeilLocalProxyServer(
                        server=VpnServer(
                            hostname=pinned_ips[0] if pinned_ips else "162.159.198.1",
                            port=443,
                            country_code="WARP",
                        ),
                        get_pass_token=_noop_pass,
                        listen_host=listen_host,
                        listen_port=proxy_port,
                        block_trackers=block_trackers,
                        bypass_domains={d.lower() for d in (bypass_domains or []) if d.strip()},
                        enable_masque_udp=False,
                        socks5_upstream=("127.0.0.1", usque_port),
                    )
                    bound_port = self._run_coro(proxy.start(), timeout=10.0)
                    self._proxy = proxy

                    t0 = time.monotonic()
                    exit_ip, colo = self._run_coro(
                        proxy.verify_tunnel_egress_info(timeout_s=8.0), timeout=14.0
                    )
                    if exit_ip:
                        rtt_ms = max(1, int((time.monotonic() - t0) * 1000))
                        break
                    self._run_coro(proxy.stop(), timeout=5.0)
                    self._proxy = None
                    self._warp_runner.stop()
                except Exception as exc:
                    last_err = exc
                    if self._proxy is not None:
                        with contextlib.suppress(Exception):
                            self._run_coro(self._proxy.stop(), timeout=5.0)
                        self._proxy = None
                    self._warp_runner.stop()

            if not exit_ip:
                detail = f" ({last_err})" if last_err is not None else ""
                raise RuntimeError(
                    "Unable to establish Cloudflare WARP MASQUE tunnel over HTTP/3 or HTTP/2"
                    f"{detail}. Try enabling 'Force TCP (HTTP/2)' in Advanced Options or switch "
                    "to Firefox VPN."
                )

            pinned: list[str] = list(pinned_ips)
            for ip in resolve_with_fastly_fallback("api.cloudflareclient.com"):
                if ":" not in ip and ip not in pinned:
                    pinned.append(ip)

            tun_iface = ""
            ks_bound = False
            v6_bound = False
            if mode == "whole_system":
                if self._backend is None or not hasattr(self._backend, "start_vpn_tunnel"):
                    raise RuntimeError(
                        "Whole-system TUN mode requires Veil privileged service/daemon. "
                        "Switch to 'Local Proxy Only' or start VeilService."
                    )
                tun_bin = ensure_tun2socks_binary(proxy_url=f"http://127.0.0.1:{bound_port}")
                res = self._backend.start_vpn_tunnel(
                    proxy_host="127.0.0.1",
                    proxy_port=bound_port,
                    pinned_endpoints=pinned,
                    tun_binary_path=str(tun_bin),
                    enable_kill_switch=enable_kill_switch,
                    lan_exclusion=lan_exclusion,
                    lan_mdns_allow=lan_mdns_allow,
                    custom_lan_cidrs=custom_lan_cidrs or [],
                    block_ipv6=True,
                )
                if not res.get("ok"):
                    raise RuntimeError(str(res.get("error") or "Failed to bring up system TUN"))
                tun_iface = str(res.get("interface") or "")
                ks_bound = bool(res.get("kill_switch_active", False))
                v6_bound = bool(res.get("ipv6_guard_active", False))

            loc_name = f"Unlimited WARP ({colo})" if colo else "Unlimited WARP"
            connected = self._with_account_fields(
                VpnRuntimeStatus(
                    state="connected",
                    mode=mode,
                    location_code="WARP",
                    location_name=loc_name,
                    server_host=pinned_ips[0] if pinned_ips else "162.159.198.1",
                    server_ip=pinned_ips[0] if pinned_ips else "162.159.198.1",
                    exit_ip=exit_ip,
                    rtt_ms=rtt_ms,
                    proxy_host=listen_host,
                    proxy_port=bound_port,
                    tun_interface=tun_iface,
                    kill_switch_bound=ks_bound,
                    ipv6_guard_bound=v6_bound,
                    via_bridge=False,
                    pinned_endpoints=tuple(pinned),
                    engine="warp_unlimited",
                    transport_label=transport_lbl,
                    unlimited=True,
                )
            )
            return self._emit_status(connected)
        except Exception as exc:
            logger.warning("Veil Unlimited WARP connect failed: %s", exc)
            if self._proxy is not None:
                with contextlib.suppress(Exception):
                    self._run_coro(self._proxy.stop(), timeout=5.0)
                self._proxy = None
            self._warp_runner.stop()
            err_st = self._with_account_fields(
                VpnRuntimeStatus(
                    state="error",
                    mode=mode,
                    location_code="WARP",
                    location_name="Unlimited WARP",
                    engine="warp_unlimited",
                    unlimited=True,
                    error=str(exc),
                )
            )
            return self._emit_status(err_st)

    def disconnect(self, *, keep_kill_switch: bool = False) -> VpnRuntimeStatus:
        """Tear down daemon TUN/routes/DNS, local SOCKS5/HTTP proxy, and WARP MASQUE runner."""
        if self._backend is not None and hasattr(self._backend, "stop_vpn_tunnel"):
            with contextlib.suppress(Exception):
                self._backend.stop_vpn_tunnel(keep_kill_switch=keep_kill_switch)
        if self._proxy is not None:
            with contextlib.suppress(Exception):
                self._run_coro(self._proxy.stop(), timeout=5.0)
            self._proxy = None
        with contextlib.suppress(Exception):
            self._warp_runner.stop()
        st = self._with_account_fields(
            VpnRuntimeStatus(
                state="disconnected",
                mode=self._status.mode,
                location_code=self._status.location_code,
                location_name=self._status.location_name,
                kill_switch_bound=keep_kill_switch and self._status.kill_switch_bound,
                engine=self._status.engine,
                unlimited=self._status.engine == "warp_unlimited",
            )
        )
        return self._emit_status(st)

    def shutdown(self) -> None:
        self.disconnect(keep_kill_switch=False)
        with contextlib.suppress(Exception):
            self._loop.call_soon_threadsafe(self._loop.stop)
