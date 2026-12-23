"""Cross-OS VeilMainWindow: capability-driven UI, Tray/Menu Bar, presets, diagnostics, a11y."""

from __future__ import annotations

import inspect
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from PySide6.QtCore import QEvent, Qt, QThread, QTimer, QUrl, Signal
from PySide6.QtGui import QAction, QCloseEvent, QDesktopServices, QIcon, QKeyEvent
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSystemTrayIcon,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from backends import create_platform_backend, create_user_session_adapter
from core.cdp_engine import CDPEngine, country_to_locale
from core.config_store import ConfigStore, UserConfig
from core.diagnostics import DiagnosticsReport, run_leak_self_test
from core.electron_common import ElectronAppInstance
from core.executor import TaskExecutor
from core.ip_detector import ExitInfo, ExitIPDetector
from core.paths import get_user_config_file
from core.platform_protocol import (
    PlatformCapabilities,
    UserSessionAdapter,
    capabilities_for_platform,
)
from core.tz_data import (
    effective_utc_offset_minutes,
    iana_to_windows_tz,
    is_valid_iana_tz,
    windows_tz_to_sample_iana,
)
from core.updater import (
    APP_VERSION,
    DEFAULT_UPDATE_FEED_URL,
    RELEASES_PAGE_URL,
    check_for_updates,
)
from core.vpn.bridge import test_bridge_url
from core.vpn.manager import VeilVpnManager
from core.vpn.models import VpnRuntimeStatus
from ui.activity_log import ActivityLogPanel
from ui.icons import make_tray_state_icon
from ui.theme import apply_platform_theme, is_dark_color_scheme
from ui.vpn_panel import VpnControlPanel
from ui.widgets import (
    DiagnosticsDialog,
    ErrorBanner,
    HealthPillBar,
    ParityRow,
    RestartBadgeBar,
    ShieldBanner,
    plain_label,
)

logger = logging.getLogger(__name__)

_TRAY_RETRY_INTERVAL_MS = 2000
_TRAY_RETRY_MAX_ATTEMPTS = 5


class LookupWorker(QThread):
    succeeded = Signal(object, object, object)
    failed = Signal(str)

    def __init__(
        self,
        detector: ExitIPDetector,
        proxy: str | None,
        force: bool,
        *,
        get_adapter_key: Callable[[], str],
        get_active_tz: Callable[[], str],
        os_name: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.detector = detector
        self.proxy = proxy
        self.force = force
        self._get_adapter_key = get_adapter_key
        self._get_active_tz = get_active_tz
        self._os_name = os_name

    def run(self) -> None:
        try:
            adapter_key = self._get_adapter_key()
            info = self.detector.detect(proxy=self.proxy, adapter_key=adapter_key, force=self.force)
            if self._os_name == "windows":
                target_tz = iana_to_windows_tz(info.iana_tz, info.country_code)
            else:
                target_tz = info.iana_tz
            try:
                os_tz: str | None = self._get_active_tz()
            except Exception:
                os_tz = None
            self.succeeded.emit(info, target_tz, os_tz)
        except Exception as exc:
            self.failed.emit(str(exc))


class CDPSyncWorker(QThread):
    finished_sync = Signal(int, str)

    def __init__(
        self,
        engine: CDPEngine,
        info: ExitInfo,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.engine = engine
        self.info = info

    def run(self) -> None:
        count, msg = self.engine.sync_all_tabs(self.info)
        self.finished_sync.emit(count, msg)


class _OpBridge(QWidget):
    completed = Signal(object, object, object)


class VeilMainWindow(QWidget):
    """Main responsive cross-OS Veil interface with Tray / Menu Bar interaction model."""

    def __init__(
        self,
        app_icon: QIcon | None = None,
        *,
        backend: Any | None = None,
        session_adapter: UserSessionAdapter | None = None,
        capabilities: PlatformCapabilities | None = None,
        config_store: ConfigStore | None = None,
        vpn_manager: VeilVpnManager | None = None,
        enable_os_hooks: bool = True,
        auto_refresh_on_init: bool = True,
    ) -> None:
        super().__init__()
        self.app_icon = app_icon
        self.setWindowTitle(f"Veil — System Privacy Shield v{APP_VERSION}")
        if self.app_icon and not self.app_icon.isNull():
            self.setWindowIcon(self.app_icon)
        self.setMinimumSize(600, 660)
        self.resize(660, 780)

        if backend is not None:
            self.backend: Any = backend
            self.backend_mode = "injected"
        else:
            self.backend, self.backend_mode = create_platform_backend(prefer_service=True)

        self.session_adapter: UserSessionAdapter = (
            session_adapter if session_adapter is not None else create_user_session_adapter()
        )
        backend_caps = getattr(self.backend, "capabilities", None)
        if capabilities is not None:
            self.capabilities: PlatformCapabilities = capabilities
        elif isinstance(backend_caps, PlatformCapabilities):
            self.capabilities = backend_caps
        elif isinstance(getattr(self.session_adapter, "capabilities", None), PlatformCapabilities):
            self.capabilities = self.session_adapter.capabilities
        else:
            self.capabilities = capabilities_for_platform()

        self._use_monochrome_tray = self.capabilities.os_name == "macos"
        self._tray_available = bool(QSystemTrayIcon.isSystemTrayAvailable())
        self._tray_retry_count = 0
        self._tray_retry_timer: QTimer | None = None

        self.config_store = (
            config_store if config_store is not None else ConfigStore(get_user_config_file())
        )
        try:
            self.config: UserConfig = self.config_store.load()
        except Exception:
            self.config = UserConfig()

        self.executor = TaskExecutor()
        self._op_bridge = _OpBridge(self)
        self._op_bridge.completed.connect(self._handle_op_completed)

        self.detector = ExitIPDetector(provider_order=self.config.provider_order)
        self.cdp_engine = CDPEngine(align_locale=self.config.align_cdp_locale)
        self.vpn_manager: VeilVpnManager = (
            vpn_manager if vpn_manager is not None else VeilVpnManager(backend=self.backend)
        )
        self.worker: LookupWorker | None = None
        self.cdp_worker: CDPSyncWorker | None = None
        self.last_info: ExitInfo | None = None
        self.last_win_tz: str | None = None
        self.last_backend_status: dict[str, Any] = {}
        self._last_tz_change_utc: datetime | None = None
        self._stale_electron_apps: list[ElectronAppInstance] = []
        self._browser_restart_needed = False
        self._smhnr_reboot_needed = False
        self._pause_remaining_sec = 0
        self._pause_warned_60s = False
        self._last_shield_state = "unprotected"
        self._shutting_down = False
        self._cleaned_up = False
        self._first_minimize_notified = False

        self._build_ui()
        self._build_tray()
        self._apply_config_to_ui()
        self.session_adapter.sync_window_chrome(self, dark=is_dark_color_scheme())

        self.net_monitor = self.session_adapter.create_network_monitor(
            lambda _reason: QTimer.singleShot(0, lambda: self.refresh_exit(force=True)),
            proxy_mode=self.config.use_lookup_proxy,
            enable_os_hooks=enable_os_hooks,
        )
        self.net_monitor.start()

        self.pause_tick_timer = QTimer(self)
        self.pause_tick_timer.setInterval(1000)
        self.pause_tick_timer.timeout.connect(self._on_pause_tick)
        self.pause_tick_timer.start()

        self.poll_timer = QTimer(self)
        self.poll_timer.setInterval(120_000)
        self.poll_timer.timeout.connect(lambda: self.refresh_exit(force=False))
        self.poll_timer.start()

        self.vpn_stats_timer = QTimer(self)
        self.vpn_stats_timer.setInterval(2000)
        self.vpn_stats_timer.timeout.connect(self._refresh_vpn_ui_status)
        self.vpn_stats_timer.start()

        self.vpn_panel.populate_locations(
            self.vpn_manager.list_locations(refresh=False, probe_rtt=False),
            selected_code=self.config.vpn_location,
        )
        self._refresh_vpn_ui_status()

        if auto_refresh_on_init:
            self._sync_ui_from_system_state_async()
            self.refresh_exit(force=True)

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(10, 8, 10, 8)
        outer.setSpacing(6)

        # Preset strip
        preset_row = QHBoxLayout()
        preset_lbl = plain_label("Preset:", bold=True, parent=self)
        self.std_preset_btn = QPushButton("Standard", self)
        self.std_preset_btn.setCheckable(True)
        self.std_preset_btn.setAccessibleName("Apply Standard protection preset")
        self.std_preset_btn.clicked.connect(lambda: self.apply_preset("standard"))

        self.strict_preset_btn = QPushButton("Strict", self)
        self.strict_preset_btn.setCheckable(True)
        self.strict_preset_btn.setAccessibleName("Apply Strict protection preset")
        self.strict_preset_btn.clicked.connect(lambda: self.apply_preset("strict"))

        self.preset_badge_lbl = plain_label("Standard", parent=self)
        self.preset_badge_lbl.setObjectName("presetBadge")
        priv_label = "Admin" if self.capabilities.os_name == "windows" else "Root"
        self.mode_lbl = plain_label(
            f"Backend: {self.backend_mode} | {priv_label}: "
            f"{'YES' if self.session_adapter.is_elevated() else 'NO'}",
            parent=self,
        )
        preset_row.addWidget(preset_lbl)
        preset_row.addWidget(self.std_preset_btn)
        preset_row.addWidget(self.strict_preset_btn)
        preset_row.addWidget(self.preset_badge_lbl)
        preset_row.addStretch(1)
        preset_row.addWidget(self.mode_lbl)
        outer.addLayout(preset_row)

        self.tabs = QTabWidget(self)
        self.tabs.addTab(self._build_overview_tab(), "Overview")
        self.vpn_panel = VpnControlPanel(self)
        self.vpn_panel.connect_requested.connect(self._on_vpn_connect)
        self.vpn_panel.disconnect_requested.connect(self._on_vpn_disconnect)
        self.vpn_panel.probe_speeds_requested.connect(self._on_vpn_probe_speeds)
        self.vpn_panel.signin_firefox_requested.connect(self._on_vpn_signin_firefox)
        self.vpn_panel.rescan_firefox_requested.connect(self._on_vpn_rescan_firefox)
        self.vpn_panel.import_token_requested.connect(self._on_vpn_import_token)
        self.vpn_panel.share_phone_requested.connect(self._on_vpn_share_to_phone)
        self.vpn_panel.signout_requested.connect(self._on_vpn_signout)
        self.vpn_panel.test_bridge_requested.connect(self._on_vpn_test_bridge)
        self.vpn_panel.settings_changed.connect(self._save_user_config)
        self.tabs.addTab(self.vpn_panel, "Built-in VPN")
        self.tabs.addTab(self._build_advanced_tab(), "Advanced")
        outer.addWidget(self.tabs, 1)
        self.setFocusPolicy(Qt.FocusPolicy.ClickFocus)
        self.setFocus()

    def _build_overview_tab(self) -> QScrollArea:
        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        container = QWidget(scroll)
        layout = QVBoxLayout(container)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(5)

        self.shield_banner = ShieldBanner(container)
        self.shield_banner.resume_clicked.connect(self._on_resume_pause)
        self.shield_banner.extend_pause_clicked.connect(lambda: self._on_extend_pause(300))
        self.shield_banner.vpn_toggle_clicked.connect(self._on_vpn_quick_toggle)
        layout.addWidget(self.shield_banner)

        self.parity_row = ParityRow(container)
        layout.addWidget(self.parity_row)

        self.error_banner = ErrorBanner(container)
        self.error_banner.retry_clicked.connect(lambda: self.refresh_exit(force=True))
        layout.addWidget(self.error_banner)

        self.restart_bar = RestartBadgeBar(container)
        self.restart_bar.restart_electron_clicked.connect(self._on_restart_electron_apps)
        layout.addWidget(self.restart_bar)

        self.health_pills = HealthPillBar(container, capabilities=self.capabilities)
        self.health_pills.fix_requested.connect(self._handle_fix_action)
        layout.addWidget(self.health_pills)

        # --- System-Wide Controls ---
        sys_box = QGroupBox("System-Wide Protection (All Apps && Browsers)", container)
        sys_layout = QVBoxLayout(sys_box)
        sys_layout.setContentsMargins(6, 4, 6, 4)
        sys_layout.setSpacing(4)

        tz_label = (
            "Auto-sync Windows Timezone with VPN exit"
            if self.capabilities.os_name == "windows"
            else "Auto-sync System Timezone with VPN exit"
        )
        self.tz_chk = QCheckBox(tz_label, sys_box)
        self.tz_chk.setAccessibleName("Auto sync system timezone")
        self.tz_chk.toggled.connect(self._on_tz_toggled)
        sys_layout.addWidget(self.tz_chk)

        ks_row = QHBoxLayout()
        self.ks_chk = QCheckBox(self.capabilities.kill_switch_label, sys_box)
        self.ks_chk.setAccessibleName(
            f"Toggle {self.capabilities.firewall_engine_label} kill switch"
        )
        self.ks_chk.toggled.connect(self._on_kill_switch_toggled)
        self.lan_excl_chk = QCheckBox("Preserve LAN (RFC 1918 + Local)", sys_box)
        self.lan_excl_chk.setChecked(True)
        self.lan_excl_chk.toggled.connect(lambda _: self._save_user_config())
        ks_row.addWidget(self.ks_chk)
        ks_row.addWidget(self.lan_excl_chk)
        sys_layout.addLayout(ks_row)

        fw_engine = self.capabilities.firewall_engine_label
        self.ipv6_chk = QCheckBox(
            f"Block Non-Tunnel IPv6 Egress ({fw_engine} 2000::/3)",
            sys_box,
        )
        self.ipv6_chk.toggled.connect(self._on_ipv6_toggled)
        sys_layout.addWidget(self.ipv6_chk)

        self.smhnr_chk = QCheckBox(self.capabilities.dns_guard_label, sys_box)
        self.smhnr_chk.toggled.connect(self._on_smhnr_toggled)
        if self.capabilities.supports_dns_racing_guard:
            sys_layout.addWidget(self.smhnr_chk)
        else:
            self.smhnr_chk.setVisible(False)

        webrtc_engine = "Windows Firewall" if self.capabilities.os_name == "windows" else fw_engine
        self.fw_chk = QCheckBox(f"Block WebRTC STUN/TURN UDP ({webrtc_engine})", sys_box)
        self.fw_chk.toggled.connect(self._on_fw_toggled)
        sys_layout.addWidget(self.fw_chk)

        self.hosts_chk = QCheckBox("Block Trackers && Telemetry (Atomic Hosts IPv4+IPv6)", sys_box)
        self.hosts_chk.toggled.connect(self._on_hosts_toggled)
        sys_layout.addWidget(self.hosts_chk)

        self.loc_chk = QCheckBox(self.capabilities.location_guard_label, sys_box)
        self.loc_chk.toggled.connect(self._on_loc_toggled)

        self.loc_tcc_widget = QWidget(sys_box)
        loc_tcc_row = QHBoxLayout(self.loc_tcc_widget)
        loc_tcc_row.setContentsMargins(0, 0, 0, 0)
        loc_tcc_row.setSpacing(6)
        self.loc_tcc_lbl = plain_label(
            "Location Services: Managed by macOS TCC (read-only)",
            parent=self.loc_tcc_widget,
        )
        self.open_loc_settings_btn = QPushButton("Open Location Settings...", self.loc_tcc_widget)
        self.open_loc_settings_btn.clicked.connect(self._on_open_location_settings)
        loc_tcc_row.addWidget(self.loc_tcc_lbl, 1)
        loc_tcc_row.addWidget(self.open_loc_settings_btn)

        if self.capabilities.supports_location_toggle:
            sys_layout.addWidget(self.loc_chk)
            self.loc_tcc_widget.setVisible(False)
        else:
            self.loc_chk.setVisible(False)
            sys_layout.addWidget(self.loc_tcc_widget)

        self.startup_chk = QCheckBox(self.capabilities.startup_label, sys_box)
        self.startup_chk.toggled.connect(self._on_startup_toggled)
        sys_layout.addWidget(self.startup_chk)
        layout.addWidget(sys_box)

        # --- Browser & App Controls ---
        br_box = QGroupBox(
            "Browser && App Controls (Chrome, Edge, Brave, Firefox, Electron)", container
        )
        br_layout = QVBoxLayout(br_box)
        br_layout.setContentsMargins(6, 4, 6, 4)
        br_layout.setSpacing(4)

        self.policy_chk = QCheckBox(
            "Enforce Browser Privacy Policies (WebRTC, Geo, Telemetry)", br_box
        )
        self.policy_chk.toggled.connect(self._on_policy_toggled)
        br_layout.addWidget(self.policy_chk)

        self.quic_disable_chk = QCheckBox("Disable Browser HTTP/3 (QUIC)", br_box)
        self.quic_disable_chk.setToolTip(
            "Disables QUIC in Chrome/Edge/Brave/Firefox only (never blocks UDP/443 in firewall)."
        )
        self.quic_disable_chk.toggled.connect(self._on_policy_suboption_changed)
        self.doh_disable_chk = QCheckBox("Disable Browser DoH (Plaintext DNS warning)", br_box)
        self.doh_disable_chk.setToolTip(
            "Aligns browser lookups with hosts file. Warning: plaintext DNS outside a full VPN."
        )
        self.doh_disable_chk.toggled.connect(self._on_policy_suboption_changed)
        br_layout.addWidget(self.quic_disable_chk)
        br_layout.addWidget(self.doh_disable_chk)

        self.policy_status_lbl = plain_label("Policy state -> Checking...", parent=br_box)
        br_layout.addWidget(self.policy_status_lbl)

        self.policy_caveat_lbl = plain_label("", parent=br_box)
        self.policy_caveat_lbl.setWordWrap(True)
        br_layout.addWidget(self.policy_caveat_lbl)
        if self.capabilities.browser_policy_caveats:
            self.policy_caveat_lbl.setText(
                "Note: " + " ".join(self.capabilities.browser_policy_caveats)
            )
        else:
            self.policy_caveat_lbl.setVisible(False)

        cdp_row = QHBoxLayout()
        self.launch_cdp_btn = QPushButton("Launch Shielded Chrome (Pipe)", br_box)
        self.launch_cdp_btn.clicked.connect(self._on_launch_cdp)
        self.sync_cdp_btn = QPushButton("Sync CDP Tabs", br_box)
        self.sync_cdp_btn.clicked.connect(lambda: self.sync_cdp_tabs(silent_if_none=False))
        cdp_row.addWidget(self.launch_cdp_btn)
        cdp_row.addWidget(self.sync_cdp_btn)
        br_layout.addLayout(cdp_row)
        layout.addWidget(br_box)

        # --- Action Row ---
        act_row = QHBoxLayout()
        self.refresh_btn = QPushButton("Refresh Now", container)
        self.refresh_btn.clicked.connect(lambda: self.refresh_exit(force=True))
        self.selftest_btn = QPushButton("Leak Self-Test", container)
        self.selftest_btn.setProperty("primary", True)
        self.selftest_btn.clicked.connect(self.run_self_test_dialog)
        self.pause_btn = QPushButton("Pause 15 min", container)
        self.pause_btn.clicked.connect(lambda: self._on_pause_protection(900))
        self.restore_btn = QPushButton("Restore Defaults", container)
        self.restore_btn.clicked.connect(self.restore_all)
        act_row.addWidget(self.refresh_btn)
        act_row.addWidget(self.selftest_btn)
        act_row.addWidget(self.pause_btn)
        act_row.addWidget(self.restore_btn)
        layout.addLayout(act_row)

        self.activity_log = ActivityLogPanel(parent=container)
        layout.addWidget(self.activity_log)
        layout.addStretch(1)

        scroll.setWidget(container)
        return scroll

    def _build_advanced_tab(self) -> QScrollArea:
        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        container = QWidget(scroll)
        layout = QVBoxLayout(container)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(5)

        proxy_box = QGroupBox("Local Proxy (Optional — Leave off for TUN VPN)", container)
        proxy_layout = QVBoxLayout(proxy_box)
        proxy_lbl = QLabel("&Proxy URL:", proxy_box)
        self.proxy_input = QLineEdit(proxy_box)
        proxy_lbl.setBuddy(self.proxy_input)
        self.proxy_input.setAccessibleName("Proxy server URL")
        self.proxy_input.setPlaceholderText(
            "e.g. socks5://127.0.0.1:10808 or http://127.0.0.1:10809"
        )
        self.proxy_input.returnPressed.connect(self._save_user_config)
        self.proxy_input.editingFinished.connect(self._save_user_config)
        proxy_layout.addWidget(proxy_lbl)
        proxy_layout.addWidget(self.proxy_input)

        self.use_lookup_proxy_chk = QCheckBox("Use proxy above for Exit IP lookup", proxy_box)
        self.use_lookup_proxy_chk.toggled.connect(lambda _: self._save_user_config())
        proxy_layout.addWidget(self.use_lookup_proxy_chk)

        if self.capabilities.os_name == "windows":
            sys_proxy_label = "Apply proxy above as Windows System Proxy (HKCU)"
        elif self.capabilities.os_name == "macos":
            sys_proxy_label = "Apply proxy above as macOS System Proxy (networksetup)"
        else:
            sys_proxy_label = "Apply proxy above as Desktop System Proxy (GNOME gsettings)"
        self.sys_proxy_chk = QCheckBox(sys_proxy_label, proxy_box)
        self.sys_proxy_chk.toggled.connect(self._on_sys_proxy_toggled)
        proxy_layout.addWidget(self.sys_proxy_chk)
        layout.addWidget(proxy_box)

        adv_box = QGroupBox("Network, Locale && Electron Settings", container)
        adv_layout = QVBoxLayout(adv_box)

        cidr_lbl = QLabel("Custom &LAN CIDRs (comma-separated):", adv_box)
        self.custom_cidrs_input = QLineEdit(adv_box)
        cidr_lbl.setBuddy(self.custom_cidrs_input)
        self.custom_cidrs_input.setPlaceholderText("e.g. 192.168.50.0/24")
        self.custom_cidrs_input.editingFinished.connect(self._save_user_config)
        adv_layout.addWidget(cidr_lbl)
        adv_layout.addWidget(self.custom_cidrs_input)

        if self.capabilities.os_name == "windows":
            vpn_apps_text = "Allowed &VPN / Proxy Executables (.exe, comma-separated):"
            vpn_apps_hint = r"e.g. C:\Program Files\WireGuard\wireguard.exe, C:\Tools\xray\xray.exe"
        else:
            vpn_apps_text = "Allowed &VPN / Proxy Executables (Windows WFP only):"
            vpn_apps_hint = "Windows WFP only (Linux/macOS use tunnel-interface Kill Switch)"
        vpn_apps_lbl = QLabel(vpn_apps_text, adv_box)
        self.vpn_apps_input = QLineEdit(adv_box)
        vpn_apps_lbl.setBuddy(self.vpn_apps_input)
        self.vpn_apps_input.setPlaceholderText(vpn_apps_hint)
        if self.capabilities.os_name != "windows":
            self.vpn_apps_input.setEnabled(False)
            self.vpn_apps_input.setToolTip(
                "Per-executable Kill Switch allowlists are Windows WFP only; "
                "Linux nftables and macOS pf use tunnel-interface Kill Switch mode."
            )
        self.vpn_apps_input.editingFinished.connect(self._save_user_config)
        adv_layout.addWidget(vpn_apps_lbl)
        adv_layout.addWidget(self.vpn_apps_input)

        self.mdns_chk = QCheckBox("Allow mDNS / Syncthing local multicast in Kill Switch", adv_box)
        self.mdns_chk.toggled.connect(lambda _: self._save_user_config())
        adv_layout.addWidget(self.mdns_chk)

        self.locale_align_chk = QCheckBox(
            "Align Shielded Chrome --lang && Accept-Language with VPN country", adv_box
        )
        self.locale_align_chk.toggled.connect(self._on_locale_align_toggled)
        adv_layout.addWidget(self.locale_align_chk)

        el_lbl = QLabel("Tracked &Electron Apps (comma-separated):", adv_box)
        self.electron_apps_input = QLineEdit(adv_box)
        el_lbl.setBuddy(self.electron_apps_input)
        self.electron_apps_input.setPlaceholderText("ChatGPT, Claude, Discord, Slack")
        self.electron_apps_input.editingFinished.connect(self._save_user_config)
        adv_layout.addWidget(el_lbl)
        adv_layout.addWidget(self.electron_apps_input)
        layout.addWidget(adv_box)

        cfg_box = QGroupBox("Configuration && Maintenance", container)
        cfg_row = QHBoxLayout(cfg_box)
        self.export_cfg_btn = QPushButton("Export Config...", cfg_box)
        self.export_cfg_btn.clicked.connect(self._on_export_config)
        self.import_cfg_btn = QPushButton("Import Config...", cfg_box)
        self.import_cfg_btn.clicked.connect(self._on_import_config)
        self.check_updates_btn = QPushButton("Check for Updates", cfg_box)
        self.check_updates_btn.clicked.connect(self._on_check_for_updates)
        self.export_mobileconfig_btn = QPushButton("Export .mobileconfig...", cfg_box)
        self.export_mobileconfig_btn.clicked.connect(self._on_export_mobileconfig)
        cfg_row.addWidget(self.export_cfg_btn)
        cfg_row.addWidget(self.import_cfg_btn)
        cfg_row.addWidget(self.check_updates_btn)
        if self.capabilities.os_name == "macos":
            cfg_row.addWidget(self.export_mobileconfig_btn)
        else:
            self.export_mobileconfig_btn.setVisible(False)
        layout.addWidget(cfg_box)
        layout.addStretch(1)

        scroll.setWidget(container)
        return scroll

    def _build_tray(self) -> None:
        self.tray = QSystemTrayIcon(self)
        self.tray.setIcon(
            make_tray_state_icon("unprotected", monochrome_mask=self._use_monochrome_tray)
        )
        self.tray_menu = QMenu(self)

        self.tray_status_act = QAction("Veil — Unprotected", self)
        self.tray_status_act.setEnabled(False)
        show_act = QAction("Open / Hide Veil", self)
        show_act.triggered.connect(self._toggle_visible)
        self.tray_vpn_act = QAction("Connect Veil VPN", self)
        self.tray_vpn_act.triggered.connect(self._on_vpn_quick_toggle)
        sync_tz_act = QAction("Sync Timezone Now", self)
        sync_tz_act.triggered.connect(lambda: self._handle_fix_action("sync_timezone"))
        chrome_act = QAction("Launch Shielded Chrome", self)
        chrome_act.triggered.connect(self._on_launch_cdp)
        ks_act = QAction("Toggle Kill Switch", self)
        ks_act.triggered.connect(lambda: self.ks_chk.setChecked(not self.ks_chk.isChecked()))
        self.tray_pause_act = QAction("Pause Protection (15 min)", self)
        self.tray_pause_act.triggered.connect(self._on_tray_pause_toggle)
        selftest_act = QAction("Run Leak Self-Test", self)
        selftest_act.triggered.connect(self.run_self_test_dialog)
        restore_act = QAction("Restore All Defaults", self)
        restore_act.triggered.connect(self.restore_all)
        quit_act = QAction("Quit", self)
        quit_act.triggered.connect(lambda: self.shutdown_and_quit(restore_defaults=False))
        quit_restore_act = QAction("Quit && Restore Defaults", self)
        quit_restore_act.triggered.connect(lambda: self.shutdown_and_quit(restore_defaults=True))

        self.tray_menu.addAction(self.tray_status_act)
        self.tray_menu.addSeparator()
        for act in (
            show_act,
            self.tray_vpn_act,
            sync_tz_act,
            chrome_act,
            ks_act,
            self.tray_pause_act,
            selftest_act,
        ):
            self.tray_menu.addAction(act)
        self.tray_menu.addSeparator()
        for act in (restore_act, quit_act, quit_restore_act):
            self.tray_menu.addAction(act)

        self.tray.setContextMenu(self.tray_menu)
        self.tray.activated.connect(
            lambda reason: (
                self._toggle_visible()
                if reason == QSystemTrayIcon.ActivationReason.Trigger
                else None
            )
        )
        if self._tray_available:
            self.tray.show()
        elif self.capabilities.supports_system_tray_retry:
            self._start_tray_availability_retry()

    def _has_live_tray(self) -> bool:
        return bool(
            self._tray_available
            and self.tray.isVisible()
            and QSystemTrayIcon.isSystemTrayAvailable()
        )

    def _start_tray_availability_retry(self) -> None:
        if self._tray_retry_timer is not None:
            return
        self._tray_retry_timer = QTimer(self)
        self._tray_retry_timer.setInterval(_TRAY_RETRY_INTERVAL_MS)
        self._tray_retry_timer.timeout.connect(self._on_tray_retry_tick)
        self._tray_retry_timer.start()

    def _on_tray_retry_tick(self) -> None:
        if self._shutting_down:
            return
        self._tray_retry_count += 1
        if QSystemTrayIcon.isSystemTrayAvailable():
            self._tray_available = True
            self.tray.show()
            if self._tray_retry_timer is not None:
                self._tray_retry_timer.stop()
            self.activity_log.append_event("INFO", "System tray became available (SNI connected).")
            return
        if self._tray_retry_count >= _TRAY_RETRY_MAX_ATTEMPTS:
            if self._tray_retry_timer is not None:
                self._tray_retry_timer.stop()
            self.activity_log.append_event(
                "WARN",
                "System tray unavailable (on GNOME Wayland, install AppIndicator extension). "
                "Closing the window will minimize instead of hiding.",
            )

    def changeEvent(self, event: QEvent) -> None:
        if event.type() == QEvent.Type.ThemeChange:
            app = QApplication.instance()
            if isinstance(app, QApplication):
                apply_platform_theme(app, platform=self.capabilities.os_name)
                self.session_adapter.sync_window_chrome(self, dark=is_dark_color_scheme())
        super().changeEvent(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Escape:
            if self.capabilities.os_name == "linux" and not self._has_live_tray():
                self.showMinimized()
            else:
                self.hide()
            event.accept()
            return
        super().keyPressEvent(event)

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._shutting_down or QApplication.closingDown():
            event.accept()
            return
        event.ignore()
        if self.capabilities.os_name == "linux" and not self._has_live_tray():
            # Never hide invisibly on GNOME Wayland when no StatusNotifierItem tray exists.
            self.showMinimized()
            if not self._first_minimize_notified:
                self._first_minimize_notified = True
                self.activity_log.append_event(
                    "INFO",
                    "System tray unavailable; minimized to taskbar instead of hiding.",
                )
            return
        self.hide()
        if not self._first_minimize_notified and self.tray.isVisible():
            self._first_minimize_notified = True
            self.tray.showMessage(
                "Veil minimized to tray",
                "Protection continues in the background. Right-click the tray icon to quit.",
                QSystemTrayIcon.MessageIcon.Information,
                2500,
            )

    def _set_checked_quiet(self, chk: QCheckBox, value: bool) -> None:
        chk.blockSignals(True)
        chk.setChecked(value)
        chk.blockSignals(False)

    def _apply_config_to_ui(self) -> None:
        self._set_checked_quiet(self.tz_chk, self.config.auto_sync_tz)
        self._set_checked_quiet(self.lan_excl_chk, self.config.lan_exclusion)
        self._set_checked_quiet(self.mdns_chk, self.config.lan_mdns_allow)
        self._set_checked_quiet(self.doh_disable_chk, self.config.browser_doh_disable)
        self._set_checked_quiet(self.quic_disable_chk, self.config.browser_quic_disable)
        self._set_checked_quiet(self.locale_align_chk, self.config.align_cdp_locale)
        self._set_checked_quiet(self.use_lookup_proxy_chk, self.config.use_lookup_proxy)
        if self.config.proxy_url:
            self.proxy_input.setText(self.config.proxy_url)
        self.custom_cidrs_input.setText(", ".join(self.config.custom_lan_cidrs))
        self.vpn_apps_input.setText(", ".join(self.config.vpn_app_paths))
        self.electron_apps_input.setText(", ".join(self.config.electron_apps))
        self.vpn_panel.blockSignals(True)
        self.vpn_panel.set_engine(self.config.vpn_engine, emit_signals=False)
        mode_idx = self.vpn_panel.mode_combo.findData(self.config.vpn_tunnel_mode)
        self.vpn_panel.mode_combo.setCurrentIndex(mode_idx if mode_idx >= 0 else 0)
        self.vpn_panel.port_spin.setValue(self.config.vpn_proxy_port)
        self._set_checked_quiet(self.vpn_panel.auto_ks_chk, self.config.vpn_auto_kill_switch)
        self._set_checked_quiet(self.vpn_panel.masque_udp_chk, self.config.vpn_masque_udp)
        self._set_checked_quiet(
            self.vpn_panel.block_trackers_chk, self.config.vpn_block_trackers_in_tunnel
        )
        self.vpn_panel.sync_zero_leak_checkbox()
        self._set_checked_quiet(self.vpn_panel.share_lan_chk, self.config.vpn_share_lan)
        self._set_checked_quiet(self.vpn_panel.warp_http2_chk, self.config.vpn_warp_force_http2)
        self.vpn_panel.warp_endpoint_input.setText(self.config.vpn_warp_endpoint)
        self.vpn_panel.bridge_input.setText(self.config.vpn_bridge_url)
        self.vpn_panel.bypass_input.setText(", ".join(self.config.vpn_bypass_domains))
        self.vpn_panel.blockSignals(False)
        self._update_preset_indicators(self.detect_preset_state())

    def _update_preset_indicators(self, preset: str) -> None:
        self.std_preset_btn.blockSignals(True)
        self.strict_preset_btn.blockSignals(True)
        self.std_preset_btn.setChecked(preset == "standard")
        self.strict_preset_btn.setChecked(preset == "strict")
        self.std_preset_btn.blockSignals(False)
        self.strict_preset_btn.blockSignals(False)
        labels = {"standard": "Standard", "strict": "Strict", "custom": "Custom"}
        self.preset_badge_lbl.setText(labels.get(preset, "Custom"))

    def detect_preset_state(self) -> str:
        """Detect whether current settings match Standard, Strict, or Custom."""
        is_strict = (
            self.tz_chk.isChecked()
            and self.ks_chk.isChecked()
            and self.ipv6_chk.isChecked()
            and self.quic_disable_chk.isChecked()
        )
        if is_strict:
            return "strict"
        dns_guard_checked = (
            self.smhnr_chk.isChecked() if self.capabilities.supports_dns_racing_guard else False
        )
        is_standard = (
            self.tz_chk.isChecked()
            and not self.ks_chk.isChecked()
            and not self.ipv6_chk.isChecked()
            and not dns_guard_checked
            and not self.fw_chk.isChecked()
            and not self.hosts_chk.isChecked()
            and not self.doh_disable_chk.isChecked()
            and not self.quic_disable_chk.isChecked()
        )
        return "standard" if is_standard else "custom"

    def apply_preset(self, preset: str) -> None:
        """Apply Standard or Strict protection preset cleanly."""
        prev_quic = self.quic_disable_chk.isChecked()
        prev_doh = self.doh_disable_chk.isChecked()
        prev_tz = self.tz_chk.isChecked()

        if preset == "standard":
            self.config.preset = "standard"
            self._set_checked_quiet(self.tz_chk, True)
            self._set_checked_quiet(self.doh_disable_chk, False)
            self._set_checked_quiet(self.quic_disable_chk, False)
            self._set_checked_quiet(self.lan_excl_chk, True)
            if self.ks_chk.isChecked():
                self.ks_chk.setChecked(False)
            if self.ipv6_chk.isChecked():
                self.ipv6_chk.setChecked(False)
        elif preset == "strict":
            self.config.preset = "strict"
            self._set_checked_quiet(self.tz_chk, True)
            self._set_checked_quiet(self.quic_disable_chk, True)
            self._set_checked_quiet(self.lan_excl_chk, True)
            if not self.ks_chk.isChecked():
                self.ks_chk.setChecked(True)
            if not self.ipv6_chk.isChecked():
                self.ipv6_chk.setChecked(True)
        self._update_preset_indicators(self.config.preset)
        self._save_user_config()
        if self.policy_chk.isChecked() and (
            prev_quic != self.quic_disable_chk.isChecked()
            or prev_doh != self.doh_disable_chk.isChecked()
        ):
            self._on_policy_toggled(True)
        if not prev_tz and self.tz_chk.isChecked() and self.last_win_tz:
            self._sync_timezone_async(self.last_win_tz)
        self.activity_log.append_event("INFO", f"Applied '{preset}' preset.")

    def _save_user_config(self) -> None:
        self.config.auto_sync_tz = self.tz_chk.isChecked()
        self.config.use_lookup_proxy = self.use_lookup_proxy_chk.isChecked()
        self.config.proxy_url = self.proxy_input.text().strip()
        self.config.lan_exclusion = self.lan_excl_chk.isChecked()
        self.config.lan_mdns_allow = self.mdns_chk.isChecked()
        self.config.browser_doh_disable = self.doh_disable_chk.isChecked()
        self.config.browser_quic_disable = self.quic_disable_chk.isChecked()
        self.config.align_cdp_locale = self.locale_align_chk.isChecked()
        self.config.electron_apps = [
            x.strip() for x in self.electron_apps_input.text().split(",") if x.strip()
        ]
        self.config.vpn_engine = self.vpn_panel.selected_engine()
        self.config.vpn_warp_force_http2 = self.vpn_panel.warp_http2_chk.isChecked()
        self.config.vpn_warp_endpoint = self.vpn_panel.warp_endpoint_input.text().strip()
        self.config.vpn_tunnel_mode = self.vpn_panel.selected_mode()
        self.config.vpn_location = self.vpn_panel.selected_location_code()
        self.config.vpn_proxy_port = int(self.vpn_panel.port_spin.value())
        self.config.vpn_auto_kill_switch = self.vpn_panel.auto_ks_chk.isChecked()
        self.config.vpn_masque_udp = self.vpn_panel.masque_udp_chk.isChecked()
        self.config.vpn_block_trackers_in_tunnel = self.vpn_panel.block_trackers_chk.isChecked()
        self.config.vpn_share_lan = self.vpn_panel.share_lan_chk.isChecked()
        self.config.vpn_bridge_url = self.vpn_panel.bridge_input.text().strip()
        self.config.vpn_bypass_domains = [
            x.strip().lower().lstrip("*.")
            for x in self.vpn_panel.bypass_input.text().split(",")
            if x.strip()
        ]
        raw_cidrs = [x.strip() for x in self.custom_cidrs_input.text().split(",") if x.strip()]
        raw_apps = [x.strip() for x in self.vpn_apps_input.text().split(",") if x.strip()]
        try:
            self.config.custom_lan_cidrs = raw_cidrs
            self.config.vpn_app_paths = raw_apps if self.capabilities.os_name == "windows" else []
            self.config.validate(target_os=self.capabilities.os_name)
        except ValueError as exc:
            self.error_banner.show_error(f"Invalid network setting: {exc}", show_retry=False)
            self.config.custom_lan_cidrs = []
            self.config.vpn_app_paths = []
        self.config.preset = self.detect_preset_state()
        self._update_preset_indicators(self.config.preset)

        if hasattr(self, "net_monitor"):
            self.net_monitor.set_proxy_mode(self.config.use_lookup_proxy)
        try:
            self.config_store.save(self.config)
        except OSError as exc:
            logger.warning("Failed to persist user config: %s", exc)

    def _run_bg_op(
        self,
        fn: Callable[[], Any],
        on_done: Callable[[Any, Exception | None], None],
    ) -> None:
        if self._shutting_down:
            return

        def _wrapped() -> None:
            if self._shutting_down:
                return
            try:
                res = fn()
                if not self._shutting_down:
                    self._op_bridge.completed.emit(on_done, res, None)
            except Exception as exc:
                if not self._shutting_down:
                    self._op_bridge.completed.emit(on_done, None, exc)

        try:
            self.executor.submit(_wrapped)
        except RuntimeError:
            logger.debug("Ignored background task submission during shutdown.")

    def _handle_op_completed(
        self,
        callback: Callable[[Any, Exception | None], None],
        result: Any,
        error: Exception | None,
    ) -> None:
        if not self._shutting_down:
            callback(result, error)

    @staticmethod
    def _extract_firewall_status(status: dict[str, Any]) -> dict[str, Any]:
        fw = status.get("firewall")
        if isinstance(fw, dict):
            return fw
        wfp = status.get("wfp")
        return wfp if isinstance(wfp, dict) else {}

    @staticmethod
    def _extract_dns_guard_active(status: dict[str, Any]) -> bool:
        return bool(status.get("dns_guard_active") or status.get("smhnr_disabled"))

    def _is_tz_synced(self) -> bool:
        active_tz = str(self.last_backend_status.get("active_tz") or "")
        active_iana = str(self.last_backend_status.get("active_iana_tz") or "")
        if self.last_win_tz and active_tz and active_tz == self.last_win_tz:
            return True
        target_iana = self.last_info.iana_tz if self.last_info else ""
        if not target_iana and self.capabilities.os_name != "windows" and self.last_win_tz:
            target_iana = self.last_win_tz
        if target_iana:
            if active_iana == target_iana or active_tz == target_iana:
                return True
            candidate_iana = active_iana or (active_tz if is_valid_iana_tz(active_tz) else "")
            if (
                candidate_iana
                and is_valid_iana_tz(target_iana)
                and is_valid_iana_tz(candidate_iana)
            ):
                target_off = effective_utc_offset_minutes(target_iana)
                active_off = effective_utc_offset_minutes(candidate_iana)
                if target_off is not None and active_off is not None and target_off == active_off:
                    return True
        return False

    def _refresh_overall_shield_ui(self) -> None:
        fw = self._extract_firewall_status(self.last_backend_status)
        pol = self.last_backend_status.get("browser_policies") or {}

        # Update per-layer health pills (Active vs Off-by-choice vs Degraded vs Read-Only).
        tz_ok = self._is_tz_synced()
        if self.tz_chk.isChecked():
            if tz_ok:
                self.health_pills.set_pill_state("timezone", "active")
            elif self.last_win_tz is None:
                self.health_pills.set_pill_state("timezone", "degraded", "! Timezone: Pending")
            else:
                self.health_pills.set_pill_state("timezone", "degraded")
        else:
            self.health_pills.set_pill_state("timezone", "off")

        if fw.get("kill_switch_active"):
            self.health_pills.set_pill_state("kill_switch", "active")
        elif (fw.get("vpn_coexistence") or {}).get("conflict"):
            mgr = fw["vpn_coexistence"].get("managed_by", "VPN")
            self.health_pills.set_pill_state("kill_switch", "active", f"✓ KS: {mgr}")
        else:
            self.health_pills.set_pill_state("kill_switch", "off")

        self.health_pills.set_pill_state("ipv6", "active" if fw.get("ipv6_guard_active") else "off")
        if self.capabilities.supports_dns_racing_guard:
            dns_key = "smhnr" if self.capabilities.os_name == "windows" else "dns_guard"
            self.health_pills.set_pill_state(
                dns_key,
                "active" if self._extract_dns_guard_active(self.last_backend_status) else "off",
            )
        self.health_pills.set_pill_state(
            "hosts", "active" if self.last_backend_status.get("hosts_blocker") else "off"
        )
        self.health_pills.set_pill_state("browsers", "active" if any(pol.values()) else "off")
        if self.capabilities.supports_location_toggle:
            self.health_pills.set_pill_state(
                "location", "active" if self.last_backend_status.get("location_blocked") else "off"
            )
        else:
            self.health_pills.set_pill_state("location", "readonly", "i Location: TCC")
        self.health_pills.set_pill_state(
            "webrtc", "active" if self.last_backend_status.get("webrtc_firewall") else "off"
        )

        # Keep banner layer count strictly aligned with active health pills.
        active_layers = self.health_pills.active_count()
        self._update_preset_indicators(self.detect_preset_state())

        # Determine top-level shield state.
        if self._pause_remaining_sec > 0:
            mm, ss = divmod(self._pause_remaining_sec, 60)
            state = "paused"
            title = f"Protection Paused ({mm:02d}:{ss:02d} remaining)"
            subtitle = "Network-blocking layers paused for captive portal / troubleshooting."
            self.tray_pause_act.setText("Resume Protection Now")
        elif self.detector.rate_limited or (
            self.last_info is None and self.error_banner.isVisible()
        ):
            state = "offline"
            title = "Rate-Limited / Offline"
            subtitle = "Exit IP could not be verified. Check network or retry."
            self.tray_pause_act.setText("Pause Protection (15 min)")
        elif active_layers == 0 and not self.tz_chk.isChecked():
            state = "unprotected"
            title = "Unprotected"
            subtitle = "Enable Standard or Strict protection below."
            self.tray_pause_act.setText("Pause Protection (15 min)")
        elif self.tz_chk.isChecked() and self.last_win_tz and not tz_ok:
            state = "partial"
            title = "Partial / Timezone Mismatch"
            os_label = "Windows" if self.capabilities.os_name == "windows" else "System"
            subtitle = f"{os_label} timezone differs from detected VPN exit — click Timezone Fix."
            self.tray_pause_act.setText("Pause Protection (15 min)")
        elif active_layers == 0:
            state = "partial"
            title = "Partial / Waiting for Exit IP"
            subtitle = "Timezone sync enabled; refresh exit IP to verify and sync."
            self.tray_pause_act.setText("Pause Protection (15 min)")
        else:
            state = "protected"
            title = f"Protected ({active_layers} active layer{'s' if active_layers != 1 else ''})"
            coex = fw.get("vpn_coexistence") or {}
            if not fw.get("kill_switch_active") and coex.get("conflict"):
                mgr = coex.get("managed_by", "VPN")
                subtitle = f"System privacy controls active. Kill switch managed by {mgr}."
            else:
                subtitle = "System privacy controls are active and verified."
            self.tray_pause_act.setText("Pause Protection (15 min)")

        self.shield_banner.set_state(state, title, subtitle, paused=self._pause_remaining_sec > 0)
        self.tray.setIcon(make_tray_state_icon(state, monochrome_mask=self._use_monochrome_tray))
        self.tray_status_act.setText(f"Veil — {title}")

        tip = f"Veil | {title}"
        if self.last_info:
            tip += f" | {self.last_info.country_code} {self.last_info.ip}"
        self.tray.setToolTip(tip)

        # Low-noise toast notifications on meaningful state transitions only.
        if (
            state != self._last_shield_state
            and state in ("partial", "offline", "paused")
            and self.tray.isVisible()
        ):
            self.tray.showMessage("Veil Status Change", f"{title}: {subtitle}")
        self._last_shield_state = state
        self._refresh_restart_badges()

    def _refresh_restart_badges(self) -> None:
        badges: list[str] = []
        if self._browser_restart_needed:
            badges.append("Restart browsers to apply updated policies")
        if self._smhnr_reboot_needed:
            if self.capabilities.os_name == "windows":
                badges.append("Reboot recommended for SMHNR DNS Client reload")
            else:
                badges.append("Restart network service / reboot recommended for DNS reload")
        if self._stale_electron_apps:
            names = ", ".join(a.display_name for a in self._stale_electron_apps)
            badges.append(f"Restart Electron apps to refresh TZ: {names}")
        self.restart_bar.set_badges(badges, has_stale_electron=bool(self._stale_electron_apps))

    def _sync_ui_from_system_state_async(self) -> None:
        def _probe() -> dict[str, Any]:
            status = dict(self.backend.get_status())
            proxy_en, proxy_srv = self.session_adapter.get_system_proxy_status()
            status["proxy_enabled"] = proxy_en
            try:
                status["proxy_server_url"] = (
                    self.session_adapter.normalize_proxy_for_httpx(proxy_srv) if proxy_srv else ""
                )
            except ValueError:
                status["proxy_server_url"] = ""
            status["user_startup"] = self.session_adapter.is_user_startup_enabled()
            loc_audit = status.get("location_audit")
            if isinstance(loc_audit, dict):
                loc_audit.update(self.session_adapter.audit_user_location())
            return status

        def _apply(res: Any, err: Exception | None) -> None:
            if err is not None or not isinstance(res, dict):
                self.error_banner.show_error(f"Could not read system state: {err}")
                return
            self.last_backend_status = res
            fw = self._extract_firewall_status(res)
            pol = res.get("browser_policies") or {}
            pause = res.get("pause") or {}
            self._pause_remaining_sec = int(pause.get("remaining_sec") or 0)

            self._set_checked_quiet(self.ks_chk, bool(fw.get("kill_switch_active")))
            self._set_checked_quiet(self.ipv6_chk, bool(fw.get("ipv6_guard_active")))
            if self.capabilities.supports_dns_racing_guard:
                self._set_checked_quiet(self.smhnr_chk, self._extract_dns_guard_active(res))
            self._set_checked_quiet(self.fw_chk, bool(res.get("webrtc_firewall")))
            self._set_checked_quiet(self.policy_chk, any(pol.values()))
            self._set_checked_quiet(self.hosts_chk, bool(res.get("hosts_blocker")))
            if self.capabilities.supports_location_toggle:
                self._set_checked_quiet(self.loc_chk, bool(res.get("location_blocked")))
            self._set_checked_quiet(self.startup_chk, bool(res.get("user_startup")))

            parts = [f"{k}: {'ON' if v else 'OFF'}" for k, v in pol.items()]
            self.policy_status_lbl.setText("Policy state -> " + (" | ".join(parts) or "None"))

            caveats = res.get("browser_policy_caveats")
            if isinstance(caveats, list) and caveats:
                self.policy_caveat_lbl.setText("Note: " + " ".join(str(c) for c in caveats))
                self.policy_caveat_lbl.setVisible(True)

            proxy_url = str(res.get("proxy_server_url") or "")
            if proxy_url and not self.proxy_input.text().strip():
                self.proxy_input.setText(proxy_url)
            self._set_checked_quiet(self.sys_proxy_chk, bool(res.get("proxy_enabled")))
            active_tz = str(
                res.get("active_tz_display")
                or res.get("active_tz")
                or res.get("active_iana_tz")
                or "Unknown"
            )
            self._update_parity_display(active_tz=active_tz)
            self._refresh_overall_shield_ui()

        self._run_bg_op(_probe, _apply)

    def _update_parity_display(self, *, active_tz: str | None = None) -> None:
        if active_tz is None:
            cached = str(
                self.last_backend_status.get("active_tz_display")
                or self.last_backend_status.get("active_tz")
                or self.last_backend_status.get("active_iana_tz")
                or ""
            )
            if cached:
                active_tz = cached
            else:
                try:
                    active_tz = self.session_adapter.get_active_tz()
                except Exception:
                    active_tz = "Unavailable"
        if self.last_info:
            info = self.last_info
            self.parity_row.update_parity(
                country_code=info.country_code,
                exit_summary=f"{info.city}, {info.country_name} ({info.country_code}) — {info.ip}",
                isp_summary=f"Provider: {info.provider} | ISP: {info.isp or 'Unknown'}",
                vpn_tz=f"{info.iana_tz} ({info.utc_offset})",
                os_tz=active_tz,
            )
        else:
            self.parity_row.update_parity(
                country_code="--",
                exit_summary="Exit IP not detected yet",
                isp_summary="Click Refresh Now to detect",
                vpn_tz="—",
                os_tz=active_tz,
            )

    def refresh_exit(self, force: bool = False) -> None:
        if self._shutting_down or (self.worker and self.worker.isRunning()):
            return
        raw_proxy = self.proxy_input.text().strip()
        proxy: str | None = None
        if self.use_lookup_proxy_chk.isChecked():
            try:
                proxy = self.session_adapter.normalize_proxy_for_httpx(raw_proxy) or None
            except ValueError as exc:
                self.error_banner.show_error(f"Invalid lookup proxy URL: {exc}", show_retry=False)
                self.activity_log.append_event("ERROR", f"Invalid lookup proxy URL: {exc}")
                return
        if proxy is None:
            vpn_st = self.vpn_manager.status()
            if vpn_st.state == "connected" and vpn_st.proxy_port > 0:
                proxy = f"http://127.0.0.1:{vpn_st.proxy_port}"
        self.refresh_btn.setEnabled(False)
        self.worker = LookupWorker(
            self.detector,
            proxy=proxy,
            force=force,
            get_adapter_key=self.session_adapter.get_default_adapter_key,
            get_active_tz=self.session_adapter.get_active_tz,
            os_name=self.capabilities.os_name,
            parent=self,
        )
        self.worker.succeeded.connect(self._on_lookup_ok)
        self.worker.failed.connect(self._on_lookup_err)
        self.worker.start()

    def _on_lookup_ok(
        self,
        info: ExitInfo,
        target_tz: str | None,
        os_tz: str | None = None,
    ) -> None:
        if self._shutting_down:
            return
        self.refresh_btn.setEnabled(True)
        self.error_banner.clear()
        ip_changed = self.last_info is None or self.last_info.ip != info.ip
        self.last_info = info
        self.last_win_tz = target_tz
        self._update_parity_display(active_tz=os_tz)
        if ip_changed:
            self.activity_log.append_event(
                "INFO", f"Exit IP changed to {info.ip} ({info.country_code}, {info.iana_tz})."
            )
            self._run_bg_op(self.backend.flush_dns, lambda _r, _e: None)
            self.sync_cdp_tabs(silent_if_none=True)

        if self.tz_chk.isChecked() and target_tz:
            self._sync_timezone_async(target_tz)
        else:
            self._refresh_overall_shield_ui()

    def _on_lookup_err(self, err: str) -> None:
        if self._shutting_down:
            return
        self.refresh_btn.setEnabled(True)
        self.error_banner.show_error(f"Exit IP lookup failed: {err}", show_retry=True)
        self.activity_log.append_event("ERROR", f"Exit IP lookup failed: {err}")
        self._refresh_overall_shield_ui()

    def _invoke_sync_timezone(self, target_tz: str) -> Any:
        fn = self.backend.sync_timezone
        params = inspect.signature(fn).parameters
        if "country_code" in params:
            cc = self.last_info.country_code if self.last_info else ""
            return fn(target_tz, country_code=cc)
        return fn(target_tz)

    def _sync_timezone_async(self, target_tz: str) -> None:
        prev_tz = str(self.last_backend_status.get("active_tz") or "")

        def _done(res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.tz_chk, False)
                self._save_user_config()
                self.error_banner.show_error(f"Timezone sync failed: {err}", show_retry=False)
                self.activity_log.append_event("ERROR", f"Timezone sync failed: {err}")
                self._refresh_overall_shield_ui()
                return
            active = str(res.get("active_tz") or target_tz) if isinstance(res, dict) else target_tz
            self.last_backend_status["active_tz"] = active
            self.last_backend_status["active_tz_display"] = active
            if self.capabilities.os_name == "windows":
                self.last_backend_status["active_iana_tz"] = windows_tz_to_sample_iana(active) or ""
            else:
                self.last_backend_status["active_iana_tz"] = active
            if prev_tz and prev_tz != active:
                self._last_tz_change_utc = datetime.now(UTC)
                self._check_stale_electron_apps_async()
            self._update_parity_display(active_tz=active)
            os_label = "Windows" if self.capabilities.os_name == "windows" else "System"
            self.activity_log.append_event("INFO", f"{os_label} timezone synced to {active}.")
            self._refresh_overall_shield_ui()

        self._run_bg_op(lambda: self._invoke_sync_timezone(target_tz), _done)

    def _check_stale_electron_apps_async(self) -> None:
        def _probe() -> list[ElectronAppInstance]:
            apps = self.session_adapter.find_stale_electron_apps(
                self.config.electron_apps, self._last_tz_change_utc
            )
            return [a for a in apps if a.needs_restart]

        def _done(res: Any, _err: Exception | None) -> None:
            if isinstance(res, list):
                self._stale_electron_apps = res
                self._refresh_restart_badges()

        self._run_bg_op(_probe, _done)

    def _on_restart_electron_apps(self) -> None:
        if not self._stale_electron_apps:
            return
        names = ", ".join(a.display_name for a in self._stale_electron_apps)
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Question)
        box.setWindowTitle("Restart Electron Apps?")
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(
            f"Restart {names} to apply the new timezone?\n\n"
            "Save any unsaved drafts or active MCP tool sessions before continuing."
        )
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        box.setDefaultButton(QMessageBox.StandardButton.No)
        if box.exec() != QMessageBox.StandardButton.Yes:
            return
        for app_inst in list(self._stale_electron_apps):
            try:
                self.session_adapter.soft_restart_electron_app(app_inst, confirmed=True)
                self.activity_log.append_event("INFO", f"Soft-restarted {app_inst.display_name}.")
            except Exception as exc:
                self.activity_log.append_event(
                    "WARN", f"Could not restart {app_inst.display_name}: {exc}"
                )
        self._stale_electron_apps = []
        self._refresh_restart_badges()

    def _on_tz_toggled(self, checked: bool) -> None:
        self._save_user_config()
        if checked and self.last_win_tz:
            self._sync_timezone_async(self.last_win_tz)
        else:
            self._refresh_overall_shield_ui()

    def _on_kill_switch_toggled(self, checked: bool) -> None:
        mode = (
            "proxy_app_allowlist"
            if (self.capabilities.os_name == "windows" and self.use_lookup_proxy_chk.isChecked())
            else "tunnel"
        )
        fw_engine = self.capabilities.firewall_engine_label

        def _done(res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.ks_chk, not checked)
                self.error_banner.show_error(f"Kill Switch error: {err}", show_retry=False)
                return
            if isinstance(res, dict) and (
                res.get("deferred") or res.get("ok") is False or res.get("supported") is False
            ):
                self._set_checked_quiet(self.ks_chk, False)
                msg = str(res.get("message") or res.get("reason") or "Deferred to VPN.")
                self.activity_log.append_event("WARN", msg)
                if res.get("supported") is False or not res.get("managed_by"):
                    self.error_banner.show_error(msg, show_retry=False)
            else:
                self.activity_log.append_event(
                    "INFO", f"{fw_engine} Kill Switch {'enabled' if checked else 'disabled'}."
                )
            self._sync_ui_from_system_state_async()

        self._run_bg_op(
            lambda: self.backend.set_kill_switch(
                checked,
                lan_exclusion=self.lan_excl_chk.isChecked(),
                lan_mdns_allow=self.mdns_chk.isChecked(),
                custom_lan_cidrs=self.config.custom_lan_cidrs,
                vpn_app_paths=self.config.vpn_app_paths,
                mode=mode,
            ),
            _done,
        )

    def _on_ipv6_toggled(self, checked: bool) -> None:
        fw_engine = self.capabilities.firewall_engine_label

        def _done(_res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.ipv6_chk, not checked)
                self.error_banner.show_error(f"IPv6 Guard error: {err}", show_retry=False)
                return
            self.activity_log.append_event(
                "INFO", f"{fw_engine} IPv6 Guard {'enabled' if checked else 'disabled'}."
            )
            self._sync_ui_from_system_state_async()

        self._run_bg_op(lambda: self.backend.set_ipv6_guard(checked), _done)

    def _invoke_dns_guard(self, checked: bool) -> Any:
        if hasattr(self.backend, "set_dns_leak_guard"):
            return self.backend.set_dns_leak_guard(checked)
        return self.backend.set_smhnr(checked)

    def _on_smhnr_toggled(self, checked: bool) -> None:
        if not self.capabilities.supports_dns_racing_guard:
            return
        guard_name = "SMHNR" if self.capabilities.os_name == "windows" else "DNS Leak Guard"

        def _done(res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.smhnr_chk, not checked)
                self.error_banner.show_error(f"{guard_name} toggle failed: {err}", show_retry=False)
                return
            if isinstance(res, dict) and (
                res.get("ok") is False or res.get("deferred") or res.get("supported") is False
            ):
                self._set_checked_quiet(self.smhnr_chk, not checked)
                msg = str(
                    res.get("reason") or res.get("message") or f"{guard_name} could not be enabled."
                )
                self.activity_log.append_event("WARN", msg)
                self.error_banner.show_error(msg, show_retry=False)
                self._refresh_overall_shield_ui()
                return
            if checked and isinstance(res, dict) and res.get("reboot_recommended"):
                self._smhnr_reboot_needed = True
            self.activity_log.append_event(
                "INFO", f"{guard_name} protection {'enabled' if checked else 'restored'}."
            )
            self._sync_ui_from_system_state_async()

        self._run_bg_op(lambda: self._invoke_dns_guard(checked), _done)

    def _on_fw_toggled(self, checked: bool) -> None:
        def _done(_res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.fw_chk, not checked)
                self.error_banner.show_error(f"Firewall error: {err}", show_retry=False)
                return
            self.activity_log.append_event(
                "INFO", f"WebRTC UDP block {'enabled' if checked else 'removed'}."
            )
            self._sync_ui_from_system_state_async()

        self._run_bg_op(lambda: self.backend.set_webrtc_udp_block(checked), _done)

    def _on_hosts_toggled(self, checked: bool) -> None:
        def _done(_res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.hosts_chk, not checked)
                self.error_banner.show_error(f"Hosts blocker error: {err}", show_retry=False)
                return
            self.activity_log.append_event(
                "INFO", f"System hosts blocker {'enabled' if checked else 'removed'}."
            )
            self._sync_ui_from_system_state_async()

        self._run_bg_op(lambda: self.backend.set_hosts_blocker(checked), _done)

    def _invoke_location_guard(self, checked: bool) -> Any:
        fn = self.backend.set_location_guard
        params = inspect.signature(fn).parameters
        disable_auto = self.tz_chk.isChecked()
        if "disable_auto_timezone" in params:
            return fn(checked, disable_auto_timezone=disable_auto)
        return fn(checked, disable_tzautoupdate=disable_auto)

    def _on_loc_toggled(self, checked: bool) -> None:
        if not self.capabilities.supports_location_toggle:
            return

        def _done(_res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.loc_chk, not checked)
                self.error_banner.show_error(f"Location guard error: {err}", show_retry=False)
                return
            self.activity_log.append_event(
                "INFO", f"OS Location guard {'enabled' if checked else 'restored'}."
            )
            self._sync_ui_from_system_state_async()

        self._run_bg_op(lambda: self._invoke_location_guard(checked), _done)

    def _on_open_location_settings(self) -> None:
        try:
            opened = self.session_adapter.open_location_settings()
            if opened:
                self.activity_log.append_event("INFO", "Opened OS Location Privacy Settings.")
            else:
                self.activity_log.append_event(
                    "WARN", "Could not open OS Location Privacy Settings automatically."
                )
        except Exception as exc:
            self.error_banner.show_error(
                f"Could not open Location Settings: {exc}", show_retry=False
            )

    def _on_policy_suboption_changed(self, _checked: bool) -> None:
        self._save_user_config()
        if self.policy_chk.isChecked():
            self._on_policy_toggled(True)

    def _on_policy_toggled(self, checked: bool) -> None:
        def _done(_res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.policy_chk, not checked)
                self.error_banner.show_error(f"Browser policy error: {err}", show_retry=False)
                return
            self._browser_restart_needed = True
            self.activity_log.append_event(
                "INFO", f"Browser privacy policies {'applied' if checked else 'restored'}."
            )
            self._sync_ui_from_system_state_async()

        self._run_bg_op(
            lambda: self.backend.set_browser_policies(
                checked,
                {
                    "disable_doh": self.doh_disable_chk.isChecked(),
                    "disable_quic": self.quic_disable_chk.isChecked(),
                    "block_geolocation": self.config.browser_geo_block,
                    "disable_telemetry": self.config.browser_telemetry_disable,
                },
            ),
            _done,
        )

    def _on_startup_toggled(self, checked: bool) -> None:
        try:
            msg = (
                self.session_adapter.enable_user_startup(minimized=self.config.start_minimized)
                if checked
                else self.session_adapter.disable_user_startup()
            )
            self.activity_log.append_event("INFO", msg)
        except Exception as exc:
            self._set_checked_quiet(self.startup_chk, not checked)
            self.error_banner.show_error(f"Startup setting failed: {exc}", show_retry=False)

    def _on_locale_align_toggled(self, checked: bool) -> None:
        self.cdp_engine.align_locale = checked
        self._save_user_config()

    def _on_sys_proxy_toggled(self, checked: bool) -> None:
        proxy_text = self.proxy_input.text()
        self.sys_proxy_chk.setEnabled(False)

        def _op() -> str:
            if checked:
                return self.session_adapter.enable_system_proxy(proxy_text)
            return self.session_adapter.restore_system_proxy()

        def _done(res: Any, err: Exception | None) -> None:
            self.sys_proxy_chk.setEnabled(True)
            if err is not None:
                self._set_checked_quiet(self.sys_proxy_chk, not checked)
                self.error_banner.show_error(f"System proxy error: {err}", show_retry=False)
                return
            msg = str(res or "")
            if checked:
                self._save_user_config()
                self.activity_log.append_event("INFO", f"System Proxy enabled: {msg}")
            else:
                self.activity_log.append_event("INFO", msg or "System proxy restored.")

        self._run_bg_op(_op, _done)

    def _on_launch_cdp(self) -> None:
        self.launch_cdp_btn.setEnabled(False)
        lang = (
            country_to_locale(self.last_info.country_code)
            if (self.last_info and self.config.align_cdp_locale)
            else None
        )

        def _launch() -> bool:
            _exe, transport = self.session_adapter.launch_shielded_chrome_pipe(lang=lang)
            return self.cdp_engine.attach_transport(transport)

        def _done(attached: Any, err: Exception | None) -> None:
            self.launch_cdp_btn.setEnabled(True)
            if err is not None:
                self.error_banner.show_error(
                    f"Launch Shielded Chrome failed: {err}", show_retry=False
                )
                return
            if attached:
                self.activity_log.append_event("INFO", "Launched Shielded Chrome (CDP Pipe).")
                if self.last_info:
                    self.sync_cdp_tabs(silent_if_none=False)
            else:
                self.error_banner.show_error(
                    "Shielded Chrome started, but the CDP pipe handshake timed out. "
                    "Click Sync CDP Tabs or relaunch.",
                    show_retry=False,
                )

        self._run_bg_op(_launch, _done)

    def sync_cdp_tabs(self, silent_if_none: bool = False) -> None:
        if (
            self._shutting_down
            or not self.last_info
            or (self.cdp_worker and self.cdp_worker.isRunning())
        ):
            return
        self.cdp_worker = CDPSyncWorker(self.cdp_engine, self.last_info, parent=self)
        self.cdp_worker.finished_sync.connect(
            lambda count, msg: (
                self.activity_log.append_event("INFO", msg)
                if (not self._shutting_down and (count > 0 or not silent_if_none))
                else None
            )
        )
        self.cdp_worker.start()

    def _on_tray_pause_toggle(self) -> None:
        if self._pause_remaining_sec > 0:
            self._on_resume_pause()
        else:
            self._on_pause_protection(900)

    def _on_extend_pause(self, extra_sec: int) -> None:
        new_dur = min(7200, max(extra_sec, self._pause_remaining_sec + extra_sec))
        self._on_pause_protection(new_dur)

    def _on_pause_protection(self, duration_sec: int) -> None:
        def _done(res: Any, err: Exception | None) -> None:
            if err is not None:
                self.error_banner.show_error(f"Pause failed: {err}", show_retry=False)
                return
            self._pause_remaining_sec = int(res.get("remaining_sec", duration_sec))
            self._pause_warned_60s = False
            self.activity_log.append_event(
                "WARN", f"Paused network layers for {self._pause_remaining_sec // 60} min."
            )
            self._refresh_overall_shield_ui()

        self._run_bg_op(lambda: self.backend.pause_network_layers(duration_sec), _done)

    def _on_resume_pause(self) -> None:
        def _done(_res: Any, err: Exception | None) -> None:
            if err is not None:
                self.error_banner.show_error(f"Resume failed: {err}", show_retry=False)
                return
            self._pause_remaining_sec = 0
            self.activity_log.append_event("INFO", "Protection resumed.")
            self._sync_ui_from_system_state_async()

        self._run_bg_op(self.backend.resume_network_layers, _done)

    def _on_pause_tick(self) -> None:
        if self._shutting_down or self._pause_remaining_sec <= 0:
            return
        self._pause_remaining_sec = max(0, self._pause_remaining_sec - 1)
        if self._pause_remaining_sec == 60 and not self._pause_warned_60s:
            self._pause_warned_60s = True
            if self.tray.isVisible():
                self.tray.showMessage(
                    "Veil Auto-Resume in 60s",
                    "Network protection will re-enable in 1 minute. Open Veil to extend.",
                )
        if self._pause_remaining_sec == 0:
            self._on_resume_pause()
        else:
            self._refresh_overall_shield_ui()

    def run_self_test_dialog(self) -> None:
        """Run One-Click Leak Self-Test asynchronously off the UI thread and display results."""
        if not self.selftest_btn.isEnabled():
            return
        self.selftest_btn.setEnabled(False)
        self.selftest_btn.setText("Testing...")
        info_snapshot = self.last_info
        status_snapshot = dict(self.last_backend_status)
        proxy_mode = self.use_lookup_proxy_chk.isChecked()
        caps_snapshot = self.capabilities

        def _run() -> DiagnosticsReport:
            return run_leak_self_test(
                info_snapshot,
                status_snapshot,
                proxy_mode=proxy_mode,
                capabilities=caps_snapshot,
            )

        def _done(report: Any, err: Exception | None) -> None:
            self.selftest_btn.setEnabled(True)
            self.selftest_btn.setText("Leak Self-Test")
            if err is not None or not isinstance(report, DiagnosticsReport):
                self.error_banner.show_error(f"Leak self-test failed: {err}", show_retry=False)
                return
            self.activity_log.append_event(
                "INFO", f"Leak self-test completed: {report.overall.upper()}"
            )
            live_caveats = status_snapshot.get("browser_policy_caveats")
            caveats = (
                tuple(str(c) for c in live_caveats)
                if isinstance(live_caveats, list) and live_caveats
                else self.capabilities.browser_policy_caveats
            )
            dlg = DiagnosticsDialog(report, parent=self, caveats=caveats)
            dlg.fix_requested.connect(self._handle_fix_action)
            dlg.exec()

        self._run_bg_op(_run, _done)

    def _handle_fix_action(self, action: str) -> None:
        if action in ("sync_timezone", "timezone"):
            if self.last_win_tz:
                self._sync_timezone_async(self.last_win_tz)
            else:
                self.refresh_exit(force=True)
        elif action == "refresh_ip":
            self.refresh_exit(force=True)
        elif action == "flush_dns":

            def _on_flushed(_res: Any, err: Exception | None) -> None:
                if err is not None:
                    self.error_banner.show_error(f"DNS cache flush failed: {err}", show_retry=False)
                    return
                self.activity_log.append_event("INFO", "Flushed OS DNS cache.")

            self._run_bg_op(self.backend.flush_dns, _on_flushed)
        elif action in ("enable_smhnr", "smhnr", "enable_dns_guard", "dns_guard"):
            if self.capabilities.supports_dns_racing_guard:
                self.smhnr_chk.setChecked(True)
        elif action in ("enable_ipv6_guard", "ipv6"):
            self.ipv6_chk.setChecked(True)
        elif action in ("reapply_hosts", "hosts"):
            self.hosts_chk.setChecked(True)

    def _on_export_config(self) -> None:
        dest, _ = QFileDialog.getSaveFileName(
            self, "Export Veil Config", "veil-config.json", "JSON (*.json)"
        )
        if dest:
            try:
                self._save_user_config()
                self.config_store.export_to(Path(dest), self.config)
                self.activity_log.append_event("INFO", f"Exported config to {dest}.")
            except Exception as exc:
                self.error_banner.show_error(f"Config export failed: {exc}", show_retry=False)

    def _on_import_config(self) -> None:
        src, _ = QFileDialog.getOpenFileName(self, "Import Veil Config", "", "JSON (*.json)")
        if src:
            try:
                self.config = self.config_store.import_from(Path(src))
                self._apply_config_to_ui()
                self.activity_log.append_event("INFO", f"Imported config from {src}.")
            except Exception as exc:
                self.error_banner.show_error(f"Config import failed: {exc}", show_retry=False)

    def _on_check_for_updates(self) -> None:
        """Check GitHub Releases asynchronously (notify-only; never auto-executes binaries)."""
        if not self.check_updates_btn.isEnabled():
            return
        self.check_updates_btn.setEnabled(False)
        self.check_updates_btn.setText("Checking...")

        def _check() -> dict[str, Any]:
            return check_for_updates(DEFAULT_UPDATE_FEED_URL, current_version=APP_VERSION)

        def _done(res: Any, err: Exception | None) -> None:
            self.check_updates_btn.setEnabled(True)
            self.check_updates_btn.setText("Check for Updates")
            if err is not None or not isinstance(res, dict):
                self.error_banner.show_error(f"Update check failed: {err}", show_retry=False)
                self.activity_log.append_event("WARN", f"Update check failed: {err}")
                return
            latest = str(res.get("latest_version") or APP_VERSION)
            current = str(res.get("current_version") or APP_VERSION)
            if res.get("update_available"):
                url = str(res.get("release_url") or RELEASES_PAGE_URL)
                self.activity_log.append_event(
                    "INFO", f"New Veil release available: v{latest} (current v{current})."
                )
                box = QMessageBox(self)
                box.setIcon(QMessageBox.Icon.Information)
                box.setWindowTitle("Veil Update Available")
                box.setTextFormat(Qt.TextFormat.PlainText)
                box.setText(
                    f"Veil v{latest} is available (installed: v{current}).\n\n"
                    "Open the official GitHub Releases page in your browser?"
                )
                box.setStandardButtons(
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
                )
                box.setDefaultButton(QMessageBox.StandardButton.Yes)
                if box.exec() == QMessageBox.StandardButton.Yes and url.startswith("https://"):
                    QDesktopServices.openUrl(QUrl(url))
            else:
                self.activity_log.append_event("INFO", f"Veil v{current} is up to date.")
                box = QMessageBox(self)
                box.setIcon(QMessageBox.Icon.Information)
                box.setWindowTitle("Veil Updates")
                box.setTextFormat(Qt.TextFormat.PlainText)
                box.setText(f"Veil v{current} is up to date (latest: v{latest}).")
                box.setStandardButtons(QMessageBox.StandardButton.Ok)
                box.exec()

        self._run_bg_op(_check, _done)

    def _on_export_mobileconfig(self) -> None:
        dest, _ = QFileDialog.getSaveFileName(
            self,
            "Export macOS Browser Privacy Profile",
            "veil-browser-policies.mobileconfig",
            "Configuration Profile (*.mobileconfig)",
        )
        if not dest:
            return
        try:
            from backends.macos.browser_policies import export_mobileconfig

            export_mobileconfig(
                Path(dest),
                {
                    "disable_doh": self.doh_disable_chk.isChecked(),
                    "disable_quic": self.quic_disable_chk.isChecked(),
                    "block_geolocation": self.config.browser_geo_block,
                    "disable_telemetry": self.config.browser_telemetry_disable,
                },
            )
            self.activity_log.append_event(
                "INFO", f"Exported macOS .mobileconfig profile to {dest}."
            )
        except Exception as exc:
            self.error_banner.show_error(
                f"Could not export .mobileconfig profile: {exc}", show_retry=False
            )

    def restore_all(self) -> None:
        def _op() -> dict[str, Any]:
            res = self.backend.restore_all_defaults()
            notes = list(res.get("notes") or [])
            errors = list(res.get("errors") or [])
            try:
                msg = self.session_adapter.restore_system_proxy()
                if "restored" in msg.lower():
                    notes.append("Proxy restored")
            except Exception as exc:
                errors.append(f"Proxy: {exc}")
            return {"notes": notes, "errors": errors}

        def _done(res: Any, err: Exception | None) -> None:
            if err is not None:
                self.error_banner.show_error(f"Restore failed: {err}", show_retry=False)
                return
            self._set_checked_quiet(self.tz_chk, False)
            self._pause_remaining_sec = 0
            self._save_user_config()
            notes = res.get("notes") or []
            self.activity_log.append_event(
                "INFO", "Restored defaults: " + (", ".join(notes) or "nothing to undo")
            )
            self._sync_ui_from_system_state_async()

        self._run_bg_op(_op, _done)

    def _refresh_vpn_ui_status(self) -> None:
        st = self.vpn_manager.status()
        self.vpn_panel.update_status(st)
        self.shield_banner.set_vpn_button_state(st.state, st.location_code)
        if st.state == "connected":
            self.tray_vpn_act.setText(f"Disconnect Veil VPN ({st.location_code})")
        elif st.state == "connecting":
            self.tray_vpn_act.setText("Connecting Veil VPN...")
        else:
            self.tray_vpn_act.setText("Connect Veil VPN")

    def _on_vpn_quick_toggle(self) -> None:
        st = self.vpn_manager.status()
        if st.state in ("connected", "connecting", "reconnecting"):
            self._on_vpn_disconnect()
        else:
            self._on_vpn_connect()

    def _on_vpn_connect(self) -> None:
        self._save_user_config()
        engine = self.vpn_panel.selected_engine()
        loc_code = "WARP" if engine == "warp_unlimited" else self.vpn_panel.selected_location_code()
        mode = self.vpn_panel.selected_mode()
        self.shield_banner.set_vpn_button_state("connecting")
        self.vpn_panel.update_status(
            VpnRuntimeStatus(
                state="connecting",
                mode="proxy_only" if mode == "proxy_only" else "whole_system",
                location_code=loc_code,
                engine=engine,
                unlimited=engine == "warp_unlimited",
                account_label=self.vpn_manager.status().account_label,
                authenticated=self.vpn_manager.status().authenticated,
            )
        )

        def _op() -> VpnRuntimeStatus:
            return self.vpn_manager.connect(
                location_code=loc_code,
                engine=engine,
                mode="proxy_only" if mode == "proxy_only" else "whole_system",
                proxy_port=self.config.vpn_proxy_port,
                share_lan=self.config.vpn_share_lan,
                bridge_url=self.config.vpn_bridge_url,
                block_trackers=self.config.vpn_block_trackers_in_tunnel,
                bypass_domains=list(self.config.vpn_bypass_domains),
                enable_masque_udp=self.config.vpn_masque_udp,
                block_webrtc_udp=self.fw_chk.isChecked(),
                enable_kill_switch=self.config.vpn_auto_kill_switch,
                lan_exclusion=self.config.lan_exclusion,
                lan_mdns_allow=self.config.lan_mdns_allow,
                custom_lan_cidrs=list(self.config.custom_lan_cidrs),
                warp_force_http2=self.config.vpn_warp_force_http2,
                warp_endpoint=self.config.vpn_warp_endpoint,
            )

        def _done(res: Any, err: Exception | None) -> None:
            if err is not None:
                self.error_banner.show_error(
                    f"Built-in VPN connect failed: {err}", show_retry=False
                )
                self.activity_log.append_event("WARN", f"Built-in VPN connect failed: {err}")
                self._refresh_vpn_ui_status()
                return
            st = res if isinstance(res, VpnRuntimeStatus) else self.vpn_manager.status()
            self._refresh_vpn_ui_status()
            if st.state == "connected":
                self.activity_log.append_event(
                    "INFO",
                    f"Built-in VPN connected: {st.location_name} ({st.exit_ip}) via {st.mode}.",
                )
                self._sync_ui_from_system_state_async()
                self.refresh_exit(force=True)
            elif st.error:
                self.error_banner.show_error(st.error, show_retry=False)
                self.activity_log.append_event("WARN", f"Built-in VPN error: {st.error}")

        self._run_bg_op(_op, _done)

    def _on_vpn_disconnect(self) -> None:
        def _op() -> VpnRuntimeStatus:
            return self.vpn_manager.disconnect(keep_kill_switch=False)

        def _done(_res: Any, err: Exception | None) -> None:
            if err is not None:
                self.error_banner.show_error(f"VPN disconnect warning: {err}", show_retry=False)
            self._refresh_vpn_ui_status()
            self.activity_log.append_event("INFO", "Built-in Veil VPN disconnected.")
            self._sync_ui_from_system_state_async()
            self.refresh_exit(force=True)

        self._run_bg_op(_op, _done)

    def _on_vpn_probe_speeds(self) -> None:
        self.vpn_panel.probe_btn.setEnabled(False)
        self.vpn_panel.probe_btn.setText("Testing...")

        def _op() -> list[Any]:
            return self.vpn_manager.list_locations(refresh=True, probe_rtt=True)

        def _done(res: Any, err: Exception | None) -> None:
            self.vpn_panel.probe_btn.setEnabled(True)
            self.vpn_panel.probe_btn.setText("Test Speeds")
            if err is not None:
                self.error_banner.show_error(
                    f"Location speed check failed: {err}", show_retry=False
                )
                return
            if isinstance(res, list):
                self.vpn_panel.populate_locations(res)
                self.activity_log.append_event("INFO", f"Probed {len(res)} Firefox VPN locations.")

        self._run_bg_op(_op, _done)

    def _on_vpn_signin_firefox(self) -> None:
        self.vpn_panel.signin_btn.setEnabled(False)
        self.vpn_panel.signin_btn.setText("Waiting for Sign-in...")

        def _op() -> Any:
            return self.vpn_manager.sign_in_via_firefox(timeout_s=300.0)

        def _done(res: Any, err: Exception | None) -> None:
            self.vpn_panel.signin_btn.setEnabled(True)
            self.vpn_panel.signin_btn.setText("Sign in with Mozilla")
            if err is not None:
                self.error_banner.show_error(f"Mozilla sign-in failed: {err}", show_retry=False)
                return
            self._refresh_vpn_ui_status()
            if res is not None:
                self.activity_log.append_event(
                    "INFO", f"Signed in to Mozilla: {res.display_label()}."
                )

        self._run_bg_op(_op, _done)

    def _on_vpn_rescan_firefox(self) -> None:
        acct = self.vpn_manager.rescan_firefox_account()
        self._refresh_vpn_ui_status()
        if acct is not None:
            self.activity_log.append_event(
                "INFO", f"Detected Firefox login: {acct.display_label()}."
            )
        else:
            self.error_banner.show_error(
                "No Firefox profile found. Click 'Sign in with Mozilla' or paste a token.",
                show_retry=False,
            )

    def _on_vpn_import_token(self, token: str) -> None:
        try:
            acct = self.vpn_manager.import_credentials(token)
            self._refresh_vpn_ui_status()
            self.activity_log.append_event(
                "INFO", f"Imported Mozilla VPN credentials ({acct.display_label()})."
            )
        except ValueError as exc:
            self.error_banner.show_error(str(exc), show_retry=False)

    def _on_vpn_signout(self) -> None:
        self.vpn_manager.sign_out()
        self._refresh_vpn_ui_status()
        self.activity_log.append_event("INFO", "Signed out of Mozilla VPN account.")

    def _on_vpn_share_to_phone(self) -> None:
        self._save_user_config()
        self.vpn_panel.share_phone_btn.setEnabled(False)
        self.vpn_panel.share_phone_btn.setText("Preparing...")
        bridge = self.config.vpn_bridge_url

        def _op() -> str:
            return self.vpn_manager.export_pairing_bundle(bridge_url=bridge)

        def _done(res: Any, err: Exception | None) -> None:
            self.vpn_panel.share_phone_btn.setEnabled(self.vpn_manager.status().authenticated)
            self.vpn_panel.share_phone_btn.setText("Share to Phone")
            if err is not None or not isinstance(res, str):
                self.vpn_panel.set_pairing_feedback(False, f"Could not prepare pairing code: {err}")
                return
            clip = QApplication.clipboard()
            if clip is not None:
                clip.setText(res)
            self.vpn_panel.set_pairing_feedback(
                True,
                "Copied 1-tap pairing code to clipboard! In Veil Android → VPN → Firefox VPN → "
                "Import from PC. (Contains your Mozilla session — keep private.)",
            )
            self.activity_log.append_event(
                "INFO", "Copied Desktop→Android Firefox VPN pairing code to clipboard."
            )

        self._run_bg_op(_op, _done)

    def _on_vpn_test_bridge(self, url: str) -> None:
        self.vpn_panel.test_bridge_btn.setEnabled(False)

        def _op() -> tuple[bool, str]:
            return test_bridge_url(url)

        def _done(res: Any, err: Exception | None) -> None:
            self.vpn_panel.test_bridge_btn.setEnabled(True)
            if err is not None:
                self.vpn_panel.set_bridge_feedback(False, str(err))
                return
            if isinstance(res, tuple) and len(res) == 2:
                self.vpn_panel.set_bridge_feedback(bool(res[0]), str(res[1]))

        self._run_bg_op(_op, _done)

    def _toggle_visible(self) -> None:
        if self.isVisible() and not self.isMinimized():
            self.hide()
        else:
            self.showNormal()
            self.raise_()
            self.activateWindow()

    def cleanup_for_quit(self) -> None:
        """Idempotently stop all timers, background workers, network monitor, and tray icon."""
        if self._cleaned_up:
            return
        self._cleaned_up = True
        self._shutting_down = True
        self.poll_timer.stop()
        self.pause_tick_timer.stop()
        self.vpn_stats_timer.stop()
        if self._tray_retry_timer is not None:
            self._tray_retry_timer.stop()
        self.net_monitor.stop()
        try:
            self.vpn_manager.shutdown()
        except Exception as exc:
            logger.debug("VPN manager shutdown warning: %s", exc)
        if self.worker and self.worker.isRunning():
            self.worker.wait(2000)
        if self.cdp_worker and self.cdp_worker.isRunning():
            self.cdp_worker.wait(2000)
        self.cdp_engine.close()
        self.executor.shutdown(wait=False, cancel_futures=True)
        self.tray.hide()

    def shutdown_and_quit(self, *, restore_defaults: bool = False) -> None:
        """Stop timers, workers, CDP engine, network monitor, and optionally restore defaults."""
        self._shutting_down = True
        if restore_defaults:
            try:
                self.backend.restore_all_defaults()
                self.session_adapter.restore_system_proxy()
            except Exception as exc:
                logger.warning("Restore on quit failed: %s", exc)
        self.cleanup_for_quit()
        app = QApplication.instance()
        if app is not None:
            app.quit()
