"""Native Windows 11 VeilMainWindow: presets, scope clarity, tray-first UX, diagnostics, a11y."""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from PySide6.QtCore import QEvent, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QCloseEvent, QIcon, QKeyEvent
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

from core.backend import PrivilegedBackend
from core.cdp_engine import CDPEngine, country_to_locale, launch_shielded_chrome_pipe
from core.config_store import ConfigStore, UserConfig
from core.diagnostics import DiagnosticsReport, run_leak_self_test
from core.electron_apps import (
    ElectronAppInstance,
    find_stale_electron_apps,
    soft_restart_electron_app,
)
from core.executor import TaskExecutor
from core.ip_detector import ExitInfo, ExitIPDetector
from core.ipc_client import create_backend
from core.net_events import HybridNetworkMonitor, get_active_default_adapter_key
from core.paths import get_user_config_file
from core.sys_utils import is_admin
from core.updater import APP_VERSION
from core.user_startup import (
    disable_user_startup,
    enable_user_startup,
    is_user_startup_enabled,
)
from core.win_location import audit_user_location_state
from core.win_proxy import (
    enable_system_proxy,
    get_system_proxy_status,
    restore_system_proxy,
    wininet_to_url_proxy,
)
from core.win_timezone import get_current_windows_tz, iana_to_windows_tz
from ui.activity_log import ActivityLogPanel
from ui.icons import make_tray_state_icon
from ui.theme import apply_windows11_theme, is_dark_color_scheme, sync_dwm_window_chrome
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


class LookupWorker(QThread):
    succeeded = Signal(object, object)
    failed = Signal(str)

    def __init__(
        self,
        detector: ExitIPDetector,
        proxy: str | None,
        force: bool,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.detector = detector
        self.proxy = proxy
        self.force = force

    def run(self) -> None:
        try:
            adapter_key = get_active_default_adapter_key()
            info = self.detector.detect(proxy=self.proxy, adapter_key=adapter_key, force=self.force)
            win_tz = iana_to_windows_tz(info.iana_tz, info.country_code)
            self.succeeded.emit(info, win_tz)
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
    """Main responsive Windows 11 Veil interface with Tray-first interaction model."""

    def __init__(
        self,
        app_icon: QIcon | None = None,
        *,
        backend: PrivilegedBackend | None = None,
        config_store: ConfigStore | None = None,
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
            self.backend: PrivilegedBackend = backend
            self.backend_mode = "injected"
        else:
            self.backend, self.backend_mode = create_backend(prefer_service=True)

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
        self._first_minimize_notified = False

        self._build_ui()
        self._build_tray()
        self._apply_config_to_ui()
        sync_dwm_window_chrome(self, dark=is_dark_color_scheme())

        self.net_monitor = HybridNetworkMonitor(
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
        self.mode_lbl = plain_label(
            f"Backend: {self.backend_mode} | Admin: {'YES' if is_admin() else 'NO'}",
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
        layout.addWidget(self.shield_banner)

        self.parity_row = ParityRow(container)
        layout.addWidget(self.parity_row)

        self.error_banner = ErrorBanner(container)
        self.error_banner.retry_clicked.connect(lambda: self.refresh_exit(force=True))
        layout.addWidget(self.error_banner)

        self.restart_bar = RestartBadgeBar(container)
        self.restart_bar.restart_electron_clicked.connect(self._on_restart_electron_apps)
        layout.addWidget(self.restart_bar)

        self.health_pills = HealthPillBar(container)
        self.health_pills.fix_requested.connect(self._handle_fix_action)
        layout.addWidget(self.health_pills)

        # --- System-Wide Controls ---
        sys_box = QGroupBox("System-Wide Protection (All Apps && Browsers)", container)
        sys_layout = QVBoxLayout(sys_box)
        sys_layout.setContentsMargins(6, 4, 6, 4)
        sys_layout.setSpacing(4)

        self.tz_chk = QCheckBox("Auto-sync Windows Timezone with VPN exit", sys_box)
        self.tz_chk.setAccessibleName("Auto sync Windows timezone")
        self.tz_chk.toggled.connect(self._on_tz_toggled)
        sys_layout.addWidget(self.tz_chk)

        ks_row = QHBoxLayout()
        self.ks_chk = QCheckBox("WFP Kill Switch (Dynamic Crash-Safe)", sys_box)
        self.ks_chk.setAccessibleName("Toggle WFP kill switch")
        self.ks_chk.toggled.connect(self._on_kill_switch_toggled)
        self.lan_excl_chk = QCheckBox("Preserve LAN (RFC 1918 + Local)", sys_box)
        self.lan_excl_chk.setChecked(True)
        self.lan_excl_chk.toggled.connect(lambda _: self._save_user_config())
        ks_row.addWidget(self.ks_chk)
        ks_row.addWidget(self.lan_excl_chk)
        sys_layout.addLayout(ks_row)

        self.ipv6_chk = QCheckBox("Block Non-Tunnel IPv6 Egress (WFP 2000::/3)", sys_box)
        self.ipv6_chk.toggled.connect(self._on_ipv6_toggled)
        sys_layout.addWidget(self.ipv6_chk)

        self.smhnr_chk = QCheckBox("Reduce Multi-Interface DNS Racing (Disable SMHNR)", sys_box)
        self.smhnr_chk.toggled.connect(self._on_smhnr_toggled)
        sys_layout.addWidget(self.smhnr_chk)

        self.fw_chk = QCheckBox("Block WebRTC STUN/TURN UDP (Windows Firewall)", sys_box)
        self.fw_chk.toggled.connect(self._on_fw_toggled)
        sys_layout.addWidget(self.fw_chk)

        self.hosts_chk = QCheckBox("Block Trackers && Telemetry (Atomic Hosts IPv4+IPv6)", sys_box)
        self.hosts_chk.toggled.connect(self._on_hosts_toggled)
        sys_layout.addWidget(self.hosts_chk)

        self.loc_chk = QCheckBox("Block Windows OS Location Service (DisableLocation)", sys_box)
        self.loc_chk.toggled.connect(self._on_loc_toggled)
        sys_layout.addWidget(self.loc_chk)

        self.startup_chk = QCheckBox("Start Veil Tray at Windows logon (Unprivileged)", sys_box)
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

        self.sys_proxy_chk = QCheckBox(
            "Apply proxy above as Windows System Proxy (HKCU)", proxy_box
        )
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

        vpn_apps_lbl = QLabel("Allowed &VPN / Proxy Executables (.exe, comma-separated):", adv_box)
        self.vpn_apps_input = QLineEdit(adv_box)
        vpn_apps_lbl.setBuddy(self.vpn_apps_input)
        self.vpn_apps_input.setPlaceholderText(
            r"e.g. C:\Program Files\WireGuard\wireguard.exe, C:\Tools\xray\xray.exe"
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
        cfg_row.addWidget(self.export_cfg_btn)
        cfg_row.addWidget(self.import_cfg_btn)
        layout.addWidget(cfg_box)
        layout.addStretch(1)

        scroll.setWidget(container)
        return scroll

    def _build_tray(self) -> None:
        self.tray = QSystemTrayIcon(self)
        self.tray.setIcon(make_tray_state_icon("unprotected"))
        self.tray_menu = QMenu(self)

        self.tray_status_act = QAction("Veil — Unprotected", self)
        self.tray_status_act.setEnabled(False)
        show_act = QAction("Open / Hide Veil", self)
        show_act.triggered.connect(self._toggle_visible)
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
        for act in (show_act, sync_tz_act, chrome_act, ks_act, self.tray_pause_act, selftest_act):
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
        self.tray.show()

    def changeEvent(self, event: QEvent) -> None:
        if event.type() == QEvent.Type.ThemeChange:
            app = QApplication.instance()
            if isinstance(app, QApplication):
                apply_windows11_theme(app)
                sync_dwm_window_chrome(self, dark=is_dark_color_scheme())
        super().changeEvent(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Escape:
            self.hide()
            event.accept()
            return
        super().keyPressEvent(event)

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._shutting_down:
            event.accept()
            return
        event.ignore()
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
        is_standard = (
            self.tz_chk.isChecked()
            and not self.ks_chk.isChecked()
            and not self.ipv6_chk.isChecked()
            and not self.smhnr_chk.isChecked()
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
        raw_cidrs = [x.strip() for x in self.custom_cidrs_input.text().split(",") if x.strip()]
        raw_apps = [x.strip() for x in self.vpn_apps_input.text().split(",") if x.strip()]
        try:
            self.config.custom_lan_cidrs = raw_cidrs
            self.config.vpn_app_paths = raw_apps
            self.config.validate()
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
        def _wrapped() -> None:
            try:
                res = fn()
                self._op_bridge.completed.emit(on_done, res, None)
            except Exception as exc:
                self._op_bridge.completed.emit(on_done, None, exc)

        self.executor.submit(_wrapped)

    def _handle_op_completed(
        self,
        callback: Callable[[Any, Exception | None], None],
        result: Any,
        error: Exception | None,
    ) -> None:
        if not self._shutting_down:
            callback(result, error)

    def _refresh_overall_shield_ui(self) -> None:
        wfp = self.last_backend_status.get("wfp") or {}
        pol = self.last_backend_status.get("browser_policies") or {}

        # Update per-layer health pills (Active vs Off-by-choice vs Degraded).
        tz_ok = bool(
            self.last_win_tz and self.last_backend_status.get("active_tz") == self.last_win_tz
        )
        if self.tz_chk.isChecked():
            self.health_pills.set_pill_state("timezone", "active" if tz_ok else "degraded")
        else:
            self.health_pills.set_pill_state("timezone", "off")

        if wfp.get("kill_switch_active"):
            self.health_pills.set_pill_state("kill_switch", "active")
        elif (wfp.get("vpn_coexistence") or {}).get("conflict"):
            mgr = wfp["vpn_coexistence"].get("managed_by", "VPN")
            self.health_pills.set_pill_state("kill_switch", "active", f"✓ KS: {mgr}")
        else:
            self.health_pills.set_pill_state("kill_switch", "off")

        self.health_pills.set_pill_state(
            "ipv6", "active" if wfp.get("ipv6_guard_active") else "off"
        )
        self.health_pills.set_pill_state(
            "smhnr", "active" if self.last_backend_status.get("smhnr_disabled") else "off"
        )
        self.health_pills.set_pill_state(
            "hosts", "active" if self.last_backend_status.get("hosts_blocker") else "off"
        )
        self.health_pills.set_pill_state("browsers", "active" if any(pol.values()) else "off")
        self.health_pills.set_pill_state(
            "location", "active" if self.last_backend_status.get("location_blocked") else "off"
        )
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
            subtitle = "Windows timezone differs from detected VPN exit — click Timezone Fix."
            self.tray_pause_act.setText("Pause Protection (15 min)")
        else:
            state = "protected"
            title = f"Protected ({active_layers} active layer{'s' if active_layers != 1 else ''})"
            coex = wfp.get("vpn_coexistence") or {}
            if not wfp.get("kill_switch_active") and coex.get("conflict"):
                mgr = coex.get("managed_by", "VPN")
                subtitle = f"System privacy controls active. Kill switch managed by {mgr}."
            else:
                subtitle = "System privacy controls are active and verified."
            self.tray_pause_act.setText("Pause Protection (15 min)")

        self.shield_banner.set_state(state, title, subtitle, paused=self._pause_remaining_sec > 0)
        self.tray.setIcon(make_tray_state_icon(state))
        self.tray_status_act.setText(f"Veil — {title}")

        tip = f"Veil | {title}"
        if self.last_info:
            tip += f" | {self.last_info.country_code} {self.last_info.ip}"
        self.tray.setToolTip(tip)

        # Low-noise toast notifications on meaningful state transitions only.
        if state != self._last_shield_state and state in ("partial", "offline", "paused"):
            self.tray.showMessage("Veil Status Change", f"{title}: {subtitle}")
        self._last_shield_state = state
        self._refresh_restart_badges()

    def _refresh_restart_badges(self) -> None:
        badges: list[str] = []
        if self._browser_restart_needed:
            badges.append("Restart browsers to apply updated policies")
        if self._smhnr_reboot_needed:
            badges.append("Reboot recommended for SMHNR DNS Client reload")
        if self._stale_electron_apps:
            names = ", ".join(a.display_name for a in self._stale_electron_apps)
            badges.append(f"Restart Electron apps to refresh TZ: {names}")
        self.restart_bar.set_badges(badges, has_stale_electron=bool(self._stale_electron_apps))

    def _sync_ui_from_system_state_async(self) -> None:
        def _probe() -> dict[str, Any]:
            status = self.backend.get_status()
            proxy_en, proxy_srv = get_system_proxy_status()
            status["proxy_enabled"] = proxy_en
            status["proxy_server_url"] = wininet_to_url_proxy(proxy_srv)
            status["user_startup"] = is_user_startup_enabled()
            loc_audit = status.get("location_audit")
            if isinstance(loc_audit, dict):
                loc_audit.update(audit_user_location_state())
            return status

        def _apply(res: Any, err: Exception | None) -> None:
            if err is not None or not isinstance(res, dict):
                self.error_banner.show_error(f"Could not read system state: {err}")
                return
            self.last_backend_status = res
            wfp = res.get("wfp") or {}
            pol = res.get("browser_policies") or {}
            pause = res.get("pause") or {}
            self._pause_remaining_sec = int(pause.get("remaining_sec") or 0)

            self._set_checked_quiet(self.ks_chk, bool(wfp.get("kill_switch_active")))
            self._set_checked_quiet(self.ipv6_chk, bool(wfp.get("ipv6_guard_active")))
            self._set_checked_quiet(self.smhnr_chk, bool(res.get("smhnr_disabled")))
            self._set_checked_quiet(self.fw_chk, bool(res.get("webrtc_firewall")))
            self._set_checked_quiet(self.policy_chk, any(pol.values()))
            self._set_checked_quiet(self.hosts_chk, bool(res.get("hosts_blocker")))
            self._set_checked_quiet(self.loc_chk, bool(res.get("location_blocked")))
            self._set_checked_quiet(self.startup_chk, bool(res.get("user_startup")))

            parts = [f"{k}: {'ON' if v else 'OFF'}" for k, v in pol.items()]
            self.policy_status_lbl.setText("Policy state -> " + (" | ".join(parts) or "None"))

            proxy_url = str(res.get("proxy_server_url") or "")
            if proxy_url and not self.proxy_input.text().strip():
                self.proxy_input.setText(proxy_url)
            self._set_checked_quiet(self.sys_proxy_chk, bool(res.get("proxy_enabled")))
            self._update_parity_display(active_tz=str(res.get("active_tz") or "Unknown"))
            self._refresh_overall_shield_ui()

        self._run_bg_op(_probe, _apply)

    def _update_parity_display(self, *, active_tz: str | None = None) -> None:
        if active_tz is None:
            try:
                active_tz = get_current_windows_tz()
            except Exception:
                active_tz = str(self.last_backend_status.get("active_tz") or "Unavailable")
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
        if self.worker and self.worker.isRunning():
            return
        self.refresh_btn.setEnabled(False)
        raw_proxy = self.proxy_input.text().strip()
        proxy = wininet_to_url_proxy(raw_proxy) if self.use_lookup_proxy_chk.isChecked() else None
        self.worker = LookupWorker(self.detector, proxy=proxy or None, force=force, parent=self)
        self.worker.succeeded.connect(self._on_lookup_ok)
        self.worker.failed.connect(self._on_lookup_err)
        self.worker.start()

    def _on_lookup_ok(self, info: ExitInfo, win_tz: str | None) -> None:
        self.refresh_btn.setEnabled(True)
        self.error_banner.clear()
        ip_changed = self.last_info is None or self.last_info.ip != info.ip
        self.last_info = info
        self.last_win_tz = win_tz
        self._update_parity_display()
        if ip_changed:
            self.activity_log.append_event(
                "INFO", f"Exit IP changed to {info.ip} ({info.country_code}, {info.iana_tz})."
            )
            self._run_bg_op(self.backend.flush_dns, lambda _r, _e: None)
            self.sync_cdp_tabs(silent_if_none=True)

        if self.tz_chk.isChecked() and win_tz:
            self._sync_timezone_async(win_tz)
        else:
            self._refresh_overall_shield_ui()

    def _on_lookup_err(self, err: str) -> None:
        self.refresh_btn.setEnabled(True)
        self.error_banner.show_error(f"Exit IP lookup failed: {err}", show_retry=True)
        self.activity_log.append_event("ERROR", f"Exit IP lookup failed: {err}")
        self._refresh_overall_shield_ui()

    def _sync_timezone_async(self, win_tz: str) -> None:
        prev_tz = str(self.last_backend_status.get("active_tz") or "")

        def _done(res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.tz_chk, False)
                self._save_user_config()
                self.error_banner.show_error(f"Timezone sync failed: {err}", show_retry=False)
                self.activity_log.append_event("ERROR", f"Timezone sync failed: {err}")
                return
            active = str(res.get("active_tz", "")) if isinstance(res, dict) else win_tz
            self.last_backend_status["active_tz"] = active
            if prev_tz and prev_tz != active:
                self._last_tz_change_utc = datetime.now(UTC)
                self._check_stale_electron_apps_async()
            self._update_parity_display(active_tz=active)
            self.activity_log.append_event("INFO", f"Windows timezone synced to {active}.")
            self._refresh_overall_shield_ui()

        self._run_bg_op(lambda: self.backend.sync_timezone(win_tz), _done)

    def _check_stale_electron_apps_async(self) -> None:
        def _probe() -> list[ElectronAppInstance]:
            apps = find_stale_electron_apps(self.config.electron_apps, self._last_tz_change_utc)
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
        reply = QMessageBox.question(
            self,
            "Restart Electron Apps?",
            f"Restart {names} to apply the new timezone?\n\n"
            "Save any unsaved drafts or active MCP tool sessions before continuing.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        for app_inst in list(self._stale_electron_apps):
            try:
                soft_restart_electron_app(app_inst, confirmed=True)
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
        mode = "proxy_app_allowlist" if self.use_lookup_proxy_chk.isChecked() else "tunnel"

        def _done(res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.ks_chk, not checked)
                self.error_banner.show_error(f"Kill Switch error: {err}", show_retry=False)
                return
            if isinstance(res, dict) and res.get("deferred"):
                self._set_checked_quiet(self.ks_chk, False)
                self.activity_log.append_event("WARN", str(res.get("message", "Deferred to VPN.")))
            else:
                self.activity_log.append_event(
                    "INFO", f"WFP Kill Switch {'enabled' if checked else 'disabled'}."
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
        def _done(_res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.ipv6_chk, not checked)
                self.error_banner.show_error(f"IPv6 Guard error: {err}", show_retry=False)
                return
            self.activity_log.append_event(
                "INFO", f"WFP IPv6 Guard {'enabled' if checked else 'disabled'}."
            )
            self._sync_ui_from_system_state_async()

        self._run_bg_op(lambda: self.backend.set_ipv6_guard(checked), _done)

    def _on_smhnr_toggled(self, checked: bool) -> None:
        def _done(res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.smhnr_chk, not checked)
                self.error_banner.show_error(f"SMHNR toggle failed: {err}", show_retry=False)
                return
            if checked and isinstance(res, dict) and res.get("reboot_recommended"):
                self._smhnr_reboot_needed = True
            self.activity_log.append_event(
                "INFO", f"SMHNR protection {'enabled' if checked else 'restored'}."
            )
            self._sync_ui_from_system_state_async()

        self._run_bg_op(lambda: self.backend.set_smhnr(checked), _done)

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

    def _on_loc_toggled(self, checked: bool) -> None:
        def _done(_res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.loc_chk, not checked)
                self.error_banner.show_error(f"Location guard error: {err}", show_retry=False)
                return
            self.activity_log.append_event(
                "INFO", f"OS Location guard {'enabled' if checked else 'restored'}."
            )
            self._sync_ui_from_system_state_async()

        self._run_bg_op(
            lambda: self.backend.set_location_guard(
                checked, disable_tzautoupdate=self.tz_chk.isChecked()
            ),
            _done,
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
                enable_user_startup(minimized=self.config.start_minimized)
                if checked
                else disable_user_startup()
            )
            self.activity_log.append_event("INFO", msg)
        except Exception as exc:
            self._set_checked_quiet(self.startup_chk, not checked)
            self.error_banner.show_error(f"Startup setting failed: {exc}", show_retry=False)

    def _on_locale_align_toggled(self, checked: bool) -> None:
        self.cdp_engine.align_locale = checked
        self._save_user_config()

    def _on_sys_proxy_toggled(self, checked: bool) -> None:
        try:
            if checked:
                applied = enable_system_proxy(self.proxy_input.text())
                self._save_user_config()
                self.activity_log.append_event("INFO", f"Windows System Proxy enabled: {applied}")
            else:
                msg = restore_system_proxy()
                self.activity_log.append_event("INFO", msg)
        except Exception as exc:
            self._set_checked_quiet(self.sys_proxy_chk, not checked)
            self.error_banner.show_error(f"System proxy error: {exc}", show_retry=False)

    def _on_launch_cdp(self) -> None:
        self.launch_cdp_btn.setEnabled(False)
        lang = (
            country_to_locale(self.last_info.country_code)
            if (self.last_info and self.config.align_cdp_locale)
            else None
        )

        def _launch() -> bool:
            _exe, transport = launch_shielded_chrome_pipe(lang=lang)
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
        if not self.last_info or (self.cdp_worker and self.cdp_worker.isRunning()):
            return
        self.cdp_worker = CDPSyncWorker(self.cdp_engine, self.last_info, parent=self)
        self.cdp_worker.finished_sync.connect(
            lambda count, msg: (
                self.activity_log.append_event("INFO", msg)
                if (count > 0 or not silent_if_none)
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
        if self._pause_remaining_sec <= 0:
            return
        self._pause_remaining_sec = max(0, self._pause_remaining_sec - 1)
        if self._pause_remaining_sec == 60 and not self._pause_warned_60s:
            self._pause_warned_60s = True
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

        def _run() -> DiagnosticsReport:
            return run_leak_self_test(
                info_snapshot,
                status_snapshot,
                proxy_mode=proxy_mode,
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
            dlg = DiagnosticsDialog(report, parent=self)
            dlg.fix_requested.connect(self._handle_fix_action)
            dlg.exec()

        self._run_bg_op(_run, _done)

    def _handle_fix_action(self, action: str) -> None:
        if action in ("sync_timezone", "timezone") and self.last_win_tz:
            self._sync_timezone_async(self.last_win_tz)
        elif action == "refresh_ip":
            self.refresh_exit(force=True)
        elif action in ("enable_smhnr", "smhnr"):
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
            self._save_user_config()
            self.config_store.export_to(Path(dest), self.config)
            self.activity_log.append_event("INFO", f"Exported config to {dest}.")

    def _on_import_config(self) -> None:
        src, _ = QFileDialog.getOpenFileName(self, "Import Veil Config", "", "JSON (*.json)")
        if src:
            try:
                self.config = self.config_store.import_from(Path(src))
                self._apply_config_to_ui()
                self.activity_log.append_event("INFO", f"Imported config from {src}.")
            except Exception as exc:
                self.error_banner.show_error(f"Config import failed: {exc}", show_retry=False)

    def restore_all(self) -> None:
        def _op() -> dict[str, Any]:
            res = self.backend.restore_all_defaults()
            notes = list(res.get("notes") or [])
            errors = list(res.get("errors") or [])
            try:
                msg = restore_system_proxy()
                if "Restored" in msg:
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

    def _toggle_visible(self) -> None:
        if self.isVisible():
            self.hide()
        else:
            self.show()
            self.raise_()
            self.activateWindow()

    def shutdown_and_quit(self, *, restore_defaults: bool = False) -> None:
        """Stop timers, workers, CDP engine, network monitor, and optionally restore defaults."""
        self._shutting_down = True
        self.poll_timer.stop()
        self.pause_tick_timer.stop()
        self.net_monitor.stop()
        if restore_defaults:
            try:
                self.backend.restore_all_defaults()
                restore_system_proxy()
            except Exception as exc:
                logger.warning("Restore on quit failed: %s", exc)
        if self.worker and self.worker.isRunning():
            self.worker.wait(2000)
        if self.cdp_worker and self.cdp_worker.isRunning():
            self.cdp_worker.wait(2000)
        self.cdp_engine.close()
        self.executor.shutdown(wait=False, cancel_futures=True)
        self.tray.hide()
        app = QApplication.instance()
        if app is not None:
            app.quit()
