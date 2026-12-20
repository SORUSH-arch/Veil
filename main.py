from __future__ import annotations
from pathlib import Path
import sys
from PySide6.QtCore import QThread, QTimer, Signal, Qt
from PySide6.QtGui import QAction, QIcon
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QStyle,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)
from core.browser_policies import (
    disable_browser_policies,
    enable_browser_policies,
    get_browser_policy_status,
)
from core.cdp_engine import CDPEngine, country_to_locale, launch_shielded_chrome
from core.hosts_blocker import (
    disable_hosts_blocker,
    enable_hosts_blocker,
    is_hosts_blocker_enabled,
)
from core.ip_detector import ExitInfo, ExitIPDetector
from core.win_firewall import (
    disable_webrtc_firewall,
    enable_webrtc_firewall,
    is_webrtc_firewall_enabled,
)
from core.win_location import (
    block_windows_location,
    is_location_blocked,
    restore_windows_location,
)
from core.win_proxy import (
    enable_system_proxy,
    get_system_proxy_status,
    restore_system_proxy,
)
from core.win_startup import disable_startup, enable_startup, is_startup_enabled
from core.win_timezone import (
    apply_windows_tz,
    get_current_windows_tz,
    iana_to_windows_tz,
    is_admin,
    restore_original_tz,
)


def resource_path(rel_path: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / rel_path


class LookupWorker(QThread):
    succeeded = Signal(object, object)
    failed = Signal(str)

    def __init__(self, detector: ExitIPDetector, proxy: str | None, force: bool) -> None:
        super().__init__()
        self.detector = detector
        self.proxy = proxy
        self.force = force

    def run(self) -> None:
        try:
            info = self.detector.detect(proxy=self.proxy, force=self.force)
            win_tz = iana_to_windows_tz(info.iana_tz, info.country_code, proxy=self.proxy)
            self.succeeded.emit(info, win_tz)
        except Exception as exc:
            self.failed.emit(str(exc))


class CDPSyncWorker(QThread):
    finished_sync = Signal(int, str)

    def __init__(self, engine: CDPEngine, info: ExitInfo) -> None:
        super().__init__()
        self.engine = engine
        self.info = info

    def run(self) -> None:
        count, msg = self.engine.sync_all_tabs(self.info)
        self.finished_sync.emit(count, msg)


class VeilApp(QWidget):
    def __init__(self, app_icon: QIcon | None = None) -> None:
        super().__init__()
        self.app_icon = app_icon
        self.setWindowTitle("Veil — System Privacy Shield v1.0")
        if self.app_icon and not self.app_icon.isNull():
            self.setWindowIcon(self.app_icon)
        self.setFixedWidth(495)

        self.detector = ExitIPDetector()
        self.cdp_engine = CDPEngine()
        self.worker: LookupWorker | None = None
        self.cdp_worker: CDPSyncWorker | None = None
        self.last_info: ExitInfo | None = None
        self.last_win_tz: str | None = None

        self._build_ui()
        self._build_tray()
        self._sync_ui_from_system_state()

        self.poll_timer = QTimer(self)
        self.poll_timer.setInterval(60_000)
        self.poll_timer.timeout.connect(lambda: self.refresh_exit(force=False))
        self.poll_timer.start()

        self.refresh_exit(force=True)

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        admin_state = "Admin: YES" if is_admin() else "Admin: NO (run as Administrator for OS controls)"
        self.admin_lbl = QLabel(admin_state)
        self.admin_lbl.setStyleSheet(
            "color: #34d399; font-weight: bold;" if is_admin() else "color: #f87171; font-weight: bold;"
        )
        layout.addWidget(self.admin_lbl)

        self.status_lbl = QLabel("Detecting exit IP...")
        self.status_lbl.setStyleSheet("font-size: 14px; font-weight: bold;")
        layout.addWidget(self.status_lbl)

        self.details_lbl = QLabel("")
        self.details_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.details_lbl)

        # --- System Protection Modules ---
        mod_box = QGroupBox("System Protection Modules")
        mod_layout = QVBoxLayout(mod_box)
        mod_layout.setSpacing(7)

        self.tz_chk = QCheckBox("Auto-sync Windows Timezone with VPN exit")
        self.tz_chk.toggled.connect(self._on_tz_toggled)
        mod_layout.addWidget(self.tz_chk)

        self.fw_chk = QCheckBox("Block WebRTC STUN/TURN UDP (Windows Firewall)")
        self.fw_chk.toggled.connect(self._on_fw_toggled)
        mod_layout.addWidget(self.fw_chk)

        self.policy_chk = QCheckBox("Enforce Browser Privacy Policies (Chrome, Edge && Firefox)")
        self.policy_chk.toggled.connect(self._on_policy_toggled)
        mod_layout.addWidget(self.policy_chk)

        self.policy_status_lbl = QLabel("")
        self.policy_status_lbl.setStyleSheet("color: #9ca3af; font-size: 11px;")
        mod_layout.addWidget(self.policy_status_lbl)

        self.hosts_chk = QCheckBox("Block Ads, Trackers && Telemetry (System Hosts + DNS Flush)")
        self.hosts_chk.toggled.connect(self._on_hosts_toggled)
        mod_layout.addWidget(self.hosts_chk)

        self.loc_chk = QCheckBox("Block Windows OS Location Service (Prevent Wi-Fi/GPS Leaks)")
        self.loc_chk.toggled.connect(self._on_loc_toggled)
        mod_layout.addWidget(self.loc_chk)

        self.startup_chk = QCheckBox("Start Veil at Windows logon (Elevated)")
        self.startup_chk.toggled.connect(self._on_startup_toggled)
        mod_layout.addWidget(self.startup_chk)

        layout.addWidget(mod_box)

        # --- Browser Deep Engine (CDP) ---
        cdp_box = QGroupBox("Browser Deep Engine (CDP — TZ, Locale, Geo, Headers && Masks)")
        cdp_layout = QVBoxLayout(cdp_box)
        cdp_layout.setSpacing(6)

        self.cdp_info_lbl = QLabel("Target Locale: — | Coordinates: —")
        self.cdp_info_lbl.setStyleSheet("color: #9ca3af; font-size: 11px;")
        cdp_layout.addWidget(self.cdp_info_lbl)

        cdp_btn_row = QHBoxLayout()
        self.launch_cdp_btn = QPushButton("Launch Shielded Chrome (CDP)")
        self.launch_cdp_btn.clicked.connect(self._on_launch_cdp)
        self.sync_cdp_btn = QPushButton("Sync CDP Tabs Now")
        self.sync_cdp_btn.clicked.connect(self.sync_cdp_tabs)
        cdp_btn_row.addWidget(self.launch_cdp_btn)
        cdp_btn_row.addWidget(self.sync_cdp_btn)
        cdp_layout.addLayout(cdp_btn_row)

        layout.addWidget(cdp_box)

        # --- Proxy Controls ---
        proxy_box = QGroupBox("Proxy (Optional — Leave off if using TUN VPN)")
        proxy_layout = QVBoxLayout(proxy_box)
        proxy_layout.setSpacing(6)

        self.proxy_input = QLineEdit()
        self.proxy_input.setPlaceholderText("e.g. socks5://127.0.0.1:10808 or http://127.0.0.1:10809")
        proxy_layout.addWidget(self.proxy_input)

        self.use_lookup_proxy_chk = QCheckBox("Use proxy above for Exit IP lookup")
        proxy_layout.addWidget(self.use_lookup_proxy_chk)

        self.sys_proxy_chk = QCheckBox("Apply proxy above as Windows System Proxy")
        self.sys_proxy_chk.toggled.connect(self._on_sys_proxy_toggled)
        proxy_layout.addWidget(self.sys_proxy_chk)

        layout.addWidget(proxy_box)

        # --- Action Buttons ---
        btn_row = QHBoxLayout()
        self.refresh_btn = QPushButton("Refresh Now")
        self.refresh_btn.clicked.connect(lambda: self.refresh_exit(force=True))
        self.restore_btn = QPushButton("Restore All Defaults")
        self.restore_btn.clicked.connect(self.restore_all)
        btn_row.addWidget(self.refresh_btn)
        btn_row.addWidget(self.restore_btn)
        layout.addLayout(btn_row)

        self.log_lbl = QLabel("")
        self.log_lbl.setWordWrap(True)
        self.log_lbl.setStyleSheet("color: #9ca3af; font-size: 12px;")
        layout.addWidget(self.log_lbl)

    def _build_tray(self) -> None:
        self.tray = QSystemTrayIcon(self)
        icon = (
            self.app_icon
            if (self.app_icon and not self.app_icon.isNull())
            else self.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon)
        )
        self.tray.setIcon(icon)
        menu = QMenu()
        show_act = QAction("Show / Hide", self)
        show_act.triggered.connect(self._toggle_visible)
        refresh_act = QAction("Refresh Exit IP", self)
        refresh_act.triggered.connect(lambda: self.refresh_exit(force=True))
        cdp_act = QAction("Sync CDP Tabs", self)
        cdp_act.triggered.connect(self.sync_cdp_tabs)
        restore_act = QAction("Restore All Defaults", self)
        restore_act.triggered.connect(self.restore_all)
        quit_act = QAction("Quit", self)
        quit_act.triggered.connect(QApplication.instance().quit)
        menu.addActions([show_act, refresh_act, cdp_act, restore_act, quit_act])
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(
            lambda reason: self._toggle_visible()
            if reason == QSystemTrayIcon.ActivationReason.Trigger
            else None
        )
        self.tray.show()

    def _set_checked_quiet(self, chk: QCheckBox, value: bool) -> None:
        chk.blockSignals(True)
        chk.setChecked(value)
        chk.blockSignals(False)

    def _sync_ui_from_system_state(self) -> None:
        self._set_checked_quiet(self.fw_chk, is_webrtc_firewall_enabled())

        pol = get_browser_policy_status()
        self._set_checked_quiet(self.policy_chk, any(pol.values()))
        self._update_policy_label(pol)

        self._set_checked_quiet(self.hosts_chk, is_hosts_blocker_enabled())
        self._set_checked_quiet(self.loc_chk, is_location_blocked())
        self._set_checked_quiet(self.startup_chk, is_startup_enabled())

        proxy_en, proxy_srv = get_system_proxy_status()
        if proxy_srv and not self.proxy_input.text():
            self.proxy_input.setText(proxy_srv)
        self._set_checked_quiet(self.sys_proxy_chk, proxy_en)

        self._update_details("Ready.")

    def _update_policy_label(self, pol: dict[str, bool] | None = None) -> None:
        pol = pol or get_browser_policy_status()
        parts = [f"{k}: {'ON' if v else 'OFF'}" for k, v in pol.items()]
        self.policy_status_lbl.setText("   Policy state -> " + " | ".join(parts))

    def _toggle_visible(self) -> None:
        if self.isVisible():
            self.hide()
        else:
            self.show()
            self.raise_()
            self.activateWindow()

    def closeEvent(self, event) -> None:
        event.ignore()
        self.hide()

    def refresh_exit(self, force: bool = False) -> None:
        if self.worker and self.worker.isRunning():
            return
        self.refresh_btn.setEnabled(False)
        self.log_lbl.setText("Querying exit IP...")
        proxy = self.proxy_input.text().strip() if self.use_lookup_proxy_chk.isChecked() else None
        self.worker = LookupWorker(self.detector, proxy=proxy or None, force=force)
        self.worker.succeeded.connect(self._on_lookup_ok)
        self.worker.failed.connect(self._on_lookup_err)
        self.worker.start()

    def _on_lookup_ok(self, info: ExitInfo, win_tz: str | None) -> None:
        self.refresh_btn.setEnabled(True)
        self.last_info = info
        self.last_win_tz = win_tz
        self.status_lbl.setText(f"{info.city}, {info.country_name} ({info.country_code}) — {info.ip}")
        self.tray.setToolTip(f"Veil | {info.country_code} | {info.ip}")

        locale = country_to_locale(info.country_code)
        coords = f"{info.lat:.4f}, {info.lon:.4f}" if (info.lat is not None and info.lon is not None) else "—"
        self.cdp_info_lbl.setText(f"Target Locale: {locale} | Coordinates: {coords}")

        msg = f"Detected via {info.provider} ({info.isp})."
        if self.tz_chk.isChecked():
            msg = self._apply_current_target()
        self._update_details(msg)

        self.sync_cdp_tabs(silent_if_none=True)

    def _on_lookup_err(self, err: str) -> None:
        self.refresh_btn.setEnabled(True)
        self.log_lbl.setText(f"Lookup error: {err}")

    def _on_tz_toggled(self, checked: bool) -> None:
        if checked and self.last_win_tz:
            self._update_details(self._apply_current_target())

    def _apply_current_target(self) -> str:
        if not self.last_win_tz:
            return "Could not map detected IANA timezone to a Windows timezone."
        try:
            active = apply_windows_tz(self.last_win_tz)
            return f"Windows timezone synced to: {active}"
        except Exception as exc:
            self._set_checked_quiet(self.tz_chk, False)
            return f"Timezone sync failed: {exc}"

    def _on_fw_toggled(self, checked: bool) -> None:
        try:
            if checked:
                enable_webrtc_firewall()
                self._update_details("Windows Firewall: Outbound STUN/TURN UDP blocked.")
            else:
                disable_webrtc_firewall()
                self._update_details("Windows Firewall: STUN/TURN UDP block removed.")
        except Exception as exc:
            self._set_checked_quiet(self.fw_chk, not checked)
            self._update_details(f"Firewall toggle failed: {exc}")

    def _on_policy_toggled(self, checked: bool) -> None:
        try:
            msg = enable_browser_policies() if checked else disable_browser_policies()
            self._update_policy_label()
            self._update_details(msg)
        except Exception as exc:
            self._set_checked_quiet(self.policy_chk, not checked)
            self._update_details(f"Policy update failed: {exc}")

    def _on_hosts_toggled(self, checked: bool) -> None:
        try:
            if checked:
                count = enable_hosts_blocker()
                self._update_details(f"System Hosts Blocker enabled ({count} tracker domains blocked + DNS flushed).")
            else:
                disable_hosts_blocker()
                self._update_details("System Hosts Blocker removed and DNS flushed.")
        except Exception as exc:
            self._set_checked_quiet(self.hosts_chk, not checked)
            self._update_details(f"Hosts blocker error: {exc}")

    def _on_loc_toggled(self, checked: bool) -> None:
        try:
            if checked:
                block_windows_location()
                self._update_details("Windows OS Location Service blocked (ConsentStore=Deny).")
            else:
                restored = restore_windows_location()
                self._update_details(f"Windows OS Location Service restored (ConsentStore={restored}).")
        except Exception as exc:
            self._set_checked_quiet(self.loc_chk, not checked)
            self._update_details(f"Location guard error: {exc}")

    def _on_startup_toggled(self, checked: bool) -> None:
        try:
            msg = enable_startup() if checked else disable_startup()
            self._update_details(msg)
        except Exception as exc:
            self._set_checked_quiet(self.startup_chk, not checked)
            self._update_details(f"Startup task error: {exc}")

    def _on_launch_cdp(self) -> None:
        try:
            launch_shielded_chrome()
            self._update_details("Launched Shielded Chrome (port 9222). Auto-syncing in 2s...")
            QTimer.singleShot(2000, lambda: self.sync_cdp_tabs(silent_if_none=False))
        except Exception as exc:
            self._update_details(f"Launch Chrome failed: {exc}")

    def sync_cdp_tabs(self, silent_if_none: bool = False) -> None:
        if not self.last_info:
            if not silent_if_none:
                self._update_details("Exit IP not detected yet.")
            return
        if self.cdp_worker and self.cdp_worker.isRunning():
            return
        self.cdp_worker = CDPSyncWorker(self.cdp_engine, self.last_info)
        self.cdp_worker.finished_sync.connect(
            lambda count, msg: self._update_details(msg) if (count > 0 or not silent_if_none) else None
        )
        self.cdp_worker.start()

    def _on_sys_proxy_toggled(self, checked: bool) -> None:
        try:
            if checked:
                applied = enable_system_proxy(self.proxy_input.text())
                self._update_details(f"Windows System Proxy enabled: {applied}")
            else:
                msg = restore_system_proxy()
                self._update_details(msg)
        except Exception as exc:
            self._set_checked_quiet(self.sys_proxy_chk, not checked)
            self._update_details(f"System proxy error: {exc}")

    def restore_all(self) -> None:
        notes: list[str] = []
        self._set_checked_quiet(self.tz_chk, False)

        try:
            restored = restore_original_tz()
            if restored:
                notes.append(f"TZ={restored}")
        except Exception as exc:
            notes.append(f"TZ err: {exc}")

        try:
            disable_webrtc_firewall()
            self._set_checked_quiet(self.fw_chk, False)
            notes.append("Firewall cleared")
        except Exception as exc:
            notes.append(f"FW err: {exc}")

        try:
            disable_browser_policies()
            self._set_checked_quiet(self.policy_chk, False)
            self._update_policy_label()
            notes.append("Policies cleared")
        except Exception as exc:
            notes.append(f"Policy err: {exc}")

        try:
            disable_hosts_blocker()
            self._set_checked_quiet(self.hosts_chk, False)
            notes.append("Hosts cleared")
        except Exception as exc:
            notes.append(f"Hosts err: {exc}")

        try:
            if is_location_blocked():
                restore_windows_location()
            self._set_checked_quiet(self.loc_chk, False)
            notes.append("Location restored")
        except Exception as exc:
            notes.append(f"Loc err: {exc}")

        if self.sys_proxy_chk.isChecked():
            try:
                restore_system_proxy()
                self._set_checked_quiet(self.sys_proxy_chk, False)
                notes.append("Proxy restored")
            except Exception as exc:
                notes.append(f"Proxy err: {exc}")

        self._update_details("Restored: " + " | ".join(notes))

    def _update_details(self, log_msg: str) -> None:
        iana = f"{self.last_info.iana_tz} ({self.last_info.utc_offset})" if self.last_info else "—"
        target = self.last_win_tz or "—"
        active = get_current_windows_tz()
        self.details_lbl.setText(
            f"IANA Timezone: {iana}\n"
            f"Windows TZ (Target): {target}\n"
            f"Windows TZ (Active): {active}"
        )
        self.log_lbl.setText(log_msg)


def main() -> None:
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setQuitOnLastWindowClosed(False)

    ico_path = resource_path("assets/veil.ico")
    app_icon = QIcon(str(ico_path)) if ico_path.exists() else None
    if app_icon and not app_icon.isNull():
        app.setWindowIcon(app_icon)

    app.setStyleSheet(
        "QWidget { background-color: #0f1419; color: #e5e7eb; font-family: 'Segoe UI'; }"
        "QGroupBox { border: 1px solid #263140; border-radius: 6px; margin-top: 8px; padding-top: 10px; font-weight: bold; }"
        "QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; color: #93c5fd; }"
        "QLineEdit { background-color: #1a222b; border: 1px solid #334155; padding: 6px; border-radius: 4px; }"
        "QPushButton { background-color: #1f2937; border: 1px solid #374151; padding: 6px 10px; border-radius: 4px; }"
        "QPushButton:hover { background-color: #374151; }"
    )
    win = VeilApp(app_icon=app_icon)
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()