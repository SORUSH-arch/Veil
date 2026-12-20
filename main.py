"""Veil desktop entry point (M1 hardened compatibility layer; full Win11 UI overhaul in M4)."""

from __future__ import annotations

import logging
import sys
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QCloseEvent, QIcon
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

from core.backend import PrivilegedBackend
from core.cdp_engine import (
    CDPEngine,
    country_to_locale,
    launch_shielded_chrome_pipe,
)
from core.config_store import ConfigStore, UserConfig
from core.executor import TaskExecutor
from core.ip_detector import ExitInfo, ExitIPDetector
from core.ipc_client import create_backend
from core.net_events import HybridNetworkMonitor, get_active_default_adapter_key
from core.paths import get_user_config_file, resource_path
from core.single_instance import SingleInstanceMutex
from core.sys_utils import is_admin
from core.user_startup import (
    disable_user_startup,
    enable_user_startup,
    is_user_startup_enabled,
)
from core.win_proxy import (
    enable_system_proxy,
    get_system_proxy_status,
    restore_system_proxy,
    wininet_to_url_proxy,
)
from core.win_timezone import get_current_windows_tz, iana_to_windows_tz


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


class VeilApp(QWidget):
    def __init__(
        self,
        app_icon: QIcon | None = None,
        *,
        backend: PrivilegedBackend | None = None,
        config_store: ConfigStore | None = None,
    ) -> None:
        super().__init__()
        self.app_icon = app_icon
        self.setWindowTitle("Veil — System Privacy Shield v2.0-dev")
        if self.app_icon and not self.app_icon.isNull():
            self.setWindowIcon(self.app_icon)
        self.setMinimumWidth(495)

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
        self._shutting_down = False

        self._build_ui()
        self._build_tray()
        self._apply_config_to_ui()
        self._sync_ui_from_system_state_async()

        self.net_monitor = HybridNetworkMonitor(
            lambda _reason: QTimer.singleShot(0, lambda: self.refresh_exit(force=True)),
            proxy_mode=self.config.use_lookup_proxy,
            enable_os_hooks=True,
        )
        self.net_monitor.start()

        self.poll_timer = QTimer(self)
        self.poll_timer.setInterval(120_000)
        self.poll_timer.timeout.connect(lambda: self.refresh_exit(force=False))
        self.poll_timer.start()

        self.refresh_exit(force=True)

    def _make_plain_label(self, text: str = "") -> QLabel:
        lbl = QLabel(text)
        lbl.setTextFormat(Qt.TextFormat.PlainText)
        return lbl

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        admin_yes = is_admin()
        admin_state = "Admin: YES" if admin_yes else "Admin: NO (run elevated or start VeilService)"
        self.admin_lbl = self._make_plain_label(admin_state)
        self.admin_lbl.setStyleSheet(
            "color: #34d399; font-weight: bold;"
            if admin_yes
            else "color: #f87171; font-weight: bold;"
        )
        layout.addWidget(self.admin_lbl)

        self.status_lbl = self._make_plain_label("Detecting exit IP...")
        self.status_lbl.setStyleSheet("font-size: 14px; font-weight: bold;")
        layout.addWidget(self.status_lbl)

        self.details_lbl = self._make_plain_label("")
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

        self.policy_chk = QCheckBox("Enforce Browser Privacy Policies (Chrome, Edge, Brave && FF)")
        self.policy_chk.toggled.connect(self._on_policy_toggled)
        mod_layout.addWidget(self.policy_chk)

        self.policy_status_lbl = self._make_plain_label("")
        self.policy_status_lbl.setStyleSheet("color: #9ca3af; font-size: 11px;")
        mod_layout.addWidget(self.policy_status_lbl)

        self.hosts_chk = QCheckBox("Block Ads, Trackers && Telemetry (System Hosts + DNS Flush)")
        self.hosts_chk.toggled.connect(self._on_hosts_toggled)
        mod_layout.addWidget(self.hosts_chk)

        self.loc_chk = QCheckBox("Block Windows OS Location Service (Prevent Wi-Fi/GPS Leaks)")
        self.loc_chk.toggled.connect(self._on_loc_toggled)
        mod_layout.addWidget(self.loc_chk)

        self.startup_chk = QCheckBox("Start Veil Tray at Windows logon (Unprivileged)")
        self.startup_chk.toggled.connect(self._on_startup_toggled)
        mod_layout.addWidget(self.startup_chk)

        layout.addWidget(mod_box)

        # --- Browser Deep Engine (CDP) ---
        cdp_box = QGroupBox("Browser Deep Engine (CDP — TZ, Locale, Geo && Masks)")
        cdp_layout = QVBoxLayout(cdp_box)
        cdp_layout.setSpacing(6)

        self.cdp_info_lbl = self._make_plain_label("Target Locale: — | Coordinates: —")
        self.cdp_info_lbl.setStyleSheet("color: #9ca3af; font-size: 11px;")
        cdp_layout.addWidget(self.cdp_info_lbl)

        cdp_btn_row = QHBoxLayout()
        self.launch_cdp_btn = QPushButton("Launch Shielded Chrome (CDP Pipe)")
        self.launch_cdp_btn.clicked.connect(self._on_launch_cdp)
        self.sync_cdp_btn = QPushButton("Sync CDP Tabs Now")
        self.sync_cdp_btn.clicked.connect(lambda: self.sync_cdp_tabs(silent_if_none=False))
        cdp_btn_row.addWidget(self.launch_cdp_btn)
        cdp_btn_row.addWidget(self.sync_cdp_btn)
        cdp_layout.addLayout(cdp_btn_row)

        layout.addWidget(cdp_box)

        # --- Proxy Controls ---
        proxy_box = QGroupBox("Proxy (Optional — Leave off if using TUN VPN)")
        proxy_layout = QVBoxLayout(proxy_box)
        proxy_layout.setSpacing(6)

        self.proxy_input = QLineEdit()
        self.proxy_input.setPlaceholderText(
            "e.g. socks5://127.0.0.1:10808 or http://127.0.0.1:10809"
        )
        self.proxy_input.editingFinished.connect(self._save_user_config)
        proxy_layout.addWidget(self.proxy_input)

        self.use_lookup_proxy_chk = QCheckBox("Use proxy above for Exit IP lookup")
        self.use_lookup_proxy_chk.toggled.connect(lambda _: self._save_user_config())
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

        self.log_lbl = self._make_plain_label("")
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
        self.tray_menu = QMenu(self)
        show_act = QAction("Show / Hide", self)
        show_act.triggered.connect(self._toggle_visible)
        refresh_act = QAction("Refresh Exit IP", self)
        refresh_act.triggered.connect(lambda: self.refresh_exit(force=True))
        cdp_act = QAction("Sync CDP Tabs", self)
        cdp_act.triggered.connect(lambda: self.sync_cdp_tabs(silent_if_none=False))
        restore_act = QAction("Restore All Defaults", self)
        restore_act.triggered.connect(self.restore_all)
        quit_act = QAction("Quit", self)
        quit_act.triggered.connect(self.shutdown_and_quit)
        self.tray_menu.addActions([show_act, refresh_act, cdp_act, restore_act, quit_act])
        self.tray.setContextMenu(self.tray_menu)
        self.tray.activated.connect(
            lambda reason: (
                self._toggle_visible()
                if reason == QSystemTrayIcon.ActivationReason.Trigger
                else None
            )
        )
        self.tray.show()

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

    def _set_checked_quiet(self, chk: QCheckBox, value: bool) -> None:
        chk.blockSignals(True)
        chk.setChecked(value)
        chk.blockSignals(False)

    def _apply_config_to_ui(self) -> None:
        self._set_checked_quiet(self.tz_chk, self.config.auto_sync_tz)
        self._set_checked_quiet(self.use_lookup_proxy_chk, self.config.use_lookup_proxy)
        if self.config.proxy_url:
            self.proxy_input.setText(self.config.proxy_url)

    def _save_user_config(self) -> None:
        self.config.auto_sync_tz = self.tz_chk.isChecked()
        self.config.use_lookup_proxy = self.use_lookup_proxy_chk.isChecked()
        self.config.proxy_url = self.proxy_input.text().strip()
        if hasattr(self, "net_monitor"):
            self.net_monitor.set_proxy_mode(self.config.use_lookup_proxy)
        try:
            self.config_store.save(self.config)
        except OSError as exc:
            logging.getLogger(__name__).warning("Failed to persist user config: %s", exc)

    def _sync_ui_from_system_state_async(self) -> None:
        def _probe() -> dict[str, Any]:
            status = self.backend.get_status()
            proxy_en, proxy_srv = get_system_proxy_status()
            status["proxy_enabled"] = proxy_en
            status["proxy_server_url"] = wininet_to_url_proxy(proxy_srv)
            status["user_startup"] = is_user_startup_enabled()
            return status

        def _apply(res: Any, err: Exception | None) -> None:
            if err is not None or not isinstance(res, dict):
                self._update_details(f"State probe error: {err}")
                return
            self._set_checked_quiet(self.fw_chk, bool(res.get("webrtc_firewall")))
            pol = res.get("browser_policies") or {}
            self._set_checked_quiet(self.policy_chk, any(pol.values()))
            self._update_policy_label(pol)
            self._set_checked_quiet(self.hosts_chk, bool(res.get("hosts_blocker")))
            self._set_checked_quiet(self.loc_chk, bool(res.get("location_blocked")))
            self._set_checked_quiet(self.startup_chk, bool(res.get("user_startup")))

            proxy_url = str(res.get("proxy_server_url") or "")
            if proxy_url and not self.proxy_input.text().strip():
                self.proxy_input.setText(proxy_url)
            self._set_checked_quiet(self.sys_proxy_chk, bool(res.get("proxy_enabled")))
            self._update_details("Ready.", active_tz=str(res.get("active_tz") or "Unknown"))

        self._run_bg_op(_probe, _apply)

    def _update_policy_label(self, pol: dict[str, bool]) -> None:
        parts = [f"{k}: {'ON' if v else 'OFF'}" for k, v in pol.items()]
        self.policy_status_lbl.setText("   Policy state -> " + " | ".join(parts))

    def _toggle_visible(self) -> None:
        if self.isVisible():
            self.hide()
        else:
            self.show()
            self.raise_()
            self.activateWindow()

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._shutting_down:
            event.accept()
            return
        event.ignore()
        self.hide()

    def shutdown_and_quit(self) -> None:
        self._shutting_down = True
        self.poll_timer.stop()
        self.net_monitor.stop()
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

    def refresh_exit(self, force: bool = False) -> None:
        if self.worker and self.worker.isRunning():
            return
        self.refresh_btn.setEnabled(False)
        self.log_lbl.setText("Querying exit IP...")
        raw_proxy = self.proxy_input.text().strip()
        proxy = wininet_to_url_proxy(raw_proxy) if self.use_lookup_proxy_chk.isChecked() else None
        self.worker = LookupWorker(self.detector, proxy=proxy or None, force=force, parent=self)
        self.worker.succeeded.connect(self._on_lookup_ok)
        self.worker.failed.connect(self._on_lookup_err)
        self.worker.start()

    def _on_lookup_ok(self, info: ExitInfo, win_tz: str | None) -> None:
        self.refresh_btn.setEnabled(True)
        ip_changed = self.last_info is None or self.last_info.ip != info.ip
        self.last_info = info
        self.last_win_tz = win_tz
        self.status_lbl.setText(
            f"{info.city}, {info.country_name} ({info.country_code}) — {info.ip}"
        )
        self.tray.setToolTip(f"Veil | {info.country_code} | {info.ip}")

        locale = country_to_locale(info.country_code)
        coords = (
            f"{info.lat:.4f}, {info.lon:.4f}"
            if (info.lat is not None and info.lon is not None)
            else "—"
        )
        self.cdp_info_lbl.setText(f"Target Locale: {locale} | Coordinates: {coords}")

        msg = f"Detected via {info.provider} ({info.isp})."
        if self.tz_chk.isChecked() and win_tz:
            self._sync_timezone_async(win_tz)
        else:
            self._update_details(msg)

        if ip_changed:
            self._run_bg_op(self.backend.flush_dns, lambda _r, _e: None)
            self.sync_cdp_tabs(silent_if_none=True)

    def _on_lookup_err(self, err: str) -> None:
        self.refresh_btn.setEnabled(True)
        self.log_lbl.setText(f"Lookup error: {err}")

    def _sync_timezone_async(self, win_tz: str) -> None:
        def _apply(res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.tz_chk, False)
                self._save_user_config()
                self._update_details(f"Timezone sync failed: {err}")
                return
            active = str(res.get("active_tz", "")) if isinstance(res, dict) else ""
            self._update_details(f"Windows timezone synced to: {active}", active_tz=active)

        self._run_bg_op(lambda: self.backend.sync_timezone(win_tz), _apply)

    def _on_tz_toggled(self, checked: bool) -> None:
        self._save_user_config()
        if checked and self.last_win_tz:
            self._sync_timezone_async(self.last_win_tz)

    def _on_fw_toggled(self, checked: bool) -> None:
        def _done(_res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.fw_chk, not checked)
                self._update_details(f"Firewall toggle failed: {err}")
                return
            msg = (
                "Windows Firewall: Outbound STUN/TURN UDP blocked."
                if checked
                else "Windows Firewall: STUN/TURN UDP block removed."
            )
            self._update_details(msg)

        self._run_bg_op(lambda: self.backend.set_webrtc_udp_block(checked), _done)

    def _on_policy_toggled(self, checked: bool) -> None:
        def _op() -> tuple[dict[str, Any], dict[str, bool]]:
            res = self.backend.set_browser_policies(
                checked,
                {
                    "disable_doh": self.config.browser_doh_disable,
                    "disable_quic": self.config.browser_quic_disable,
                    "block_geolocation": self.config.browser_geo_block,
                    "disable_telemetry": self.config.browser_telemetry_disable,
                },
            )
            pol = self.backend.get_status().get("browser_policies") or {}
            return res, pol

        def _done(res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.policy_chk, not checked)
                self._update_details(f"Policy update failed: {err}")
                return
            op_res, pol = res
            self._update_policy_label(pol)
            self._update_details(str(op_res.get("message", "Policies updated.")))

        self._run_bg_op(_op, _done)

    def _on_hosts_toggled(self, checked: bool) -> None:
        def _done(res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.hosts_chk, not checked)
                self._update_details(f"Hosts blocker error: {err}")
                return
            if checked:
                count = res.get("domain_count", 0) if isinstance(res, dict) else 0
                self._update_details(
                    f"System Hosts Blocker enabled ({count} domains blocked IPv4+IPv6 + DNS flush)."
                )
            else:
                self._update_details("System Hosts Blocker removed and DNS flushed.")

        self._run_bg_op(lambda: self.backend.set_hosts_blocker(checked), _done)

    def _on_loc_toggled(self, checked: bool) -> None:
        def _done(res: Any, err: Exception | None) -> None:
            if err is not None:
                self._set_checked_quiet(self.loc_chk, not checked)
                self._update_details(f"Location guard error: {err}")
                return
            if checked:
                self._update_details(
                    "Windows OS Location Service blocked (ConsentStore=Deny + DisableLocation=1)."
                )
            else:
                restored = res.get("restored") if isinstance(res, dict) else None
                self._update_details(f"Windows OS Location Service restored ({restored}).")

        self._run_bg_op(lambda: self.backend.set_location_guard(checked), _done)

    def _on_startup_toggled(self, checked: bool) -> None:
        try:
            msg = (
                enable_user_startup(minimized=self.config.start_minimized)
                if checked
                else disable_user_startup()
            )
            self._update_details(msg)
        except Exception as exc:
            self._set_checked_quiet(self.startup_chk, not checked)
            self._update_details(f"Startup setting error: {exc}")

    def _on_launch_cdp(self) -> None:
        try:
            lang = (
                country_to_locale(self.last_info.country_code)
                if (self.last_info and self.config.align_cdp_locale)
                else None
            )
            _exe, transport = launch_shielded_chrome_pipe(lang=lang)
            attached = self.cdp_engine.attach_transport(transport)
            if attached:
                self._update_details("Launched Shielded Chrome (CDP Pipe). Syncing...")
                if self.last_info:
                    self.sync_cdp_tabs(silent_if_none=False)
            else:
                self._update_details("Launched Chrome, but CDP pipe did not attach.")
        except Exception as exc:
            self._update_details(f"Launch Chrome failed: {exc}")

    def sync_cdp_tabs(self, silent_if_none: bool = False) -> None:
        if not self.last_info:
            if not silent_if_none:
                self._update_details("Exit IP not detected yet.")
            return
        if self.cdp_worker and self.cdp_worker.isRunning():
            return
        self.cdp_worker = CDPSyncWorker(self.cdp_engine, self.last_info, parent=self)
        self.cdp_worker.finished_sync.connect(
            lambda count, msg: (
                self._update_details(msg) if (count > 0 or not silent_if_none) else None
            )
        )
        self.cdp_worker.start()

    def _on_sys_proxy_toggled(self, checked: bool) -> None:
        try:
            if checked:
                applied = enable_system_proxy(self.proxy_input.text())
                self._save_user_config()
                self._update_details(f"Windows System Proxy enabled: {applied}")
            else:
                msg = restore_system_proxy()
                self._update_details(msg)
        except Exception as exc:
            self._set_checked_quiet(self.sys_proxy_chk, not checked)
            self._update_details(f"System proxy error: {exc}")

    def restore_all(self) -> None:
        def _op() -> dict[str, Any]:
            res = self.backend.restore_all_defaults()
            notes = list(res.get("notes") or [])
            errors = list(res.get("errors") or [])
            try:
                proxy_msg = restore_system_proxy()
                if "Restored" in proxy_msg:
                    notes.append("Proxy restored")
            except Exception as exc:
                errors.append(f"Proxy: {exc}")
            return {"notes": notes, "errors": errors}

        def _done(res: Any, err: Exception | None) -> None:
            if err is not None:
                self._update_details(f"Restore failed: {err}")
                return
            self._set_checked_quiet(self.tz_chk, False)
            self._save_user_config()
            self._sync_ui_from_system_state_async()
            notes = res.get("notes") or []
            errors = res.get("errors") or []
            parts = notes + [f"ERR({e})" for e in errors]
            self._update_details("Restored: " + (" | ".join(parts) if parts else "nothing to undo"))

        self._run_bg_op(_op, _done)

    def _update_details(self, log_msg: str, *, active_tz: str | None = None) -> None:
        iana = f"{self.last_info.iana_tz} ({self.last_info.utc_offset})" if self.last_info else "—"
        target = self.last_win_tz or "—"
        if active_tz is None:
            try:
                active = get_current_windows_tz()
            except Exception:
                active = "Unavailable"
        else:
            active = active_tz
        self.details_lbl.setText(
            f"IANA Timezone: {iana}\nWindows TZ (Target): {target}\nWindows TZ (Active): {active}"
        )
        self.log_lbl.setText(log_msg)


def main() -> None:
    mutex = SingleInstanceMutex()
    if not mutex.acquire():
        sys.exit(0)

    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setQuitOnLastWindowClosed(False)

    ico_path = resource_path("assets/veil.ico")
    app_icon = QIcon(str(ico_path)) if ico_path.exists() else None
    if app_icon and not app_icon.isNull():
        app.setWindowIcon(app_icon)

    app.setStyleSheet(
        "QWidget { background-color: #0f1419; color: #e5e7eb; font-family: 'Segoe UI'; }"
        "QGroupBox { border: 1px solid #263140; border-radius: 6px; margin-top: 8px; "
        "padding-top: 10px; font-weight: bold; }"
        "QGroupBox::title { subcontrol-origin: margin; left: 10px; "
        "padding: 0 4px; color: #93c5fd; }"
        "QLineEdit { background-color: #1a222b; border: 1px solid #334155; padding: 6px; "
        "border-radius: 4px; }"
        "QPushButton { background-color: #1f2937; border: 1px solid #374151; padding: 6px 10px; "
        "border-radius: 4px; }"
        "QPushButton:hover { background-color: #374151; }"
    )
    win = VeilApp(app_icon=app_icon)
    app.aboutToQuit.connect(win.net_monitor.stop)
    app.aboutToQuit.connect(win.cdp_engine.close)
    app.aboutToQuit.connect(mutex.release)
    if "--minimized" not in sys.argv[1:]:
        win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
