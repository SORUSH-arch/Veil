"""Built-in Veil VPN control panel (simplified 1-click Dual-Engine UX: Unlimited WARP + Firefox)."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from core.vpn.bridge import generate_worker_js
from core.vpn.models import VpnEngineId, VpnLocation, VpnRuntimeStatus
from ui.widgets import plain_label


def _format_bytes(num: int) -> str:
    if num < 1024:
        return f"{num} B"
    if num < 1024 * 1024:
        return f"{num / 1024:.1f} KB"
    if num < 1024 * 1024 * 1024:
        return f"{num / (1024 * 1024):.1f} MB"
    return f"{num / (1024 * 1024 * 1024):.2f} GB"


class VpnControlPanel(QScrollArea):
    """Clean, 1-click Built-in VPN tab for Windows, Linux, and macOS."""

    connect_requested = Signal()
    disconnect_requested = Signal()
    engine_changed = Signal(str)
    probe_speeds_requested = Signal()
    signin_firefox_requested = Signal()
    rescan_firefox_requested = Signal()
    import_token_requested = Signal(str)
    share_phone_requested = Signal()
    signout_requested = Signal()
    test_bridge_requested = Signal(str)
    settings_changed = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWidgetResizable(True)
        self._selected_engine: VpnEngineId = "warp_unlimited"
        self._current_state = "disconnected"
        self._build_ui()

    def _build_ui(self) -> None:
        container = QWidget(self)
        layout = QVBoxLayout(container)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(6)

        # --- 1. Top 2-Engine Segmented Selector ---
        engine_bar = QFrame(container)
        engine_bar.setFrameShape(QFrame.Shape.StyledPanel)
        engine_row = QHBoxLayout(engine_bar)
        engine_row.setContentsMargins(6, 5, 6, 5)
        engine_row.setSpacing(6)

        self.engine_warp_btn = QPushButton("⚡ Free Unlimited (1-Click)", engine_bar)
        self.engine_warp_btn.setCheckable(True)
        self.engine_warp_btn.setChecked(True)
        self.engine_warp_btn.setMinimumHeight(30)
        self.engine_warp_btn.setToolTip(
            "Cloudflare WARP MASQUE: unlimited bandwidth, zero login, automatic HTTP/2 fallback."
        )
        self.engine_warp_btn.clicked.connect(lambda: self._on_engine_clicked("warp_unlimited"))

        self.engine_firefox_btn = QPushButton("🦊 Firefox VPN (Choose Country)", engine_bar)
        self.engine_firefox_btn.setCheckable(True)
        self.engine_firefox_btn.setChecked(False)
        self.engine_firefox_btn.setMinimumHeight(30)
        self.engine_firefox_btn.setToolTip(
            "Mozilla Firefox VPN: choose exit country (50 GB/mo free Mozilla account)."
        )
        self.engine_firefox_btn.clicked.connect(lambda: self._on_engine_clicked("firefox_vpn"))

        engine_row.addWidget(self.engine_warp_btn, 1)
        engine_row.addWidget(self.engine_firefox_btn, 1)
        layout.addWidget(engine_bar)

        # --- 2. Streamlined Hero Connection Card ---
        hero = QFrame(container)
        hero.setFrameShape(QFrame.Shape.StyledPanel)
        hero_layout = QVBoxLayout(hero)
        hero_layout.setContentsMargins(10, 8, 10, 8)
        hero_layout.setSpacing(6)

        top_row = QHBoxLayout()
        status_col = QVBoxLayout()
        status_col.setSpacing(2)
        self.status_title_lbl = plain_label("Free Unlimited VPN — Ready", bold=True, parent=hero)
        self.status_title_lbl.setStyleSheet("font-size: 11pt; font-weight: 700;")
        self.status_detail_lbl = plain_label(
            "1-click Cloudflare WARP MASQUE • Zero login • Kill Switch & Tracker Blocker.",
            parent=hero,
        )
        self.status_detail_lbl.setWordWrap(True)
        status_col.addWidget(self.status_title_lbl)
        status_col.addWidget(self.status_detail_lbl)
        top_row.addLayout(status_col, 1)

        self.connect_btn = QPushButton("Connect VPN", hero)
        self.connect_btn.setProperty("primary", True)
        self.connect_btn.setMinimumWidth(148)
        self.connect_btn.setMinimumHeight(36)
        self.connect_btn.setAccessibleName("Connect or disconnect built-in Veil VPN")
        self.connect_btn.clicked.connect(self._on_power_clicked)
        top_row.addWidget(self.connect_btn)
        hero_layout.addLayout(top_row)

        self.traffic_lbl = plain_label(
            "Transfer: ↑ 0 B  ↓ 0 B  |  Blocked trackers: 0", parent=hero
        )
        hero_layout.addWidget(self.traffic_lbl)

        self.unlimited_badge_lbl = plain_label(
            "∞ Unlimited Free Bandwidth  •  No Account Needed  •  Post-Quantum MASQUE",
            parent=hero,
        )
        self.unlimited_badge_lbl.setStyleSheet("color: #2e8b57; font-weight: 600;")
        hero_layout.addWidget(self.unlimited_badge_lbl)

        self.quota_widget = QWidget(hero)
        quota_row = QHBoxLayout(self.quota_widget)
        quota_row.setContentsMargins(0, 0, 0, 0)
        quota_row.setSpacing(6)
        self.quota_lbl = plain_label("Monthly Free Quota: — / 50.0 GB", parent=self.quota_widget)
        self.quota_bar = QProgressBar(self.quota_widget)
        self.quota_bar.setRange(0, 100)
        self.quota_bar.setValue(0)
        self.quota_bar.setTextVisible(True)
        self.quota_bar.setMaximumHeight(16)
        quota_row.addWidget(self.quota_lbl)
        quota_row.addWidget(self.quota_bar, 1)
        hero_layout.addWidget(self.quota_widget)

        self.feedback_lbl = plain_label("", parent=hero)
        self.feedback_lbl.setWordWrap(True)
        self.feedback_lbl.setVisible(False)
        hero_layout.addWidget(self.feedback_lbl)
        layout.addWidget(hero)

        # --- 3. Single Merged Protection Toggle (Always Clean & Visible) ---
        prot_bar = QFrame(container)
        prot_bar.setFrameShape(QFrame.Shape.StyledPanel)
        prot_row = QHBoxLayout(prot_bar)
        prot_row.setContentsMargins(10, 6, 10, 6)
        self.zero_leak_chk = QCheckBox(
            "Zero-Leak Protection (Auto Kill Switch + IPv6 Guard + Tracker Blocker)", prot_bar
        )
        self.zero_leak_chk.setChecked(True)
        self.zero_leak_chk.toggled.connect(self._on_zero_leak_toggled)
        prot_row.addWidget(self.zero_leak_chk)
        layout.addWidget(prot_bar)

        # --- 4. Contextual Firefox VPN Card (Hidden in Unlimited WARP Mode) ---
        self.firefox_section = QGroupBox("Firefox VPN — Exit Country && Account", container)
        ff_layout = QVBoxLayout(self.firefox_section)
        ff_layout.setContentsMargins(8, 6, 8, 6)
        ff_layout.setSpacing(6)

        loc_row = QHBoxLayout()
        loc_lbl = QLabel("&Exit Location:", self.firefox_section)
        self.location_combo = QComboBox(self.firefox_section)
        loc_lbl.setBuddy(self.location_combo)
        self.location_combo.setAccessibleName("Select built-in VPN exit location")
        self.location_combo.currentIndexChanged.connect(lambda _: self.settings_changed.emit())
        self.probe_btn = QPushButton("Test Speeds", self.firefox_section)
        self.probe_btn.clicked.connect(self.probe_speeds_requested.emit)
        loc_row.addWidget(loc_lbl)
        loc_row.addWidget(self.location_combo, 1)
        loc_row.addWidget(self.probe_btn)
        ff_layout.addLayout(loc_row)

        self.account_lbl = plain_label(
            "Account: Not signed in (sign in to Firefox or below)", parent=self.firefox_section
        )
        self.account_lbl.setWordWrap(True)
        ff_layout.addWidget(self.account_lbl)

        acct_btns = QHBoxLayout()
        self.signin_btn = QPushButton("Sign in with Mozilla", self.firefox_section)
        self.signin_btn.setProperty("primary", True)
        self.signin_btn.clicked.connect(self.signin_firefox_requested.emit)
        self.rescan_btn = QPushButton("Detect Firefox", self.firefox_section)
        self.rescan_btn.clicked.connect(self.rescan_firefox_requested.emit)
        self.share_phone_btn = QPushButton("Share to Phone", self.firefox_section)
        self.share_phone_btn.setToolTip(
            "Copy a 1-tap pairing code (Mozilla session + Bridge) for Veil Android."
        )
        self.share_phone_btn.clicked.connect(self.share_phone_requested.emit)
        self.signout_btn = QPushButton("Sign Out", self.firefox_section)
        self.signout_btn.clicked.connect(self.signout_requested.emit)
        for btn in (self.signin_btn, self.rescan_btn, self.share_phone_btn, self.signout_btn):
            acct_btns.addWidget(btn)
        ff_layout.addLayout(acct_btns)
        layout.addWidget(self.firefox_section)

        # --- 5. Single Collapsible Advanced Options Drawer (Collapsed by Default) ---
        self.advanced_toggle_btn = QPushButton("▸ Advanced Options", container)
        self.advanced_toggle_btn.setCheckable(True)
        self.advanced_toggle_btn.setChecked(False)
        self.advanced_toggle_btn.setStyleSheet("text-align: left; padding: 5px 8px;")
        self.advanced_toggle_btn.toggled.connect(self._on_advanced_toggled)
        layout.addWidget(self.advanced_toggle_btn)

        self.advanced_box = QGroupBox("Advanced VPN Settings", container)
        adv_layout = QVBoxLayout(self.advanced_box)
        adv_layout.setContentsMargins(8, 6, 8, 6)
        adv_layout.setSpacing(6)

        mode_row = QHBoxLayout()
        mode_lbl = QLabel("&Mode:", self.advanced_box)
        self.mode_combo = QComboBox(self.advanced_box)
        mode_lbl.setBuddy(self.mode_combo)
        self.mode_combo.addItem("Whole-System VPN (TUN + Auto Kill Switch)", "whole_system")
        self.mode_combo.addItem("Local Proxy Only (SOCKS5 + HTTP, no admin)", "proxy_only")
        self.mode_combo.currentIndexChanged.connect(lambda _: self.settings_changed.emit())
        port_lbl = QLabel("Port:", self.advanced_box)
        self.port_spin = QSpinBox(self.advanced_box)
        self.port_spin.setRange(1024, 65535)
        self.port_spin.setValue(1080)
        self.port_spin.valueChanged.connect(lambda _: self.settings_changed.emit())
        mode_row.addWidget(mode_lbl)
        mode_row.addWidget(self.mode_combo, 1)
        mode_row.addWidget(port_lbl)
        mode_row.addWidget(self.port_spin)
        adv_layout.addLayout(mode_row)

        proxy_row = QHBoxLayout()
        self.proxy_addr_lbl = plain_label("Proxy: 127.0.0.1:1080", parent=self.advanced_box)
        self.copy_proxy_btn = QPushButton("Copy Proxy", self.advanced_box)
        self.copy_proxy_btn.clicked.connect(self._on_copy_proxy)
        self.share_lan_chk = QCheckBox(
            "Share Proxy on LAN (0.0.0.0 — for phone/TV)", self.advanced_box
        )
        self.share_lan_chk.toggled.connect(lambda _: self.settings_changed.emit())
        proxy_row.addWidget(self.proxy_addr_lbl)
        proxy_row.addWidget(self.copy_proxy_btn)
        proxy_row.addWidget(self.share_lan_chk, 1)
        adv_layout.addLayout(proxy_row)

        toggles_row = QHBoxLayout()
        self.auto_ks_chk = QCheckBox("Auto Kill Switch && IPv6 Guard", self.advanced_box)
        self.auto_ks_chk.setChecked(True)
        self.auto_ks_chk.toggled.connect(self._on_granular_protection_toggled)
        self.block_trackers_chk = QCheckBox("Block Trackers in Tunnel DNS", self.advanced_box)
        self.block_trackers_chk.setChecked(True)
        self.block_trackers_chk.toggled.connect(self._on_granular_protection_toggled)
        self.masque_udp_chk = QCheckBox("Calls / WebRTC UDP", self.advanced_box)
        self.masque_udp_chk.setChecked(True)
        self.masque_udp_chk.toggled.connect(lambda _: self.settings_changed.emit())
        toggles_row.addWidget(self.auto_ks_chk)
        toggles_row.addWidget(self.block_trackers_chk)
        toggles_row.addWidget(self.masque_udp_chk)
        adv_layout.addLayout(toggles_row)

        warp_row = QHBoxLayout()
        self.warp_http2_chk = QCheckBox("WARP: Force TCP (HTTP/2)", self.advanced_box)
        self.warp_http2_chk.setToolTip(
            "Use TCP/443 HTTP/2 MASQUE immediately if your ISP blocks UDP/QUIC."
        )
        self.warp_http2_chk.toggled.connect(lambda _: self.settings_changed.emit())
        warp_ep_lbl = QLabel("Custom WARP Endpoint:", self.advanced_box)
        self.warp_endpoint_input = QLineEdit(self.advanced_box)
        warp_ep_lbl.setBuddy(self.warp_endpoint_input)
        self.warp_endpoint_input.setPlaceholderText("Optional IP or IP:port (auto if blank)")
        self.warp_endpoint_input.editingFinished.connect(self.settings_changed.emit)
        warp_row.addWidget(self.warp_http2_chk)
        warp_row.addWidget(warp_ep_lbl)
        warp_row.addWidget(self.warp_endpoint_input, 1)
        adv_layout.addLayout(warp_row)

        bypass_lbl = QLabel(
            "Direct &Bypass Domains (comma-separated, skip VPN):", self.advanced_box
        )
        self.bypass_input = QLineEdit(self.advanced_box)
        bypass_lbl.setBuddy(self.bypass_input)
        self.bypass_input.setPlaceholderText("e.g. bank.local, .ir, intranet.company.com")
        self.bypass_input.editingFinished.connect(self.settings_changed.emit)
        adv_layout.addWidget(bypass_lbl)
        adv_layout.addWidget(self.bypass_input)

        bridge_lbl = QLabel(
            "Optional Cloudflare Worker &Bridge (Firefox VPN on blocked networks):",
            self.advanced_box,
        )
        bridge_row = QHBoxLayout()
        self.bridge_input = QLineEdit(self.advanced_box)
        bridge_lbl.setBuddy(self.bridge_input)
        self.bridge_input.setPlaceholderText("https://<worker>.<account>.workers.dev/<secret-key>")
        self.bridge_input.editingFinished.connect(self.settings_changed.emit)
        self.test_bridge_btn = QPushButton("Test Bridge", self.advanced_box)
        self.test_bridge_btn.clicked.connect(
            lambda: self.test_bridge_requested.emit(self.bridge_input.text().strip())
        )
        self.copy_worker_btn = QPushButton("Copy Worker Code", self.advanced_box)
        self.copy_worker_btn.clicked.connect(self._on_copy_worker_code)
        bridge_row.addWidget(self.bridge_input, 1)
        bridge_row.addWidget(self.test_bridge_btn)
        bridge_row.addWidget(self.copy_worker_btn)
        adv_layout.addWidget(bridge_lbl)
        adv_layout.addLayout(bridge_row)

        self.bridge_status_lbl = plain_label("", parent=self.advanced_box)
        self.bridge_status_lbl.setVisible(False)
        adv_layout.addWidget(self.bridge_status_lbl)

        token_row = QHBoxLayout()
        self.import_token_btn = QPushButton("Paste Mozilla Token...", self.advanced_box)
        self.import_token_btn.clicked.connect(self._on_import_token)
        token_row.addWidget(self.import_token_btn)
        token_row.addStretch(1)
        adv_layout.addLayout(token_row)

        self.advanced_box.setVisible(False)
        layout.addWidget(self.advanced_box)
        layout.addStretch(1)

        self.populate_locations([])
        self._apply_engine_visibility()
        self.setWidget(container)

    def _on_engine_clicked(self, engine: VpnEngineId) -> None:
        self.set_engine(engine, emit_signals=True)

    def set_engine(self, engine: str, *, emit_signals: bool = False) -> None:
        normalized: VpnEngineId = "firefox_vpn" if engine == "firefox_vpn" else "warp_unlimited"
        self._selected_engine = normalized
        self.engine_warp_btn.blockSignals(True)
        self.engine_firefox_btn.blockSignals(True)
        self.engine_warp_btn.setChecked(normalized == "warp_unlimited")
        self.engine_firefox_btn.setChecked(normalized == "firefox_vpn")
        self.engine_warp_btn.blockSignals(False)
        self.engine_firefox_btn.blockSignals(False)
        self._apply_engine_visibility()
        if self._current_state == "disconnected":
            self._refresh_disconnected_copy()
        if emit_signals:
            self.engine_changed.emit(normalized)
            self.settings_changed.emit()

    def selected_engine(self) -> VpnEngineId:
        return self._selected_engine

    def _apply_engine_visibility(self) -> None:
        is_warp = self._selected_engine == "warp_unlimited"
        self.firefox_section.setVisible(not is_warp)
        self.unlimited_badge_lbl.setVisible(is_warp)
        self.quota_widget.setVisible(not is_warp)

    def _refresh_disconnected_copy(self) -> None:
        if self._selected_engine == "warp_unlimited":
            self.status_title_lbl.setText("Free Unlimited VPN — Ready")
            self.status_detail_lbl.setText(
                "1-click Cloudflare WARP MASQUE • Zero login • Kill Switch & Tracker Blocker."
            )
            self.connect_btn.setText("Connect Unlimited VPN")
        else:
            self.status_title_lbl.setText("Firefox VPN — Disconnected")
            self.status_detail_lbl.setText(
                "Choose an exit country (50 GB/mo free Mozilla account) with DoH & Kill Switch."
            )
            self.connect_btn.setText("Connect Firefox VPN")

    def _on_advanced_toggled(self, expanded: bool) -> None:
        self.advanced_box.setVisible(expanded)
        self.advanced_toggle_btn.setText("▾ Advanced Options" if expanded else "▸ Advanced Options")

    def _on_zero_leak_toggled(self, checked: bool) -> None:
        self.auto_ks_chk.blockSignals(True)
        self.block_trackers_chk.blockSignals(True)
        self.auto_ks_chk.setChecked(checked)
        self.block_trackers_chk.setChecked(checked)
        self.auto_ks_chk.blockSignals(False)
        self.block_trackers_chk.blockSignals(False)
        self.settings_changed.emit()

    def _on_granular_protection_toggled(self, _checked: bool) -> None:
        self.sync_zero_leak_checkbox()
        self.settings_changed.emit()

    def sync_zero_leak_checkbox(self) -> None:
        self.zero_leak_chk.blockSignals(True)
        self.zero_leak_chk.setChecked(
            self.auto_ks_chk.isChecked() and self.block_trackers_chk.isChecked()
        )
        self.zero_leak_chk.blockSignals(False)

    def _on_power_clicked(self) -> None:
        if self._current_state in ("connected", "connecting", "reconnecting"):
            self.disconnect_requested.emit()
        else:
            self.connect_requested.emit()

    def _on_copy_proxy(self) -> None:
        clip = QApplication.clipboard()
        if clip is not None:
            clip.setText(f"socks5://127.0.0.1:{self.port_spin.value()}")
            self.set_pairing_feedback(
                True, f"Copied socks5://127.0.0.1:{self.port_spin.value()} to clipboard."
            )

    def _on_copy_worker_code(self) -> None:
        key, script = generate_worker_js()
        clip = QApplication.clipboard()
        if clip is not None:
            clip.setText(script)
        self.bridge_status_lbl.setText(
            f"Copied Cloudflare Worker script (key: {key[:8]}…). Deploy at dash.cloudflare.com, "
            f"then paste https://<worker>.<you>.workers.dev/{key}"
        )
        self.bridge_status_lbl.setVisible(True)

    def _on_import_token(self) -> None:
        token, ok = QInputDialog.getText(
            self,
            "Import Mozilla Session / Access Token",
            "Paste a 64-char hex sessionToken (from Firefox signedInUser.json)\n"
            "or a Mozilla OAuth VPN access token:",
            QLineEdit.EchoMode.Password,
        )
        if ok and token.strip():
            self.import_token_requested.emit(token.strip())

    def populate_locations(
        self, locations: list[VpnLocation], selected_code: str | None = None
    ) -> None:
        prev = selected_code if selected_code is not None else self.selected_location_code()
        self.location_combo.blockSignals(True)
        try:
            self.location_combo.clear()
            self.location_combo.addItem("⚡ Fastest Available (Auto)", "fastest")
            for loc in locations:
                suffix = ""
                if loc.reachable is True and loc.rtt_ms is not None:
                    suffix = f" — {loc.rtt_ms} ms"
                elif loc.reachable is False:
                    suffix = " — Blocked"
                tier = "" if loc.free else " [Plus]"
                self.location_combo.addItem(f"{loc.code} — {loc.name}{tier}{suffix}", loc.code)
            idx = self.location_combo.findData(prev)
            self.location_combo.setCurrentIndex(idx if idx >= 0 else 0)
        finally:
            self.location_combo.blockSignals(False)

    def selected_location_code(self) -> str:
        val = self.location_combo.currentData()
        return str(val) if isinstance(val, str) and val else "fastest"

    def selected_mode(self) -> str:
        val = self.mode_combo.currentData()
        return "proxy_only" if val == "proxy_only" else "whole_system"

    def set_bridge_feedback(self, ok: bool, message: str) -> None:
        prefix = "✓ " if ok else "✕ "
        self.bridge_status_lbl.setText(prefix + message)
        self.bridge_status_lbl.setVisible(True)

    def set_pairing_feedback(self, ok: bool, message: str) -> None:
        prefix = "✓ " if ok else "✕ "
        self.feedback_lbl.setText(prefix + message)
        self.feedback_lbl.setStyleSheet(
            "color: #2e8b57; font-weight: 600;" if ok else "color: #d9534f; font-weight: 600;"
        )
        self.feedback_lbl.setVisible(bool(message))

    def update_status(self, st: VpnRuntimeStatus) -> None:
        self._current_state = st.state
        self.account_lbl.setText(f"Account: {st.account_label}")
        self.signout_btn.setEnabled(st.authenticated)
        self.share_phone_btn.setEnabled(st.authenticated)

        if st.state == "connected":
            rtt = f" • {st.rtt_ms} ms" if st.rtt_ms is not None else ""
            transport = f" • {st.transport_label}" if st.transport_label else ""
            bridge = " • Bridge" if (st.via_bridge and "Bridge" not in transport) else ""
            mode_lbl = (
                f"Whole-System ({st.tun_interface or 'TUN'})"
                if st.mode == "whole_system"
                else f"Local Proxy ({st.proxy_host}:{st.proxy_port})"
            )
            self.status_title_lbl.setText(
                f"Connected — {st.location_name} ({st.location_code}){rtt}{transport}{bridge}"
            )
            ks_txt = "Kill Switch ON" if st.kill_switch_bound else "Kill Switch OFF"
            exit_txt = st.exit_ip or "verifying…"
            self.status_detail_lbl.setText(
                f"Exit IP: {exit_txt} | Mode: {mode_lbl} | {ks_txt} | In-Tunnel DoH"
            )
            self.connect_btn.setText("Disconnect VPN")
            self.connect_btn.setEnabled(True)
        elif st.state == "connecting":
            if st.engine == "warp_unlimited" or self._selected_engine == "warp_unlimited":
                self.status_title_lbl.setText("Connecting Free Unlimited VPN...")
                self.status_detail_lbl.setText(
                    "Starting Cloudflare WARP MASQUE (auto HTTP/3 → HTTP/2) & verifying tunnel..."
                )
            else:
                self.status_title_lbl.setText("Connecting Firefox VPN...")
                self.status_detail_lbl.setText(
                    "Authenticating with Mozilla Guardian & verifying tunnel..."
                )
            self.connect_btn.setText("Connecting...")
            self.connect_btn.setEnabled(False)
        elif st.state == "error":
            self.status_title_lbl.setText("Veil Built-in VPN — Connection Failed")
            self.status_detail_lbl.setText(st.error or "Unknown VPN error")
            self.connect_btn.setText("Retry Connect")
            self.connect_btn.setEnabled(True)
        else:
            self._refresh_disconnected_copy()
            self.connect_btn.setEnabled(True)

        self.traffic_lbl.setText(
            f"Transfer: ↑ {_format_bytes(st.bytes_up)}  ↓ {_format_bytes(st.bytes_down)}  |  "
            f"Blocked trackers: {st.blocked_trackers}"
        )
        self.proxy_addr_lbl.setText(f"Proxy: {st.proxy_host}:{st.proxy_port}")

        if st.quota is not None and st.quota.limit_bytes > 0:
            used_gb = st.quota.used_bytes / (1024**3)
            lim_gb = st.quota.limit_bytes / (1024**3)
            pct = int(round(st.quota.used_fraction * 100))
            self.quota_lbl.setText(f"Monthly Free Quota: {used_gb:.2f} / {lim_gb:.1f} GB")
            self.quota_bar.setValue(pct)
        else:
            self.quota_lbl.setText("Monthly Free Quota: — / 50.0 GB")
            self.quota_bar.setValue(0)
