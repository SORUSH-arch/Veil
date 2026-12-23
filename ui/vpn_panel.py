"""Built-in Veil VPN control panel (cross-OS, accessible, zero-leak Firefox VPN UI)."""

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
from core.vpn.models import VpnLocation, VpnRuntimeStatus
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
    """Spacious, easy-to-use Built-in VPN tab for Windows, Linux, and macOS."""

    connect_requested = Signal()
    disconnect_requested = Signal()
    probe_speeds_requested = Signal()
    signin_firefox_requested = Signal()
    rescan_firefox_requested = Signal()
    import_token_requested = Signal(str)
    signout_requested = Signal()
    test_bridge_requested = Signal(str)
    settings_changed = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWidgetResizable(True)
        self._build_ui()

    def _build_ui(self) -> None:
        container = QWidget(self)
        layout = QVBoxLayout(container)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(6)

        # --- Hero Connection Card ---
        hero = QFrame(container)
        hero.setFrameShape(QFrame.Shape.StyledPanel)
        hero_layout = QVBoxLayout(hero)
        hero_layout.setContentsMargins(10, 8, 10, 8)
        hero_layout.setSpacing(6)

        top_row = QHBoxLayout()
        status_col = QVBoxLayout()
        status_col.setSpacing(2)
        self.status_title_lbl = plain_label(
            "Veil Built-in VPN — Disconnected", bold=True, parent=hero
        )
        self.status_title_lbl.setStyleSheet("font-size: 11pt; font-weight: 700;")
        self.status_detail_lbl = plain_label(
            "Free Firefox VPN with in-tunnel DoH, tracker blocking, and automatic Kill Switch.",
            parent=hero,
        )
        self.status_detail_lbl.setWordWrap(True)
        status_col.addWidget(self.status_title_lbl)
        status_col.addWidget(self.status_detail_lbl)
        top_row.addLayout(status_col, 1)

        self.connect_btn = QPushButton("Connect Veil VPN", hero)
        self.connect_btn.setProperty("primary", True)
        self.connect_btn.setMinimumWidth(148)
        self.connect_btn.setMinimumHeight(34)
        self.connect_btn.setAccessibleName("Connect or disconnect built-in Veil VPN")
        self.connect_btn.clicked.connect(self._on_power_clicked)
        top_row.addWidget(self.connect_btn)
        hero_layout.addLayout(top_row)

        metrics_row = QHBoxLayout()
        self.traffic_lbl = plain_label(
            "Transfer: ↑ 0 B  ↓ 0 B  |  Blocked trackers: 0", parent=hero
        )
        self.proxy_addr_lbl = plain_label("Proxy: 127.0.0.1:1080", parent=hero)
        self.copy_proxy_btn = QPushButton("Copy Proxy", hero)
        self.copy_proxy_btn.clicked.connect(self._on_copy_proxy)
        metrics_row.addWidget(self.traffic_lbl, 1)
        metrics_row.addWidget(self.proxy_addr_lbl)
        metrics_row.addWidget(self.copy_proxy_btn)
        hero_layout.addLayout(metrics_row)

        quota_row = QHBoxLayout()
        self.quota_lbl = plain_label("Monthly Free Quota: — / 50.0 GB", parent=hero)
        self.quota_bar = QProgressBar(hero)
        self.quota_bar.setRange(0, 100)
        self.quota_bar.setValue(0)
        self.quota_bar.setTextVisible(True)
        self.quota_bar.setMaximumHeight(16)
        quota_row.addWidget(self.quota_lbl)
        quota_row.addWidget(self.quota_bar, 1)
        hero_layout.addLayout(quota_row)
        layout.addWidget(hero)

        # --- Location & Mode Card ---
        loc_box = QGroupBox("Location && Tunnel Mode", container)
        loc_layout = QVBoxLayout(loc_box)
        loc_layout.setContentsMargins(8, 6, 8, 6)
        loc_layout.setSpacing(6)

        loc_row = QHBoxLayout()
        loc_lbl = QLabel("&Exit Location:", loc_box)
        self.location_combo = QComboBox(loc_box)
        loc_lbl.setBuddy(self.location_combo)
        self.location_combo.setAccessibleName("Select built-in VPN exit location")
        self.location_combo.currentIndexChanged.connect(lambda _: self.settings_changed.emit())
        self.probe_btn = QPushButton("Test Speeds", loc_box)
        self.probe_btn.clicked.connect(self.probe_speeds_requested.emit)
        loc_row.addWidget(loc_lbl)
        loc_row.addWidget(self.location_combo, 1)
        loc_row.addWidget(self.probe_btn)
        loc_layout.addLayout(loc_row)

        mode_row = QHBoxLayout()
        mode_lbl = QLabel("&Mode:", loc_box)
        self.mode_combo = QComboBox(loc_box)
        mode_lbl.setBuddy(self.mode_combo)
        self.mode_combo.addItem("Whole-System VPN (TUN + Auto Kill Switch)", "whole_system")
        self.mode_combo.addItem("Local Proxy Only (SOCKS5 + HTTP, no admin)", "proxy_only")
        self.mode_combo.currentIndexChanged.connect(lambda _: self.settings_changed.emit())
        port_lbl = QLabel("Port:", loc_box)
        self.port_spin = QSpinBox(loc_box)
        self.port_spin.setRange(1024, 65535)
        self.port_spin.setValue(1080)
        self.port_spin.valueChanged.connect(lambda _: self.settings_changed.emit())
        mode_row.addWidget(mode_lbl)
        mode_row.addWidget(self.mode_combo, 1)
        mode_row.addWidget(port_lbl)
        mode_row.addWidget(self.port_spin)
        loc_layout.addLayout(mode_row)
        layout.addWidget(loc_box)

        # --- Mozilla Account Card ---
        acct_box = QGroupBox("Mozilla Account (Free Firefox VPN)", container)
        acct_layout = QVBoxLayout(acct_box)
        acct_layout.setContentsMargins(8, 6, 8, 6)
        acct_layout.setSpacing(6)

        self.account_lbl = plain_label(
            "Account: Not signed in (sign in to Firefox or below)", parent=acct_box
        )
        self.account_lbl.setWordWrap(True)
        acct_layout.addWidget(self.account_lbl)

        acct_btns = QHBoxLayout()
        self.signin_btn = QPushButton("Sign in with Mozilla", acct_box)
        self.signin_btn.setProperty("primary", True)
        self.signin_btn.clicked.connect(self.signin_firefox_requested.emit)
        self.rescan_btn = QPushButton("Detect Firefox Login", acct_box)
        self.rescan_btn.clicked.connect(self.rescan_firefox_requested.emit)
        self.import_token_btn = QPushButton("Paste Token...", acct_box)
        self.import_token_btn.clicked.connect(self._on_import_token)
        self.signout_btn = QPushButton("Sign Out", acct_box)
        self.signout_btn.clicked.connect(self.signout_requested.emit)
        for btn in (self.signin_btn, self.rescan_btn, self.import_token_btn, self.signout_btn):
            acct_btns.addWidget(btn)
        acct_layout.addLayout(acct_btns)
        layout.addWidget(acct_box)

        # --- Security, Split-Tunnel & Censorship Resilience ---
        sec_box = QGroupBox("Leak Protection, Split Tunneling && Censorship Bridge", container)
        sec_layout = QVBoxLayout(sec_box)
        sec_layout.setContentsMargins(8, 6, 8, 6)
        sec_layout.setSpacing(5)

        toggles_row = QHBoxLayout()
        self.auto_ks_chk = QCheckBox("Auto Kill Switch && IPv6 Guard", sec_box)
        self.auto_ks_chk.setChecked(True)
        self.auto_ks_chk.toggled.connect(lambda _: self.settings_changed.emit())
        self.block_trackers_chk = QCheckBox("Block Trackers in Tunnel DNS", sec_box)
        self.block_trackers_chk.setChecked(True)
        self.block_trackers_chk.toggled.connect(lambda _: self.settings_changed.emit())
        self.masque_udp_chk = QCheckBox("Calls / WebRTC UDP (MASQUE)", sec_box)
        self.masque_udp_chk.setChecked(True)
        self.masque_udp_chk.toggled.connect(lambda _: self.settings_changed.emit())
        toggles_row.addWidget(self.auto_ks_chk)
        toggles_row.addWidget(self.block_trackers_chk)
        toggles_row.addWidget(self.masque_udp_chk)
        sec_layout.addLayout(toggles_row)

        self.share_lan_chk = QCheckBox("Share Local Proxy on LAN (0.0.0.0 — for phone/TV)", sec_box)
        self.share_lan_chk.toggled.connect(lambda _: self.settings_changed.emit())
        sec_layout.addWidget(self.share_lan_chk)

        bypass_lbl = QLabel("Direct &Bypass Domains (comma-separated, skip VPN):", sec_box)
        self.bypass_input = QLineEdit(sec_box)
        bypass_lbl.setBuddy(self.bypass_input)
        self.bypass_input.setPlaceholderText("e.g. bank.local, .ir, intranet.company.com")
        self.bypass_input.editingFinished.connect(self.settings_changed.emit)
        sec_layout.addWidget(bypass_lbl)
        sec_layout.addWidget(self.bypass_input)

        bridge_lbl = QLabel("Optional Cloudflare Worker &Bridge (for censored networks):", sec_box)
        bridge_row = QHBoxLayout()
        self.bridge_input = QLineEdit(sec_box)
        bridge_lbl.setBuddy(self.bridge_input)
        self.bridge_input.setPlaceholderText("https://<worker>.<account>.workers.dev/<secret-key>")
        self.bridge_input.editingFinished.connect(self.settings_changed.emit)
        self.test_bridge_btn = QPushButton("Test Bridge", sec_box)
        self.test_bridge_btn.clicked.connect(
            lambda: self.test_bridge_requested.emit(self.bridge_input.text().strip())
        )
        self.copy_worker_btn = QPushButton("Copy Worker Code", sec_box)
        self.copy_worker_btn.clicked.connect(self._on_copy_worker_code)
        bridge_row.addWidget(self.bridge_input, 1)
        bridge_row.addWidget(self.test_bridge_btn)
        bridge_row.addWidget(self.copy_worker_btn)
        sec_layout.addWidget(bridge_lbl)
        sec_layout.addLayout(bridge_row)

        self.bridge_status_lbl = plain_label("", parent=sec_box)
        self.bridge_status_lbl.setVisible(False)
        sec_layout.addWidget(self.bridge_status_lbl)

        layout.addWidget(sec_box)
        layout.addStretch(1)

        self._current_state = "disconnected"
        self.populate_locations([])
        self.setWidget(container)

    def _on_power_clicked(self) -> None:
        if self._current_state in ("connected", "connecting", "reconnecting"):
            self.disconnect_requested.emit()
        else:
            self.connect_requested.emit()

    def _on_copy_proxy(self) -> None:
        clip = QApplication.clipboard()
        if clip is not None:
            clip.setText(f"socks5://127.0.0.1:{self.port_spin.value()}")
            self.bridge_status_lbl.setText(
                f"Copied socks5://127.0.0.1:{self.port_spin.value()} to clipboard."
            )
            self.bridge_status_lbl.setVisible(True)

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

    def update_status(self, st: VpnRuntimeStatus) -> None:
        self._current_state = st.state
        self.account_lbl.setText(f"Account: {st.account_label}")
        self.signout_btn.setEnabled(st.authenticated)

        if st.state == "connected":
            rtt = f" • {st.rtt_ms} ms" if st.rtt_ms is not None else ""
            bridge = " • Bridge" if st.via_bridge else ""
            mode_lbl = (
                f"Whole-System ({st.tun_interface or 'TUN'})"
                if st.mode == "whole_system"
                else f"Local Proxy ({st.proxy_host}:{st.proxy_port})"
            )
            self.status_title_lbl.setText(
                f"Connected — {st.location_name} ({st.location_code}){rtt}{bridge}"
            )
            ks_txt = "Kill Switch ON" if st.kill_switch_bound else "Kill Switch OFF"
            exit_txt = st.exit_ip or "verifying…"
            self.status_detail_lbl.setText(
                f"Exit IP: {exit_txt} | Mode: {mode_lbl} | {ks_txt} | In-Tunnel DoH"
            )
            self.connect_btn.setText("Disconnect VPN")
            self.connect_btn.setEnabled(True)
        elif st.state == "connecting":
            self.status_title_lbl.setText("Connecting Veil Built-in VPN...")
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
            self.status_title_lbl.setText("Veil Built-in VPN — Disconnected")
            self.status_detail_lbl.setText(
                "Free Firefox VPN with in-tunnel DoH, tracker blocking, and automatic Kill Switch."
            )
            self.connect_btn.setText("Connect Veil VPN")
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
