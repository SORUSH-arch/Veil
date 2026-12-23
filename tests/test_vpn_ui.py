"""Headless pytest-qt tests for Built-in VPN UI panel and MainWindow integration."""

from __future__ import annotations

from pathlib import Path

from pytestqt.qtbot import QtBot

from core.config_store import ConfigStore
from core.platform_protocol import WINDOWS_CAPABILITIES
from core.vpn.models import QuotaUsage, VpnLocation, VpnRuntimeStatus, VpnServer
from tests.test_ui_main_window import _FakePrivilegedBackend, _FakeUserSessionAdapter
from ui.main_window import VeilMainWindow
from ui.vpn_panel import VpnControlPanel


def test_vpn_control_panel_signals_locations_and_status(qtbot: QtBot) -> None:
    panel = VpnControlPanel()
    qtbot.addWidget(panel)
    panel.show()

    connect_hits = 0
    disconnect_hits = 0
    probe_hits = 0
    bridge_tests: list[str] = []

    def _on_connect() -> None:
        nonlocal connect_hits
        connect_hits += 1

    def _on_disconnect() -> None:
        nonlocal disconnect_hits
        disconnect_hits += 1

    def _on_probe() -> None:
        nonlocal probe_hits
        probe_hits += 1

    panel.connect_requested.connect(_on_connect)
    panel.disconnect_requested.connect(_on_disconnect)
    panel.probe_speeds_requested.connect(_on_probe)
    panel.test_bridge_requested.connect(bridge_tests.append)

    # Disconnected click -> connect_requested
    panel.connect_btn.click()
    assert connect_hits == 1
    assert disconnect_hits == 0

    # Populate locations with RTT metrics
    panel.populate_locations(
        [
            VpnLocation(
                code="DE",
                name="Germany",
                servers=(VpnServer("de.ppm.mozilla.org", 443, "DE"),),
                rtt_ms=28,
                reachable=True,
            ),
            VpnLocation(
                code="US",
                name="United States",
                servers=(VpnServer("us.ppm.mozilla.org", 443, "US"),),
                reachable=False,
            ),
        ],
        selected_code="DE",
    )
    assert panel.selected_location_code() == "DE"
    assert "28 ms" in panel.location_combo.currentText()

    # Probe button emits signal
    panel.probe_btn.click()
    assert probe_hits == 1

    # Bridge test emits trimmed URL
    panel.bridge_input.setText(" https://veil.example.workers.dev/SecretKey_12345678 ")
    panel.test_bridge_btn.click()
    assert bridge_tests == ["https://veil.example.workers.dev/SecretKey_12345678"]

    # Connected status updates hero, quota bar, and toggles button to Disconnect
    panel.update_status(
        VpnRuntimeStatus(
            state="connected",
            mode="whole_system",
            location_code="DE",
            location_name="Germany",
            exit_ip="198.51.100.42",
            rtt_ms=28,
            tun_interface="veil0",
            kill_switch_bound=True,
            authenticated=True,
            account_label="alice@example.org",
            bytes_up=2048,
            bytes_down=1048576,
            blocked_trackers=7,
            quota=QuotaUsage(remaining_bytes=40 * 1024**3, limit_bytes=50 * 1024**3),
        )
    )
    assert "Germany" in panel.status_title_lbl.text()
    assert "198.51.100.42" in panel.status_detail_lbl.text()
    assert panel.quota_bar.value() == 20
    assert panel.signout_btn.isEnabled()

    panel.connect_btn.click()
    assert disconnect_hits == 1


def test_vpn_control_panel_dual_engine_simplified_ux(qtbot: QtBot) -> None:
    panel = VpnControlPanel()
    qtbot.addWidget(panel)
    panel.show()

    # Default engine is Free Unlimited WARP: Firefox section hidden, Advanced collapsed
    assert panel.selected_engine() == "warp_unlimited"
    assert not panel.firefox_section.isVisible()
    assert panel.unlimited_badge_lbl.isVisible()
    assert not panel.quota_widget.isVisible()
    assert not panel.advanced_box.isVisible()

    # Switch to Firefox VPN: Firefox section & quota bar appear
    engines_seen: list[str] = []
    share_hits = 0

    def _on_share() -> None:
        nonlocal share_hits
        share_hits += 1

    panel.engine_changed.connect(engines_seen.append)
    panel.share_phone_requested.connect(_on_share)
    panel.engine_firefox_btn.click()
    assert panel.selected_engine() == "firefox_vpn"
    assert engines_seen == ["firefox_vpn"]
    assert panel.firefox_section.isVisible()
    assert not panel.unlimited_badge_lbl.isVisible()
    assert panel.quota_widget.isVisible()

    # Share to Phone signal works when authenticated
    panel.share_phone_btn.setEnabled(True)
    panel.share_phone_btn.click()
    assert share_hits == 1

    # Merged Zero-Leak Protection toggle syncs Kill Switch + Tracker Blocker
    panel.zero_leak_chk.setChecked(False)
    assert not panel.auto_ks_chk.isChecked()
    assert not panel.block_trackers_chk.isChecked()
    panel.zero_leak_chk.setChecked(True)
    assert panel.auto_ks_chk.isChecked()
    assert panel.block_trackers_chk.isChecked()

    # Advanced Options drawer toggles cleanly
    panel.advanced_toggle_btn.click()
    assert panel.advanced_box.isVisible()
    panel.advanced_toggle_btn.click()
    assert not panel.advanced_box.isVisible()


def test_main_window_has_builtin_vpn_tab_and_preserves_overview_fit(
    qtbot: QtBot,
    tmp_path: Path,
) -> None:
    backend = _FakePrivilegedBackend(WINDOWS_CAPABILITIES)
    session = _FakeUserSessionAdapter(WINDOWS_CAPABILITIES, active_tz="Iran Standard Time")
    store = ConfigStore(tmp_path / "cfg.json")
    win = VeilMainWindow(
        backend=backend,
        session_adapter=session,
        capabilities=WINDOWS_CAPABILITIES,
        config_store=store,
        enable_os_hooks=False,
        auto_refresh_on_init=False,
    )
    qtbot.addWidget(win)
    win.show()
    qtbot.waitExposed(win)
    try:
        assert win.tabs.count() >= 3
        assert win.tabs.tabText(0) == "Overview"
        assert "VPN" in win.tabs.tabText(1)
        assert hasattr(win, "vpn_panel")
        assert hasattr(win, "tray_vpn_act")
        # Overview tab 0 must still fit without vertical scroll overflow
        vbar = win.tabs.widget(0).verticalScrollBar()  # type: ignore[union-attr]
        assert vbar.maximum() == 0
    finally:
        win.shutdown_and_quit(restore_defaults=False)
