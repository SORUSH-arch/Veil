"""Headless pytest-qt tests for ui.main_window and ui.widgets (zero live host mutations)."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QMessageBox, QPushButton

from core.config_store import ConfigStore
from core.diagnostics import DiagnosticCheck, DiagnosticsReport
from core.ip_detector import ExitInfo
from ui import main_window as mw_mod
from ui.main_window import VeilMainWindow
from ui.widgets import DiagnosticsDialog, plain_label


class _FakePrivilegedBackend:
    """In-memory PrivilegedBackend double that records calls without touching Windows."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []
        self.active_tz = "Iran Standard Time"
        self.ks_active = False
        self.ipv6_active = False
        self.smhnr_disabled = False
        self.hosts_active = False
        self.loc_blocked = False
        self.fw_active = False
        self.policies = {"Chrome": False, "Edge": False, "Brave": False, "Firefox": False}
        self.pause_remaining = 0

    def get_status(self) -> dict[str, Any]:
        return {
            "active_tz": self.active_tz,
            "webrtc_firewall": self.fw_active,
            "hosts_blocker": self.hosts_active,
            "location_blocked": self.loc_blocked,
            "smhnr_disabled": self.smhnr_disabled,
            "browser_policies": dict(self.policies),
            "wfp": {
                "kill_switch_active": self.ks_active,
                "ipv6_guard_active": self.ipv6_active,
                "kill_switch_filters": 20 if self.ks_active else 0,
                "vpn_coexistence": {"conflict": False, "managed_by": None},
            },
            "pause": {"paused": self.pause_remaining > 0, "remaining_sec": self.pause_remaining},
        }

    def sync_timezone(self, win_tz_id: str) -> dict[str, Any]:
        self.calls.append(("sync_timezone", win_tz_id))
        self.active_tz = win_tz_id
        return {"changed": True, "active_tz": win_tz_id}

    def restore_timezone(self) -> dict[str, Any]:
        self.calls.append(("restore_timezone", None))
        self.active_tz = "Iran Standard Time"
        return {"restored": True, "active_tz": self.active_tz}

    def set_webrtc_udp_block(self, enabled: bool) -> dict[str, Any]:
        self.calls.append(("set_webrtc_udp_block", enabled))
        self.fw_active = enabled
        return {"enabled": enabled}

    def set_hosts_blocker(self, enabled: bool) -> dict[str, Any]:
        self.calls.append(("set_hosts_blocker", enabled))
        self.hosts_active = enabled
        return {"enabled": enabled}

    def set_location_guard(
        self, enabled: bool, *, disable_tzautoupdate: bool = True
    ) -> dict[str, Any]:
        self.calls.append(("set_location_guard", (enabled, disable_tzautoupdate)))
        self.loc_blocked = enabled
        return {"enabled": enabled}

    def set_browser_policies(
        self, enabled: bool, options: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        self.calls.append(("set_browser_policies", (enabled, options)))
        self.policies = {k: enabled for k in self.policies}
        return {"enabled": enabled}

    def set_smhnr(self, enabled: bool) -> dict[str, Any]:
        self.calls.append(("set_smhnr", enabled))
        self.smhnr_disabled = enabled
        return {"enabled": enabled, "reboot_recommended": enabled}

    def set_kill_switch(
        self,
        enabled: bool,
        *,
        lan_exclusion: bool = True,
        lan_mdns_allow: bool = False,
        custom_lan_cidrs: list[str] | None = None,
        mode: str = "tunnel",
        vpn_luid: int | None = None,
        vpn_app_paths: list[str] | None = None,
    ) -> dict[str, Any]:
        self.calls.append(
            ("set_kill_switch", (enabled, lan_exclusion, lan_mdns_allow, custom_lan_cidrs, mode))
        )
        del vpn_luid, vpn_app_paths
        self.ks_active = enabled
        return {"enabled": enabled, "deferred": False}

    def set_ipv6_guard(
        self, enabled: bool, *, allow_tunneled_v6: bool = True, vpn_luid: int | None = None
    ) -> dict[str, Any]:
        self.calls.append(("set_ipv6_guard", (enabled, allow_tunneled_v6, vpn_luid)))
        self.ipv6_active = enabled
        return {"enabled": enabled}

    def pause_network_layers(self, duration_sec: int = 900) -> dict[str, Any]:
        self.calls.append(("pause_network_layers", duration_sec))
        self.pause_remaining = duration_sec
        return {"paused": True, "remaining_sec": duration_sec}

    def resume_network_layers(self) -> dict[str, Any]:
        self.calls.append(("resume_network_layers", None))
        self.pause_remaining = 0
        return {"paused": False, "remaining_sec": 0}

    def flush_dns(self) -> dict[str, Any]:
        self.calls.append(("flush_dns", None))
        return {"flushed": True}

    def restore_all_defaults(self) -> dict[str, Any]:
        self.calls.append(("restore_all_defaults", None))
        self.ks_active = False
        self.ipv6_active = False
        self.smhnr_disabled = False
        self.hosts_active = False
        self.loc_blocked = False
        self.fw_active = False
        self.pause_remaining = 0
        return {"notes": ["All restored"], "errors": []}


@pytest.fixture
def veil_window(
    qtbot: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[VeilMainWindow, _FakePrivilegedBackend], None, None]:
    monkeypatch.setattr(mw_mod, "is_admin", lambda: False)
    monkeypatch.setattr(mw_mod, "get_system_proxy_status", lambda: (False, ""))
    monkeypatch.setattr(mw_mod, "is_user_startup_enabled", lambda: False)
    monkeypatch.setattr(mw_mod, "get_current_windows_tz", lambda: "Iran Standard Time")
    monkeypatch.setattr(mw_mod, "restore_system_proxy", lambda: "Proxy unchanged")

    backend = _FakePrivilegedBackend()
    store = ConfigStore(tmp_path / "config.json")
    win = VeilMainWindow(
        backend=backend,
        config_store=store,
        enable_os_hooks=False,
        auto_refresh_on_init=False,
    )
    qtbot.addWidget(win)
    yield win, backend
    win.shutdown_and_quit(restore_defaults=False)


def test_presets_esc_hide_and_plaintext_labels(
    qtbot: Any,
    veil_window: tuple[VeilMainWindow, _FakePrivilegedBackend],
) -> None:
    win, backend = veil_window

    # PlainText safety check
    lbl = plain_label("<b>untrusted</b>")
    assert lbl.textFormat() == Qt.TextFormat.PlainText

    # Preset switching: fresh default (auto_sync_tz=False) is Custom -> Standard -> Strict -> Custom
    assert win.preset_badge_lbl.text() == "Custom"
    assert win.std_preset_btn.isChecked() is False
    assert win.strict_preset_btn.isChecked() is False

    win.apply_preset("standard")
    assert win.preset_badge_lbl.text() == "Standard"
    assert win.std_preset_btn.isChecked() is True
    assert win.strict_preset_btn.isChecked() is False

    win.apply_preset("strict")
    qtbot.waitUntil(lambda: backend.ks_active and backend.ipv6_active, timeout=3000)
    assert win.preset_badge_lbl.text() == "Strict"
    assert win.strict_preset_btn.isChecked() is True
    assert win.std_preset_btn.isChecked() is False
    assert win.quic_disable_chk.isChecked() is True

    # Switching Strict -> Standard must also uncheck IPv6 and return cleanly to Standard
    win.apply_preset("standard")
    qtbot.waitUntil(lambda: not backend.ks_active and not backend.ipv6_active, timeout=3000)
    assert win.preset_badge_lbl.text() == "Standard"
    assert win.std_preset_btn.isChecked() is True
    assert win.strict_preset_btn.isChecked() is False

    # Toggle TZ off -> switches to Custom
    win.tz_chk.setChecked(False)
    assert win.preset_badge_lbl.text() == "Custom"
    assert win.std_preset_btn.isChecked() is False
    assert win.strict_preset_btn.isChecked() is False

    # Escape key hides window to tray
    win.show()
    assert win.isVisible()
    qtbot.keyClick(win, Qt.Key.Key_Escape)
    assert not win.isVisible()


def test_pause_countdown_and_health_pill_fix_action(
    qtbot: Any,
    veil_window: tuple[VeilMainWindow, _FakePrivilegedBackend],
) -> None:
    win, backend = veil_window
    win.last_info = ExitInfo(
        ip="185.220.101.1",
        city="Frankfurt",
        country_name="Germany",
        country_code="DE",
        iana_tz="Europe/Berlin",
        utc_offset="UTC+01:00",
        lat=50.1109,
        lon=8.6821,
        isp="Mullvad VPN",
        provider="ipapi",
    )
    win.last_win_tz = "W. Europe Standard Time"

    # Clicking HealthPill Fix triggers sync_timezone on backend
    win.health_pills.fix_requested.emit("timezone")
    qtbot.waitUntil(lambda: backend.active_tz == "W. Europe Standard Time", timeout=3000)

    # Pause 15 minutes updates banner + countdown
    win.show()
    win._on_pause_protection(900)
    qtbot.waitUntil(lambda: win._pause_remaining_sec == 900, timeout=3000)
    assert win.shield_banner.resume_btn.isVisible()
    win._on_pause_tick()
    assert win._pause_remaining_sec == 899
    assert "14:59" in win.shield_banner.title_lbl.text()

    # Extending pause by +5 min adds 300s instead of shrinking to 300s
    win._on_extend_pause(300)
    qtbot.waitUntil(lambda: win._pause_remaining_sec == 1199, timeout=3000)

    # Resume clears pause state
    win._on_resume_pause()
    qtbot.waitUntil(lambda: win._pause_remaining_sec == 0, timeout=3000)


def test_diagnostics_dialog_renders_and_emits_fix(qtbot: Any) -> None:
    report = DiagnosticsReport(
        ran_at_utc="2026-05-01T12:00:00+00:00",
        overall="fail",
        checks=[
            DiagnosticCheck(
                key="timezone",
                title="Timezone Parity",
                status="fail",
                summary="Mismatch",
                detail="OS != VPN",
                fix_action="sync_timezone",
            )
        ],
    )
    dlg = DiagnosticsDialog(report)
    qtbot.addWidget(dlg)
    emitted: list[str] = []
    dlg.fix_requested.connect(emitted.append)
    # Trigger Fix button via child lookup
    fix_buttons = [b for b in dlg.findChildren(QPushButton) if b.text() == "Fix"]
    assert len(fix_buttons) == 1
    fix_buttons[0].click()
    assert emitted == ["sync_timezone"]


def test_config_export_and_import_roundtrip(
    veil_window: tuple[VeilMainWindow, _FakePrivilegedBackend],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    win, _backend = veil_window
    export_path = tmp_path / "exported.json"
    win.proxy_input.setText("socks5://127.0.0.1:10808")
    win.electron_apps_input.setText("ChatGPT, Claude")

    monkeypatch.setattr(
        mw_mod.QFileDialog,
        "getSaveFileName",
        staticmethod(lambda *_a, **_kw: (str(export_path), "JSON (*.json)")),
    )
    win._on_export_config()
    assert export_path.is_file()

    win.proxy_input.setText("")
    monkeypatch.setattr(
        mw_mod.QFileDialog,
        "getOpenFileName",
        staticmethod(lambda *_a, **_kw: (str(export_path), "JSON (*.json)")),
    )
    monkeypatch.setattr(
        QMessageBox,
        "question",
        staticmethod(lambda *_a, **_kw: QMessageBox.StandardButton.No),
    )
    win._on_import_config()
    assert win.proxy_input.text() == "socks5://127.0.0.1:10808"
    assert win.electron_apps_input.text() == "ChatGPT, Claude"


def test_banner_layer_count_matches_active_health_pills(
    veil_window: tuple[VeilMainWindow, _FakePrivilegedBackend],
) -> None:
    win, _backend = veil_window
    win.tz_chk.setChecked(True)
    win.last_win_tz = "W. Europe Standard Time"
    win.last_backend_status = {
        "active_tz": "W. Europe Standard Time",
        "webrtc_firewall": False,
        "hosts_blocker": False,
        "location_blocked": True,
        "smhnr_disabled": False,
        "browser_policies": {"Chrome": True, "Edge": True, "Brave": False, "Firefox": False},
        "wfp": {
            "kill_switch_active": False,
            "ipv6_guard_active": False,
            "vpn_coexistence": {"conflict": False, "managed_by": None},
        },
    }
    win._refresh_overall_shield_ui()
    assert win.health_pills.active_count() == 3
    assert win.shield_banner.title_lbl.text() == "Protected (3 active layers)"

    # Enabling WebRTC firewall activates the 8th symmetric health pill and increments banner count
    win.last_backend_status["webrtc_firewall"] = True
    win._refresh_overall_shield_ui()
    assert len(win.health_pills.PILL_KEYS) == 8
    assert win.health_pills.active_count() == 4
    assert win.shield_banner.title_lbl.text() == "Protected (4 active layers)"


def test_preset_indicator_syncs_with_actual_toggles_not_stale_config(
    qtbot: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mw_mod, "is_admin", lambda: False)
    monkeypatch.setattr(mw_mod, "get_system_proxy_status", lambda: (False, ""))
    monkeypatch.setattr(mw_mod, "is_user_startup_enabled", lambda: False)
    monkeypatch.setattr(mw_mod, "get_current_windows_tz", lambda: "Iran Standard Time")
    monkeypatch.setattr(mw_mod, "restore_system_proxy", lambda: "Proxy unchanged")

    backend = _FakePrivilegedBackend()
    store = ConfigStore(tmp_path / "config.json")
    cfg = store.load()
    cfg.preset = "strict"
    cfg.auto_sync_tz = True
    cfg.browser_quic_disable = False
    store.save(cfg)

    win = VeilMainWindow(
        backend=backend,
        config_store=store,
        enable_os_hooks=False,
        auto_refresh_on_init=False,
    )
    qtbot.addWidget(win)
    try:
        assert win.preset_badge_lbl.text() == "Standard"
        assert win.std_preset_btn.isChecked() is True
        assert win.strict_preset_btn.isChecked() is False

        # Enabling a non-Standard toggle without full Strict -> Custom
        win.smhnr_chk.setChecked(True)
        qtbot.waitUntil(lambda: backend.smhnr_disabled, timeout=3000)
        qtbot.waitUntil(lambda: win.preset_badge_lbl.text() == "Custom", timeout=3000)
        assert win.std_preset_btn.isChecked() is False
        assert win.strict_preset_btn.isChecked() is False
    finally:
        win.shutdown_and_quit(restore_defaults=False)


def test_dark_mode_checkbox_indicator_and_overview_fits_without_scrollbar(
    qtbot: Any,
    veil_window: tuple[VeilMainWindow, _FakePrivilegedBackend],
) -> None:
    import re

    from ui.theme import build_adaptive_stylesheet

    qss_dark = build_adaptive_stylesheet(dark=True, accent="#2563eb")
    assert qss_dark.count("{") == qss_dark.count("}"), "Unbalanced braces in QSS stylesheet"
    assert "QCheckBox::indicator:checked" in qss_dark
    assert "background-color: #2563eb" in qss_dark
    assert "check_mark.png" in qss_dark

    # Ensure no fractional layout lengths (Qt 6.12 QSS drops decimal padding/border/margin/spacing).
    for prop in ("padding", "margin", "border", "spacing"):
        matches = re.findall(rf"{prop}[^;}}]*\d+\.\d+(?:px|pt)", qss_dark)
        assert matches == [], f"Fractional QSS layout length found for {prop}: {matches}"

    qss_bright = build_adaptive_stylesheet(dark=True, accent="#60cdff")
    assert qss_bright.count("{") == qss_bright.count("}")
    assert "check_mark_dark.png" in qss_bright

    # Verify Qt 6.12 actually parses and paints the accent-filled checked box + checkmark.
    win, _backend = veil_window
    win.setStyleSheet(qss_dark)
    win.tz_chk.setChecked(True)
    win.show()
    qtbot.waitExposed(win)
    img = win.tz_chk.grab().toImage()
    blue_px = sum(
        1
        for y in range(img.height())
        for x in range(min(28, img.width()))
        if img.pixelColor(x, y).blue() > 180 and img.pixelColor(x, y).red() < 90
    )
    white_px = sum(
        1
        for y in range(img.height())
        for x in range(min(22, img.width()))
        if img.pixelColor(x, y).red() > 210
        and img.pixelColor(x, y).green() > 210
        and img.pixelColor(x, y).blue() > 210
    )
    assert blue_px > 100, f"Expected accent-filled checked box, got blue_px={blue_px}"
    assert white_px > 10, f"Expected visible checkmark stroke, got white_px={white_px}"

    # Verify GroupBox titles do not overlap the first checkbox and button/tab padding is active.
    assert win.tz_chk.geometry().top() >= 22, f"tz_chk overlaps title: {win.tz_chk.geometry()}"
    assert win.policy_chk.geometry().top() >= 22, (
        f"policy_chk overlaps title: {win.policy_chk.geometry()}"
    )
    assert win.std_preset_btn.sizeHint().height() >= 22
    assert win.tabs.tabBar().sizeHint().height() >= 24

    scroll = win.tabs.widget(0)
    assert scroll is not None
    vbar = scroll.verticalScrollBar()
    assert vbar is not None
    assert vbar.maximum() == 0, f"Overview overflows vertically by {vbar.maximum()}px"
