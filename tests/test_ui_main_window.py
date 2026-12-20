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

    # Preset switching: Standard -> Strict -> Custom
    assert win.preset_badge_lbl.text() == "Standard"
    win.apply_preset("strict")
    qtbot.waitUntil(lambda: backend.ks_active and backend.ipv6_active, timeout=3000)
    assert win.preset_badge_lbl.text() == "Strict"
    assert win.quic_disable_chk.isChecked() is True

    # Toggle TZ off -> switches to Custom
    win.tz_chk.setChecked(False)
    assert win.preset_badge_lbl.text() == "Custom"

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
