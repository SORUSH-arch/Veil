"""Headless pytest-qt tests for ui.main_window, ui.widgets, ui.theme, and ui.icons (cross-OS)."""

from __future__ import annotations

import ast
import plistlib
import re
from collections.abc import Callable, Generator, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtCore import Qt
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QMessageBox, QPushButton, QSystemTrayIcon

from core.cdp_engine import PipeCDPTransport
from core.config_store import ConfigStore
from core.diagnostics import DiagnosticCheck, DiagnosticsReport
from core.electron_common import ElectronAppInstance
from core.ip_detector import ExitInfo
from core.net_events_base import BaseNetworkMonitor
from core.platform_protocol import (
    LINUX_CAPABILITIES,
    MACOS_CAPABILITIES,
    WINDOWS_CAPABILITIES,
    PlatformCapabilities,
)
from ui import main_window as mw_mod
from ui.icons import make_tray_state_icon
from ui.main_window import VeilMainWindow
from ui.theme import build_adaptive_stylesheet
from ui.widgets import DiagnosticsDialog, plain_label


class _FakeNetworkMonitor(BaseNetworkMonitor):
    def __init__(self, on_change: Callable[[str], None], *, proxy_mode: bool = False) -> None:
        super().__init__(on_change, proxy_mode=proxy_mode)
        self.started = False
        self.stopped = False

    def start(self) -> None:
        self.started = True

    def stop(self) -> None:
        self.stopped = True


class _FakeUserSessionAdapter:
    """In-memory UserSessionAdapter double isolating UI tests from all host OS APIs."""

    def __init__(
        self,
        capabilities: PlatformCapabilities = WINDOWS_CAPABILITIES,
        *,
        active_tz: str = "Iran Standard Time",
        elevated: bool = False,
    ) -> None:
        self._capabilities = capabilities
        self.active_tz = active_tz
        self.elevated = elevated
        self.location_settings_opened = 0
        self.chrome_launches = 0

    @property
    def capabilities(self) -> PlatformCapabilities:
        return self._capabilities

    def is_elevated(self) -> bool:
        return self.elevated

    def acquire_single_instance(self) -> bool:
        return True

    def release_single_instance(self) -> None:
        return None

    def get_active_tz(self) -> str:
        return self.active_tz

    def get_default_adapter_key(self) -> str:
        return "test-iface0"

    def create_network_monitor(
        self,
        on_change: Callable[[str], None],
        *,
        proxy_mode: bool = False,
        enable_os_hooks: bool = True,
    ) -> BaseNetworkMonitor:
        del enable_os_hooks
        return _FakeNetworkMonitor(on_change, proxy_mode=proxy_mode)

    def get_system_proxy_status(self) -> tuple[bool, str]:
        return False, ""

    def enable_system_proxy(self, url: str) -> str:
        return url

    def restore_system_proxy(self) -> str:
        return "Proxy unchanged"

    def normalize_proxy_for_httpx(self, raw: str) -> str:
        return raw.strip()

    def is_user_startup_enabled(self) -> bool:
        return False

    def enable_user_startup(self, *, minimized: bool = True) -> str:
        del minimized
        return "Startup enabled"

    def disable_user_startup(self) -> str:
        return "Startup disabled"

    def audit_user_location(self) -> dict[str, str]:
        return {}

    def open_location_settings(self) -> bool:
        self.location_settings_opened += 1
        return True

    def launch_shielded_chrome_pipe(
        self, *, lang: str | None = None, profile_dir: Path | None = None
    ) -> tuple[Path, PipeCDPTransport]:
        del lang, profile_dir
        self.chrome_launches += 1
        raise RuntimeError("Not used in offline test")

    def find_stale_electron_apps(
        self,
        tracked_names: Sequence[str],
        last_tz_change_utc: datetime | None,
    ) -> list[ElectronAppInstance]:
        del tracked_names, last_tz_change_utc
        return []

    def soft_restart_electron_app(
        self, inst: ElectronAppInstance, *, confirmed: bool = False
    ) -> list[str]:
        del inst, confirmed
        return []

    def sync_window_chrome(self, widget: Any, *, dark: bool) -> None:
        del widget, dark


class _FakePrivilegedBackend:
    """In-memory PrivilegedBackend double that records calls without touching the OS."""

    def __init__(self, capabilities: PlatformCapabilities = WINDOWS_CAPABILITIES) -> None:
        self._capabilities = capabilities
        self.calls: list[tuple[str, Any]] = []
        self.active_tz = "Iran Standard Time" if capabilities.os_name == "windows" else "UTC"
        self.ks_active = False
        self.ipv6_active = False
        self.smhnr_disabled = False
        self.hosts_active = False
        self.loc_blocked = False
        self.fw_active = False
        self.policies = {"Chrome": False, "Edge": False, "Brave": False, "Firefox": False}
        self.pause_remaining = 0

    @property
    def capabilities(self) -> PlatformCapabilities:
        return self._capabilities

    def get_status(self) -> dict[str, Any]:
        fw = {
            "engine": self._capabilities.firewall_engine_label,
            "kill_switch_active": self.ks_active,
            "ipv6_guard_active": self.ipv6_active,
            "kill_switch_filters": 20 if self.ks_active else 0,
            "vpn_coexistence": {"conflict": False, "managed_by": None},
        }
        return {
            "active_tz": self.active_tz,
            "active_iana_tz": self.active_tz if self._capabilities.os_name != "windows" else "",
            "active_tz_display": self.active_tz,
            "webrtc_firewall": self.fw_active,
            "hosts_blocker": self.hosts_active,
            "location_blocked": self.loc_blocked,
            "smhnr_disabled": self.smhnr_disabled,
            "dns_guard_active": self.smhnr_disabled,
            "browser_policies": dict(self.policies),
            "firewall": fw,
            "wfp": fw,
            "pause": {"paused": self.pause_remaining > 0, "remaining_sec": self.pause_remaining},
        }

    def sync_timezone(self, tz_id: str, *, country_code: str = "") -> dict[str, Any]:
        del country_code
        self.calls.append(("sync_timezone", tz_id))
        self.active_tz = tz_id
        return {"changed": True, "active_tz": tz_id}

    def restore_timezone(self) -> dict[str, Any]:
        self.calls.append(("restore_timezone", None))
        self.active_tz = "Iran Standard Time" if self._capabilities.os_name == "windows" else "UTC"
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
        self, enabled: bool, *, disable_auto_timezone: bool = True
    ) -> dict[str, Any]:
        self.calls.append(("set_location_guard", (enabled, disable_auto_timezone)))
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

    def set_dns_leak_guard(self, enabled: bool) -> dict[str, Any]:
        return self.set_smhnr(enabled)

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
) -> Generator[tuple[VeilMainWindow, _FakePrivilegedBackend], None, None]:
    backend = _FakePrivilegedBackend(WINDOWS_CAPABILITIES)
    session = _FakeUserSessionAdapter(WINDOWS_CAPABILITIES, active_tz="Iran Standard Time")
    store = ConfigStore(tmp_path / "config.json")
    win = VeilMainWindow(
        backend=backend,
        session_adapter=session,
        capabilities=WINDOWS_CAPABILITIES,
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
    dlg = DiagnosticsDialog(report, caveats=("Flatpak caveat",))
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
) -> None:
    backend = _FakePrivilegedBackend(WINDOWS_CAPABILITIES)
    session = _FakeUserSessionAdapter(WINDOWS_CAPABILITIES, active_tz="Iran Standard Time")
    store = ConfigStore(tmp_path / "config.json")
    cfg = store.load()
    cfg.preset = "strict"
    cfg.auto_sync_tz = True
    cfg.browser_quic_disable = False
    store.save(cfg)

    win = VeilMainWindow(
        backend=backend,
        session_adapter=session,
        capabilities=WINDOWS_CAPABILITIES,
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
    qss_dark = build_adaptive_stylesheet(dark=True, accent="#2563eb", platform="windows")
    assert qss_dark.count("{") == qss_dark.count("}"), "Unbalanced braces in QSS stylesheet"
    assert "QCheckBox::indicator:checked" in qss_dark
    assert "background-color: #2563eb" in qss_dark
    assert "check_mark.png" in qss_dark

    # Ensure no fractional layout lengths (Qt 6.12 QSS drops decimal padding/border/margin/spacing).
    for prop in ("padding", "margin", "border", "spacing"):
        matches = re.findall(rf"{prop}[^;}}]*\d+\.\d+(?:px|pt)", qss_dark)
        assert matches == [], f"Fractional QSS layout length found for {prop}: {matches}"

    qss_bright = build_adaptive_stylesheet(dark=True, accent="#60cdff", platform="windows")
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


def test_main_window_has_zero_direct_windows_imports() -> None:
    """AST guard ensuring ui/main_window.py stays strictly OS-agnostic."""
    src = Path(mw_mod.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)
    forbidden_prefixes = (
        "core.win_",
        "core.sys_utils",
        "core.user_startup",
        "core.net_events",
        "core.electron_apps",
        "core.ipc_client",
        "core.backend",
        "winreg",
        "msvcrt",
    )
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith(forbidden_prefixes):
                    found.append(alias.name)
        elif (
            isinstance(node, ast.ImportFrom)
            and node.module
            and node.module.startswith(forbidden_prefixes)
        ):
            found.append(node.module)
    assert found == [], f"ui/main_window.py contains direct Windows imports: {found}"


def test_linux_ui_capabilities_and_wayland_missing_tray_fallback(
    qtbot: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(QSystemTrayIcon, "isSystemTrayAvailable", staticmethod(lambda: False))
    backend = _FakePrivilegedBackend(LINUX_CAPABILITIES)
    session = _FakeUserSessionAdapter(LINUX_CAPABILITIES, active_tz="Europe/Berlin")
    store = ConfigStore(tmp_path / "config.json")
    win = VeilMainWindow(
        backend=backend,
        session_adapter=session,
        capabilities=LINUX_CAPABILITIES,
        config_store=store,
        enable_os_hooks=False,
        auto_refresh_on_init=False,
    )
    qtbot.addWidget(win)
    try:
        assert "nftables" in win.ks_chk.text()
        assert "nftables" in win.ipv6_chk.text()
        assert "systemd-resolved" in win.smhnr_chk.text()
        assert "Snap/Flatpak" in win.policy_caveat_lbl.text()
        assert dict(win.health_pills.pill_keys).get("dns_guard") == "DNS Guard"
        assert "smhnr" not in dict(win.health_pills.pill_keys)
        assert win._tray_retry_timer is not None
        assert win._tray_retry_timer.isActive() is True

        # GNOME Wayland without AppIndicator: closeEvent must NOT hide window invisibly.
        win.show()
        ev = QCloseEvent()
        win.closeEvent(ev)
        assert not ev.isAccepted()
        assert win.isVisible() is True
        assert win.isMinimized() is True
    finally:
        win.shutdown_and_quit(restore_defaults=False)
        assert win._tray_retry_timer is not None
        assert win._tray_retry_timer.isActive() is False


def test_macos_ui_capabilities_tcc_mobileconfig_and_monochrome_tray(
    qtbot: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = _FakePrivilegedBackend(MACOS_CAPABILITIES)
    session = _FakeUserSessionAdapter(MACOS_CAPABILITIES, active_tz="America/New_York")
    store = ConfigStore(tmp_path / "config.json")
    win = VeilMainWindow(
        backend=backend,
        session_adapter=session,
        capabilities=MACOS_CAPABILITIES,
        config_store=store,
        enable_os_hooks=False,
        auto_refresh_on_init=False,
    )
    qtbot.addWidget(win)
    try:
        assert "pf" in win.ks_chk.text()
        assert "pf" in win.ipv6_chk.text()
        assert win.smhnr_chk.isVisible() is False
        assert win.loc_chk.isVisible() is False
        assert "TCC" in win.loc_tcc_lbl.text()
        assert "smhnr" not in dict(win.health_pills.pill_keys)
        assert "dns_guard" not in dict(win.health_pills.pill_keys)

        # Open Location Settings button delegates cleanly to session adapter.
        win.open_loc_settings_btn.click()
        assert session.location_settings_opened == 1

        # Read-only macOS TCC location pill must NOT count as an active protection layer.
        win.last_backend_status = backend.get_status()
        win._refresh_overall_shield_ui()
        assert win.health_pills.active_count() == 0

        # Export .mobileconfig writes a valid Apple XML Configuration Profile.
        mc_path = tmp_path / "veil.mobileconfig"
        monkeypatch.setattr(
            mw_mod.QFileDialog,
            "getSaveFileName",
            staticmethod(
                lambda *_a, **_kw: (str(mc_path), "Configuration Profile (*.mobileconfig)")
            ),
        )
        win._on_export_mobileconfig()
        assert mc_path.is_file()
        parsed = plistlib.loads(mc_path.read_bytes())
        assert parsed["PayloadType"] == "Configuration"
        assert len(parsed["PayloadContent"]) == 4

        # Monochrome template icon for macOS Menu Bar sets Qt mask flag and includes @1x + @2x.
        mac_icon = make_tray_state_icon("protected", monochrome_mask=True)
        assert mac_icon.isMask() is True
        avail = [(sz.width(), sz.height()) for sz in mac_icon.availableSizes()]
        assert (22, 22) in avail and (44, 44) in avail

        # Clicking Diagnostics 'flush_dns' Fix calls backend.flush_dns cleanly on macOS.
        win._handle_fix_action("flush_dns")
        qtbot.waitUntil(
            lambda: any(name == "flush_dns" for name, _ in backend.calls),
            timeout=3000,
        )
    finally:
        win.shutdown_and_quit(restore_defaults=False)


def test_audit_regressions_proxy_validation_tz_iana_sync_and_zero_layer_banner(
    qtbot: Any,
    tmp_path: Path,
) -> None:
    """Regression tests for Stage E audit fixes (proxy validation, IANA sync, 0-layer banner)."""
    backend = _FakePrivilegedBackend(WINDOWS_CAPABILITIES)
    session = _FakeUserSessionAdapter(WINDOWS_CAPABILITIES, active_tz="Iran Standard Time")

    def _strict_normalize(raw: str) -> str:
        if raw.strip() and not raw.strip().rsplit(":", 1)[-1].isdigit():
            raise ValueError("Missing proxy port")
        return raw.strip()

    session.normalize_proxy_for_httpx = _strict_normalize  # type: ignore[method-assign]
    store = ConfigStore(tmp_path / "config.json")
    win = VeilMainWindow(
        backend=backend,
        session_adapter=session,
        capabilities=WINDOWS_CAPABILITIES,
        config_store=store,
        enable_os_hooks=False,
        auto_refresh_on_init=False,
    )
    qtbot.addWidget(win)
    try:
        win.show()
        # 1. Malformed proxy must not permanently disable Refresh Now.
        win.use_lookup_proxy_chk.setChecked(True)
        win.proxy_input.setText("socks5://127.0.0.1")
        win.refresh_exit(force=True)
        assert win.refresh_btn.isEnabled() is True
        assert win.error_banner.isVisible() is True

        # 2. tz_chk ON with 0 active layers & no exit IP yet must NOT show green Protected (0).
        win.error_banner.clear()
        win.tz_chk.setChecked(True)
        win.last_win_tz = None
        win._refresh_overall_shield_ui()
        assert "Protected (0" not in win.shield_banner.title_lbl.text()

        # 3. Syncing Windows TZ updates active_iana_tz so Leak Self-Test does not see stale IANA.
        win.last_backend_status["active_iana_tz"] = "Asia/Tehran"
        win._sync_timezone_async("W. Europe Standard Time")
        qtbot.waitUntil(
            lambda: win.last_backend_status.get("active_tz") == "W. Europe Standard Time",
            timeout=3000,
        )
        assert win.last_backend_status.get("active_iana_tz") != "Asia/Tehran"
        assert bool(win.last_backend_status.get("active_iana_tz"))
    finally:
        win.shutdown_and_quit(restore_defaults=False)


def test_check_for_updates_button_notify_only_flow(
    qtbot: Any,
    veil_window: tuple[VeilMainWindow, _FakePrivilegedBackend],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Check for Updates button handles update-available without auto-executing anything."""
    win, _backend = veil_window
    opened_urls: list[str] = []

    monkeypatch.setattr(
        mw_mod,
        "check_for_updates",
        lambda _url, current_version="2.0.0": {
            "current_version": current_version,
            "latest_version": "2.1.0",
            "update_available": True,
            "release_url": "https://github.com/SORUSH-arch/Veil/releases/tag/v2.1.0",
            "sha256_url": "",
        },
    )
    monkeypatch.setattr(
        mw_mod.QMessageBox,
        "exec",
        lambda _self: QMessageBox.StandardButton.Yes,
    )
    monkeypatch.setattr(
        mw_mod.QDesktopServices,
        "openUrl",
        staticmethod(lambda qurl: opened_urls.append(qurl.toString()) or True),
    )

    win.check_updates_btn.click()
    qtbot.waitUntil(lambda: len(opened_urls) == 1, timeout=3000)
    assert opened_urls == ["https://github.com/SORUSH-arch/Veil/releases/tag/v2.1.0"]
    assert win.check_updates_btn.isEnabled() is True


def test_theme_adaptive_stylesheets_for_all_platforms() -> None:
    expected_fonts = {
        "windows": "Segoe UI",
        "linux": "Inter",
        "macos": "-apple-system",
    }
    for plat, font_token in expected_fonts.items():
        for dark in (True, False):
            qss = build_adaptive_stylesheet(dark=dark, accent="#2563eb", platform=plat)
            assert qss.count("{") == qss.count("}")
            assert font_token in qss
            for prop in ("padding", "margin", "border", "spacing"):
                matches = re.findall(rf"{prop}[^;}}]*\d+\.\d+(?:px|pt)", qss)
                assert matches == [], f"{plat} dark={dark} fractional {prop}: {matches}"
