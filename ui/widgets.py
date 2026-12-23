"""Reusable accessible UI components: ShieldBanner, ParityRow, HealthPillBar, DiagnosticsDialog."""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core.diagnostics import DiagnosticsReport
from core.platform_protocol import PlatformCapabilities
from ui.icons import STATE_COLORS, make_country_badge_pixmap, make_tray_state_icon


def plain_label(text: str = "", *, bold: bool = False, parent: QWidget | None = None) -> QLabel:
    lbl = QLabel(text, parent)
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    if bold:
        lbl.setStyleSheet("font-weight: 600;")
    return lbl


class ShieldBanner(QFrame):
    """Top-level glanceable shield state banner with shape icon, text label, and pause controls."""

    resume_clicked = Signal()
    extend_pause_clicked = Signal()
    vpn_toggle_clicked = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFrameShape(QFrame.Shape.StyledPanel)
        row = QHBoxLayout(self)
        row.setContentsMargins(10, 5, 10, 5)
        row.setSpacing(10)

        self.icon_lbl = QLabel(self)
        self.icon_lbl.setFixedSize(26, 26)
        row.addWidget(self.icon_lbl)

        text_col = QVBoxLayout()
        text_col.setSpacing(1)
        self.title_lbl = plain_label("Initializing...", bold=True, parent=self)
        self.title_lbl.setStyleSheet("font-size: 11pt; font-weight: 700;")
        self.subtitle_lbl = plain_label("Probing system state...", parent=self)
        self.subtitle_lbl.setWordWrap(True)
        text_col.addWidget(self.title_lbl)
        text_col.addWidget(self.subtitle_lbl)
        row.addLayout(text_col, 1)

        self.vpn_btn = QPushButton("Connect VPN", self)
        self.vpn_btn.setAccessibleName("Quick connect or disconnect built-in Veil VPN")
        self.vpn_btn.clicked.connect(self.vpn_toggle_clicked.emit)
        row.addWidget(self.vpn_btn)

        self.extend_btn = QPushButton("+5 min", self)
        self.extend_btn.setVisible(False)
        self.extend_btn.clicked.connect(self.extend_pause_clicked.emit)
        self.resume_btn = QPushButton("Resume Now", self)
        self.resume_btn.setProperty("primary", True)
        self.resume_btn.setVisible(False)
        self.resume_btn.clicked.connect(self.resume_clicked.emit)
        row.addWidget(self.extend_btn)
        row.addWidget(self.resume_btn)

        self.set_state("unprotected", "Unprotected", "Enable protection modules below.")

    def set_vpn_button_state(self, vpn_state: str, location_label: str = "") -> None:
        if vpn_state == "connected":
            suffix = f" ({location_label})" if location_label else ""
            self.vpn_btn.setText(f"Disconnect VPN{suffix}")
            self.vpn_btn.setEnabled(True)
        elif vpn_state == "connecting":
            self.vpn_btn.setText("Connecting...")
            self.vpn_btn.setEnabled(False)
        else:
            self.vpn_btn.setText("Connect VPN")
            self.vpn_btn.setEnabled(True)

    def set_state(self, state: str, title: str, subtitle: str, *, paused: bool = False) -> None:
        color = STATE_COLORS.get(state, STATE_COLORS["unprotected"])
        self.setStyleSheet(f"ShieldBanner {{ border: 2px solid {color}; border-radius: 8px; }}")
        self.icon_lbl.setPixmap(make_tray_state_icon(state, size=28).pixmap(28, 28))
        self.title_lbl.setText(title)
        self.subtitle_lbl.setText(subtitle)
        self.resume_btn.setVisible(paused)
        self.extend_btn.setVisible(paused)
        self.vpn_btn.setVisible(not paused)


class ParityRow(QFrame):
    """Side-by-side live parity display: Country ISO badge, Exit IP, VPN TZ, and OS TZ."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFrameShape(QFrame.Shape.StyledPanel)
        grid = QGridLayout(self)
        grid.setContentsMargins(10, 5, 10, 5)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(2)

        self.flag_lbl = QLabel(self)
        self.flag_lbl.setPixmap(make_country_badge_pixmap("--"))
        self.exit_lbl = plain_label("Detecting exit IP...", bold=True, parent=self)
        self.exit_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.isp_lbl = plain_label("—", parent=self)
        self.vpn_tz_lbl = plain_label("VPN TZ: —", parent=self)
        self.vpn_tz_lbl.setWordWrap(True)
        self.os_tz_lbl = plain_label("OS TZ: —", parent=self)
        self.os_tz_lbl.setWordWrap(True)

        grid.addWidget(self.flag_lbl, 0, 0, 2, 1)
        grid.addWidget(self.exit_lbl, 0, 1, 1, 2)
        grid.addWidget(self.isp_lbl, 1, 1, 1, 2)
        grid.addWidget(self.vpn_tz_lbl, 2, 0, 1, 2)
        grid.addWidget(self.os_tz_lbl, 2, 2, 1, 1)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(2, 1)

    def update_parity(
        self,
        *,
        country_code: str,
        exit_summary: str,
        isp_summary: str,
        vpn_tz: str,
        os_tz: str,
    ) -> None:
        self.flag_lbl.setPixmap(make_country_badge_pixmap(country_code))
        self.exit_lbl.setText(exit_summary)
        self.isp_lbl.setText(isp_summary)
        self.vpn_tz_lbl.setText(f"VPN TZ: {vpn_tz}")
        self.os_tz_lbl.setText(f"OS TZ: {os_tz}")


class ErrorBanner(QFrame):
    """Plain-language inline error banner with recovery action (never wiped by routine polls)."""

    retry_clicked = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setStyleSheet("ErrorBanner { border: 2px solid #ef4444; border-radius: 6px; }")
        row = QHBoxLayout(self)
        row.setContentsMargins(8, 6, 8, 6)
        self.msg_lbl = plain_label("", parent=self)
        self.msg_lbl.setWordWrap(True)
        self.retry_btn = QPushButton("Retry", self)
        self.retry_btn.clicked.connect(self.retry_clicked.emit)
        self.dismiss_btn = QPushButton("Dismiss", self)
        self.dismiss_btn.clicked.connect(self.clear)
        row.addWidget(self.msg_lbl, 1)
        row.addWidget(self.retry_btn)
        row.addWidget(self.dismiss_btn)
        self.setVisible(False)

    def show_error(self, message: str, *, show_retry: bool = True) -> None:
        self.msg_lbl.setText(message)
        self.retry_btn.setVisible(show_retry)
        self.setVisible(True)

    def clear(self) -> None:
        self.msg_lbl.setText("")
        self.setVisible(False)


class RestartBadgeBar(QFrame):
    """Auto-clearing restart-required badges for browsers, Electron apps, and DNS reload."""

    restart_electron_clicked = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setStyleSheet("RestartBadgeBar { border: 1px solid #f59e0b; border-radius: 6px; }")
        row = QHBoxLayout(self)
        row.setContentsMargins(8, 5, 8, 5)
        self.badge_lbl = plain_label("", parent=self)
        self.badge_lbl.setWordWrap(True)
        self.restart_electron_btn = QPushButton("Restart Electron Apps...", self)
        self.restart_electron_btn.setVisible(False)
        self.restart_electron_btn.clicked.connect(self.restart_electron_clicked.emit)
        row.addWidget(self.badge_lbl, 1)
        row.addWidget(self.restart_electron_btn)
        self.setVisible(False)

    def set_badges(self, messages: list[str], *, has_stale_electron: bool = False) -> None:
        if not messages:
            self.setVisible(False)
            self.restart_electron_btn.setVisible(False)
            return
        self.badge_lbl.setText(" • ".join(messages))
        self.restart_electron_btn.setVisible(has_stale_electron)
        self.setVisible(True)


class HealthPillBar(QWidget):
    """Per-layer health pills separating Active / Off-by-choice / Drifted / Read-Only."""

    fix_requested = Signal(str)

    PILL_KEYS: tuple[tuple[str, str], ...] = (
        ("timezone", "Timezone"),
        ("kill_switch", "Kill Switch"),
        ("ipv6", "IPv6"),
        ("smhnr", "SMHNR"),
        ("hosts", "Hosts"),
        ("browsers", "Browsers"),
        ("location", "Location"),
        ("webrtc", "WebRTC"),
    )

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        capabilities: PlatformCapabilities | None = None,
    ) -> None:
        super().__init__(parent)
        grid = QGridLayout(self)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(4)
        self._pills: dict[str, QPushButton] = {}
        self._states: dict[str, str] = {}
        self._pill_specs: tuple[tuple[str, str], ...] = self._build_pill_specs(capabilities)
        self._titles: dict[str, str] = dict(self._pill_specs)

        for idx, (key, title) in enumerate(self._pill_specs):
            btn = QPushButton(f"○ {title}: Off", self)
            btn.setObjectName("healthPill")
            btn.setMinimumWidth(0)
            btn.setAccessibleName(f"{title} health status")
            btn.clicked.connect(lambda _checked=False, k=key: self._on_pill_clicked(k))
            self._pills[key] = btn
            self._states[key] = "off"
            grid.addWidget(btn, idx // 4, idx % 4)
        for col in range(4):
            grid.setColumnStretch(col, 1)

    @classmethod
    def _build_pill_specs(
        cls, capabilities: PlatformCapabilities | None
    ) -> tuple[tuple[str, str], ...]:
        if capabilities is None or capabilities.os_name == "windows":
            return cls.PILL_KEYS
        specs: list[tuple[str, str]] = [
            ("timezone", "Timezone"),
            ("kill_switch", "Kill Switch"),
            ("ipv6", "IPv6"),
        ]
        if capabilities.supports_dns_racing_guard:
            specs.append(("dns_guard", "DNS Guard"))
        specs.extend(
            [
                ("hosts", "Hosts"),
                ("browsers", "Browsers"),
                ("location", "Location"),
                ("webrtc", "WebRTC"),
            ]
        )
        return tuple(specs)

    @property
    def pill_keys(self) -> tuple[tuple[str, str], ...]:
        """Return the active (key, title) pill specifications for this platform."""
        return self._pill_specs

    def _on_pill_clicked(self, key: str) -> None:
        if self._states.get(key) in ("degraded", "failed"):
            self.fix_requested.emit(key)

    def set_pill_state(self, key: str, state: str, label_override: str | None = None) -> None:
        """Set pill state: 'active' | 'off' | 'degraded' | 'failed' | 'readonly'."""
        resolved_key = key
        if (
            resolved_key not in self._pills
            and resolved_key == "smhnr"
            and "dns_guard" in self._pills
        ):
            resolved_key = "dns_guard"
        btn = self._pills.get(resolved_key)
        if btn is None:
            return
        self._states[resolved_key] = state
        title = self._titles[resolved_key]
        if state == "active":
            btn.setText(label_override or f"✓ {title}: ON")
            btn.setStyleSheet("border: 1px solid #10b981;")
            btn.setToolTip(f"{title} protection is active.")
        elif state == "degraded":
            btn.setText(label_override or f"! {title}: Fix")
            btn.setStyleSheet("border: 2px solid #f59e0b; font-weight: 600;")
            btn.setToolTip(f"{title} drifted or mismatched — click to fix.")
        elif state == "failed":
            btn.setText(label_override or f"✕ {title}: Fix")
            btn.setStyleSheet("border: 2px solid #ef4444; font-weight: 600;")
            btn.setToolTip(f"{title} failed — click to retry.")
        elif state == "readonly":
            btn.setText(label_override or f"i {title}: TCC")
            btn.setStyleSheet("")
            btn.setToolTip(
                f"{title} is managed by OS privacy controls (read-only audit; not toggled by Veil)."
            )
        else:
            btn.setText(label_override or f"○ {title}: Off")
            btn.setStyleSheet("")
            btn.setToolTip(f"{title} is off by user choice.")

    def active_count(self) -> int:
        """Return the number of health pills currently in the 'active' state."""
        return sum(1 for state in self._states.values() if state == "active")


class DiagnosticsDialog(QDialog):
    """Modal displaying One-Click Leak Self-Test results with inline Fix triggers."""

    fix_requested = Signal(str)

    def __init__(
        self,
        report: DiagnosticsReport,
        parent: QWidget | None = None,
        *,
        caveats: Sequence[str] = (),
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Veil — Leak Self-Test Report")
        self.setMinimumWidth(480)
        layout = QVBoxLayout(self)
        layout.setSpacing(8)

        header = plain_label(f"Overall Result: {report.overall.upper()}", bold=True, parent=self)
        header.setStyleSheet("font-size: 11pt; font-weight: 700;")
        layout.addWidget(header)

        glyphs = {"pass": "✓ PASS", "warn": "! WARN", "fail": "✕ FAIL", "info": "i INFO"}
        for chk in report.checks:
            box = QFrame(self)
            box.setFrameShape(QFrame.Shape.StyledPanel)
            vbox = QVBoxLayout(box)
            top = QHBoxLayout()
            badge = plain_label(f"[{glyphs.get(chk.status, chk.status)}] {chk.title}", bold=True)
            top.addWidget(badge, 1)
            if chk.fix_action:
                fix_btn = QPushButton("Fix", box)
                fix_btn.clicked.connect(
                    lambda _checked=False, act=chk.fix_action: self.fix_requested.emit(act)
                )
                top.addWidget(fix_btn)
            vbox.addLayout(top)
            summary = plain_label(chk.summary, parent=box)
            summary.setWordWrap(True)
            detail = plain_label(chk.detail, parent=box)
            detail.setWordWrap(True)
            vbox.addWidget(summary)
            vbox.addWidget(detail)
            layout.addWidget(box)

        cleaned_caveats = [c.strip() for c in caveats if c and c.strip()]
        if cleaned_caveats:
            notes_box = QFrame(self)
            notes_box.setFrameShape(QFrame.Shape.StyledPanel)
            notes_layout = QVBoxLayout(notes_box)
            notes_layout.setContentsMargins(8, 6, 8, 6)
            notes_lbl = plain_label(
                "Platform notes: " + " | ".join(cleaned_caveats),
                parent=notes_box,
            )
            notes_lbl.setWordWrap(True)
            notes_layout.addWidget(notes_lbl)
            layout.addWidget(notes_box)

        close_btn = QPushButton("Close", self)
        close_btn.clicked.connect(self.accept)
        layout.addWidget(close_btn, alignment=Qt.AlignmentFlag.AlignRight)
