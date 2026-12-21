"""Native Windows 11 Qt 6.12 theming: Light/Dark mode, DWM chrome, accent color, pt typography."""

from __future__ import annotations

import ctypes
import os

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication, QPalette
from PySide6.QtWidgets import QApplication, QStyleFactory, QWidget

DWMWA_USE_IMMERSIVE_DARK_MODE = 20
DWMWA_WINDOW_CORNER_PREFERENCE = 33
DWMWCP_ROUND = 2


def is_dark_color_scheme() -> bool:
    """Detect current OS Light/Dark preference via Qt 6.5+ QStyleHints.colorScheme()."""
    hints = QGuiApplication.styleHints()
    if hints is not None:
        scheme = hints.colorScheme()
        if scheme == Qt.ColorScheme.Dark:
            return True
        if scheme == Qt.ColorScheme.Light:
            return False
    pal = QGuiApplication.palette()
    return pal.color(QPalette.ColorRole.Window).lightness() < 128


def get_system_accent_hex(app: QApplication) -> str:
    """Read Windows system accent color from Qt palette highlight role."""
    color = app.palette().color(QPalette.ColorRole.Highlight)
    if color.isValid():
        return color.name()
    return "#2563eb"


def build_adaptive_stylesheet(*, dark: bool, accent: str) -> str:
    """Build accessible Light/Dark QSS using pt font units (125%-150% DPI safe) and focus rings."""
    if dark:
        bg = "#13171d"
        surface = "#1c222b"
        surface_alt = "#232b36"
        border = "#303a47"
        text = "#f1f5f9"
        muted = "#94a3b8"
        btn_hover = "#2c3645"
    else:
        bg = "#f3f4f6"
        surface = "#ffffff"
        surface_alt = "#f8fafc"
        border = "#d1d5db"
        text = "#111827"
        muted = "#4b5563"
        btn_hover = "#e5e7eb"

    return (
        f"QWidget {{ background-color: {bg}; color: {text}; "
        "font-family: 'Segoe UI Variable', 'Segoe UI', sans-serif; font-size: 9.5pt; }}"
        "QLabel, QCheckBox { background: transparent; }"
        "QCheckBox { spacing: 6pt; }"
        f"QGroupBox {{ background-color: {surface}; border: 1px solid {border}; "
        "border-radius: 8px; margin-top: 10pt; padding: 10pt 8pt 8pt 8pt; font-weight: 600; }"
        f"QGroupBox::title {{ subcontrol-origin: margin; left: 10pt; padding: 0 4pt; "
        f"color: {accent}; background: transparent; }}"
        f"QTabWidget::pane {{ border: 1px solid {border}; border-radius: 8px; "
        f"background-color: {bg}; }}"
        f"QTabBar::tab {{ background-color: {surface}; color: {muted}; "
        f"border: 1px solid {border}; padding: 5pt 12pt; border-top-left-radius: 6px; "
        "border-top-right-radius: 6px; margin-right: 2pt; }"
        f"QTabBar::tab:selected {{ background-color: {surface_alt}; color: {text}; "
        f"border-bottom: 2px solid {accent}; font-weight: 600; }}"
        f"QLineEdit, QComboBox, QPlainTextEdit {{ background-color: {surface_alt}; "
        f"border: 1px solid {border}; border-radius: 6px; padding: 4pt 6pt; color: {text}; }}"
        f"QLineEdit:focus, QComboBox:focus, QPushButton:focus, QCheckBox:focus {{ "
        f"border: 1.5px solid {accent}; outline: none; }}"
        f"QPushButton {{ background-color: {surface}; border: 1px solid {border}; "
        f"border-radius: 6px; padding: 5pt 10pt; color: {text}; }}"
        f"QPushButton#healthPill {{ padding: 4pt 5pt; font-size: 9pt; }}"
        f"QPushButton:hover {{ background-color: {btn_hover}; }}"
        f"QPushButton:checked {{ background-color: {accent}; color: #ffffff; "
        f"border: 1px solid {accent}; font-weight: 600; }}"
        f"QPushButton:disabled {{ color: {muted}; border-color: {border}; }}"
        f"QPushButton[primary='true'] {{ background-color: {accent}; color: #ffffff; "
        f"border: 1px solid {accent}; font-weight: 600; }}"
        "QScrollArea { border: none; background: transparent; }"
        "QScrollBar:vertical { background: transparent; width: 8px; margin: 2px; }"
        f"QScrollBar::handle:vertical {{ background: {border}; border-radius: 4px; "
        "min-height: 24px; }"
        "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }"
    )


def apply_windows11_theme(app: QApplication) -> str:
    """Apply Qt 6.12 native windows11 style (if available) plus adaptive Light/Dark QSS."""
    available = QStyleFactory.keys()
    chosen = "windows11" if "windows11" in available else "Fusion"
    app.setStyle(chosen)
    dark = is_dark_color_scheme()
    accent = get_system_accent_hex(app)
    app.setStyleSheet(build_adaptive_stylesheet(dark=dark, accent=accent))
    return chosen


def sync_dwm_window_chrome(widget: QWidget, *, dark: bool) -> None:
    """Synchronize Win32 DWM immersive dark titlebar and Windows 11 rounded corners."""
    if os.environ.get("QT_QPA_PLATFORM", "").lower() == "offscreen":
        return
    try:
        hwnd = int(widget.winId())
        if not hwnd:
            return
        dwmapi = ctypes.WinDLL("dwmapi", use_last_error=True)
        dwmapi.DwmSetWindowAttribute.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        dwmapi.DwmSetWindowAttribute.restype = ctypes.c_int32
        dark_flag = ctypes.c_int(1 if dark else 0)
        dwmapi.DwmSetWindowAttribute(
            ctypes.c_void_p(hwnd),
            ctypes.c_uint32(DWMWA_USE_IMMERSIVE_DARK_MODE),
            ctypes.byref(dark_flag),
            ctypes.sizeof(dark_flag),
        )
        corner_pref = ctypes.c_int(DWMWCP_ROUND)
        dwmapi.DwmSetWindowAttribute(
            ctypes.c_void_p(hwnd),
            ctypes.c_uint32(DWMWA_WINDOW_CORNER_PREFERENCE),
            ctypes.byref(corner_pref),
            ctypes.sizeof(corner_pref),
        )
    except (OSError, AttributeError, ValueError):
        pass
