"""Cross-OS native Qt theming: Light/Dark mode, OS fonts, DWM chrome on Windows, pt typography."""

from __future__ import annotations

import ctypes
import os
import sys

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QGuiApplication, QPalette
from PySide6.QtWidgets import QApplication, QStyleFactory, QWidget

from core.paths import resource_path

DWMWA_USE_IMMERSIVE_DARK_MODE = 20
DWMWA_WINDOW_CORNER_PREFERENCE = 33
DWMWCP_ROUND = 2


def _normalize_platform_name(platform: str | None = None) -> str:
    plat = (platform or sys.platform).lower()
    if plat.startswith("win"):
        return "windows"
    if plat in ("darwin", "macos"):
        return "macos"
    return "linux"


def _platform_font_family(platform: str | None = None) -> str:
    """Return an OS-native UI font stack for Windows, macOS, or Linux."""
    os_name = _normalize_platform_name(platform)
    if os_name == "windows":
        return "'Segoe UI Variable', 'Segoe UI', sans-serif"
    if os_name == "macos":
        return "'-apple-system', '.AppleSystemUIFont', 'SF Pro Text', 'Helvetica Neue', sans-serif"
    return "'Inter', 'Cantarell', 'Noto Sans', 'Ubuntu', sans-serif"


def _accent_foreground_hex(accent_hex: str) -> tuple[str, str]:
    """Return (text_hex, check_png_relpath) with high contrast against accent_hex."""
    color = QColor(accent_hex)
    if color.isValid():
        # WCAG relative luminance approximation
        lum = (0.299 * color.redF()) + (0.587 * color.greenF()) + (0.114 * color.blueF())
        if lum > 0.62:
            return "#0f172a", "assets/check_mark_dark.png"
    return "#ffffff", "assets/check_mark.png"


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
    """Read OS system accent color from Qt palette highlight role."""
    color = app.palette().color(QPalette.ColorRole.Highlight)
    if color.isValid():
        return color.name()
    return "#2563eb"


def build_adaptive_stylesheet(
    *,
    dark: bool,
    accent: str,
    platform: str | None = None,
) -> str:
    """Build accessible Light/Dark QSS using pt font units (125%-150% DPI safe) and focus rings."""
    if dark:
        bg = "#13171d"
        surface = "#1c222b"
        surface_alt = "#232b36"
        border = "#303a47"
        cb_border = "#64748b"
        text = "#f1f5f9"
        muted = "#94a3b8"
        btn_hover = "#2c3645"
    else:
        bg = "#f3f4f6"
        surface = "#ffffff"
        surface_alt = "#f8fafc"
        border = "#d1d5db"
        cb_border = "#6b7280"
        text = "#111827"
        muted = "#4b5563"
        btn_hover = "#e5e7eb"

    font_family = _platform_font_family(platform)
    accent_fg, check_rel = _accent_foreground_hex(accent)
    check_path = resource_path(check_rel)
    check_url_rule = f'image: url("{check_path.as_posix()}");' if check_path.is_file() else ""

    accent_color = QColor(accent)
    if dark and (not accent_color.isValid() or accent_color.lightness() < 140):
        group_title_color = "#60a5fa"
    else:
        group_title_color = accent

    return (
        f"QWidget {{ background-color: {bg}; color: {text}; "
        f"font-family: {font_family}; font-size: 9.5pt; }}"
        "QLabel, QCheckBox { background: transparent; }"
        f"QLabel#presetBadge {{ color: {muted}; border: 1px solid {border}; border-radius: 4px; "
        f"background-color: {surface_alt}; padding: 2px 8px; font-weight: 600; }}"
        "QCheckBox { spacing: 8px; padding: 1px 0px; }"
        f"QCheckBox::indicator {{ width: 16px; height: 16px; border: 1px solid {cb_border}; "
        f"border-radius: 3px; background-color: {surface_alt}; }}"
        f"QCheckBox::indicator:hover {{ border: 1px solid {accent}; }}"
        f"QCheckBox::indicator:checked {{ background-color: {accent}; "
        f"border: 1px solid {accent}; {check_url_rule} }}"
        f"QCheckBox::indicator:checked:hover {{ background-color: {accent}; "
        f"border: 1px solid {text}; {check_url_rule} }}"
        f"QCheckBox::indicator:disabled {{ border: 1px solid {border}; "
        f"background-color: {surface}; }}"
        f"QCheckBox::indicator:checked:disabled {{ background-color: {muted}; "
        f"border: 1px solid {muted}; {check_url_rule} }}"
        f"QGroupBox {{ background-color: {surface}; border: 1px solid {border}; "
        "border-radius: 8px; margin-top: 12px; padding: 14px 8px 6px 8px; font-weight: 600; }"
        f"QGroupBox::title {{ subcontrol-origin: margin; subcontrol-position: top left; "
        f"left: 10px; top: 2px; padding: 0px 6px; "
        f"color: {group_title_color}; background-color: {bg}; }}"
        f"QTabWidget::pane {{ border: 1px solid {border}; border-radius: 8px; "
        f"background-color: {bg}; }}"
        f"QTabBar::tab {{ background-color: {surface}; color: {muted}; "
        f"border: 1px solid {border}; padding: 5px 14px; border-top-left-radius: 6px; "
        "border-top-right-radius: 6px; margin-right: 4px; }"
        f"QTabBar::tab:selected {{ background-color: {surface_alt}; color: {text}; "
        f"border-bottom: 2px solid {accent}; font-weight: 600; }}"
        f"QLineEdit, QComboBox, QPlainTextEdit {{ background-color: {surface_alt}; "
        f"border: 1px solid {border}; border-radius: 6px; padding: 5px 8px; color: {text}; }}"
        f"QLineEdit:focus, QComboBox:focus, QPushButton:focus, QCheckBox:focus {{ "
        f"border: 2px solid {accent}; outline: none; }}"
        f"QPushButton {{ background-color: {surface}; border: 1px solid {border}; "
        f"border-radius: 6px; padding: 5px 12px; color: {text}; }}"
        "QPushButton#healthPill { padding: 4px 6px; font-size: 9pt; }"
        "QPushButton#logToggle { padding: 4px 10px; font-weight: 500; }"
        f"QPushButton#logToggle:checked {{ background-color: {surface_alt}; color: {text}; "
        f"border: 1px solid {accent}; font-weight: 600; }}"
        f"QPushButton:hover {{ background-color: {btn_hover}; }}"
        f"QPushButton:checked {{ background-color: {accent}; color: {accent_fg}; "
        f"border: 1px solid {accent}; font-weight: 600; }}"
        f"QPushButton:checked:hover {{ background-color: {accent}; color: {accent_fg}; "
        f"border: 1px solid {text}; }}"
        f"QPushButton:disabled {{ color: {muted}; border-color: {border}; }}"
        f"QPushButton[primary='true'] {{ background-color: {accent}; color: {accent_fg}; "
        f"border: 1px solid {accent}; font-weight: 600; }}"
        "QScrollArea { border: none; background: transparent; }"
        "QScrollBar:vertical { background: transparent; width: 8px; margin: 2px; }"
        f"QScrollBar::handle:vertical {{ background: {border}; border-radius: 4px; "
        "min-height: 24px; }"
        "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }"
    )


def apply_platform_theme(app: QApplication, *, platform: str | None = None) -> str:
    """Apply the native Qt style for Windows, macOS, or Linux plus adaptive Light/Dark QSS."""
    os_name = _normalize_platform_name(platform)
    available = QStyleFactory.keys()
    if os_name == "windows":
        win_match = next((k for k in available if k.lower() == "windows11"), None)
        chosen = win_match if win_match is not None else "Fusion"
    elif os_name == "macos":
        mac_match = next((k for k in available if k.lower() == "macos"), None)
        chosen = mac_match if mac_match is not None else "Fusion"
    else:
        chosen = "Fusion"

    current_style = app.style()
    if current_style is None or current_style.name().lower() != chosen.lower():
        app.setStyle(chosen)
    dark = is_dark_color_scheme()
    accent = get_system_accent_hex(app)
    app.setStyleSheet(build_adaptive_stylesheet(dark=dark, accent=accent, platform=os_name))
    return chosen


def apply_windows11_theme(app: QApplication) -> str:
    """Backward-compatible alias delegating to apply_platform_theme."""
    return apply_platform_theme(app)


def sync_dwm_window_chrome(widget: QWidget, *, dark: bool) -> None:
    """Synchronize Win32 DWM immersive dark titlebar and Windows 11 rounded corners."""
    if os.environ.get("QT_QPA_PLATFORM", "").lower() == "offscreen":
        return
    if sys.platform == "win32":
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
