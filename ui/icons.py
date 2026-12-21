"""Programmatic shape+color tray state icons and crisp ISO-3166 country badges (no emoji flags)."""

from __future__ import annotations

import sys

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QIcon, QImage, QPainter, QPen, QPixmap, QPolygonF

STATE_COLORS: dict[str, str] = {
    "protected": "#10b981",
    "partial": "#f59e0b",
    "paused": "#d97706",
    "offline": "#ef4444",
    "unprotected": "#64748b",
}


def _badge_font_family(platform: str | None = None) -> str:
    plat = (platform or sys.platform).lower()
    if plat.startswith("win"):
        return "Segoe UI"
    if plat in ("darwin", "macos"):
        return "Helvetica Neue"
    return "Sans Serif"


def _render_tray_pixmap(key: str, *, size: int, monochrome_mask: bool) -> QPixmap:
    """Render a tray state pixmap via ARGB32_Premultiplied QImage with scaled strokes."""
    color = QColor(Qt.GlobalColor.black) if monochrome_mask else QColor(STATE_COLORS[key])
    scale = max(0.5, size / 32.0)

    img = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
    img.fill(Qt.GlobalColor.transparent)

    p = QPainter(img)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    def _begin_inner_glyph(base_color: Qt.GlobalColor, base_width: float) -> None:
        width = base_width * scale
        if monochrome_mask:
            # Opaque pen under CompositionMode_Clear punches alpha across raster & CoreGraphics.
            p.setCompositionMode(QPainter.CompositionMode.CompositionMode_Clear)
            p.setPen(
                QPen(
                    Qt.GlobalColor.black,
                    width,
                    Qt.PenStyle.SolidLine,
                    Qt.PenCapStyle.RoundCap,
                )
            )
        else:
            p.setPen(
                QPen(
                    base_color,
                    width,
                    Qt.PenStyle.SolidLine,
                    Qt.PenCapStyle.RoundCap,
                )
            )

    outline_width = 1.5 * scale
    outline_color = color if monochrome_mask else color.darker(130)

    if key == "protected":
        # Solid full-bleed shield + checkmark.
        shield = QPolygonF(
            [
                QPointF(size * 0.50, size * 0.03),
                QPointF(size * 0.94, size * 0.18),
                QPointF(size * 0.87, size * 0.65),
                QPointF(size * 0.50, size * 0.97),
                QPointF(size * 0.13, size * 0.65),
                QPointF(size * 0.06, size * 0.18),
            ]
        )
        p.setBrush(color)
        p.setPen(QPen(outline_color, outline_width))
        p.drawPolygon(shield)
        _begin_inner_glyph(Qt.GlobalColor.white, 2.8)
        p.drawLine(QPointF(size * 0.29, size * 0.51), QPointF(size * 0.45, size * 0.67))
        p.drawLine(QPointF(size * 0.45, size * 0.67), QPointF(size * 0.73, size * 0.34))

    elif key == "partial":
        # Warning triangle + exclamation mark.
        tri = QPolygonF(
            [
                QPointF(size * 0.50, size * 0.04),
                QPointF(size * 0.96, size * 0.92),
                QPointF(size * 0.04, size * 0.92),
            ]
        )
        p.setBrush(color)
        p.setPen(QPen(outline_color, outline_width))
        p.drawPolygon(tri)
        _begin_inner_glyph(Qt.GlobalColor.black, 2.6)
        p.drawLine(QPointF(size * 0.50, size * 0.31), QPointF(size * 0.50, size * 0.62))
        p.drawPoint(QPointF(size * 0.50, size * 0.78))

    elif key == "paused":
        # Circle + pause bars.
        p.setBrush(color)
        p.setPen(QPen(outline_color, outline_width))
        p.drawEllipse(QRectF(size * 0.04, size * 0.04, size * 0.92, size * 0.92))
        _begin_inner_glyph(Qt.GlobalColor.white, 3.0)
        p.drawLine(QPointF(size * 0.39, size * 0.31), QPointF(size * 0.39, size * 0.69))
        p.drawLine(QPointF(size * 0.61, size * 0.31), QPointF(size * 0.61, size * 0.69))

    elif key == "offline":
        # Circle with diagonal slash.
        p.setBrush(color)
        p.setPen(QPen(outline_color, outline_width))
        p.drawEllipse(QRectF(size * 0.04, size * 0.04, size * 0.92, size * 0.92))
        _begin_inner_glyph(Qt.GlobalColor.white, 2.8)
        p.drawLine(QPointF(size * 0.27, size * 0.27), QPointF(size * 0.73, size * 0.73))

    else:
        # Hollow neutral shield (unprotected).
        shield = QPolygonF(
            [
                QPointF(size * 0.50, size * 0.04),
                QPointF(size * 0.92, size * 0.20),
                QPointF(size * 0.85, size * 0.64),
                QPointF(size * 0.50, size * 0.96),
                QPointF(size * 0.15, size * 0.64),
                QPointF(size * 0.08, size * 0.20),
            ]
        )
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(color, 2.6 * scale))
        p.drawPolygon(shield)

    p.end()
    return QPixmap.fromImage(img)


def make_tray_state_icon(
    state: str,
    *,
    size: int = 32,
    monochrome_mask: bool = False,
) -> QIcon:
    """Render an accessible tray icon using distinct shapes + colors (or macOS @1x/@2x mask)."""
    key = state if state in STATE_COLORS else "unprotected"
    if monochrome_mask:
        icon = QIcon()
        pm_1x = _render_tray_pixmap(key, size=22, monochrome_mask=True)
        pm_2x = _render_tray_pixmap(key, size=44, monochrome_mask=True)
        pm_2x.setDevicePixelRatio(2.0)
        icon.addPixmap(pm_1x)
        icon.addPixmap(pm_2x)
        icon.setIsMask(True)
        return icon
    return QIcon(_render_tray_pixmap(key, size=size, monochrome_mask=False))


def make_country_badge_pixmap(
    country_code: str,
    *,
    width: int = 34,
    height: int = 22,
    platform: str | None = None,
) -> QPixmap:
    """Render a crisp rounded ISO-3166 pill badge (reliable cross-OS without emoji flags)."""
    code = (country_code or "--").strip().upper()[:2] or "--"
    pm = QPixmap(width, height)
    pm.fill(Qt.GlobalColor.transparent)

    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    p.setBrush(QColor("#2563eb"))
    p.setPen(QPen(QColor("#1d4ed8"), 1.0))
    p.drawRoundedRect(QRectF(0.5, 0.5, width - 1.0, height - 1.0), 5.0, 5.0)
    p.setPen(Qt.GlobalColor.white)
    font = QFont(_badge_font_family(platform), 8)
    font.setBold(True)
    p.setFont(font)
    p.drawText(QRectF(0, 0, width, height), Qt.AlignmentFlag.AlignCenter, code)
    p.end()
    return pm
