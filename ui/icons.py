"""Programmatic shape+color tray state icons and crisp ISO-3166 country badges (no emoji flags)."""

from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPen, QPixmap, QPolygonF

STATE_COLORS: dict[str, str] = {
    "protected": "#10b981",
    "partial": "#f59e0b",
    "paused": "#d97706",
    "offline": "#ef4444",
    "unprotected": "#64748b",
}


def make_tray_state_icon(state: str, *, size: int = 32) -> QIcon:
    """Render an accessible tray icon using distinct shapes + colors (not color alone)."""
    key = state if state in STATE_COLORS else "unprotected"
    color = QColor(STATE_COLORS[key])
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)

    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    if key == "protected":
        # Solid shield + checkmark.
        shield = QPolygonF(
            [
                QPointF(size * 0.50, size * 0.08),
                QPointF(size * 0.88, size * 0.22),
                QPointF(size * 0.82, size * 0.62),
                QPointF(size * 0.50, size * 0.92),
                QPointF(size * 0.18, size * 0.62),
                QPointF(size * 0.12, size * 0.22),
            ]
        )
        p.setBrush(color)
        p.setPen(QPen(color.darker(130), 1.5))
        p.drawPolygon(shield)
        p.setPen(QPen(Qt.GlobalColor.white, 2.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawLine(QPointF(size * 0.32, size * 0.50), QPointF(size * 0.46, size * 0.64))
        p.drawLine(QPointF(size * 0.46, size * 0.64), QPointF(size * 0.70, size * 0.36))

    elif key == "partial":
        # Warning triangle + exclamation mark.
        tri = QPolygonF(
            [
                QPointF(size * 0.50, size * 0.10),
                QPointF(size * 0.90, size * 0.86),
                QPointF(size * 0.10, size * 0.86),
            ]
        )
        p.setBrush(color)
        p.setPen(QPen(color.darker(130), 1.5))
        p.drawPolygon(tri)
        p.setPen(QPen(Qt.GlobalColor.black, 2.4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawLine(QPointF(size * 0.50, size * 0.34), QPointF(size * 0.50, size * 0.60))
        p.drawPoint(QPointF(size * 0.50, size * 0.74))

    elif key == "paused":
        # Amber circle + pause bars.
        p.setBrush(color)
        p.setPen(QPen(color.darker(130), 1.5))
        p.drawEllipse(QRectF(size * 0.10, size * 0.10, size * 0.80, size * 0.80))
        p.setPen(QPen(Qt.GlobalColor.white, 2.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawLine(QPointF(size * 0.40, size * 0.34), QPointF(size * 0.40, size * 0.66))
        p.drawLine(QPointF(size * 0.60, size * 0.34), QPointF(size * 0.60, size * 0.66))

    elif key == "offline":
        # Circle with diagonal slash.
        p.setBrush(color)
        p.setPen(QPen(color.darker(130), 1.5))
        p.drawEllipse(QRectF(size * 0.10, size * 0.10, size * 0.80, size * 0.80))
        p.setPen(QPen(Qt.GlobalColor.white, 2.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawLine(QPointF(size * 0.30, size * 0.30), QPointF(size * 0.70, size * 0.70))

    else:
        # Hollow neutral shield (unprotected).
        shield = QPolygonF(
            [
                QPointF(size * 0.50, size * 0.10),
                QPointF(size * 0.86, size * 0.24),
                QPointF(size * 0.80, size * 0.62),
                QPointF(size * 0.50, size * 0.90),
                QPointF(size * 0.20, size * 0.62),
                QPointF(size * 0.14, size * 0.24),
            ]
        )
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(color, 2.5))
        p.drawPolygon(shield)

    p.end()
    return QIcon(pm)


def make_country_badge_pixmap(country_code: str, *, width: int = 34, height: int = 22) -> QPixmap:
    """Render a crisp rounded ISO-3166 pill badge (reliable on Windows 11 without emoji flags)."""
    code = (country_code or "--").strip().upper()[:2] or "--"
    pm = QPixmap(width, height)
    pm.fill(Qt.GlobalColor.transparent)

    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    p.setBrush(QColor("#2563eb"))
    p.setPen(QPen(QColor("#1d4ed8"), 1.0))
    p.drawRoundedRect(QRectF(0.5, 0.5, width - 1.0, height - 1.0), 5.0, 5.0)
    p.setPen(Qt.GlobalColor.white)
    font = QFont("Segoe UI", 8)
    font.setBold(True)
    p.setFont(font)
    p.drawText(QRectF(0, 0, width, height), Qt.AlignmentFlag.AlignCenter, code)
    p.end()
    return pm
