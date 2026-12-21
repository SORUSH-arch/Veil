"""Collapsible ring-buffered, severity-filterable plain-text activity log panel."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime

from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)


@dataclass(frozen=True)
class LogEntry:
    timestamp: str
    level: str  # "INFO" | "WARN" | "ERROR"
    message: str


class ActivityLogPanel(QWidget):
    """Collapsible ring-buffered activity log with severity and substring filters."""

    def __init__(self, *, max_entries: int = 500, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._entries: deque[LogEntry] = deque(maxlen=max_entries)

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(6)

        header = QHBoxLayout()
        self.toggle_btn = QPushButton("▸ Activity Log (0)")
        self.toggle_btn.setObjectName("logToggle")
        self.toggle_btn.setCheckable(True)
        self.toggle_btn.setChecked(False)
        self.toggle_btn.setAccessibleName("Toggle Activity Log")
        self.toggle_btn.toggled.connect(self._on_toggled)
        header.addWidget(self.toggle_btn)
        header.addStretch(1)
        root.addLayout(header)

        self.body = QWidget(self)
        body_layout = QVBoxLayout(self.body)
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(4)

        filter_row = QHBoxLayout()
        self.level_combo = QComboBox(self.body)
        self.level_combo.addItems(["ALL", "INFO", "WARN", "ERROR"])
        self.level_combo.setAccessibleName("Filter activity log severity")
        self.level_combo.currentTextChanged.connect(self._render)
        self.search_input = QLineEdit(self.body)
        self.search_input.setPlaceholderText("Filter events...")
        self.search_input.setAccessibleName("Search activity log")
        self.search_input.textChanged.connect(self._render)
        filter_row.addWidget(self.level_combo)
        filter_row.addWidget(self.search_input, 1)
        body_layout.addLayout(filter_row)

        self.text_view = QPlainTextEdit(self.body)
        self.text_view.setReadOnly(True)
        self.text_view.setMaximumHeight(140)
        self.text_view.setAccessibleName("Activity log entries")
        body_layout.addWidget(self.text_view)

        self.body.setVisible(False)
        root.addWidget(self.body)

    def _on_toggled(self, expanded: bool) -> None:
        self.body.setVisible(expanded)
        self._update_header_text()
        if expanded:
            self._render()

    def _update_header_text(self) -> None:
        arrow = "▾" if self.toggle_btn.isChecked() else "▸"
        self.toggle_btn.setText(f"{arrow} Activity Log ({len(self._entries)})")

    def append_event(self, level: str, message: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        lvl = level.upper() if level.upper() in ("INFO", "WARN", "ERROR") else "INFO"
        self._entries.append(LogEntry(ts, lvl, message))
        self._update_header_text()
        if self.body.isVisible():
            self._render()

    def _render(self) -> None:
        lvl_filter = self.level_combo.currentText()
        query = self.search_input.text().strip().lower()
        lines: list[str] = []
        for item in self._entries:
            if lvl_filter != "ALL" and item.level != lvl_filter:
                continue
            if query and query not in item.message.lower():
                continue
            lines.append(f"[{item.timestamp}] [{item.level}] {item.message}")
        self.text_view.setPlainText("\n".join(lines))
        bar = self.text_view.verticalScrollBar()
        if bar is not None:
            bar.setValue(bar.maximum())

    @property
    def entry_count(self) -> int:
        return len(self._entries)
