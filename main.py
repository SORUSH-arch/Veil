"""Veil Tray entry point (unprivileged asInvoker, single-instance mutex, native Win11 UI)."""

from __future__ import annotations

import sys

from PySide6.QtGui import QGuiApplication, QIcon
from PySide6.QtWidgets import QApplication

from core.paths import resource_path
from core.single_instance import SingleInstanceMutex
from ui.main_window import VeilMainWindow
from ui.theme import apply_windows11_theme, is_dark_color_scheme, sync_dwm_window_chrome


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    mutex = SingleInstanceMutex()
    if not mutex.acquire():
        return 0

    app = QApplication(sys.argv)
    apply_windows11_theme(app)
    app.setQuitOnLastWindowClosed(False)

    ico_path = resource_path("assets/veil.ico")
    app_icon = QIcon(str(ico_path)) if ico_path.exists() else None
    if app_icon and not app_icon.isNull():
        app.setWindowIcon(app_icon)

    win = VeilMainWindow(app_icon=app_icon)
    hints = QGuiApplication.styleHints()
    if hints is not None:

        def _on_color_scheme_changed(_scheme: object) -> None:
            apply_windows11_theme(app)
            sync_dwm_window_chrome(win, dark=is_dark_color_scheme())

        hints.colorSchemeChanged.connect(_on_color_scheme_changed)
    app.commitDataRequest.connect(
        lambda _mgr: win.shutdown_and_quit(restore_defaults=win.config.restore_on_quit)
    )
    app.aboutToQuit.connect(win.net_monitor.stop)
    app.aboutToQuit.connect(win.cdp_engine.close)
    app.aboutToQuit.connect(mutex.release)

    if "--minimized" not in args:
        win.show()
    return int(app.exec())


if __name__ == "__main__":
    raise SystemExit(main())
