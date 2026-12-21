"""Cross-OS Veil Tray entry point (unprivileged, single-instance lock, native OS UI)."""

from __future__ import annotations

import sys

from PySide6.QtGui import QGuiApplication, QIcon
from PySide6.QtWidgets import QApplication, QSystemTrayIcon

from backends import create_user_session_adapter
from core.paths import resource_path
from ui.icons import make_tray_state_icon
from ui.main_window import VeilMainWindow
from ui.theme import apply_platform_theme, is_dark_color_scheme


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    session_adapter = create_user_session_adapter()
    if not session_adapter.acquire_single_instance():
        return 0

    try:
        qt_argv = [sys.argv[0], *args] if argv is not None else sys.argv
        app = QApplication(qt_argv)
        apply_platform_theme(app, platform=session_adapter.capabilities.os_name)
        app.setQuitOnLastWindowClosed(False)

        icon_rel = "assets/veil.ico" if sys.platform == "win32" else "assets/veil.png"
        ico_path = resource_path(icon_rel)
        if not ico_path.exists():
            ico_path = resource_path("assets/veil.ico")
        app_icon = QIcon(str(ico_path)) if ico_path.exists() else QIcon()
        if app_icon.isNull():
            app_icon = make_tray_state_icon("protected", size=64)
        app.setWindowIcon(app_icon)

        win = VeilMainWindow(app_icon=app_icon, session_adapter=session_adapter)
        hints = QGuiApplication.styleHints()
        if hints is not None:

            def _on_color_scheme_changed(_scheme: object) -> None:
                apply_platform_theme(app, platform=session_adapter.capabilities.os_name)
                session_adapter.sync_window_chrome(win, dark=is_dark_color_scheme())

            hints.colorSchemeChanged.connect(_on_color_scheme_changed)
        app.commitDataRequest.connect(
            lambda _mgr: win.shutdown_and_quit(restore_defaults=win.config.restore_on_quit)
        )
        app.aboutToQuit.connect(win.cleanup_for_quit)
        app.aboutToQuit.connect(session_adapter.release_single_instance)

        if "--minimized" not in args:
            win.show()
        elif (
            session_adapter.capabilities.os_name == "linux"
            and not QSystemTrayIcon.isSystemTrayAvailable()
        ):
            # Never strand the window invisible on GNOME Wayland without an AppIndicator host.
            win.showMinimized()
        return int(app.exec())
    finally:
        session_adapter.release_single_instance()


if __name__ == "__main__":
    raise SystemExit(main())
