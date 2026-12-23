# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for macOS Veil (Veil.app GUI bundle + standalone veil-daemon binary)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

REPO_ROOT = Path(SPECPATH).resolve().parents[1]  # noqa: F821
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
os.environ["PYTHONPATH"] = str(REPO_ROOT) + (
    os.pathsep + os.environ["PYTHONPATH"] if os.environ.get("PYTHONPATH") else ""
)

COMMON_EXCLUDES = [
    "tkinter",
    "unittest",
    "pydoc",
    "doctest",
    "test",
    "pytest",
    "pytestqt",
    "respx",
    "mypy",
    "ruff",
    "backends.windows",
    "backends.linux",
]

QT_EXCLUDES = [
    "PySide6.QtQuick",
    "PySide6.QtQuickWidgets",
    "PySide6.QtQuickControls2",
    "PySide6.QtQml",
    "PySide6.QtQmlModels",
    "PySide6.QtPdf",
    "PySide6.QtPdfWidgets",
    "PySide6.QtOpenGL",
    "PySide6.QtOpenGLWidgets",
    "PySide6.QtNetwork",
    "PySide6.QtSql",
    "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtWebChannel",
    "PySide6.QtSvg",
    "PySide6.QtSvgWidgets",
    "PySide6.QtPrintSupport",
    "PySide6.QtDBus",
    "PySide6.QtBluetooth",
    "PySide6.QtSensors",
    "PySide6.QtPositioning",
    "PySide6.QtCharts",
    "PySide6.QtDataVisualization",
    "PySide6.Qt3DCore",
    "PySide6.Qt3DRender",
    "PySide6.QtDesigner",
    "PySide6.QtHelp",
    "PySide6.QtTest",
]

DAEMON_EXCLUDES = COMMON_EXCLUDES + QT_EXCLUDES + [
    "PySide6",
    "shiboken6",
    "ui",
    "websockets",
    "httpx",
    "httpcore",
    "h11",
    "h2",
    "hpack",
    "hyperframe",
    "socksio",
    "core.vpn",
    "backends.macos.session",
    "backends.macos.net_events",
]

shared_datas = [
    (str(REPO_ROOT / "assets" / "veil.ico"), "assets"),
    (str(REPO_ROOT / "assets" / "veil.png"), "assets"),
    (str(REPO_ROOT / "assets" / "windows_zones.json"), "assets"),
    (str(REPO_ROOT / "assets" / "check_mark.png"), "assets"),
    (str(REPO_ROOT / "assets" / "check_mark_dark.png"), "assets"),
]
_vpn_bin_dir = REPO_ROOT / "build" / "vpn_bin"
_daemon_extra_datas = []
for _vpn_name in ("tun2socks", "usque"):
    if (_vpn_bin_dir / _vpn_name).is_file():
        shared_datas.append((str(_vpn_bin_dir / _vpn_name), "bin"))
        _daemon_extra_datas.append((str(_vpn_bin_dir / _vpn_name), "bin"))
shared_datas += collect_data_files("tzdata")

tray_hiddenimports = (
    ["socksio", "h2", "hpack", "hyperframe"]
    + collect_submodules("backends.macos")
    + collect_submodules("websockets")
    + collect_submodules("core.vpn")
)
daemon_hiddenimports = [
    "backends.macos",
    "backends.macos.backend",
    "backends.macos.browser_policies",
    "backends.macos.dns",
    "backends.macos.firewall",
    "backends.macos.hosts",
    "backends.macos.ipc",
    "backends.macos.runner",
    "backends.macos.timezone",
]

a_tray = Analysis(
    [str(REPO_ROOT / "main.py")],
    pathex=[str(REPO_ROOT)],
    binaries=[],
    datas=list(shared_datas),
    hiddenimports=tray_hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=COMMON_EXCLUDES + QT_EXCLUDES,
    noarchive=False,
    optimize=1,
)

pyz_tray = PYZ(a_tray.pure)
exe_tray = EXE(
    pyz_tray,
    a_tray.scripts,
    [],
    exclude_binaries=True,
    name="Veil",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    entitlements_file=str(Path(SPECPATH).resolve() / "entitlements.plist"),  # noqa: F821
)

coll_tray = COLLECT(
    exe_tray,
    a_tray.binaries,
    a_tray.datas,
    strip=False,
    upx=False,
    name="Veil",
)

app = BUNDLE(
    coll_tray,
    name="Veil.app",
    bundle_identifier="com.veil.tray",
    info_plist={
        "CFBundleName": "Veil",
        "CFBundleDisplayName": "Veil",
        "CFBundleVersion": "2.2.0",
        "CFBundleShortVersionString": "2.2.0",
        "LSMinimumSystemVersion": "14.0",
        "NSHighResolutionCapable": True,
        "NSAppleEventsUsageDescription": (
            "Veil optionally requests permission to gracefully restart Electron desktop apps "
            "after you confirm a timezone refresh."
        ),
    },
)

a_daemon = Analysis(
    [str(REPO_ROOT / "service" / "daemon_main.py")],
    pathex=[str(REPO_ROOT)],
    binaries=[],
    datas=[
        (str(REPO_ROOT / "assets" / "windows_zones.json"), "assets"),
        *_daemon_extra_datas,
        *collect_data_files("tzdata"),
    ],
    hiddenimports=daemon_hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=DAEMON_EXCLUDES,
    noarchive=False,
    optimize=1,
)

pyz_daemon = PYZ(a_daemon.pure)
exe_daemon = EXE(
    pyz_daemon,
    a_daemon.scripts,
    [],
    exclude_binaries=True,
    name="veil-daemon",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    entitlements_file=str(Path(SPECPATH).resolve() / "entitlements_daemon.plist"),  # noqa: F821
)

coll_daemon = COLLECT(
    exe_daemon,
    a_daemon.binaries,
    a_daemon.datas,
    strip=False,
    upx=False,
    name="veil-daemon",
)
