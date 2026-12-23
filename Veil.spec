# -*- mode: python ; coding: utf-8 -*-
"""Dual-binary --onedir PyInstaller spec for Veil v2 (VeilTray.exe + VeilService.exe)."""

from __future__ import annotations

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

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
    "backends.linux",
    "backends.macos",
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

SERVICE_EXCLUDES = COMMON_EXCLUDES + QT_EXCLUDES + [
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
]

PRUNE_TOKENS = (
    "opengl32sw.dll",
    "d3dcompiler_47.dll",
    "qt6quick",
    "qt6qml",
    "qt6pdf",
    "qt6opengl",
    "qt6network",
    "qt6virtualkeyboard",
    "qt6shadertools",
    "qt6labs",
    "qt6svg",
    "qt6dbus",
    "qt6sql",
    "qt6multimedia",
    "qt6printsupport",
    "qt6test",
    "qt6designer",
    "qt6webengine",
    "qdirect2d.dll",
    "qoffscreen.dll",
    "qminimal.dll",
    "qgif.dll",
    "qjpeg.dll",
    "qsvg.dll",
    "qsvgicon.dll",
    "qtga.dll",
    "qtiff.dll",
    "qwbmp.dll",
    "qwebp.dll",
    "qicns.dll",
    "qpdf.dll",
)


def _should_prune(dest: str, src: str) -> bool:
    low_dest = dest.replace("\\", "/").lower()
    low_src = src.replace("\\", "/").lower()
    for token in PRUNE_TOKENS:
        if token in low_dest or token in low_src:
            return True
    if low_dest.endswith(".qm") and not (
        low_dest.endswith("qtbase_en.qm") or low_dest.endswith("qt_en.qm")
    ):
        return True
    return False


def _prune_toc(toc):
    return [entry for entry in toc if not _should_prune(str(entry[0]), str(entry[1]))]


shared_datas = [
    ("assets/veil.ico", "assets"),
    ("assets/windows_zones.json", "assets"),
    ("assets/check_mark.png", "assets"),
    ("assets/check_mark_dark.png", "assets"),
]
shared_datas += collect_data_files("tzdata")

tray_hiddenimports = (
    ["socksio", "h2", "hpack", "hyperframe"]
    + collect_submodules("backends.windows")
    + collect_submodules("websockets")
    + collect_submodules("core.vpn")
)

a_tray = Analysis(
    ["main.py"],
    pathex=["."],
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
a_tray.binaries = _prune_toc(a_tray.binaries)
a_tray.datas = _prune_toc(a_tray.datas)

pyz_tray = PYZ(a_tray.pure)
exe_tray = EXE(
    pyz_tray,
    a_tray.scripts,
    [],
    exclude_binaries=True,
    name="VeilTray",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=False,
    manifest="packaging/veil_tray.manifest",
    version="packaging/version_info.txt",
    icon=["assets/veil.ico"],
)

a_svc = Analysis(
    ["service/veil_service.py"],
    pathex=["."],
    binaries=[],
    datas=[("assets/windows_zones.json", "assets")] + collect_data_files("tzdata"),
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=SERVICE_EXCLUDES,
    noarchive=False,
    optimize=1,
)
a_svc.binaries = _prune_toc(a_svc.binaries)
a_svc.datas = _prune_toc(a_svc.datas)

pyz_svc = PYZ(a_svc.pure)
exe_svc = EXE(
    pyz_svc,
    a_svc.scripts,
    [],
    exclude_binaries=True,
    name="VeilService",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=False,
    manifest="packaging/veil_service.manifest",
    version="packaging/version_info.txt",
    icon=["assets/veil.ico"],
)

coll = COLLECT(
    exe_tray,
    a_tray.binaries,
    a_tray.datas,
    exe_svc,
    a_svc.binaries,
    a_svc.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="Veil",
)
