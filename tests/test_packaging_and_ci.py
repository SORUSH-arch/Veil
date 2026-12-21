"""Cross-OS static validation tests for Linux/macOS packaging, firewall rules, and CI."""

from __future__ import annotations

import plistlib
from pathlib import Path

from scripts.validate_packaging import (
    run_all_validations,
    validate_ci_workflow,
    validate_generated_firewall_rulesets,
    validate_linux_systemd_and_desktop,
    validate_macos_plists,
    validate_mobileconfig_generation,
    validate_uninstaller_safety,
)
from service import daemon_main


def test_macos_plists_valid_and_complete() -> None:
    assert validate_macos_plists() == []


def test_linux_systemd_unit_and_desktop_valid() -> None:
    assert validate_linux_systemd_and_desktop() == []


def test_uninstaller_and_maintainer_scripts_safe() -> None:
    assert validate_uninstaller_safety() == []


def test_generated_nft_and_pf_rulesets_preserve_invariants() -> None:
    assert validate_generated_firewall_rulesets() == []


def test_generated_mobileconfig_xml_valid() -> None:
    assert validate_mobileconfig_generation() == []


def test_github_actions_ci_matrix_valid() -> None:
    assert validate_ci_workflow() == []


def test_validate_packaging_entrypoint_clean() -> None:
    assert run_all_validations() == []


def test_daemon_check_imports_flag_works_for_linux_and_macos() -> None:
    assert daemon_main.main(["--check-imports"], platform="linux") == 0
    assert daemon_main.main(["--check-imports"], platform="darwin") == 0


def test_daemon_imports_do_not_require_httpx_or_websockets() -> None:
    """Ensure frozen veil-daemon (which excludes httpx/websockets/PySide6) imports cleanly."""
    import importlib
    import sys

    blocked = ("httpx", "websockets", "PySide6")
    saved: dict[str, object] = {}
    for mod in list(sys.modules):
        if mod in blocked or mod.startswith(
            ("core.platform_protocol", "backends.linux", "backends.macos", "service.daemon_main")
        ):
            saved[mod] = sys.modules.pop(mod)
    try:
        for mod in blocked:
            sys.modules[mod] = None  # type: ignore[assignment]
        dm = importlib.import_module("service.daemon_main")
        assert dm.main(["--check-imports"], platform="linux") == 0
        assert dm.main(["--check-imports"], platform="darwin") == 0
    finally:
        for mod in blocked:
            sys.modules.pop(mod, None)
        for mod, obj in saved.items():
            sys.modules[mod] = obj  # type: ignore[assignment]


def test_validators_reject_broken_plists_and_unsafe_uninstallers(tmp_path: Path) -> None:
    # 1. Bad Umask=63 (octal 077) in LaunchDaemon plist must be rejected.
    mac_dir = tmp_path / "packaging" / "macos"
    mac_dir.mkdir(parents=True)
    (mac_dir / "com.veil.daemon.plist").write_bytes(
        plistlib.dumps(
            {
                "Label": "com.veil.daemon",
                "ProgramArguments": ["/bin/veil-daemon", "--run-console"],
                "RunAtLoad": True,
                "KeepAlive": True,
                "Umask": 63,
            }
        )
    )
    (mac_dir / "com.veil.tray.plist").write_bytes(
        plistlib.dumps(
            {
                "Label": "com.veil.tray",
                "LimitLoadToSessionType": "Aqua",
                "KeepAlive": False,
            }
        )
    )
    (mac_dir / "entitlements.plist").write_bytes(
        plistlib.dumps(
            {
                "com.apple.security.cs.allow-unsigned-executable-memory": True,
                "com.apple.security.automation.apple-events": True,
            }
        )
    )
    (mac_dir / "entitlements_daemon.plist").write_bytes(
        plistlib.dumps({"com.apple.security.cs.allow-unsigned-executable-memory": True})
    )
    plist_errs = validate_macos_plists(tmp_path)
    assert any("Umask=18" in err for err in plist_errs)

    # 2. uninstall.sh calling --emergency-restore BEFORE launchctl bootout must be rejected.
    (mac_dir / "uninstall.sh").write_text(
        "#!/bin/sh\n/opt/veil --emergency-restore\nlaunchctl bootout system/com.veil.daemon\n",
        encoding="utf-8",
    )
    uninst_errs = validate_uninstaller_safety(tmp_path)
    assert any("launchctl bootout" in err for err in uninst_errs)
