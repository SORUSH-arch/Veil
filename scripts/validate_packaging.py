"""Pure-Python cross-OS static validator for Linux/macOS packaging, firewall rules, and CI."""

from __future__ import annotations

import configparser
import plistlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def validate_macos_plists(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    mac_dir = root / "packaging" / "macos"
    expected_files = (
        "com.veil.daemon.plist",
        "com.veil.tray.plist",
        "entitlements.plist",
        "entitlements_daemon.plist",
    )
    for name in expected_files:
        path = mac_dir / name
        if not path.is_file():
            errors.append(f"Missing macOS plist: {path}")
            continue
        try:
            data = plistlib.loads(path.read_bytes())
        except Exception as exc:
            errors.append(f"Invalid XML plist {name}: {exc}")
            continue
        if not isinstance(data, dict):
            errors.append(f"Plist root must be dict in {name}")
            continue
        if name == "com.veil.daemon.plist":
            if data.get("Label") != "com.veil.daemon":
                errors.append("com.veil.daemon.plist Label must be 'com.veil.daemon'")
            prog = data.get("ProgramArguments")
            if not isinstance(prog, list) or "--run-console" not in prog:
                errors.append("com.veil.daemon.plist ProgramArguments must include --run-console")
            if data.get("RunAtLoad") is not True or data.get("KeepAlive") is not True:
                errors.append("com.veil.daemon.plist must set RunAtLoad=true and KeepAlive=true")
            if data.get("Umask") != 18:
                errors.append(
                    "com.veil.daemon.plist must set Umask=18 (octal 022) so defaults write "
                    "does not lock out _timed"
                )
        elif name == "com.veil.tray.plist":
            if data.get("Label") != "com.veil.tray":
                errors.append("com.veil.tray.plist Label must be 'com.veil.tray'")
            if data.get("LimitLoadToSessionType") != "Aqua":
                errors.append("com.veil.tray.plist must set LimitLoadToSessionType=Aqua")
            if data.get("KeepAlive") is not False:
                errors.append("com.veil.tray.plist must set KeepAlive=false")
        elif name == "entitlements.plist":
            if data.get("com.apple.security.cs.allow-unsigned-executable-memory") is not True:
                errors.append(
                    "entitlements.plist must enable "
                    "com.apple.security.cs.allow-unsigned-executable-memory"
                )
            if data.get("com.apple.security.automation.apple-events") is not True:
                errors.append(
                    "entitlements.plist must enable com.apple.security.automation.apple-events"
                )
        elif name == "entitlements_daemon.plist":
            if data.get("com.apple.security.cs.allow-unsigned-executable-memory") is not True:
                errors.append(
                    "entitlements_daemon.plist must enable "
                    "com.apple.security.cs.allow-unsigned-executable-memory"
                )
            if "com.apple.security.automation.apple-events" in data:
                errors.append(
                    "entitlements_daemon.plist must NOT grant AppleEvents automation to daemon"
                )
    return errors


def validate_linux_systemd_and_desktop(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    svc_path = root / "packaging" / "linux" / "veil-daemon.service"
    if not svc_path.is_file():
        errors.append(f"Missing systemd unit: {svc_path}")
    else:
        cfg = configparser.ConfigParser(interpolation=None, strict=False)
        cfg.read(svc_path, encoding="utf-8")
        for sec in ("Unit", "Service", "Install"):
            if not cfg.has_section(sec):
                errors.append(f"veil-daemon.service missing [{sec}] section")
        if cfg.has_section("Service"):
            svc = cfg["Service"]
            if "--run-console" not in svc.get("ExecStart", ""):
                errors.append("veil-daemon.service ExecStart must pass --run-console")
            stop_post = svc.get("ExecStopPost", "")
            if "--cleanup-firewall" not in stop_post or "SERVICE_RESULT" not in stop_post:
                errors.append(
                    "veil-daemon.service ExecStopPost must run crash-gated --cleanup-firewall "
                    "(checking SERVICE_RESULT so normal restarts/upgrades preserve policies)"
                )
            if svc.get("RuntimeDirectory") != "veil":
                errors.append("veil-daemon.service must set RuntimeDirectory=veil")
            if svc.get("StateDirectory") != "veil":
                errors.append("veil-daemon.service must set StateDirectory=veil")
            if svc.get("StateDirectoryMode") != "0700":
                errors.append("veil-daemon.service must set StateDirectoryMode=0700")
            caps = set(svc.get("CapabilityBoundingSet", "").split())
            for req_cap in ("CAP_NET_ADMIN", "CAP_SYS_TIME", "CAP_DAC_OVERRIDE", "CAP_KILL"):
                if req_cap not in caps:
                    errors.append(f"veil-daemon.service CapabilityBoundingSet missing {req_cap}")
            if svc.get("NoNewPrivileges", "").lower() != "yes":
                errors.append("veil-daemon.service must set NoNewPrivileges=yes")
            if svc.get("ProtectSystem", "").lower() == "strict":
                rw_paths = svc.get("ReadWritePaths", "").split()
                for req_path in ("/etc", "/var/lib/veil", "/run/veil"):
                    if req_path not in rw_paths:
                        errors.append(
                            f"veil-daemon.service with ProtectSystem=strict must allow {req_path} "
                            "in ReadWritePaths"
                        )

    desktop_path = root / "packaging" / "linux" / "veil-tray.desktop"
    if not desktop_path.is_file():
        errors.append(f"Missing desktop entry: {desktop_path}")
    else:
        dcfg = configparser.ConfigParser(interpolation=None, strict=False)
        dcfg.read(desktop_path, encoding="utf-8")
        if not dcfg.has_section("Desktop Entry"):
            errors.append("veil-tray.desktop missing [Desktop Entry]")
        else:
            de = dcfg["Desktop Entry"]
            if de.get("Type") != "Application":
                errors.append("veil-tray.desktop Type must be Application")
            if not de.get("Exec") or not de.get("Name"):
                errors.append("veil-tray.desktop must set Name and Exec")
    return errors


def validate_uninstaller_safety(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    rollback_targets = [
        root / "packaging" / "linux" / "debian" / "prerm",
        root / "packaging" / "linux" / "veil.spec",
        root / "packaging" / "macos" / "uninstall.sh",
    ]
    all_scripts = [
        *rollback_targets,
        root / "packaging" / "linux" / "debian" / "postinst",
        root / "packaging" / "linux" / "debian" / "postrm",
        root / "packaging" / "linux" / "build_deb.sh",
        root / "packaging" / "macos" / "scripts" / "preinstall",
        root / "packaging" / "macos" / "scripts" / "postinstall",
        root / "packaging" / "macos" / "build_pkg.sh",
    ]
    forbidden = ("pfctl -d", "nft flush ruleset", "TCC.db")
    for path in all_scripts:
        if not path.is_file():
            errors.append(f"Missing packaging script/spec: {path}")
            continue
        text = path.read_text(encoding="utf-8")
        for token in forbidden:
            if token in text:
                errors.append(f"{path.name} contains forbidden destructive token: {token!r}")

    for path in rollback_targets:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        if "--emergency-restore" not in text:
            errors.append(f"{path.name} must invoke --emergency-restore before removal")

    # Verify macOS uninstall.sh stops LaunchDaemon BEFORE --emergency-restore.
    mac_uninst = root / "packaging" / "macos" / "uninstall.sh"
    if mac_uninst.is_file():
        utext = mac_uninst.read_text(encoding="utf-8")
        bootout_idx = utext.find("launchctl bootout")
        restore_idx = utext.find("--emergency-restore")
        if bootout_idx == -1 or restore_idx == -1 or bootout_idx > restore_idx:
            errors.append("uninstall.sh must call 'launchctl bootout' BEFORE '--emergency-restore'")

    # Verify macOS build_pkg.sh disables relocation and uses inside-out signing (no --deep).
    mac_pkg = root / "packaging" / "macos" / "build_pkg.sh"
    if mac_pkg.is_file():
        ptext = mac_pkg.read_text(encoding="utf-8")
        if "BundleIsRelocatable" not in ptext:
            errors.append("build_pkg.sh must disable BundleIsRelocatable via --component-plist")
        if "codesign --force --deep" in ptext:
            errors.append("build_pkg.sh must sign inside-out instead of deprecated codesign --deep")

    # Verify RPM spec prevents brp-strip corruption of PyInstaller payloads.
    rpm_spec = root / "packaging" / "linux" / "veil.spec"
    if rpm_spec.is_file():
        rtext = rpm_spec.read_text(encoding="utf-8")
        if "%global __strip /bin/true" not in rtext or "AutoReqProv:" not in rtext:
            errors.append(
                "veil.spec must disable strip (%global __strip /bin/true) and AutoReqProv"
            )
    return errors


def validate_generated_firewall_rulesets() -> list[str]:
    from backends.linux.firewall import (
        build_ipv6_guard_nft_script,
        build_kill_switch_nft_script,
        build_webrtc_block_nft_script,
    )
    from backends.macos.firewall import (
        build_ipv6_guard_pf_rules,
        build_kill_switch_pf_rules,
        build_webrtc_block_pf_rules,
    )

    errors: list[str] = []

    nft_ks = build_kill_switch_nft_script(
        vpn_interface="wg0",
        lan_exclusion=True,
        lan_mdns_allow=True,
        custom_lan_cidrs=["192.168.50.0/24"],
        use_owner_flag=True,
    )
    nft_v6 = build_ipv6_guard_nft_script(vpn_interface="wg0", allow_tunneled_v6=True)
    nft_webrtc = build_webrtc_block_nft_script()
    nft_all = "\n".join((nft_ks, nft_v6, nft_webrtc))

    if "flush ruleset" in nft_all:
        errors.append("Linux nftables ruleset must never call 'flush ruleset'")
    for required in (
        'oifname "lo" accept',
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fe80::/10",
        "fc00::/7",
        "67, 68",
        "546, 547",
        "nd-router-solicit",
        "2000::/3",
    ):
        if required not in nft_all:
            errors.append(f"Linux nftables ruleset missing required invariant token: {required!r}")

    pf_ks = build_kill_switch_pf_rules(
        vpn_interface="utun3",
        lan_exclusion=True,
        lan_mdns_allow=True,
        custom_lan_cidrs=["192.168.50.0/24"],
        vpn_endpoints=["198.51.100.10"],
    )
    pf_v6 = build_ipv6_guard_pf_rules(vpn_interface="utun3", allow_tunneled_v6=True)
    pf_webrtc = build_webrtc_block_pf_rules()
    pf_all = "\n".join((pf_ks, pf_v6, pf_webrtc))

    if "pfctl -d" in pf_all:
        errors.append("macOS pf ruleset must never contain 'pfctl -d'")
    if re.search(r"\{[^}]*\d+:\d+[^}]*\}", pf_all):
        errors.append("macOS pf ruleset must not use colon port ranges inside {} sets")
    for required in (
        "on lo0 all",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fe80::/10",
        "fc00::/7",
        "port { 67, 68 }",
        "port { 546, 547 }",
        "routersol, routeradv, neighbrsol, neighbradv",
        "2000::/3",
        "19302:19309",
    ):
        if required not in pf_all:
            errors.append(f"macOS pf ruleset missing required invariant token: {required!r}")

    return errors


def validate_mobileconfig_generation() -> list[str]:
    from backends.macos.browser_policies import (
        MacosBrowserPolicyOptions,
        build_mobileconfig_payload,
    )

    errors: list[str] = []
    payload = build_mobileconfig_payload(MacosBrowserPolicyOptions())
    raw = plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)
    parsed = plistlib.loads(raw)
    if parsed.get("PayloadType") != "Configuration":
        errors.append(".mobileconfig PayloadType must be Configuration")
    content = parsed.get("PayloadContent")
    if not isinstance(content, list) or len(content) != 4:
        errors.append(
            ".mobileconfig must contain all 4 browser payloads (Chrome/Edge/Brave/Firefox)"
        )
    return errors


def validate_ci_workflow(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    ci_path = root / ".github" / "workflows" / "ci.yml"
    if not ci_path.is_file():
        return [f"Missing CI workflow: {ci_path}"]
    text = ci_path.read_text(encoding="utf-8")
    if "\t" in text:
        errors.append("ci.yml contains tab characters (invalid YAML indentation)")
    for required in (
        "permissions:",
        "contents: read",
        "windows-latest",
        "ubuntu-latest",
        "macos-latest",
        "QT_QPA_PLATFORM: offscreen",
        "uv run ruff check .",
        "uv run ruff format --check .",
        "uv run mypy core service backends ui main.py scripts",
        "uv run pytest -v",
        "uv run python scripts/validate_packaging.py",
        "plutil -lint packaging/macos/*.plist",
        '"sudo", "/sbin/pfctl", "-nvf"',
        '"sudo", "nft", "-c", "-f"',
        "--check-imports",
    ):
        if required not in text:
            errors.append(f"ci.yml missing required entry: {required!r}")

    rel_path = root / ".github" / "workflows" / "release.yml"
    if not rel_path.is_file():
        errors.append(f"Missing Release workflow: {rel_path}")
    else:
        rtext = rel_path.read_text(encoding="utf-8")
        if "\t" in rtext:
            errors.append("release.yml contains tab characters")
        for req in (
            "windows-latest",
            "ubuntu-latest",
            "macos-latest",
            "contents: read",
            "contents: write",
            "scripts/build_release.py",
            "packaging/linux/build_deb.sh",
            "packaging/macos/build_pkg.sh",
            "gh release create",
        ):
            if req not in rtext:
                errors.append(f"release.yml missing required entry: {req!r}")
    return errors


def run_all_validations(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    errors.extend(validate_macos_plists(root))
    errors.extend(validate_linux_systemd_and_desktop(root))
    errors.extend(validate_uninstaller_safety(root))
    errors.extend(validate_generated_firewall_rulesets())
    errors.extend(validate_mobileconfig_generation())
    errors.extend(validate_ci_workflow(root))
    return errors


def main() -> int:
    errors = run_all_validations()
    if errors:
        print("[validate_packaging] FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print("[validate_packaging] All Linux, macOS, firewall, mobileconfig, and CI checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
