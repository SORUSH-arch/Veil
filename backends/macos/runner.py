"""Allowlisted macOS command runner and VPN utun* interface detection (zero shell=True)."""

from __future__ import annotations

import ipaddress
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

ALLOWED_MACOS_BINARIES: dict[str, Path] = {
    "pfctl": Path("/sbin/pfctl"),
    "scutil": Path("/usr/sbin/scutil"),
    "systemsetup": Path("/usr/sbin/systemsetup"),
    "defaults": Path("/usr/bin/defaults"),
    "dscacheutil": Path("/usr/bin/dscacheutil"),
    "killall": Path("/usr/bin/killall"),
    "networksetup": Path("/usr/sbin/networksetup"),
    "osascript": Path("/usr/bin/osascript"),
    "open": Path("/usr/bin/open"),
    "ps": Path("/bin/ps"),
    "ifconfig": Path("/sbin/ifconfig"),
    "route": Path("/sbin/route"),
    "plutil": Path("/usr/bin/plutil"),
}

MACOS_IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}$")
_UTUN_RE = re.compile(r"^utun\d{1,4}$")


class MacosSecurityError(RuntimeError):
    """Raised when a macOS tool, interface name, path, or app name violates security invariants."""


@dataclass(frozen=True)
class MacCommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


class MacCommandRunner(Protocol):
    """Injectable macOS command runner preventing live host mutations in automated tests."""

    def run(
        self,
        tool: str,
        args: Sequence[str],
        *,
        stdin_text: str | None = None,
        timeout: float = 15.0,
        env: dict[str, str] | None = None,
    ) -> MacCommandResult: ...


def validate_macos_interface_name(name: str) -> str:
    """Strictly validate a macOS interface name against pf/CLI injection."""
    if not isinstance(name, str):
        raise MacosSecurityError(f"Interface name must be a string: {name!r}")
    cleaned = name.strip()
    if not MACOS_IFACE_RE.match(cleaned) or ".." in cleaned:
        raise MacosSecurityError(f"Invalid macOS interface name: {name!r}")
    return cleaned


def resolve_trusted_macos_binary(tool: str) -> Path:
    """Return the fixed absolute path for an allowlisted macOS system binary."""
    if not tool or "/" in tool or "\\" in tool or ".." in tool:
        raise MacosSecurityError(f"Invalid macOS tool name: {tool!r}")
    exe = ALLOWED_MACOS_BINARIES.get(tool)
    if exe is None:
        raise MacosSecurityError(f"macOS tool not in allowlist: {tool!r}")
    return exe


class SubprocessMacCommandRunner:
    """Production macOS runner invoking only fixed absolute system binaries with shell=False."""

    def run(
        self,
        tool: str,
        args: Sequence[str],
        *,
        stdin_text: str | None = None,
        timeout: float = 15.0,
        env: dict[str, str] | None = None,
    ) -> MacCommandResult:
        exe = resolve_trusted_macos_binary(tool)
        if not exe.is_file():
            raise FileNotFoundError(f"macOS system binary not found: {exe}")
        res = subprocess.run(  # noqa: S603
            [str(exe), *args],
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
        return MacCommandResult(
            returncode=int(res.returncode),
            stdout=res.stdout or "",
            stderr=res.stderr or "",
        )


def parse_default_route_interface(route_stdout: str) -> str | None:
    """Parse `route -n get default` output to extract the active default interface name."""
    for line in route_stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("interface:"):
            iface = stripped.split(":", 1)[1].strip()
            if iface and MACOS_IFACE_RE.match(iface):
                return iface
    return None


def parse_active_vpn_utuns(ifconfig_stdout: str, *, default_iface: str | None = None) -> list[str]:
    """Identify active VPN utun* interfaces, excluding macOS system utun0 without VPN IPv4."""
    blocks: dict[str, list[str]] = {}
    current: str | None = None
    for line in ifconfig_stdout.splitlines():
        if line and not line[0].isspace() and ":" in line:
            name = line.split(":", 1)[0].strip()
            current = name
            blocks[name] = [line]
        elif current is not None:
            blocks[current].append(line)

    vpns: list[str] = []
    for name, lines in blocks.items():
        if not _UTUN_RE.match(name):
            continue
        header = lines[0]
        if "UP" not in header or "RUNNING" not in header:
            continue
        has_routable_v4 = False
        for ln in lines[1:]:
            stripped = ln.strip()
            if stripped.startswith("inet "):
                parts = stripped.split()
                if len(parts) >= 2:
                    try:
                        ip = ipaddress.IPv4Address(parts[1])
                        if not ip.is_loopback and not ip.is_link_local:
                            has_routable_v4 = True
                    except ValueError:
                        pass
        if has_routable_v4 or name == default_iface:
            vpns.append(name)

    if default_iface and default_iface in vpns:
        vpns.remove(default_iface)
        vpns.insert(0, default_iface)
    return vpns


def detect_active_utun_interfaces(runner: MacCommandRunner) -> list[str]:
    """Query macOS active egress route (`1.1.1.1` / `default`) + ifconfig for VPN utun*."""
    default_iface: str | None = None
    for target in ("1.1.1.1", "default"):
        try:
            r_route = runner.run("route", ["-n", "get", target], timeout=5.0)
            if r_route.returncode == 0:
                parsed = parse_default_route_interface(r_route.stdout)
                if parsed:
                    default_iface = parsed
                    break
        except (OSError, FileNotFoundError):
            continue

    try:
        r_if = runner.run("ifconfig", [], timeout=5.0)
        if r_if.returncode == 0:
            return parse_active_vpn_utuns(r_if.stdout, default_iface=default_iface)
    except (OSError, FileNotFoundError):
        pass
    return [default_iface] if (default_iface and _UTUN_RE.match(default_iface)) else []
