"""Allowlisted Linux command runner and VPN interface auto-detection (zero shell=True)."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

TRUSTED_BIN_DIRS: tuple[Path, ...] = (
    Path("/usr/sbin"),
    Path("/sbin"),
    Path("/usr/bin"),
    Path("/bin"),
)

ALLOWED_LINUX_TOOLS: frozenset[str] = frozenset(
    {
        "nft",
        "resolvectl",
        "timedatectl",
        "nscd",
        "pkill",
        "gsettings",
        "kreadconfig6",
        "kwriteconfig6",
        "loginctl",
        "systemctl",
        "ufw",
        "firewall-cmd",
        "ip",
        "gdbus",
    }
)

VPN_INTERFACE_PREFIXES: tuple[str, ...] = (
    "wg",
    "tun",
    "tap",
    "tailscale",
    "nordlynx",
    "mullvad",
    "proton",
    "ppp",
)

IFACE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}$")


class LinuxSecurityError(RuntimeError):
    """Raised when a Linux binary, interface name, or path violates security invariants."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


class CommandRunner(Protocol):
    """Injectable OS command runner preventing live host mutations in automated tests."""

    def run(
        self,
        tool: str,
        args: Sequence[str],
        *,
        stdin_text: str | None = None,
        timeout: float = 15.0,
    ) -> CommandResult: ...


def validate_interface_name(name: str) -> str:
    """Strictly validate a Linux network interface name against CLI/nft injection."""
    if not isinstance(name, str):
        raise LinuxSecurityError(f"Interface name must be a string: {name!r}")
    cleaned = name.strip()
    if not IFACE_NAME_RE.match(cleaned) or ".." in cleaned:
        raise LinuxSecurityError(f"Invalid Linux interface name: {name!r}")
    return cleaned


def resolve_trusted_linux_binary(tool: str) -> Path:
    """Resolve an allowlisted Linux executable exclusively from trusted system directories."""
    if not tool or "/" in tool or "\\" in tool or ".." in tool:
        raise LinuxSecurityError(f"Invalid Linux tool name: {tool!r}")
    if tool not in ALLOWED_LINUX_TOOLS:
        raise LinuxSecurityError(f"Linux tool not in allowlist: {tool!r}")
    for directory in TRUSTED_BIN_DIRS:
        candidate = directory / tool
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"Allowlisted Linux tool {tool!r} not found in system bin directories")


class SubprocessCommandRunner:
    """Production Linux command runner enforcing allowlisted full paths and shell=False."""

    def run(
        self,
        tool: str,
        args: Sequence[str],
        *,
        stdin_text: str | None = None,
        timeout: float = 15.0,
    ) -> CommandResult:
        exe = resolve_trusted_linux_binary(tool)
        res = subprocess.run(  # noqa: S603
            [str(exe), *args],
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return CommandResult(
            returncode=int(res.returncode),
            stdout=res.stdout or "",
            stderr=res.stderr or "",
        )


def _is_vpn_iface_name(name: str) -> bool:
    low = name.lower()
    return any(low.startswith(prefix) for prefix in VPN_INTERFACE_PREFIXES)


def parse_proc_net_route_default_ifaces(route_text: str) -> list[str]:
    """Return interface names carrying a 0.0.0.0 default route from /proc/net/route."""
    defaults: list[tuple[int, str]] = []
    for idx, line in enumerate(route_text.splitlines()):
        if idx == 0:
            continue
        parts = line.split()
        if len(parts) < 7:
            continue
        iface, dest, _gw, flags_hex, _ref, _use, metric_str = parts[:7]
        if dest != "00000000":
            continue
        try:
            flags = int(flags_hex, 16)
            metric = int(metric_str)
        except ValueError:
            continue
        # RTF_UP (0x1)
        if flags & 0x1:
            defaults.append((metric, iface))
    defaults.sort(key=lambda item: item[0])
    return [iface for _metric, iface in defaults]


def detect_active_vpn_interfaces(
    *,
    sys_class_net: Path = Path("/sys/class/net"),
    proc_net_route: Path = Path("/proc/net/route"),
    list_ifaces_fn: Callable[[], Sequence[str]] | None = None,
) -> list[str]:
    """Detect active Linux VPN tunnel interfaces, prioritizing default-route VPN interfaces."""
    default_ifaces: list[str] = []
    if proc_net_route.is_file():
        try:
            default_ifaces = parse_proc_net_route_default_ifaces(
                proc_net_route.read_text(encoding="utf-8", errors="replace")
            )
        except OSError:
            default_ifaces = []

    if list_ifaces_fn is not None:
        all_ifaces = list(list_ifaces_fn())
    elif sys_class_net.is_dir():
        all_ifaces = []
        for entry in sorted(sys_class_net.iterdir()):
            name = entry.name
            operstate_path = entry / "operstate"
            try:
                state = (
                    operstate_path.read_text(encoding="utf-8", errors="replace").strip().lower()
                    if operstate_path.is_file()
                    else "unknown"
                )
            except OSError:
                state = "unknown"
            # WireGuard/tun interfaces often report "unknown" when UP.
            if state in ("up", "unknown"):
                all_ifaces.append(name)
    else:
        all_ifaces = []

    vpn_candidates: list[str] = []
    for iface in default_ifaces:
        if _is_vpn_iface_name(iface) and iface not in vpn_candidates:
            vpn_candidates.append(iface)
    for iface in all_ifaces:
        if _is_vpn_iface_name(iface) and iface not in vpn_candidates:
            vpn_candidates.append(iface)
    return vpn_candidates
