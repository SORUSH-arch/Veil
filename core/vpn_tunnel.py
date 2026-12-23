"""Stdlib-only privileged OS TUN, routing, DNS override, and crash recovery for Veil Built-in VPN.

IMPORTANT: Must remain strictly Python stdlib (+ core.state_store / core.paths) so frozen
veil-daemon / VeilService never requires httpx, websockets, h2, or PySide6.
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from core.paths import get_service_state_file
from core.state_store import StateStore

TUN_IPV4 = "198.18.0.1"
TUN_DNS_IPV4 = "198.18.0.2"
TUN_NETMASK = "255.255.255.0"
TUN_PREFIX_LEN = 24
WIN_TUN_NAME = "VeilVPN"
LINUX_TUN_NAME = "veil0"
WIN_NRPT_COMMENT = "VeilVPN"

_IFACE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}$")
_UTUN_RE = re.compile(r"^(utun\d+):", re.MULTILINE)


@dataclass(frozen=True)
class CmdResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


CommandExec = Callable[[list[str], float], CmdResult]
ProcessSpawner = Callable[[list[str]], Any]


def _default_exec(argv: list[str], timeout: float = 15.0) -> CmdResult:
    creationflags = (
        int(getattr(subprocess, "CREATE_NO_WINDOW", 0)) if sys.platform == "win32" else 0
    )
    try:
        proc = subprocess.run(  # noqa: S603
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            creationflags=creationflags,
        )
        return CmdResult(proc.returncode, proc.stdout or "", proc.stderr or "")
    except (OSError, subprocess.SubprocessError) as exc:
        return CmdResult(1, "", str(exc))


def _default_spawn(argv: list[str]) -> subprocess.Popen[bytes]:
    creationflags = (
        int(getattr(subprocess, "CREATE_NO_WINDOW", 0)) if sys.platform == "win32" else 0
    )
    cwd: str | None = None
    if argv:
        parent = Path(argv[0]).parent
        if parent.is_dir():
            cwd = str(parent)
    return subprocess.Popen(  # noqa: S603
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=cwd,
        creationflags=creationflags,
    )


def validate_tun_binary_path(raw_path: str, *, target_os: str | None = None) -> str:
    """Validate absolute path to tun2socks binary (no traversal or control characters)."""
    cleaned = raw_path.strip()
    if not cleaned or ".." in cleaned or any(ord(c) < 32 for c in cleaned):
        raise ValueError(f"Invalid tun2socks binary path: {raw_path!r}")
    plat = (target_os or sys.platform).lower()
    if plat.startswith("win"):
        p_win = PureWindowsPath(cleaned)
        if not p_win.is_absolute() or p_win.suffix.lower() != ".exe":
            raise ValueError(
                f"Windows tun2socks binary must be an absolute .exe path: {raw_path!r}"
            )
        return str(p_win)
    p_posix = PurePosixPath(cleaned)
    if not p_posix.is_absolute() or not p_posix.name:
        raise ValueError(f"POSIX tun2socks binary must be an absolute path: {raw_path!r}")
    return str(p_posix)


def validate_endpoint_ips(endpoints: Sequence[str]) -> list[str]:
    """Validate and deduplicate IPv4/IPv6 pinned endpoint addresses."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in endpoints:
        addr = str(ipaddress.ip_address(raw.strip()))
        if addr not in seen:
            seen.add(addr)
            out.append(addr)
    return out


def parse_linux_default_route(
    ip_route_out: str, *, skip_dev: str = LINUX_TUN_NAME
) -> tuple[str | None, str] | None:
    """Parse `ip -4 route show default` into (gateway_or_none, dev), skipping our TUN."""
    for line in ip_route_out.splitlines():
        m = re.match(r"^default(?:\s+via\s+(\S+))?\s+dev\s+(\S+)", line.strip())
        if m and m.group(2) != skip_dev:
            return m.group(1), m.group(2)
    return None


def parse_macos_default_route(route_get_out: str) -> tuple[str | None, str | None]:
    """Parse `route -n get default` into (gateway, interface)."""
    gw: str | None = None
    iface: str | None = None
    for line in route_get_out.splitlines():
        s = line.strip()
        if s.startswith("gateway:"):
            gw = s.split(":", 1)[1].strip() or None
        elif s.startswith("interface:"):
            iface = s.split(":", 1)[1].strip() or None
    return gw, iface


def parse_macos_utun_list(ifconfig_out: str) -> list[str]:
    return _UTUN_RE.findall(ifconfig_out)


def parse_macos_network_services(out: str) -> list[str]:
    services: list[str] = []
    for line in out.splitlines()[1:]:
        cleaned = line.strip()
        if not cleaned or cleaned.startswith("*"):
            continue
        services.append(cleaned)
    return services


def build_windows_setup_commands(
    *,
    tun_name: str,
    uplink_if_index: int,
    uplink_gw: str | None,
    pinned_ipv4: Sequence[str],
) -> list[list[str]]:
    """Build deterministic netsh/PowerShell commands to steer Windows traffic & DNS into VeilVPN."""
    cmds: list[list[str]] = [
        [
            "netsh",
            "interface",
            "ipv4",
            "set",
            "interface",
            f"interface={tun_name}",
            "metric=1",
            "dadtransmits=0",
        ],
        [
            "netsh",
            "interface",
            "ipv4",
            "set",
            "address",
            f"name={tun_name}",
            "source=static",
            f"address={TUN_IPV4}",
            f"mask={TUN_NETMASK}",
        ],
    ]
    for ip in pinned_ipv4:
        route_cmd = [
            "netsh",
            "interface",
            "ipv4",
            "add",
            "route",
            f"prefix={ip}/32",
            f"interface={uplink_if_index}",
            "store=active",
        ]
        if uplink_gw:
            route_cmd.insert(-1, f"nexthop={uplink_gw}")
        cmds.append(route_cmd)
    for split_prefix in ("0.0.0.0/1", "128.0.0.0/1"):
        cmds.append(
            [
                "netsh",
                "interface",
                "ipv4",
                "add",
                "route",
                f"prefix={split_prefix}",
                f"interface={tun_name}",
                "metric=1",
                "store=active",
            ]
        )
    nrpt_ps = (
        f"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | "
        f"Where-Object {{ $_.Comment -eq '{WIN_NRPT_COMMENT}' }} | "
        f"Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; "
        f"Add-DnsClientNrptRule -Namespace '.' -NameServers '{TUN_DNS_IPV4}' "
        f"-Comment '{WIN_NRPT_COMMENT}'; Clear-DnsClientCache"
    )
    cmds.append(["powershell", "-NoProfile", "-NonInteractive", "-Command", nrpt_ps])
    return cmds


def build_windows_cleanup_commands(
    *,
    uplink_if_index: int | None,
    uplink_gw: str | None,
    pinned_ipv4: Sequence[str],
) -> list[list[str]]:
    """Build deterministic Windows cleanup commands removing VeilVPN NRPT rules and /32 pins."""
    nrpt_del = (
        f"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | "
        f"Where-Object {{ $_.Comment -eq '{WIN_NRPT_COMMENT}' }} | "
        f"Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; "
        f"Clear-DnsClientCache"
    )
    cmds: list[list[str]] = [
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", nrpt_del],
    ]
    if uplink_if_index is not None:
        for ip in pinned_ipv4:
            del_cmd = [
                "netsh",
                "interface",
                "ipv4",
                "delete",
                "route",
                f"prefix={ip}/32",
                f"interface={uplink_if_index}",
                "store=active",
            ]
            if uplink_gw:
                del_cmd.insert(-1, f"nexthop={uplink_gw}")
            cmds.append(del_cmd)
    return cmds


def build_linux_setup_commands(
    *,
    tun_name: str,
    uplink_gw: str | None,
    uplink_dev: str,
    pinned_ipv4: Sequence[str],
    use_systemd_resolved: bool,
) -> list[list[str]]:
    """Build deterministic Linux iproute2 & resolvectl commands for Veil TUN."""
    cmds: list[list[str]] = [
        ["ip", "addr", "replace", f"{TUN_IPV4}/{TUN_PREFIX_LEN}", "dev", tun_name],
        ["ip", "link", "set", "dev", tun_name, "up"],
    ]
    for ip in pinned_ipv4:
        pin = ["ip", "route", "replace", f"{ip}/32"]
        if uplink_gw:
            pin.extend(["via", uplink_gw])
        pin.extend(["dev", uplink_dev])
        cmds.append(pin)
    cmds.append(["ip", "route", "replace", "0.0.0.0/1", "dev", tun_name])
    cmds.append(["ip", "route", "replace", "128.0.0.0/1", "dev", tun_name])
    if use_systemd_resolved:
        cmds.append(["resolvectl", "dns", tun_name, TUN_DNS_IPV4])
        cmds.append(["resolvectl", "domain", tun_name, "~."])
        cmds.append(["resolvectl", "flush-caches"])
    return cmds


def build_linux_cleanup_commands(
    *,
    tun_name: str,
    pinned_ipv4: Sequence[str],
    use_systemd_resolved: bool,
) -> list[list[str]]:
    cmds: list[list[str]] = []
    if use_systemd_resolved:
        cmds.append(["resolvectl", "revert", tun_name])
        cmds.append(["resolvectl", "flush-caches"])
    cmds.append(["ip", "route", "del", "0.0.0.0/1", "dev", tun_name])
    cmds.append(["ip", "route", "del", "128.0.0.0/1", "dev", tun_name])
    for ip in pinned_ipv4:
        cmds.append(["ip", "route", "del", f"{ip}/32"])
    return cmds


def build_macos_setup_commands(
    *,
    utun_name: str,
    uplink_gw: str,
    pinned_ipv4: Sequence[str],
    services: Sequence[str],
    block_ipv6: bool = True,
) -> list[list[str]]:
    """Build deterministic macOS ifconfig, route, and networksetup commands for Veil TUN."""
    cmds: list[list[str]] = [
        ["ifconfig", utun_name, "inet", TUN_IPV4, TUN_DNS_IPV4, "up"],
    ]
    for ip in pinned_ipv4:
        cmds.append(["route", "-n", "add", "-host", ip, uplink_gw])
    cmds.append(["route", "-n", "add", "-net", "0.0.0.0/1", "-interface", utun_name])
    cmds.append(["route", "-n", "add", "-net", "128.0.0.0/1", "-interface", utun_name])
    if block_ipv6:
        cmds.append(["route", "-n", "add", "-inet6", "-net", "::/1", "::1"])
        cmds.append(["route", "-n", "add", "-inet6", "-net", "8000::/1", "::1"])
    for svc in services:
        cmds.append(["networksetup", "-setdnsservers", svc, TUN_DNS_IPV4])
    cmds.append(["dscacheutil", "-flushcache"])
    cmds.append(["killall", "-HUP", "mDNSResponder"])
    return cmds


def build_macos_cleanup_commands(
    *,
    pinned_ipv4: Sequence[str],
    saved_dns: dict[str, list[str]],
    block_ipv6: bool = True,
) -> list[list[str]]:
    cmds: list[list[str]] = []
    for svc, servers in saved_dns.items():
        args = servers if servers else ["Empty"]
        cmds.append(["networksetup", "-setdnsservers", svc, *args])
    cmds.append(["route", "-n", "delete", "-net", "0.0.0.0/1"])
    cmds.append(["route", "-n", "delete", "-net", "128.0.0.0/1"])
    if block_ipv6:
        cmds.append(["route", "-n", "delete", "-inet6", "-net", "::/1"])
        cmds.append(["route", "-n", "delete", "-inet6", "-net", "8000::/1"])
    for ip in pinned_ipv4:
        cmds.append(["route", "-n", "delete", "-host", ip])
    cmds.append(["dscacheutil", "-flushcache"])
    cmds.append(["killall", "-HUP", "mDNSResponder"])
    return cmds


class SystemTunnelManager:
    """Cross-OS privileged TUN lifecycle manager hosted by VeilService / veil-daemon."""

    def __init__(
        self,
        *,
        store: StateStore | None = None,
        platform_name: str | None = None,
        exec_fn: CommandExec | None = None,
        spawn_fn: ProcessSpawner | None = None,
        resolv_conf_path: Path = Path("/etc/resolv.conf"),
    ) -> None:
        self.store = store if store is not None else StateStore(get_service_state_file())
        raw_plat = (platform_name or sys.platform).lower()
        self.platform = (
            "windows"
            if raw_plat.startswith("win")
            else ("macos" if raw_plat in ("darwin", "macos") else "linux")
        )
        self._exec: CommandExec = exec_fn if exec_fn is not None else _default_exec
        self._spawn: ProcessSpawner = spawn_fn if spawn_fn is not None else _default_spawn
        self._resolv_conf_path = resolv_conf_path

        self._proc: Any | None = None
        self._active_iface: str | None = None
        self._active_luid: int | None = None
        self._pinned_endpoints: list[str] = []
        self._dns_mode: str = "none"

    @property
    def active(self) -> bool:
        if self._proc is None:
            return False
        poll = getattr(self._proc, "poll", None)
        return poll() is None if callable(poll) else True

    def status(self) -> dict[str, Any]:
        return {
            "active": self.active,
            "interface": self._active_iface or "",
            "luid": self._active_luid,
            "pinned_endpoints": list(self._pinned_endpoints),
            "dns_mode": self._dns_mode,
        }

    def start(
        self,
        *,
        proxy_host: str,
        proxy_port: int,
        pinned_endpoints: Sequence[str],
        tun_binary_path: str,
        block_ipv6: bool = True,
    ) -> dict[str, Any]:
        if proxy_host != "127.0.0.1":
            raise ValueError("Tunnel proxy_host must be 127.0.0.1")
        if not (1024 <= proxy_port <= 65535):
            raise ValueError(f"Tunnel proxy_port out of range: {proxy_port}")

        safe_bin = validate_tun_binary_path(tun_binary_path, target_os=self.platform)
        endpoints = validate_endpoint_ips(pinned_endpoints)
        ipv4_pins = [ip for ip in endpoints if ":" not in ip]

        self.stop()

        if self.platform == "windows":
            return self._start_windows(safe_bin, proxy_host, proxy_port, endpoints, ipv4_pins)
        if self.platform == "macos":
            return self._start_macos(
                safe_bin, proxy_host, proxy_port, endpoints, ipv4_pins, block_ipv6=block_ipv6
            )
        return self._start_linux(safe_bin, proxy_host, proxy_port, endpoints, ipv4_pins)

    def _start_windows(
        self,
        tun_bin: str,
        proxy_host: str,
        proxy_port: int,
        all_pins: list[str],
        ipv4_pins: list[str],
    ) -> dict[str, Any]:
        probe_ip = ipv4_pins[0] if ipv4_pins else "1.1.1.1"
        uplink_ps = (
            f"$r = Find-NetRoute -RemoteIPAddress '{probe_ip}' -ErrorAction SilentlyContinue | "
            "Where-Object { $_.PSObject.Properties['NextHop'] -and "
            f"$_.InterfaceAlias -ne '{WIN_TUN_NAME}' }} | "
            "Select-Object -First 1; "
            "if (-not $r) { "
            "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 "
            "-PolicyStore ActiveStore -ErrorAction SilentlyContinue | "
            f"Where-Object {{ $_.InterfaceAlias -ne '{WIN_TUN_NAME}' }} | "
            "Sort-Object RouteMetric | Select-Object -First 1 "
            "}; "
            'if ($r) { Write-Output "$($r.ifIndex)|$($r.NextHop)" }'
        )
        up_res = self._exec(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", uplink_ps], 10.0
        )
        parts = up_res.stdout.strip().split("|")
        if up_res.returncode != 0 or not parts or not parts[0].strip().isdigit():
            raise RuntimeError(
                "Could not determine active Windows IPv4 uplink before starting TUN."
            )
        if_index = int(parts[0].strip())
        gw = (
            parts[1].strip()
            if len(parts) > 1 and parts[1].strip() not in ("", "0.0.0.0")  # noqa: S104
            else None
        )

        self._proc = self._spawn(
            [tun_bin, "--device", WIN_TUN_NAME, "--proxy", f"socks5://{proxy_host}:{proxy_port}"]
        )
        # Wait for Wintun adapter to appear.
        deadline = time.monotonic() + 30.0
        adapter_ready = False
        while time.monotonic() < deadline:
            if not self.active:
                raise RuntimeError("tun2socks.exe exited before creating VeilVPN Wintun adapter.")
            chk = self._exec(["netsh", "interface", "ipv4", "show", "interface", WIN_TUN_NAME], 5.0)
            if chk.returncode == 0:
                adapter_ready = True
                break
            time.sleep(0.25)
        if not adapter_ready:
            self._terminate_proc()
            raise RuntimeError("Timed out waiting for VeilVPN Wintun adapter.")

        self.store.record_apply(
            "vpn_tunnel",
            {
                "platform": "windows",
                "interface": WIN_TUN_NAME,
                "uplink_if_index": if_index,
                "uplink_gw": gw,
                "pinned_ipv4": ipv4_pins,
            },
            veil_owned=True,
        )
        for cmd in build_windows_setup_commands(
            tun_name=WIN_TUN_NAME,
            uplink_if_index=if_index,
            uplink_gw=gw,
            pinned_ipv4=ipv4_pins,
        ):
            if cmd[:5] == ["netsh", "interface", "ipv4", "add", "route"]:
                del_cmd = [
                    "delete" if i == 3 else tok
                    for i, tok in enumerate(cmd)
                    if not tok.startswith("metric=")
                ]
                self._exec(del_cmd, 10.0)
            res = self._exec(cmd, 15.0)
            if res.returncode != 0:
                self.stop()
                raise RuntimeError(
                    f"Windows TUN setup command failed ({cmd[0]}): {res.stderr or res.stdout}"
                )

        luid = self._resolve_windows_luid(WIN_TUN_NAME)
        self._active_iface = WIN_TUN_NAME
        self._active_luid = luid
        self._pinned_endpoints = all_pins
        self._dns_mode = "nrpt_tun_doh"
        return {"ok": True, **self.status()}

    def _resolve_windows_luid(self, alias: str) -> int | None:
        ps_cmd = f"(Get-NetAdapter -Name '{alias}' -ErrorAction SilentlyContinue).InterfaceLuid"
        res = self._exec(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd], 8.0)
        tok = res.stdout.strip()
        return int(tok) if tok.isdigit() else None

    def _start_linux(
        self,
        tun_bin: str,
        proxy_host: str,
        proxy_port: int,
        all_pins: list[str],
        ipv4_pins: list[str],
    ) -> dict[str, Any]:
        rt_res = self._exec(["ip", "-4", "route", "show", "default"], 5.0)
        parsed = parse_linux_default_route(rt_res.stdout, skip_dev=LINUX_TUN_NAME)
        if parsed is None:
            raise RuntimeError("Could not determine active Linux IPv4 default route.")
        gw, dev = parsed

        resolved_ok = (
            self._exec(["systemctl", "is-active", "--quiet", "systemd-resolved"], 5.0).returncode
            == 0
        )

        self._proc = self._spawn(
            [tun_bin, "--device", LINUX_TUN_NAME, "--proxy", f"socks5://{proxy_host}:{proxy_port}"]
        )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if not self.active:
                raise RuntimeError("tun2socks exited before creating veil0 TUN device.")
            if self._exec(["ip", "link", "show", LINUX_TUN_NAME], 3.0).returncode == 0:
                break
            time.sleep(0.15)

        resolv_backup: str | None = None
        if not resolved_ok and self._resolv_conf_path.is_file():
            with contextlib.suppress(OSError):
                resolv_backup = self._resolv_conf_path.read_text(encoding="utf-8")

        self.store.record_apply(
            "vpn_tunnel",
            {
                "platform": "linux",
                "interface": LINUX_TUN_NAME,
                "pinned_ipv4": ipv4_pins,
                "use_systemd_resolved": resolved_ok,
                "resolv_conf_backup": resolv_backup,
            },
            veil_owned=True,
        )
        for cmd in build_linux_setup_commands(
            tun_name=LINUX_TUN_NAME,
            uplink_gw=gw,
            uplink_dev=dev,
            pinned_ipv4=ipv4_pins,
            use_systemd_resolved=resolved_ok,
        ):
            res = self._exec(cmd, 10.0)
            if res.returncode != 0:
                self.stop()
                raise RuntimeError(f"Linux TUN setup failed ({cmd[0]}): {res.stderr or res.stdout}")

        if not resolved_ok:
            with contextlib.suppress(OSError):
                self._resolv_conf_path.write_text(
                    f"# Managed by Veil Built-in VPN\nnameserver {TUN_DNS_IPV4}\n",
                    encoding="utf-8",
                )

        self._active_iface = LINUX_TUN_NAME
        self._active_luid = None
        self._pinned_endpoints = all_pins
        self._dns_mode = "systemd_resolved_tun_doh" if resolved_ok else "resolv_conf_tun_doh"
        return {"ok": True, **self.status()}

    def _start_macos(
        self,
        tun_bin: str,
        proxy_host: str,
        proxy_port: int,
        all_pins: list[str],
        ipv4_pins: list[str],
        *,
        block_ipv6: bool = True,
    ) -> dict[str, Any]:
        rt_res = self._exec(["route", "-n", "get", "default"], 5.0)
        gw, _iface = parse_macos_default_route(rt_res.stdout)
        if not gw:
            raise RuntimeError("Could not determine active macOS IPv4 default gateway.")

        before_utuns = set(parse_macos_utun_list(self._exec(["ifconfig"], 5.0).stdout))
        self._proc = self._spawn(
            [tun_bin, "--device", "utun", "--proxy", f"socks5://{proxy_host}:{proxy_port}"]
        )
        utun_name: str | None = None
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if not self.active:
                raise RuntimeError("tun2socks exited before creating macOS utun device.")
            after_utuns = parse_macos_utun_list(self._exec(["ifconfig"], 5.0).stdout)
            new_ones = [u for u in after_utuns if u not in before_utuns]
            if new_ones:
                utun_name = new_ones[-1]
                break
            time.sleep(0.15)
        if not utun_name:
            self._terminate_proc()
            raise RuntimeError("Timed out waiting for macOS utun interface.")

        svc_list = parse_macos_network_services(
            self._exec(["networksetup", "-listallnetworkservices"], 5.0).stdout
        )
        saved_dns: dict[str, list[str]] = {}
        for svc in svc_list:
            cur = self._exec(["networksetup", "-getdnsservers", svc], 5.0).stdout.strip()
            if not cur or "aren't any" in cur.lower():
                saved_dns[svc] = ["Empty"]
            else:
                saved_dns[svc] = [ln.strip() for ln in cur.splitlines() if ln.strip()]

        self.store.record_apply(
            "vpn_tunnel",
            {
                "platform": "macos",
                "interface": utun_name,
                "pinned_ipv4": ipv4_pins,
                "saved_dns": saved_dns,
                "block_ipv6": block_ipv6,
            },
            veil_owned=True,
        )
        for cmd in build_macos_setup_commands(
            utun_name=utun_name,
            uplink_gw=gw,
            pinned_ipv4=ipv4_pins,
            services=svc_list,
            block_ipv6=block_ipv6,
        ):
            res = self._exec(cmd, 10.0)
            if res.returncode != 0 and cmd[0] not in ("dscacheutil", "killall"):
                self.stop()
                raise RuntimeError(f"macOS TUN setup failed ({cmd[0]}): {res.stderr or res.stdout}")

        self._active_iface = utun_name
        self._active_luid = None
        self._pinned_endpoints = all_pins
        self._dns_mode = "networksetup_tun_doh"
        return {"ok": True, **self.status()}

    def _terminate_proc(self) -> None:
        if self._proc is None:
            return
        proc = self._proc
        self._proc = None
        with contextlib.suppress(Exception):
            proc.terminate()
            proc.wait(timeout=3.0)
        with contextlib.suppress(Exception):
            if proc.poll() is None:
                proc.kill()

    def stop(self) -> dict[str, Any]:
        """Stop active tun2socks process and restore all Veil-managed routes & DNS."""
        self._terminate_proc()
        self.cleanup_stale_tunnel()
        self._active_iface = None
        self._active_luid = None
        self._pinned_endpoints = []
        self._dns_mode = "none"
        return {"ok": True, "active": False}

    def cleanup_stale_tunnel(self) -> list[str]:
        """Idempotently clean up routes, DNS overrides, and stale tun2socks state."""
        entry = self.store.get_subsystem("vpn_tunnel")
        if not entry or not entry.get("veil_owned"):
            return []
        baseline = entry.get("baseline") or {}
        plat = str(baseline.get("platform") or self.platform)
        pinned = [str(x) for x in (baseline.get("pinned_ipv4") or ())]
        actions: list[str] = []

        if plat == "windows":
            if_idx = baseline.get("uplink_if_index")
            gw = baseline.get("uplink_gw")
            for cmd in build_windows_cleanup_commands(
                uplink_if_index=int(if_idx) if isinstance(if_idx, int) else None,
                uplink_gw=str(gw) if isinstance(gw, str) else None,
                pinned_ipv4=pinned,
            ):
                self._exec(cmd, 10.0)
            actions.append("cleaned_windows_vpn_tunnel")
        elif plat == "macos":
            raw_dns = baseline.get("saved_dns") or {}
            saved_dns = {
                str(k): [str(x) for x in v] for k, v in raw_dns.items() if isinstance(v, list)
            }
            for cmd in build_macos_cleanup_commands(
                pinned_ipv4=pinned,
                saved_dns=saved_dns,
                block_ipv6=bool(baseline.get("block_ipv6", True)),
            ):
                self._exec(cmd, 10.0)
            actions.append("cleaned_macos_vpn_tunnel")
        else:
            iface = str(baseline.get("interface") or LINUX_TUN_NAME)
            use_resolved = bool(baseline.get("use_systemd_resolved", True))
            for cmd in build_linux_cleanup_commands(
                tun_name=iface,
                pinned_ipv4=pinned,
                use_systemd_resolved=use_resolved,
            ):
                self._exec(cmd, 10.0)
            backup = baseline.get("resolv_conf_backup")
            if not use_resolved and isinstance(backup, str):
                with contextlib.suppress(OSError):
                    self._resolv_conf_path.write_text(backup, encoding="utf-8")
            actions.append("cleaned_linux_vpn_tunnel")

        self.store.clear_after_restore("vpn_tunnel")
        return actions
