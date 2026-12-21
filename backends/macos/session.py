"""Unprivileged macOS UserSessionAdapter (LaunchAgent, networksetup, read-only TCC, CDP, ps)."""

from __future__ import annotations

import contextlib
import os
import plistlib
import re
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from backends.macos.net_events import MacosNetworkMonitor, get_macos_default_adapter_key
from backends.macos.runner import (
    MacCommandRunner,
    MacosSecurityError,
    SubprocessMacCommandRunner,
)
from backends.macos.timezone import MacosTimezoneManager
from core.cdp_engine import PipeCDPTransport, launch_posix_chrome_pipe
from core.electron_common import (
    KNOWN_ELECTRON_APPS_MACOS,
    ElectronAppInstance,
    dedupe_and_mark_stale,
)
from core.net_events_base import BaseNetworkMonitor
from core.paths import get_user_data_dir, get_user_state_file
from core.platform_protocol import MACOS_CAPABILITIES, PlatformCapabilities
from core.state_store import StateStore

if sys.platform != "win32":
    import fcntl
else:
    fcntl: Any = None

MACOS_CHROME_CANDIDATES: tuple[Path, ...] = (
    Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
    Path.home() / "Applications" / "Google Chrome.app" / "Contents" / "MacOS" / "Google Chrome",
)

MACOS_LOCATION_SETTINGS_URL = (
    "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices"
)

# Strict allowlist characters for AppleScript app names (no leading '-', quotes, or escapes).
_SAFE_APP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")

_MACOS_APP_DISPLAY_TO_BUNDLE_APP: dict[str, str] = {
    "ChatGPT": "ChatGPT",
    "Claude": "Claude",
    "Discord": "Discord",
    "Slack": "Slack",
    "VS Code": "Visual Studio Code",
}


def validate_safe_macos_app_name(name: str) -> str:
    """Validate an application name before passing it to `osascript` or `open -a`."""
    cleaned = name.strip()
    if not _SAFE_APP_NAME_RE.match(cleaned) or ".." in cleaned:
        raise MacosSecurityError(f"Unsafe macOS application name rejected: {name!r}")
    return cleaned


def parse_macos_ps_output(ps_stdout: str) -> list[dict[str, object]]:
    """Parse `ps -eo pid=,lstart=,comm=` output into process records with UTC start times."""
    records: list[dict[str, object]] = []
    for raw in ps_stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 6)
        if len(parts) < 7 or not parts[0].isdigit():
            continue
        pid = int(parts[0])
        lstart_str = " ".join(parts[1:6])
        comm_full = parts[6].strip()
        try:
            started_naive = datetime.strptime(lstart_str, "%a %b %d %H:%M:%S %Y")
            started_utc = started_naive.replace(tzinfo=UTC)
        except ValueError:
            continue
        exe_name = Path(comm_full).name
        records.append(
            {
                "pid": pid,
                "exe_name": exe_name,
                "exe_path": comm_full,
                "aumid": None,
                "started_at_utc": started_utc,
            }
        )
    return records


def _parse_networksetup_proxy(stdout: str) -> tuple[bool, str, int]:
    enabled = False
    server = ""
    port = 0
    for line in stdout.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        val = v.strip()
        if kl == "enabled":
            enabled = val.lower() == "yes"
        elif kl == "server":
            server = val
        elif kl == "port" and val.isdigit():
            port = int(val)
    return enabled, server, port


class MacosUserSessionAdapter:
    """Unprivileged macOS Menu Bar / GUI adapter implementing UserSessionAdapter."""

    def __init__(
        self,
        *,
        runner: MacCommandRunner | None = None,
        user_store: StateStore | None = None,
        launch_agents_dir: Path | None = None,
        lock_file: Path | None = None,
        chrome_candidates: Sequence[Path] = MACOS_CHROME_CANDIDATES,
        proc_lister: Callable[[], list[dict[str, object]]] | None = None,
        tz_manager: MacosTimezoneManager | None = None,
        network_service_name: str = "Wi-Fi",
    ) -> None:
        self.runner: MacCommandRunner = (
            runner if runner is not None else SubprocessMacCommandRunner()
        )
        self.user_store = (
            user_store if user_store is not None else StateStore(get_user_state_file())
        )
        self._launch_agents_dir = (
            launch_agents_dir
            if launch_agents_dir is not None
            else (Path.home() / "Library" / "LaunchAgents")
        )
        self._lock_file = lock_file
        self._lock_fd: int | None = None
        self._chrome_candidates = tuple(chrome_candidates)
        self._proc_lister = proc_lister
        self._tz = (
            tz_manager if tz_manager is not None else MacosTimezoneManager(runner=self.runner)
        )
        self._network_service = network_service_name

    @property
    def capabilities(self) -> PlatformCapabilities:
        return MACOS_CAPABILITIES

    def is_elevated(self) -> bool:
        if sys.platform == "win32":
            return False
        return os.geteuid() == 0

    def _resolve_lock_path(self) -> Path:
        if self._lock_file is not None:
            return self._lock_file
        return get_user_data_dir(platform="darwin") / "veil-tray.lock"

    def acquire_single_instance(self) -> bool:
        if self._lock_fd is not None:
            return True
        if sys.platform == "win32":
            return True
        lock_path = self._resolve_lock_path()
        lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(lock_path), flags, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return False
        self._lock_fd = fd
        return True

    def release_single_instance(self) -> None:
        if self._lock_fd is not None:
            fd = self._lock_fd
            self._lock_fd = None
            if sys.platform != "win32":
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)

    def get_active_tz(self) -> str:
        return self._tz.get_current_tz()

    def get_default_adapter_key(self) -> str:
        return get_macos_default_adapter_key(runner=self.runner)

    def create_network_monitor(
        self,
        on_change: Callable[[str], None],
        *,
        proxy_mode: bool = False,
        enable_os_hooks: bool = True,
    ) -> BaseNetworkMonitor:
        return MacosNetworkMonitor(
            on_change,
            proxy_mode=proxy_mode,
            enable_os_hooks=enable_os_hooks,
        )

    def normalize_proxy_for_httpx(self, raw: str) -> str:
        cleaned = raw.strip()
        if not cleaned:
            return ""
        if "://" not in cleaned:
            cleaned = f"http://{cleaned}"
        parsed = urlsplit(cleaned)
        if parsed.scheme not in ("http", "https", "socks5", "socks5h") or not parsed.hostname:
            raise ValueError(f"Unsupported or invalid proxy URL: {raw!r}")
        if parsed.hostname.startswith("-"):
            raise ValueError(f"Invalid proxy hostname starting with '-': {raw!r}")
        if parsed.port is None or not (1 <= parsed.port <= 65535):
            raise ValueError(f"Proxy URL requires a valid port (1..65535): {raw!r}")
        return cleaned

    def _snapshot_service_proxies(self, service: str) -> dict[str, dict[str, Any]]:
        snap: dict[str, dict[str, Any]] = {}
        for key, flag in (
            ("socks", "-getsocksfirewallproxy"),
            ("http", "-getwebproxy"),
            ("https", "-getsecurewebproxy"),
        ):
            try:
                res = self.runner.run("networksetup", [flag, service])
                if res.returncode == 0:
                    en, host, port = _parse_networksetup_proxy(res.stdout)
                    snap[key] = {"enabled": en, "host": host, "port": port}
            except (OSError, FileNotFoundError):
                continue
        return snap

    def get_system_proxy_status(self) -> tuple[bool, str]:
        snap = self._snapshot_service_proxies(self._network_service)
        for key, scheme in (("socks", "socks5"), ("http", "http"), ("https", "https")):
            item = snap.get(key)
            if item and item["enabled"] and item["host"] and item["port"] > 0:
                return True, f"{scheme}://{item['host']}:{item['port']}"
        return False, ""

    def enable_system_proxy(self, url: str) -> str:
        normalized = self.normalize_proxy_for_httpx(url)
        parsed = urlsplit(normalized)
        host = parsed.hostname or ""
        port = str(parsed.port)
        self.user_store.record_apply(
            "proxy",
            {
                "service": self._network_service,
                "proxies": self._snapshot_service_proxies(self._network_service),
            },
            veil_owned=True,
        )
        if parsed.scheme.startswith("socks"):
            cmds = [
                ["-setsocksfirewallproxy", self._network_service, host, port],
                ["-setsocksfirewallproxystate", self._network_service, "on"],
                ["-setwebproxystate", self._network_service, "off"],
                ["-setsecurewebproxystate", self._network_service, "off"],
            ]
        else:
            cmds = [
                ["-setwebproxy", self._network_service, host, port],
                ["-setwebproxystate", self._network_service, "on"],
                ["-setsecurewebproxy", self._network_service, host, port],
                ["-setsecurewebproxystate", self._network_service, "on"],
                ["-setsocksfirewallproxystate", self._network_service, "off"],
            ]
        for args in cmds:
            res = self.runner.run("networksetup", args)
            if res.returncode != 0:
                raise RuntimeError(res.stderr.strip() or f"networksetup {args[0]} failed")
        return f"macOS system proxy enabled on {self._network_service}: {normalized}"

    def restore_system_proxy(self) -> str:
        entry = self.user_store.get_subsystem("proxy")
        if not entry or not entry.get("veil_owned"):
            return "Proxy unchanged (no Veil baseline recorded)"
        baseline = entry.get("baseline") or {}
        svc = str(baseline.get("service") or self._network_service)
        raw_proxies = baseline.get("proxies")
        proxies: dict[str, Any] = raw_proxies if isinstance(raw_proxies, dict) else {}
        mapping = (
            ("socks", "-setsocksfirewallproxy", "-setsocksfirewallproxystate"),
            ("http", "-setwebproxy", "-setwebproxystate"),
            ("https", "-setsecurewebproxy", "-setsecurewebproxystate"),
        )
        for key, set_flag, state_flag in mapping:
            item = proxies.get(key) if isinstance(proxies.get(key), dict) else None
            if item and item.get("enabled") and item.get("host") and int(item.get("port", 0)) > 0:
                r1 = self.runner.run(
                    "networksetup", [set_flag, svc, str(item["host"]), str(item["port"])]
                )
                r2 = self.runner.run("networksetup", [state_flag, svc, "on"])
                if r1.returncode != 0 or r2.returncode != 0:
                    raise RuntimeError(f"networksetup restore failed for {key} on {svc}")
            else:
                r_off = self.runner.run("networksetup", [state_flag, svc, "off"])
                if r_off.returncode != 0:
                    raise RuntimeError(f"networksetup disable failed for {key} on {svc}")
        self.user_store.clear_after_restore("proxy")
        return f"macOS system proxy restored on {svc}"

    def _launch_agent_plist(self) -> Path:
        return self._launch_agents_dir / "com.veil.tray.plist"

    def is_user_startup_enabled(self) -> bool:
        target = self._launch_agent_plist()
        return not target.is_symlink() and target.is_file()

    def enable_user_startup(self, *, minimized: bool = True) -> str:
        target = self._launch_agent_plist()
        if target.is_symlink() or self._launch_agents_dir.is_symlink():
            raise MacosSecurityError(f"Refusing symlinked LaunchAgent path: {target}")
        self._launch_agents_dir.mkdir(parents=True, exist_ok=True)
        program_args = ["/Applications/Veil.app/Contents/MacOS/Veil"]
        if minimized:
            program_args.append("--minimized")
        plist_data = {
            "Label": "com.veil.tray",
            "ProgramArguments": program_args,
            "RunAtLoad": True,
            "KeepAlive": False,
            "LimitLoadToSessionType": "Aqua",
        }
        raw = plistlib.dumps(plist_data, fmt=plistlib.FMT_XML, sort_keys=True)
        tmp_path: Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(
                dir=str(self._launch_agents_dir), prefix=".com.veil.tray.", suffix=".tmp"
            )
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "wb") as fh:
                if sys.platform != "win32":
                    os.fchmod(fh.fileno(), 0o644)
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, target)
            tmp_path = None
        finally:
            if tmp_path is not None:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)
        return f"Enabled LaunchAgent at {target}"

    def disable_user_startup(self) -> str:
        target = self._launch_agent_plist()
        if target.is_symlink():
            raise MacosSecurityError(f"Refusing symlinked LaunchAgent path: {target}")
        if target.exists():
            target.unlink()
        return "Disabled macOS LaunchAgent"

    def audit_user_location(self) -> dict[str, str]:
        """Read-only CoreLocation TCC audit (NEVER mutates macOS TCC.db)."""
        return {
            "status": "read_only_tcc",
            "detail": (
                "macOS Location Services are protected by SIP/TCC. "
                "Adjust in System Settings -> Privacy & Security -> Location Services."
            ),
        }

    def open_location_settings(self) -> bool:
        """Open macOS System Settings directly to Privacy & Security -> Location Services."""
        try:
            res = self.runner.run("open", [MACOS_LOCATION_SETTINGS_URL], timeout=5.0)
            return res.returncode == 0
        except (OSError, FileNotFoundError):
            return False

    def launch_shielded_chrome_pipe(
        self, *, lang: str | None = None, profile_dir: Path | None = None
    ) -> tuple[Path, PipeCDPTransport]:
        chrome_bin = next((p for p in self._chrome_candidates if p.is_file()), None)
        if chrome_bin is None:
            raise FileNotFoundError("Google Chrome not found in /Applications/Google Chrome.app.")
        return launch_posix_chrome_pipe(chrome_bin, lang=lang, profile_dir=profile_dir)

    def _list_processes(self) -> list[dict[str, object]]:
        if self._proc_lister is not None:
            return self._proc_lister()
        try:
            ps_args = ["-eo", "pid=,lstart=,comm="]
            if sys.platform != "win32":
                ps_args = ["-U", str(os.getuid()), "-o", "pid=,lstart=,comm="]
            env = {**os.environ, "TZ": "UTC", "LC_ALL": "C"}
            res = self.runner.run("ps", ps_args, timeout=5.0, env=env)
            if res.returncode == 0:
                return parse_macos_ps_output(res.stdout)
        except (OSError, FileNotFoundError):
            pass
        return []

    def find_stale_electron_apps(
        self,
        tracked_names: Sequence[str],
        last_tz_change_utc: datetime | None,
    ) -> list[ElectronAppInstance]:
        exe_map: dict[str, str] = {}
        for name in tracked_names:
            cleaned = name.strip()
            if not cleaned:
                continue
            if cleaned in KNOWN_ELECTRON_APPS_MACOS:
                for exe in KNOWN_ELECTRON_APPS_MACOS[cleaned]:
                    exe_map[exe.lower()] = cleaned
            else:
                exe_map[cleaned.lower()] = cleaned
        if not exe_map:
            return []
        return dedupe_and_mark_stale(
            self._list_processes(),
            exe_map,
            last_tz_change_utc,
            classify_kind=lambda _exe_p, _aumid: "app_bundle",
        )

    def soft_restart_electron_app(
        self, inst: ElectronAppInstance, *, confirmed: bool = False
    ) -> list[str]:
        if not confirmed:
            raise PermissionError(
                "Explicit user confirmation required before restarting macOS Electron apps."
            )
        app_name = _MACOS_APP_DISPLAY_TO_BUNDLE_APP.get(inst.display_name, inst.display_name)
        safe_app = validate_safe_macos_app_name(app_name)
        q_res = self.runner.run(
            "osascript",
            ["-e", f'tell application "{safe_app}" to quit'],
            timeout=10.0,
        )
        if q_res.returncode != 0:
            raise RuntimeError(
                q_res.stderr.strip()
                or f"osascript failed to quit {safe_app!r} (check Automation TCC)"
            )
        if inst.pid > 0 and sys.platform != "win32":
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline:
                try:
                    os.kill(inst.pid, 0)
                except OSError:
                    break
                time.sleep(0.1)
        o_res = self.runner.run("open", ["-a", safe_app], timeout=10.0)
        if o_res.returncode != 0:
            raise RuntimeError(o_res.stderr.strip() or f"open -a {safe_app!r} failed")
        return ["/usr/bin/open", "-a", safe_app]

    def sync_window_chrome(self, widget: Any, *, dark: bool) -> None:
        del widget, dark
