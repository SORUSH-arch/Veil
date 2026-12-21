"""Unprivileged Linux UserSessionAdapter (XDG autostart, GNOME/KDE proxy, /proc Electron, CDP)."""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from backends.linux.net_events import LinuxNetworkMonitor, get_linux_default_adapter_key
from backends.linux.runner import CommandRunner, SubprocessCommandRunner
from backends.linux.timezone import LinuxTimezoneManager
from core.cdp_engine import PipeCDPTransport, launch_posix_chrome_pipe
from core.electron_common import (
    KNOWN_ELECTRON_APPS_LINUX,
    ElectronAppInstance,
    dedupe_and_mark_stale,
)
from core.net_events_base import BaseNetworkMonitor
from core.paths import get_user_data_dir, get_user_state_file
from core.platform_protocol import LINUX_CAPABILITIES, PlatformCapabilities
from core.state_store import StateStore

if sys.platform != "win32":
    import fcntl
else:
    fcntl: Any = None

LINUX_CHROME_CANDIDATES: tuple[Path, ...] = (
    Path("/usr/bin/google-chrome"),
    Path("/usr/bin/google-chrome-stable"),
    Path("/usr/bin/chromium"),
    Path("/usr/bin/chromium-browser"),
    Path("/usr/bin/brave-browser"),
)


def parse_proc_stat_start_utc(
    stat_text: str, *, boot_time_epoch: float, clk_tck: int = 100
) -> datetime:
    """Parse starttime (field 22) from /proc/<pid>/stat into a UTC datetime."""
    rparen = stat_text.rfind(")")
    if rparen == -1:
        return datetime.now(UTC)
    fields = stat_text[rparen + 2 :].split()
    if len(fields) < 20:
        return datetime.now(UTC)
    try:
        start_ticks = int(fields[19])
    except ValueError:
        return datetime.now(UTC)
    epoch = boot_time_epoch + (start_ticks / float(max(1, clk_tck)))
    return datetime.fromtimestamp(max(0.0, epoch), tz=UTC)


def list_linux_proc_entries(
    *,
    proc_root: Path = Path("/proc"),
    boot_time_epoch: float | None = None,
) -> list[dict[str, object]]:
    """Enumerate running Linux processes from /proc without elevated privileges."""
    btime = boot_time_epoch if boot_time_epoch is not None else 0.0
    if boot_time_epoch is None and (proc_root / "stat").is_file():
        with contextlib.suppress(OSError):
            for ln in (
                (proc_root / "stat").read_text(encoding="utf-8", errors="replace").splitlines()
            ):
                if ln.startswith("btime "):
                    btime = float(ln.split()[1])
                    break
    clk_tck = int(os.sysconf("SC_CLK_TCK")) if hasattr(os, "sysconf") else 100
    out: list[dict[str, object]] = []
    if not proc_root.is_dir():
        return out
    my_uid: int | None = None
    if sys.platform != "win32":
        my_uid = os.getuid()
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            if my_uid is not None and os.stat(entry).st_uid != my_uid:
                continue
            comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
            stat_txt = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            started_utc = parse_proc_stat_start_utc(
                stat_txt, boot_time_epoch=btime, clk_tck=clk_tck
            )
            exe_path: str | None = None
            with contextlib.suppress(OSError):
                exe_path = os.readlink(entry / "exe").removesuffix(" (deleted)")
            out.append(
                {
                    "pid": pid,
                    "exe_name": comm,
                    "exe_path": exe_path,
                    "aumid": None,
                    "started_at_utc": started_utc,
                }
            )
        except OSError:
            continue
    return out


class LinuxUserSessionAdapter:
    """Unprivileged Linux desktop/tray adapter implementing UserSessionAdapter."""

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        user_store: StateStore | None = None,
        autostart_dir: Path | None = None,
        lock_file: Path | None = None,
        chrome_candidates: Sequence[Path] = LINUX_CHROME_CANDIDATES,
        proc_lister: Callable[[], list[dict[str, object]]] | None = None,
        tz_manager: LinuxTimezoneManager | None = None,
    ) -> None:
        self.runner: CommandRunner = runner if runner is not None else SubprocessCommandRunner()
        self.user_store = (
            user_store if user_store is not None else StateStore(get_user_state_file())
        )
        self._autostart_dir = (
            autostart_dir
            if autostart_dir is not None
            else (
                Path(os.environ.get("XDG_CONFIG_HOME", "").strip() or (Path.home() / ".config"))
                / "autostart"
            )
        )
        self._lock_file = lock_file
        self._lock_fd: int | None = None
        self._chrome_candidates = tuple(chrome_candidates)
        self._proc_lister = proc_lister if proc_lister is not None else list_linux_proc_entries
        self._tz = (
            tz_manager if tz_manager is not None else LinuxTimezoneManager(runner=self.runner)
        )

    @property
    def capabilities(self) -> PlatformCapabilities:
        return LINUX_CAPABILITIES

    def is_elevated(self) -> bool:
        if sys.platform == "win32":
            return False
        return os.geteuid() == 0

    def _resolve_lock_path(self) -> Path:
        if self._lock_file is not None:
            return self._lock_file
        xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        if xdg_runtime:
            return Path(xdg_runtime) / "veil-tray.lock"
        return get_user_data_dir(platform="linux") / "veil-tray.lock"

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
        return get_linux_default_adapter_key()

    def create_network_monitor(
        self,
        on_change: Callable[[str], None],
        *,
        proxy_mode: bool = False,
        enable_os_hooks: bool = True,
    ) -> BaseNetworkMonitor:
        return LinuxNetworkMonitor(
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
        if parsed.port is None or not (1 <= parsed.port <= 65535):
            raise ValueError(f"Proxy URL requires a valid port (1..65535): {raw!r}")
        return cleaned

    def get_system_proxy_status(self) -> tuple[bool, str]:
        try:
            mode_res = self.runner.run("gsettings", ["get", "org.gnome.system.proxy", "mode"])
            mode = mode_res.stdout.strip().strip("'\"")
            if mode_res.returncode == 0 and mode == "manual":
                h_res = self.runner.run(
                    "gsettings", ["get", "org.gnome.system.proxy.socks", "host"]
                )
                p_res = self.runner.run(
                    "gsettings", ["get", "org.gnome.system.proxy.socks", "port"]
                )
                host = h_res.stdout.strip().strip("'\"")
                port = p_res.stdout.strip()
                if host and port.isdigit() and int(port) > 0:
                    return True, f"socks5://{host}:{port}"
                hh_res = self.runner.run(
                    "gsettings", ["get", "org.gnome.system.proxy.http", "host"]
                )
                hp_res = self.runner.run(
                    "gsettings", ["get", "org.gnome.system.proxy.http", "port"]
                )
                h_host = hh_res.stdout.strip().strip("'\"")
                h_port = hp_res.stdout.strip()
                if h_host and h_port.isdigit() and int(h_port) > 0:
                    return True, f"http://{h_host}:{h_port}"
                return True, ""
        except (OSError, FileNotFoundError):
            pass
        return False, ""

    def _read_gnome_proxy_snapshot(self) -> dict[str, str]:
        snap: dict[str, str] = {}
        for schema, key in (
            ("org.gnome.system.proxy", "mode"),
            ("org.gnome.system.proxy", "autoconfig-url"),
            ("org.gnome.system.proxy.socks", "host"),
            ("org.gnome.system.proxy.socks", "port"),
            ("org.gnome.system.proxy.http", "host"),
            ("org.gnome.system.proxy.http", "port"),
            ("org.gnome.system.proxy.https", "host"),
            ("org.gnome.system.proxy.https", "port"),
        ):
            try:
                res = self.runner.run("gsettings", ["get", schema, key])
                if res.returncode == 0:
                    snap[f"{schema}.{key}"] = res.stdout.strip().strip("'\"")
            except (OSError, FileNotFoundError):
                continue
        return snap

    def enable_system_proxy(self, url: str) -> str:
        normalized = self.normalize_proxy_for_httpx(url)
        parsed = urlsplit(normalized)
        host = parsed.hostname or ""
        port = str(parsed.port)
        self.user_store.record_apply(
            "proxy",
            self._read_gnome_proxy_snapshot(),
            veil_owned=True,
        )
        if parsed.scheme.startswith("socks"):
            cmds = [
                ("org.gnome.system.proxy.socks", "host", host),
                ("org.gnome.system.proxy.socks", "port", port),
                ("org.gnome.system.proxy.http", "host", ""),
                ("org.gnome.system.proxy.http", "port", "0"),
                ("org.gnome.system.proxy.https", "host", ""),
                ("org.gnome.system.proxy.https", "port", "0"),
                ("org.gnome.system.proxy", "mode", "manual"),
            ]
        else:
            cmds = [
                ("org.gnome.system.proxy.socks", "host", ""),
                ("org.gnome.system.proxy.socks", "port", "0"),
                ("org.gnome.system.proxy.http", "host", host),
                ("org.gnome.system.proxy.http", "port", port),
                ("org.gnome.system.proxy.https", "host", host),
                ("org.gnome.system.proxy.https", "port", port),
                ("org.gnome.system.proxy", "mode", "manual"),
            ]
        for schema, key, value in cmds:
            r = self.runner.run("gsettings", ["set", schema, key, value])
            if r.returncode != 0:
                raise RuntimeError(f"Failed to set GNOME proxy {schema}.{key}")
        return f"GNOME system proxy enabled: {normalized}"

    def restore_system_proxy(self) -> str:
        entry = self.user_store.get_subsystem("proxy")
        if not entry or not entry.get("veil_owned"):
            return "Proxy unchanged (no Veil baseline recorded)"
        baseline = entry.get("baseline") or {}
        if isinstance(baseline, dict) and baseline:
            for full_key, val in baseline.items():
                if "." not in full_key:
                    continue
                schema, key = full_key.rsplit(".", 1)
                res = self.runner.run("gsettings", ["set", schema, key, str(val)])
                if res.returncode != 0:
                    raise RuntimeError(
                        res.stderr.strip() or f"gsettings restore failed: {full_key}"
                    )
        else:
            res = self.runner.run("gsettings", ["set", "org.gnome.system.proxy", "mode", "none"])
            if res.returncode != 0:
                raise RuntimeError(res.stderr.strip() or "gsettings proxy restore failed")
        self.user_store.clear_after_restore("proxy")
        return "Linux system proxy restored"

    def _autostart_file(self) -> Path:
        return self._autostart_dir / "veil-tray.desktop"

    def is_user_startup_enabled(self) -> bool:
        return self._autostart_file().is_file()

    def enable_user_startup(self, *, minimized: bool = True) -> str:
        self._autostart_dir.mkdir(parents=True, exist_ok=True)
        exec_cmd = "/opt/veil/veil-tray --minimized" if minimized else "/opt/veil/veil-tray"
        desktop = (
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=Veil\n"
            "Comment=Veil System Privacy Shield\n"
            f"Exec={exec_cmd}\n"
            "Terminal=false\n"
            "X-GNOME-Autostart-enabled=true\n"
        )
        self._autostart_file().write_text(desktop, encoding="utf-8")
        return f"Enabled XDG autostart at {self._autostart_file()}"

    def disable_user_startup(self) -> str:
        target = self._autostart_file()
        if target.exists():
            target.unlink()
        return "Disabled XDG autostart"

    def audit_user_location(self) -> dict[str, str]:
        try:
            res = self.runner.run("gsettings", ["get", "org.gnome.system.location", "enabled"])
            if res.returncode == 0:
                val = res.stdout.strip().lower()
                return {"gnome_location_enabled": val}
        except (OSError, FileNotFoundError):
            pass
        return {"gnome_location_enabled": "unknown"}

    def open_location_settings(self) -> bool:
        return False

    def launch_shielded_chrome_pipe(
        self, *, lang: str | None = None, profile_dir: Path | None = None
    ) -> tuple[Path, PipeCDPTransport]:
        chrome_bin = next((p for p in self._chrome_candidates if p.is_file()), None)
        if chrome_bin is None:
            raise FileNotFoundError(
                "No Chrome/Chromium executable found in standard Linux paths (/usr/bin/*)."
            )
        return launch_posix_chrome_pipe(chrome_bin, lang=lang, profile_dir=profile_dir)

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
            if cleaned in KNOWN_ELECTRON_APPS_LINUX:
                for exe in KNOWN_ELECTRON_APPS_LINUX[cleaned]:
                    exe_map[exe.lower()] = cleaned
            else:
                exe_map[cleaned.lower()] = cleaned
        if not exe_map:
            return []
        procs = self._proc_lister()
        return dedupe_and_mark_stale(
            procs,
            exe_map,
            last_tz_change_utc,
            classify_kind=lambda _exe_p, _aumid: "desktop",
        )

    def soft_restart_electron_app(
        self,
        inst: ElectronAppInstance,
        *,
        confirmed: bool = False,
        kill_fn: Callable[[int, int], None] | None = None,
        launch_fn: Callable[[list[str]], Any] | None = None,
    ) -> list[str]:
        if not confirmed:
            raise PermissionError(
                "Explicit user confirmation required before restarting Electron apps."
            )
        if inst.pid <= 0:
            raise ValueError(f"Refusing to signal invalid PID {inst.pid} for {inst.display_name!r}")
        if not inst.exe_path:
            raise ValueError(f"Executable path unknown for {inst.display_name!r}")
        clean_exe = inst.exe_path.removesuffix(" (deleted)")
        killer = kill_fn if kill_fn is not None else os.kill
        with contextlib.suppress(ProcessLookupError, OSError):
            killer(inst.pid, int(signal.SIGTERM))
        cmd = [clean_exe]
        if launch_fn is not None:
            launch_fn(cmd)
        else:
            subprocess.Popen(cmd, start_new_session=True)  # noqa: S603
        return cmd

    def sync_window_chrome(self, widget: Any, *, dark: bool) -> None:
        del widget, dark
