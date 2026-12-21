"""Linux transactional IANA timezone synchronization via timedatectl / /etc/localtime."""

from __future__ import annotations

import contextlib
import os
import secrets
from pathlib import Path

from backends.linux.runner import CommandRunner, SubprocessCommandRunner
from core.paths import get_service_state_file
from core.state_store import StateStore
from core.tz_data import is_valid_iana_tz


class LinuxTimezoneManager:
    """Validates, snapshots, applies, and restores Linux IANA timezones."""

    def __init__(
        self,
        *,
        store: StateStore | None = None,
        runner: CommandRunner | None = None,
        localtime_path: Path = Path("/etc/localtime"),
        timezone_file: Path = Path("/etc/timezone"),
        zoneinfo_dir: Path = Path("/usr/share/zoneinfo"),
    ) -> None:
        self.store = store if store is not None else StateStore(get_service_state_file())
        self.runner: CommandRunner = runner if runner is not None else SubprocessCommandRunner()
        self.localtime_path = localtime_path
        self.timezone_file = timezone_file
        self.zoneinfo_dir = zoneinfo_dir

    def get_current_tz(self) -> str:
        """Read current Linux IANA TZ via timedatectl, /etc/localtime, or /etc/timezone."""
        try:
            res = self.runner.run("timedatectl", ["show", "-p", "Timezone", "--value"], timeout=5.0)
            val = res.stdout.strip()
            if res.returncode == 0 and is_valid_iana_tz(val):
                return val
        except (OSError, FileNotFoundError):
            pass

        if self.localtime_path.is_symlink():
            try:
                target = str(os.readlink(self.localtime_path)).replace("\\", "/")
                marker = "zoneinfo/"
                if marker in target:
                    candidate = target.split(marker, 1)[1].lstrip("/")
                    if is_valid_iana_tz(candidate):
                        return candidate
            except OSError:
                pass

        if self.timezone_file.is_file():
            try:
                candidate = self.timezone_file.read_text(encoding="utf-8").strip()
                if is_valid_iana_tz(candidate):
                    return candidate
            except OSError:
                pass

        return "UTC"

    def _apply_tz(self, iana_tz: str) -> None:
        if not is_valid_iana_tz(iana_tz):
            raise ValueError(f"Invalid IANA timezone identifier: {iana_tz!r}")
        try:
            res = self.runner.run("timedatectl", ["set-timezone", iana_tz], timeout=10.0)
            if res.returncode == 0:
                return
        except (OSError, FileNotFoundError):
            pass

        # Fallback for non-systemd Linux: atomic symlink swap on /etc/localtime.
        target = (self.zoneinfo_dir / iana_tz).resolve()
        zoneinfo_root = self.zoneinfo_dir.resolve()
        if not target.is_relative_to(zoneinfo_root) or not target.is_file():
            raise FileNotFoundError(f"Zoneinfo file not found for {iana_tz!r}: {target}")
        if self.localtime_path.parent.is_symlink():
            raise PermissionError(
                f"Refusing to update symlinked parent directory: {self.localtime_path.parent}"
            )
        tmp_link = self.localtime_path.parent / f".veil-localtime.{secrets.token_hex(8)}"
        try:
            os.symlink(str(target), tmp_link)
            os.replace(tmp_link, self.localtime_path)
        except Exception:
            with contextlib.suppress(OSError):
                tmp_link.unlink(missing_ok=True)
            raise

    def sync_timezone(self, tz_id: str) -> str:
        if not is_valid_iana_tz(tz_id):
            raise ValueError(f"Invalid IANA timezone identifier: {tz_id!r}")
        current = self.get_current_tz()
        self.store.record_apply("timezone", {"tz_id": current}, veil_owned=True)
        if current != tz_id:
            self._apply_tz(tz_id)
        return tz_id

    def restore_timezone(self) -> str | None:
        entry = self.store.get_subsystem("timezone")
        if not entry or not entry.get("veil_owned"):
            return None
        baseline = entry.get("baseline")
        original = baseline.get("tz_id") if isinstance(baseline, dict) else None
        if not isinstance(original, str) or not is_valid_iana_tz(original):
            return None
        self._apply_tz(original)
        self.store.clear_after_restore("timezone")
        return original
