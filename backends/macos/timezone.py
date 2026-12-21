"""macOS transactional IANA timezone sync (systemsetup, com.apple.timed.plist, /etc/localtime)."""

from __future__ import annotations

import contextlib
import os
import secrets
from pathlib import Path

from backends.macos.runner import MacCommandRunner, SubprocessMacCommandRunner
from core.paths import get_service_state_file
from core.state_store import StateStore
from core.tz_data import is_valid_iana_tz

TIMED_PLIST = "/private/var/db/timed/Library/Preferences/com.apple.timed.plist"


class MacosTimezoneManager:
    """Validates, snapshots, syncs, and restores macOS IANA timezone and auto-TZ state."""

    def __init__(
        self,
        *,
        store: StateStore | None = None,
        runner: MacCommandRunner | None = None,
        localtime_path: Path = Path("/private/etc/localtime"),
        zoneinfo_dir: Path = Path("/usr/share/zoneinfo"),
    ) -> None:
        self.store = store if store is not None else StateStore(get_service_state_file())
        self.runner: MacCommandRunner = (
            runner if runner is not None else SubprocessMacCommandRunner()
        )
        self.localtime_path = localtime_path
        self.zoneinfo_dir = zoneinfo_dir

    def get_current_tz(self) -> str:
        """Read active macOS IANA TZ via `systemsetup -gettimezone` or `/etc/localtime` symlink."""
        try:
            res = self.runner.run("systemsetup", ["-gettimezone"], timeout=5.0)
            if res.returncode == 0 and ":" in res.stdout:
                candidate = res.stdout.split(":", 1)[1].strip()
                if is_valid_iana_tz(candidate):
                    return candidate
        except (OSError, FileNotFoundError):
            pass

        if self.localtime_path.is_symlink():
            try:
                target = str(os.readlink(self.localtime_path)).replace("\\", "/")
                for marker in ("zoneinfo.default/", "zoneinfo/"):
                    if marker in target:
                        candidate = target.split(marker, 1)[1].lstrip("/")
                        if is_valid_iana_tz(candidate):
                            return candidate
            except OSError:
                pass
        return "UTC"

    def _read_auto_tz_enabled(self) -> bool | None:
        try:
            res = self.runner.run(
                "defaults", ["read", TIMED_PLIST, "TMAutomaticTimeZoneEnabled"], timeout=5.0
            )
            if res.returncode == 0:
                val = res.stdout.strip().lower()
                if val in ("1", "true", "yes"):
                    return True
                if val in ("0", "false", "no"):
                    return False
        except (OSError, FileNotFoundError):
            pass
        return None

    def _set_auto_tz_enabled(self, enabled: bool) -> None:
        with contextlib.suppress(OSError, FileNotFoundError):
            self.runner.run(
                "defaults",
                [
                    "write",
                    TIMED_PLIST,
                    "TMAutomaticTimeZoneEnabled",
                    "-bool",
                    "true" if enabled else "false",
                ],
                timeout=5.0,
            )

    def _apply_tz(self, iana_tz: str) -> None:
        if not is_valid_iana_tz(iana_tz):
            raise ValueError(f"Invalid IANA timezone identifier: {iana_tz!r}")
        try:
            res = self.runner.run("systemsetup", ["-settimezone", iana_tz], timeout=10.0)
            if res.returncode == 0:
                return
        except (OSError, FileNotFoundError):
            pass

        # Fallback: atomic symlink swap on /private/etc/localtime.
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
        prev_auto = self._read_auto_tz_enabled()
        self.store.record_apply(
            "timezone",
            {"tz_id": current, "auto_tz_enabled": prev_auto},
            veil_owned=True,
        )
        self._set_auto_tz_enabled(False)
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
        if isinstance(baseline, dict):
            prev_auto = baseline.get("auto_tz_enabled")
            if isinstance(prev_auto, bool):
                self._set_auto_tz_enabled(prev_auto)
            elif prev_auto is None:
                with contextlib.suppress(OSError, FileNotFoundError):
                    self.runner.run(
                        "defaults",
                        ["delete", TIMED_PLIST, "TMAutomaticTimeZoneEnabled"],
                        timeout=5.0,
                    )
        self.store.clear_after_restore("timezone")
        return original
