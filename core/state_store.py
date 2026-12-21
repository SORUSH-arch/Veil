"""Transactional, locked, atomic state store with corruption quarantine and apply-before-pop."""

from __future__ import annotations

import contextlib
import json
import os
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

STATE_SCHEMA_VERSION = 2


class StateCorruptionError(RuntimeError):
    """Raised when a persisted state file is corrupted and has been quarantined."""

    def __init__(self, message: str, quarantine_path: Path) -> None:
        super().__init__(message)
        self.quarantine_path = quarantine_path


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _empty_state() -> dict[str, Any]:
    return {
        "schema_version": STATE_SCHEMA_VERSION,
        "dirty_transaction": None,
        "pause_until_utc": None,
        "subsystems": {},
    }


def _migrate_v1_if_needed(raw: dict[str, Any]) -> dict[str, Any]:
    """Migrate legacy v1 flat state.json keys into schema_version 2 structure."""
    if raw.get("schema_version") == STATE_SCHEMA_VERSION and isinstance(
        raw.get("subsystems"), dict
    ):
        raw.setdefault("dirty_transaction", None)
        raw.setdefault("pause_until_utc", None)
        return raw

    migrated = _empty_state()
    subsystems = migrated["subsystems"]
    now = _utc_now_iso()

    if "original_tz" in raw and isinstance(raw["original_tz"], str):
        subsystems["timezone"] = {
            "veil_owned": True,
            "applied": True,
            "baseline": {"tz_id": raw["original_tz"]},
            "applied_at_utc": now,
        }
    if "original_location_consent" in raw and isinstance(raw["original_location_consent"], str):
        subsystems["location"] = {
            "veil_owned": True,
            "applied": True,
            "baseline": {"hklm_consent": raw["original_location_consent"]},
            "applied_at_utc": now,
        }
    if "original_proxy" in raw and isinstance(raw["original_proxy"], dict):
        subsystems["proxy"] = {
            "veil_owned": True,
            "applied": True,
            "baseline": raw["original_proxy"],
            "applied_at_utc": now,
        }
    return migrated


class StateStore:
    """Thread-safe and process-safe atomic JSON state store for rollback snapshots."""

    def __init__(self, path: Path, *, lock_timeout: float = 5.0) -> None:
        self.path = path
        self.lock_path = path.with_suffix(path.suffix + ".lock")
        self.lock_timeout = lock_timeout
        self._thread_lock = threading.RLock()
        self._lock_depth = 0

    def _ensure_parent_dir(self) -> None:
        if sys.platform != "win32":
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with contextlib.suppress(OSError):
                os.chmod(self.path.parent, 0o700)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        self._ensure_parent_dir()
        with self._thread_lock:
            if self._lock_depth > 0:
                self._lock_depth += 1
                try:
                    yield
                finally:
                    self._lock_depth -= 1
                return

            open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(self.lock_path), open_flags, 0o600)
            if sys.platform != "win32":
                with contextlib.suppress(OSError):
                    os.fchmod(fd, 0o600)
            acquired = False
            deadline = time.monotonic() + self.lock_timeout
            try:
                while True:
                    try:
                        if sys.platform == "win32":
                            os.lseek(fd, 0, os.SEEK_SET)
                            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        else:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        acquired = True
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(
                                f"Timed out waiting for state lock: {self.lock_path}"
                            ) from None
                        time.sleep(0.02)
                    except OSError:
                        if sys.platform != "win32":
                            raise
                        if time.monotonic() >= deadline:
                            raise TimeoutError(
                                f"Timed out waiting for state lock: {self.lock_path}"
                            ) from None
                        time.sleep(0.02)
                self._lock_depth = 1
                yield
            finally:
                self._lock_depth = 0
                if acquired:
                    with contextlib.suppress(OSError):
                        if sys.platform == "win32":
                            os.lseek(fd, 0, os.SEEK_SET)
                            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                        else:
                            fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def _quarantine_corrupt(self, reason: str) -> Path:
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        quarantine = self.path.with_name(f"{self.path.stem}.corrupt.{stamp}.json")
        counter = 1
        while quarantine.exists():
            quarantine = self.path.with_name(f"{self.path.stem}.corrupt.{stamp}.{counter}.json")
            counter += 1
        os.replace(self.path, quarantine)
        raise StateCorruptionError(
            f"Corrupt state file quarantined to {quarantine}: {reason}",
            quarantine_path=quarantine,
        )

    def _load_unlocked(self) -> dict[str, Any]:
        if not self.path.exists():
            return _empty_state()
        try:
            if sys.platform != "win32":
                fd = os.open(str(self.path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                with os.fdopen(fd, "r", encoding="utf-8") as fh:
                    text = fh.read()
            else:
                text = self.path.read_text(encoding="utf-8")
            parsed = json.loads(text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._quarantine_corrupt(str(exc))
            raise AssertionError("unreachable") from exc  # pragma: no cover
        if not isinstance(parsed, dict):
            self._quarantine_corrupt(f"expected JSON object, got {type(parsed).__name__}")
        return _migrate_v1_if_needed(parsed)

    def _save_unlocked(self, data: dict[str, Any]) -> None:
        self._ensure_parent_dir()
        payload = json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n"
        tmp_fd, tmp_name = tempfile.mkstemp(
            dir=str(self.path.parent),
            prefix=f".{self.path.stem}.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
                if sys.platform != "win32":
                    os.fchmod(fh.fileno(), 0o600)
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self.path)
        except Exception:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
            raise

    def load(self) -> dict[str, Any]:
        with self._locked():
            return self._load_unlocked()

    def save(self, data: dict[str, Any]) -> None:
        with self._locked():
            self._save_unlocked(data)

    def record_apply(
        self,
        subsystem: str,
        baseline: Any,
        *,
        veil_owned: bool = True,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record baseline before/after apply without overwriting an existing active baseline."""
        with self._locked():
            data = self._load_unlocked()
            subsystems: dict[str, Any] = data["subsystems"]
            existing = subsystems.get(subsystem)
            if isinstance(existing, dict) and existing.get("applied"):
                preserved_baseline = existing.get("baseline")
                preserved_owned = bool(existing.get("veil_owned", veil_owned))
            else:
                preserved_baseline = baseline
                preserved_owned = veil_owned

            entry: dict[str, Any] = {
                "veil_owned": preserved_owned,
                "applied": True,
                "baseline": preserved_baseline,
                "applied_at_utc": _utc_now_iso(),
            }
            if metadata:
                entry["metadata"] = metadata
            subsystems[subsystem] = entry
            self._save_unlocked(data)
            return entry

    def update_baseline(self, subsystem: str, baseline: Any) -> None:
        """Atomically update the baseline dict on an already-applied subsystem."""
        with self._locked():
            data = self._load_unlocked()
            entry = data["subsystems"].get(subsystem)
            if not isinstance(entry, dict) or not entry.get("applied"):
                return
            entry["baseline"] = baseline
            self._save_unlocked(data)

    def get_subsystem(self, subsystem: str) -> dict[str, Any] | None:
        with self._locked():
            data = self._load_unlocked()
            entry = data["subsystems"].get(subsystem)
            return dict(entry) if isinstance(entry, dict) else None

    def clear_after_restore(self, subsystem: str) -> None:
        """Clear a subsystem snapshot ONLY after OS restoration has succeeded."""
        with self._locked():
            data = self._load_unlocked()
            if subsystem in data["subsystems"]:
                del data["subsystems"][subsystem]
                self._save_unlocked(data)

    def begin_transaction(self, name: str) -> None:
        with self._locked():
            data = self._load_unlocked()
            data["dirty_transaction"] = {"name": name, "started_at_utc": _utc_now_iso()}
            self._save_unlocked(data)

    def commit_transaction(self) -> None:
        with self._locked():
            data = self._load_unlocked()
            data["dirty_transaction"] = None
            self._save_unlocked(data)

    def get_dirty_transaction(self) -> dict[str, Any] | None:
        with self._locked():
            data = self._load_unlocked()
            tx = data.get("dirty_transaction")
            return dict(tx) if isinstance(tx, dict) else None

    def set_pause_until(self, utc_iso: str | None) -> None:
        with self._locked():
            data = self._load_unlocked()
            data["pause_until_utc"] = utc_iso
            self._save_unlocked(data)

    def get_pause_until(self) -> str | None:
        with self._locked():
            data = self._load_unlocked()
            val = data.get("pause_until_utc")
            return str(val) if isinstance(val, str) and val else None
