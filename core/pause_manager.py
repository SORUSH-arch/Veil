"""15-minute network-layer Pause manager with persisted pause_until_utc auto-resume."""

from __future__ import annotations

import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from core.state_store import StateStore

# Strictly network-blocking layers only (NEVER pause Windows Timezone or HKLM Browser Policies).
NETWORK_BLOCKING_LAYERS: tuple[str, ...] = (
    "kill_switch",
    "ipv6_guard",
    "hosts",
    "webrtc_firewall",
)

LayerCallbacks = tuple[Callable[[], bool], Callable[[], Any], Callable[[], Any]]


class NetworkPauseManager:
    """Temporarily pauses active network-blocking layers with persisted crash-safe auto-resume."""

    def __init__(
        self,
        store: StateStore,
        layer_callbacks: dict[str, LayerCallbacks],
        *,
        utc_now: Callable[[], datetime] = lambda: datetime.now(UTC),
        enable_timer: bool = True,
    ) -> None:
        unknown = set(layer_callbacks) - set(NETWORK_BLOCKING_LAYERS)
        if unknown:
            raise ValueError(f"Non-network layers cannot be paused: {sorted(unknown)}")
        self.store = store
        self._layers = layer_callbacks
        self._utc_now = utc_now
        self._enable_timer = enable_timer
        self._lock = threading.RLock()
        self._timer: threading.Timer | None = None

    def _cancel_timer_unlocked(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def _schedule_timer_unlocked(self, delay_sec: float) -> None:
        if not self._enable_timer:
            return
        self._cancel_timer_unlocked()
        timer = threading.Timer(max(0.0, delay_sec), self.resume)
        timer.daemon = True
        self._timer = timer
        timer.start()

    def pause(self, duration_sec: int = 900) -> dict[str, Any]:
        """Disable currently active network layers and persist pause_until_utc for auto-resume."""
        if not (60 <= duration_sec <= 7200):
            raise ValueError("duration_sec must be between 60 and 7200 seconds")

        with self._lock:
            existing = self.store.get_subsystem("pause")
            if existing and existing.get("applied"):
                paused_layers = list((existing.get("baseline") or {}).get("paused_layers") or [])
            else:
                paused_layers = []
                for name in NETWORK_BLOCKING_LAYERS:
                    cb = self._layers.get(name)
                    if cb is None:
                        continue
                    is_active, disable_fn, _enable_fn = cb
                    if is_active():
                        disable_fn()
                        paused_layers.append(name)

            expiry = self._utc_now() + timedelta(seconds=duration_sec)
            expiry_iso = expiry.isoformat()
            self.store.record_apply("pause", {"paused_layers": paused_layers}, veil_owned=True)
            self.store.set_pause_until(expiry_iso)
            self._schedule_timer_unlocked(float(duration_sec))
            return {
                "ok": True,
                "paused": True,
                "pause_until_utc": expiry_iso,
                "remaining_sec": duration_sec,
                "paused_layers": paused_layers,
            }

    def resume(self) -> dict[str, Any]:
        """Re-enable previously paused network layers and clear persisted pause state."""
        with self._lock:
            self._cancel_timer_unlocked()
            entry = self.store.get_subsystem("pause")
            if not entry or not entry.get("applied"):
                self.store.set_pause_until(None)
                return {"ok": True, "paused": False, "resumed_layers": []}

            paused_layers = list((entry.get("baseline") or {}).get("paused_layers") or [])
            resumed: list[str] = []
            errors: list[str] = []
            for name in paused_layers:
                cb = self._layers.get(name)
                if cb is None:
                    continue
                _is_active, _disable_fn, enable_fn = cb
                try:
                    enable_fn()
                    resumed.append(name)
                except Exception as exc:
                    errors.append(f"{name}: {exc}")

            self.store.set_pause_until(None)
            self.store.clear_after_restore("pause")
            return {
                "ok": not errors,
                "paused": False,
                "resumed_layers": resumed,
                "errors": errors,
            }

    def reconcile_expired_pause(self) -> bool:
        """Auto-resume if persisted pause_until_utc has expired (e.g. across sleep/reboot)."""
        pause_until = self.store.get_pause_until()
        if not pause_until:
            return False
        try:
            expiry = datetime.fromisoformat(pause_until)
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=UTC)
        except ValueError:
            self.store.set_pause_until(None)
            self.store.clear_after_restore("pause")
            return False
        if self._utc_now() >= expiry:
            self.resume()
            return True
        return False

    def status(self) -> dict[str, Any]:
        pause_until = self.store.get_pause_until()
        entry = self.store.get_subsystem("pause")
        paused_layers = (
            list((entry.get("baseline") or {}).get("paused_layers") or [])
            if entry and entry.get("applied")
            else []
        )
        if not pause_until:
            return {
                "paused": False,
                "pause_until_utc": None,
                "remaining_sec": 0,
                "paused_layers": [],
            }
        try:
            expiry = datetime.fromisoformat(pause_until)
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=UTC)
            rem = max(0, int((expiry - self._utc_now()).total_seconds()))
        except ValueError:
            rem = 0
        return {
            "paused": rem > 0,
            "pause_until_utc": pause_until,
            "remaining_sec": rem,
            "paused_layers": paused_layers,
        }

    def stop(self) -> None:
        with self._lock:
            self._cancel_timer_unlocked()
