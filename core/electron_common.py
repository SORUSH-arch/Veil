"""Shared cross-OS Electron desktop app staleness models and deduplication helpers."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

KNOWN_ELECTRON_APPS_WINDOWS: dict[str, tuple[str, ...]] = {
    "ChatGPT": ("chatgpt.exe",),
    "Claude": ("claude.exe",),
    "Discord": ("discord.exe",),
    "Slack": ("slack.exe",),
    "VS Code": ("code.exe",),
}

KNOWN_ELECTRON_APPS_LINUX: dict[str, tuple[str, ...]] = {
    "ChatGPT": ("chatgpt",),
    "Claude": ("claude", "claude-desktop"),
    "Discord": ("discord", "Discord"),
    "Slack": ("slack",),
    "VS Code": ("code",),
}

KNOWN_ELECTRON_APPS_MACOS: dict[str, tuple[str, ...]] = {
    "ChatGPT": ("ChatGPT",),
    "Claude": ("Claude",),
    "Discord": ("Discord",),
    "Slack": ("Slack",),
    "VS Code": ("Code", "Electron"),
}


@dataclass(frozen=True)
class ElectronAppInstance:
    display_name: str
    exe_name: str
    pid: int
    exe_path: str | None
    started_at_utc: datetime
    aumid: str | None
    launch_kind: str  # "msix" | "squirrel" | "direct" | "app_bundle" | "desktop"
    needs_restart: bool


def is_app_stale(started_at_utc: datetime, last_tz_change_utc: datetime | None) -> bool:
    """Return True if an Electron app started before the most recent OS timezone change."""
    if last_tz_change_utc is None:
        return False
    started = (
        started_at_utc if started_at_utc.tzinfo is not None else started_at_utc.replace(tzinfo=UTC)
    )
    tz_ts = (
        last_tz_change_utc
        if last_tz_change_utc.tzinfo is not None
        else last_tz_change_utc.replace(tzinfo=UTC)
    )
    return started < tz_ts


def dedupe_and_mark_stale(
    procs: Sequence[dict[str, object]],
    exe_map: dict[str, str],
    last_tz_change_utc: datetime | None,
    *,
    classify_kind: Callable[[str | None, str | None], str],
) -> list[ElectronAppInstance]:
    """Deduplicate multi-process Electron trees by earliest start time and mark stale apps."""
    by_app: dict[str, ElectronAppInstance] = {}
    for proc in procs:
        exe_name = str(proc.get("exe_name") or "")
        display = exe_map.get(exe_name.lower())
        if not display:
            continue
        started = proc.get("started_at_utc")
        if not isinstance(started, datetime):
            continue
        if started.tzinfo is None:
            started = started.replace(tzinfo=UTC)
        exe_path = str(proc["exe_path"]) if proc.get("exe_path") else None
        aumid = str(proc["aumid"]) if proc.get("aumid") else None
        pid_raw = proc.get("pid", 0)
        pid = int(pid_raw) if isinstance(pid_raw, int) else 0
        kind = classify_kind(exe_path, aumid)
        needs = is_app_stale(started, last_tz_change_utc)

        candidate = ElectronAppInstance(
            display_name=display,
            exe_name=exe_name,
            pid=pid,
            exe_path=exe_path,
            started_at_utc=started,
            aumid=aumid,
            launch_kind=kind,
            needs_restart=needs,
        )
        prev = by_app.get(display)
        if prev is None or candidate.started_at_utc < prev.started_at_utc:
            by_app[display] = candidate

    return sorted(by_app.values(), key=lambda inst: inst.display_name.lower())
