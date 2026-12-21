"""Unit tests for core.electron_apps (staleness detection, packaging kinds, safe restart)."""

from __future__ import annotations

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only module tests", allow_module_level=True)

from core.electron_apps import (
    ElectronAppInstance,
    build_relaunch_command,
    classify_launch_kind,
    find_stale_electron_apps,
    soft_restart_electron_app,
)


def test_classify_launch_kind_msix_squirrel_and_direct() -> None:
    assert (
        classify_launch_kind(
            r"C:\Program Files\WindowsApps\OpenAI.ChatGPT-Desktop_1.0\app\ChatGPT.exe",
            "OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0!ChatGPT",
        )
        == "msix"
    )
    assert (
        classify_launch_kind(
            r"C:\Program Files\WindowsApps\Example\app.exe",
            None,
        )
        == "msix"
    )
    assert (
        classify_launch_kind(
            r"C:\Users\alice\AppData\Local\Discord\app-1.0.9165\Discord.exe",
            None,
            exists_fn=lambda p: p.name.lower() == "update.exe",
        )
        == "squirrel"
    )
    assert (
        classify_launch_kind(
            r"C:\Users\alice\AppData\Local\Programs\Microsoft VS Code\Code.exe",
            None,
            exists_fn=lambda _p: False,
        )
        == "direct"
    )


def test_build_relaunch_command_matches_packaging_kind() -> None:
    now = datetime.now(UTC)

    msix_inst = ElectronAppInstance(
        display_name="ChatGPT",
        exe_name="ChatGPT.exe",
        pid=101,
        exe_path=r"C:\Program Files\WindowsApps\OpenAI.ChatGPT\ChatGPT.exe",
        started_at_utc=now,
        aumid="OpenAI.ChatGPT_abc!ChatGPT",
        launch_kind="msix",
        needs_restart=True,
    )
    msix_cmd = build_relaunch_command(msix_inst)
    assert msix_cmd[0].lower().endswith("explorer.exe")
    assert msix_cmd[1] == r"shell:AppsFolder\OpenAI.ChatGPT_abc!ChatGPT"

    squirrel_inst = ElectronAppInstance(
        display_name="Discord",
        exe_name="Discord.exe",
        pid=202,
        exe_path=r"C:\Users\alice\AppData\Local\Discord\app-1.0.9165\Discord.exe",
        started_at_utc=now,
        aumid=None,
        launch_kind="squirrel",
        needs_restart=True,
    )
    assert build_relaunch_command(squirrel_inst) == [
        r"C:\Users\alice\AppData\Local\Discord\Update.exe",
        "--processStart",
        "Discord.exe",
    ]

    direct_inst = ElectronAppInstance(
        display_name="VS Code",
        exe_name="Code.exe",
        pid=303,
        exe_path=r"C:\Program Files\VS Code\Code.exe",
        started_at_utc=now,
        aumid=None,
        launch_kind="direct",
        needs_restart=True,
    )
    assert build_relaunch_command(direct_inst) == [r"C:\Program Files\VS Code\Code.exe"]


def test_find_stale_electron_apps_dedupes_and_clears_after_restart() -> None:
    tz_change = datetime(2026, 5, 1, 12, 0, 0, tzinfo=UTC)
    before = tz_change - timedelta(minutes=10)
    after = tz_change + timedelta(minutes=2)

    procs: list[dict[str, object]] = [
        # Multi-process Discord tree (older browser process + newer renderer) -> stale
        {
            "pid": 1000,
            "exe_name": "Discord.exe",
            "exe_path": r"C:\Users\u\AppData\Local\Discord\app-1.0\Discord.exe",
            "aumid": None,
            "started_at_utc": before,
        },
        {
            "pid": 1001,
            "exe_name": "Discord.exe",
            "exe_path": r"C:\Users\u\AppData\Local\Discord\app-1.0\Discord.exe",
            "aumid": None,
            "started_at_utc": after,
        },
        # Already restarted Claude -> fresh (needs_restart == False)
        {
            "pid": 2000,
            "exe_name": "Claude.exe",
            "exe_path": r"C:\Program Files\WindowsApps\Claude\Claude.exe",
            "aumid": "Anthropic.Claude!Claude",
            "started_at_utc": after,
        },
        # Unrelated process ignored
        {
            "pid": 3000,
            "exe_name": "notepad.exe",
            "exe_path": r"C:\Windows\System32\notepad.exe",
            "aumid": None,
            "started_at_utc": before,
        },
    ]

    found = find_stale_electron_apps(
        ["Discord", "Claude", "ChatGPT"],
        tz_change,
        process_lister=lambda: procs,
        exists_fn=lambda p: p == Path(r"C:\Users\u\AppData\Local\Discord\Update.exe"),
    )
    by_name = {a.display_name: a for a in found}
    assert set(by_name.keys()) == {"Claude", "Discord"}
    assert by_name["Discord"].needs_restart is True
    assert by_name["Discord"].pid == 1000
    assert by_name["Discord"].launch_kind == "squirrel"
    assert by_name["Claude"].needs_restart is False
    assert by_name["Claude"].launch_kind == "msix"


def test_soft_restart_requires_explicit_confirmation() -> None:
    inst = ElectronAppInstance(
        display_name="Slack",
        exe_name="slack.exe",
        pid=444,
        exe_path=r"C:\Apps\slack.exe",
        started_at_utc=datetime.now(UTC),
        aumid=None,
        launch_kind="direct",
        needs_restart=True,
    )
    closed: list[int] = []
    launched: list[list[str]] = []

    def _close(pid: int) -> bool:
        closed.append(pid)
        return True

    with pytest.raises(PermissionError, match="Explicit user confirmation required"):
        soft_restart_electron_app(
            inst,
            confirmed=False,
            close_fn=_close,
            launch_fn=lambda cmd: launched.append(cmd),
        )
    assert closed == []
    assert launched == []

    cmd = soft_restart_electron_app(
        inst,
        confirmed=True,
        close_fn=_close,
        launch_fn=lambda c: launched.append(c),
    )
    assert closed == [444]
    assert launched == [[r"C:\Apps\slack.exe"]]
    assert cmd == [r"C:\Apps\slack.exe"]
