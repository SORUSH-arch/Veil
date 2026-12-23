"""Cross-OS Firefox profile discovery and isolated temporary-profile Mozilla sign-in."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable
from pathlib import Path

from core.vpn.models import VpnAccount


def candidate_firefox_roots(
    *,
    platform: str | None = None,
    home: Path | None = None,
    appdata: str | None = None,
) -> list[Path]:
    """Return OS-specific Firefox profile root directories (standard, Snap, Flatpak)."""
    plat = (platform or sys.platform).lower()
    user_home = home if home is not None else Path.home()
    roots: list[Path] = []
    if plat.startswith("win"):
        ad = appdata if appdata is not None else os.environ.get("APPDATA", "")
        if ad:
            roots.append(Path(ad) / "Mozilla" / "Firefox")
        roots.append(user_home / "AppData" / "Roaming" / "Mozilla" / "Firefox")
    elif plat in ("darwin", "macos"):
        roots.append(user_home / "Library" / "Application Support" / "Firefox")
    else:
        roots.extend(
            [
                user_home / ".mozilla" / "firefox",
                user_home / "snap" / "firefox" / "common" / ".mozilla" / "firefox",
                user_home / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox",
            ]
        )
    deduped: list[Path] = []
    seen: set[str] = set()
    for root in roots:
        key = str(root)
        if key not in seen:
            seen.add(key)
            deduped.append(root)
    return deduped


def _iter_profile_dirs(roots: Iterable[Path]) -> list[Path]:
    dirs: list[Path] = []
    for root in roots:
        if not root.is_dir():
            continue
        search_bases = [root]
        profiles_sub = root / "Profiles"
        if profiles_sub.is_dir():
            search_bases.insert(0, profiles_sub)
        for base in search_bases:
            try:
                for entry in base.iterdir():
                    if (
                        entry.is_dir()
                        and not entry.is_symlink()
                        and (entry / "signedInUser.json").is_file()
                    ):
                        dirs.append(entry)
            except OSError:
                continue
    # Sort most recently modified signedInUser.json first.
    dirs.sort(
        key=lambda p: (
            (p / "signedInUser.json").stat().st_mtime
            if (p / "signedInUser.json").is_file()
            else 0.0
        ),
        reverse=True,
    )
    return dirs


def read_signed_in_user(profile_dir: Path) -> VpnAccount | None:
    """Read signedInUser.json from a single Firefox profile directory."""
    path = profile_dir / "signedInUser.json"
    if not path.is_file() or path.is_symlink():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    acct = raw.get("accountData")
    if not isinstance(acct, dict):
        return None
    session_token = acct.get("sessionToken")
    if not isinstance(session_token, str) or len(session_token.strip()) < 32:
        return None
    token_clean = session_token.strip().lower()
    if any(c not in "0123456789abcdef" for c in token_clean):
        return None
    email = acct.get("email")
    uid = acct.get("uid")
    verified = bool(acct.get("verified", False))
    return VpnAccount(
        email=str(email) if isinstance(email, str) and email else None,
        uid=str(uid) if isinstance(uid, str) and uid else None,
        session_token=token_clean,
        source="firefox_profile",
        profile_dir=str(profile_dir),
        verified=verified,
    )


def discover_firefox_accounts(
    *,
    platform: str | None = None,
    home: Path | None = None,
    appdata: str | None = None,
) -> list[VpnAccount]:
    """Discover all signed-in Mozilla accounts across installed Firefox profiles."""
    roots = candidate_firefox_roots(platform=platform, home=home, appdata=appdata)
    accounts: list[VpnAccount] = []
    seen_tokens: set[str] = set()
    for pdir in _iter_profile_dirs(roots):
        acct = read_signed_in_user(pdir)
        if acct is None or not acct.session_token:
            continue
        if acct.session_token in seen_tokens:
            continue
        seen_tokens.add(acct.session_token)
        accounts.append(acct)
    return accounts


def find_firefox_binary(*, platform: str | None = None) -> list[str] | None:
    """Locate Firefox executable command across Windows, macOS, and Linux (incl. Flatpak/Snap)."""
    plat = (platform or sys.platform).lower()
    if plat.startswith("win"):
        for base_env in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
            base = os.environ.get(base_env)
            if base:
                cand = Path(base) / "Mozilla Firefox" / "firefox.exe"
                if cand.is_file():
                    return [str(cand)]
        which = shutil.which("firefox")
        return [which] if which else None
    if plat in ("darwin", "macos"):
        for app_root in (Path("/Applications"), Path.home() / "Applications"):
            cand = app_root / "Firefox.app" / "Contents" / "MacOS" / "firefox"
            if cand.is_file():
                return [str(cand)]
        return None
    for fixed in ("/opt/firefox-official/firefox", "/snap/bin/firefox"):
        if Path(fixed).is_file():
            return [fixed]
    which = shutil.which("firefox")
    if which:
        return [which]
    if shutil.which("flatpak"):
        for fp_base in (
            Path("/var/lib/flatpak/app/org.mozilla.firefox"),
            Path.home() / ".local" / "share" / "flatpak" / "app" / "org.mozilla.firefox",
        ):
            if fp_base.is_dir():
                return ["flatpak", "run", "org.mozilla.firefox"]
    return None


def launch_isolated_firefox_signin(
    *,
    timeout_s: float = 300.0,
    poll_interval_s: float = 0.5,
    cancel_check: object | None = None,
) -> VpnAccount | None:
    """Open Firefox in a disposable temp profile for Mozilla sign-in (Sync disabled)."""
    cmd_base = find_firefox_binary()
    if not cmd_base:
        raise FileNotFoundError(
            "Firefox browser not found. Install Firefox or use 'Import Session / Token' instead."
        )

    tmp_parent: str | None = None
    if sys.platform == "linux":
        if cmd_base[0] == "flatpak":
            p = Path.home() / ".var" / "app" / "org.mozilla.firefox"
            p.mkdir(parents=True, exist_ok=True)
            tmp_parent = str(p)
        elif Path("/snap/bin/firefox").is_file():
            p = Path.home() / "snap" / "firefox" / "common"
            p.mkdir(parents=True, exist_ok=True)
            tmp_parent = str(p)

    profile_dir = Path(tempfile.mkdtemp(prefix="veil-fxa-signin-", dir=tmp_parent))
    prefs = {
        "browser.shell.checkDefaultBrowser": False,
        "browser.aboutwelcome.enabled": False,
        "browser.startup.homepage_override.mstone": "ignore",
        "datareporting.policy.dataSubmissionPolicyBypassNotification": True,
        "identity.sync.tokenserver.uri": "https://127.0.0.1:9/",
    }
    user_js = "".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items())
    (profile_dir / "user.js").write_text(user_js, encoding="utf-8")

    extra: list[str] = []
    if sys.platform == "darwin":
        extra.append("--foreground")
    elif sys.platform == "win32":
        extra.append("--wait-for-browser")

    args = [
        *cmd_base,
        "--no-remote",
        "--profile",
        str(profile_dir),
        *extra,
        "about:preferences#sync",
    ]
    env = dict(os.environ)
    env["MOZ_DISABLE_UPDATE_PROCESSING"] = "1"

    proc = subprocess.Popen(  # noqa: S603
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    deadline = time.monotonic() + timeout_s
    captured: VpnAccount | None = None
    try:
        while time.monotonic() < deadline:
            if callable(cancel_check) and cancel_check():
                break
            acct = read_signed_in_user(profile_dir)
            if acct is not None and acct.verified and acct.session_token:
                captured = VpnAccount(
                    email=acct.email,
                    uid=acct.uid,
                    session_token=acct.session_token,
                    source="firefox_signin",
                    profile_dir=None,
                    verified=True,
                )
                break
            if proc.poll() is not None:
                acct_final = read_signed_in_user(profile_dir)
                if acct_final is not None and acct_final.verified and acct_final.session_token:
                    captured = VpnAccount(
                        email=acct_final.email,
                        uid=acct_final.uid,
                        session_token=acct_final.session_token,
                        source="firefox_signin",
                        profile_dir=None,
                        verified=True,
                    )
                break
            time.sleep(poll_interval_s)
    finally:
        with contextlib.suppress(OSError):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
        with contextlib.suppress(OSError):
            shutil.rmtree(profile_dir, ignore_errors=True)
    return captured
