"""Unit tests for hardened core.browser_policies (Chrome, Edge, Brave, Firefox)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only module tests", allow_module_level=True)

import winreg

from core import browser_policies
from core.browser_policies import BrowserPolicyOptions
from core.state_store import StateStore
from tests.conftest import FakeRegistry


def test_legacy_firefox_json_lpe_function_is_removed() -> None:
    assert not hasattr(browser_policies, "_cleanup_legacy_firefox_json")
    assert not hasattr(browser_policies, "FIREFOX_BACKUP_FILE")


def test_edge_uses_webrtclocalhostiphandling_and_cleans_legacy_key(
    monkeypatch: pytest.MonkeyPatch,
    fake_registry: FakeRegistry,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(browser_policies, "is_admin", lambda: True)
    edge_key = r"SOFTWARE\Policies\Microsoft\Edge"
    # Seed legacy buggy Veil v1 value on Edge.
    fake_registry.seed_value(
        winreg.HKEY_LOCAL_MACHINE, edge_key, "WebRtcIPHandling", "disable_non_proxied_udp"
    )

    store = StateStore(tmp_path / "state.json")
    browser_policies.enable_browser_policies(
        BrowserPolicyOptions(
            disable_doh=True,
            disable_quic=True,
            block_geolocation=True,
            disable_telemetry=True,
            only_installed=False,
        ),
        store=store,
    )

    # Edge must use WebRtcLocalhostIpHandling and delete legacy WebRtcIPHandling.
    assert fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, edge_key, "WebRtcIPHandling") is None
    assert fake_registry.get_value(
        winreg.HKEY_LOCAL_MACHINE, edge_key, "WebRtcLocalhostIpHandling"
    ) == ("disable_non_proxied_udp", winreg.REG_SZ)
    assert fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, edge_key, "QuicAllowed") == (
        0,
        winreg.REG_DWORD,
    )
    assert fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, edge_key, "DnsOverHttpsMode") == (
        "off",
        winreg.REG_SZ,
    )

    # Chrome and Brave must use WebRtcIPHandling (NOT WebRtcIPHandlingPolicy).
    for subkey in (
        r"SOFTWARE\Policies\Google\Chrome",
        r"SOFTWARE\Policies\BraveSoftware\Brave",
    ):
        assert fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, subkey, "WebRtcIPHandling") == (
            "disable_non_proxied_udp",
            winreg.REG_SZ,
        )
        assert (
            fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, subkey, "WebRtcIPHandlingPolicy")
            is None
        )

    # All HKLM accesses must specify KEY_WOW64_64KEY.
    hklm_accesses = [
        acc for hive, _k, acc in fake_registry.observed_access if hive == winreg.HKEY_LOCAL_MACHINE
    ]
    assert hklm_accesses
    assert all(acc & winreg.KEY_WOW64_64KEY for acc in hklm_accesses)

    status = browser_policies.get_browser_policy_status()
    assert status == {"Chrome": True, "Edge": True, "Brave": True, "Firefox": True}


def test_firefox_merges_existing_prefs_and_uses_http3_enable_without_d(
    monkeypatch: pytest.MonkeyPatch,
    fake_registry: FakeRegistry,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(browser_policies, "is_admin", lambda: True)
    ff_key = browser_policies.FIREFOX_POLICY_PATH
    existing_pref = {
        "browser.startup.homepage": {"Value": "https://corp.local", "Status": "locked"}
    }
    fake_registry.seed_value(
        winreg.HKEY_LOCAL_MACHINE,
        ff_key,
        "Preferences",
        [json.dumps(existing_pref)],
        winreg.REG_MULTI_SZ,
    )

    store = StateStore(tmp_path / "state.json")
    browser_policies.enable_browser_policies(
        BrowserPolicyOptions(disable_quic=True, disable_doh=True, block_geolocation=True),
        store=store,
        installed={"Chrome": False, "Edge": False, "Brave": False, "Firefox": True},
    )

    raw_prefs = fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, ff_key, "Preferences")
    assert raw_prefs is not None
    parsed = json.loads("\n".join(raw_prefs[0]))
    # Existing corp preference preserved!
    assert parsed["browser.startup.homepage"]["Value"] == "https://corp.local"
    # Verified Firefox 98+ pref name (no trailing 'd').
    assert parsed["network.http.http3.enable"]["Value"] is False
    assert "network.http.http3.enabled" not in parsed
    assert fake_registry.get_value(
        winreg.HKEY_LOCAL_MACHINE, browser_policies.FIREFOX_DOH_SUBKEY, "Enabled"
    ) == (0, winreg.REG_DWORD)
    assert fake_registry.get_value(
        winreg.HKEY_LOCAL_MACHINE, browser_policies.FIREFOX_LOC_SUBKEY, "BlockNewRequests"
    ) == (1, winreg.REG_DWORD)

    # Restoring removes ONLY Veil's keys and preserves corp preference!
    browser_policies.disable_browser_policies(store=store)
    restored_raw = fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, ff_key, "Preferences")
    assert restored_raw is not None
    restored_parsed = json.loads("\n".join(restored_raw[0]))
    assert restored_parsed == existing_pref
    assert not fake_registry.has_key(winreg.HKEY_LOCAL_MACHINE, browser_policies.FIREFOX_DOH_SUBKEY)
    assert not fake_registry.has_key(winreg.HKEY_LOCAL_MACHINE, browser_policies.FIREFOX_LOC_SUBKEY)


def test_uninstalled_browsers_are_skipped_and_empty_keys_cleaned_on_disable(
    monkeypatch: pytest.MonkeyPatch,
    fake_registry: FakeRegistry,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(browser_policies, "is_admin", lambda: True)
    store = StateStore(tmp_path / "state.json")

    browser_policies.enable_browser_policies(
        BrowserPolicyOptions(only_installed=True),
        store=store,
        installed={"Chrome": True, "Edge": False, "Brave": False, "Firefox": False},
    )
    assert fake_registry.has_key(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Google\Chrome")
    assert not fake_registry.has_key(
        winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\BraveSoftware\Brave"
    )

    browser_policies.disable_browser_policies(store=store)
    assert not fake_registry.has_key(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Google\Chrome")


def test_toggling_quic_and_doh_suboptions_updates_hklm_and_preserves_rollback(
    monkeypatch: pytest.MonkeyPatch,
    fake_registry: FakeRegistry,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(browser_policies, "is_admin", lambda: True)
    store = StateStore(tmp_path / "state.json")
    installed = {"Chrome": True, "Edge": False, "Brave": False, "Firefox": True}
    chrome_key = r"SOFTWARE\Policies\Google\Chrome"
    ff_key = browser_policies.FIREFOX_POLICY_PATH

    # 1. Enable policies with QUIC=False, DoH=False
    browser_policies.enable_browser_policies(
        BrowserPolicyOptions(disable_quic=False, disable_doh=False),
        store=store,
        installed=installed,
    )
    assert fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, chrome_key, "QuicAllowed") is None

    # 2. Toggle QUIC=True and DoH=True while already active -> written AND added to baseline
    browser_policies.enable_browser_policies(
        BrowserPolicyOptions(disable_quic=True, disable_doh=True),
        store=store,
        installed=installed,
    )
    assert fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, chrome_key, "QuicAllowed") == (
        0,
        winreg.REG_DWORD,
    )
    assert fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, chrome_key, "DnsOverHttpsMode") == (
        "off",
        winreg.REG_SZ,
    )
    raw_ff = fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, ff_key, "Preferences")
    assert raw_ff is not None
    assert "network.http.http3.enable" in json.loads("\n".join(raw_ff[0]))
    assert fake_registry.has_key(winreg.HKEY_LOCAL_MACHINE, browser_policies.FIREFOX_DOH_SUBKEY)

    # 3. Toggle QUIC=False and DoH=False -> immediately removed while WebRTC stays ON
    browser_policies.enable_browser_policies(
        BrowserPolicyOptions(disable_quic=False, disable_doh=False),
        store=store,
        installed=installed,
    )
    assert fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, chrome_key, "QuicAllowed") is None
    assert (
        fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, chrome_key, "DnsOverHttpsMode") is None
    )
    assert browser_policies.is_chromium_policy_active("Chrome") is True
    raw_ff2 = fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, ff_key, "Preferences")
    assert raw_ff2 is not None
    assert "network.http.http3.enable" not in json.loads("\n".join(raw_ff2[0]))
    assert not fake_registry.has_key(winreg.HKEY_LOCAL_MACHINE, browser_policies.FIREFOX_DOH_SUBKEY)

    # 4. Re-enable QUIC=True and then full disable -> everything cleaned including QuicAllowed
    browser_policies.enable_browser_policies(
        BrowserPolicyOptions(disable_quic=True, disable_doh=False),
        store=store,
        installed=installed,
    )
    browser_policies.disable_browser_policies(store=store)
    assert fake_registry.get_value(winreg.HKEY_LOCAL_MACHINE, chrome_key, "QuicAllowed") is None
    assert not fake_registry.has_key(winreg.HKEY_LOCAL_MACHINE, chrome_key)
    assert not fake_registry.has_key(winreg.HKEY_LOCAL_MACHINE, ff_key)


def test_detect_installed_browsers_uses_hklm_app_paths_not_localappdata(
    monkeypatch: pytest.MonkeyPatch,
    fake_registry: FakeRegistry,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("PROGRAMFILES", str(tmp_path / "pf"))
    monkeypatch.setenv("PROGRAMFILES(X86)", str(tmp_path / "pf86"))
    local_chrome = tmp_path / "local" / "Google" / "Chrome" / "Application" / "chrome.exe"
    local_chrome.parent.mkdir(parents=True)
    local_chrome.write_text("", encoding="utf-8")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))

    fake_registry.seed_key(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe",
    )
    detected = browser_policies.detect_installed_browsers()
    assert detected["Edge"] is True
    assert detected["Chrome"] is False
