"""Unit tests for service.wfp_engine (dynamic sessions, LAN/NDP invariants, VPN deference)."""

from __future__ import annotations

import subprocess
import uuid
from pathlib import Path

import pytest

from core.state_store import StateStore
from service import wfp_engine
from service.wfp_engine import (
    FWPM_SESSION_FLAG_DYNAMIC,
    IPV6_GLOBAL_UNICAST_CIDR,
    WFPEngine,
    WFPFilterSpec,
    build_ipv6_guard_plan,
    build_kill_switch_plan,
    detect_vpn_wfp_conflict,
)


class _FakeWFPDriver:
    def __init__(
        self,
        *,
        sublayers: list[str] | None = None,
        fail_on_filter_idx: int | None = None,
    ) -> None:
        self.sublayers = list(sublayers or [])
        self.fail_on_filter_idx = fail_on_filter_idx
        self.opened_flags: list[int] = []
        self.closed_handles: list[int] = []
        self.tx_events: list[str] = []
        self.installed_sublayers: list[uuid.UUID] = []
        self.installed_filters: list[WFPFilterSpec] = []
        self._next_handle = 100

    def open_session(self, *, flags: int) -> int:
        self.opened_flags.append(flags)
        self._next_handle += 1
        return self._next_handle

    def close_session(self, handle: int) -> None:
        self.closed_handles.append(handle)

    def begin_transaction(self, handle: int) -> None:
        del handle
        self.tx_events.append("begin")

    def commit_transaction(self, handle: int) -> None:
        del handle
        self.tx_events.append("commit")

    def abort_transaction(self, handle: int) -> None:
        del handle
        self.tx_events.append("abort")

    def install_sublayer(
        self, handle: int, sublayer_guid: uuid.UUID, name: str, *, weight: int = 0xFFFF
    ) -> None:
        del handle, name, weight
        self.installed_sublayers.append(sublayer_guid)

    def add_filter(self, handle: int, sublayer_guid: uuid.UUID, spec: WFPFilterSpec) -> int:
        del handle, sublayer_guid
        if (
            self.fail_on_filter_idx is not None
            and len(self.installed_filters) == self.fail_on_filter_idx
        ):
            raise OSError("Simulated WFP filter error")
        self.installed_filters.append(spec)
        return len(self.installed_filters)

    def list_sublayer_names(self, handle: int) -> list[str]:
        del handle
        return list(self.sublayers)


def test_kill_switch_plan_preserves_loopback_dhcp_ndp_lan_and_weights() -> None:
    plan = build_kill_switch_plan(
        mode="tunnel",
        lan_exclusion=True,
        lan_mdns_allow=True,
        custom_lan_cidrs=["192.168.99.0/24"],
        vpn_luid=42,
        vpn_app_paths=[r"C:\Program Files\WireGuard\wireguard.exe"],
    )
    permits = [f for f in plan if f.action == "PERMIT"]
    blocks = [f for f in plan if f.action == "BLOCK"]
    assert len(blocks) == 4
    assert all(p.weight > b.weight for p in permits for b in blocks)

    cond_values = {v for f in permits for _k, v in f.conditions}
    for required in (
        "127.0.0.0/8",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fe80::/10",
        "fc00::/7",
        "224.0.0.0/4",
        "192.168.99.0/24",
        "42",
        r"C:\Program Files\WireGuard\wireguard.exe",
        "133",
        "134",
        "135",
        "136",
    ):
        assert required in cond_values


def test_ipv6_guard_blocks_only_global_unicast_and_preserves_lan_and_tunnel() -> None:
    plan = build_ipv6_guard_plan(allow_tunneled_v6=True, vpn_luid=99)
    blocks = [f for f in plan if f.action == "BLOCK"]
    assert len(blocks) == 1
    assert blocks[0].conditions == (("remote_cidr", IPV6_GLOBAL_UNICAST_CIDR),)
    permit_vals = {v for f in plan if f.action == "PERMIT" for _k, v in f.conditions}
    assert {"::1/128", "fe80::/10", "fc00::/7", "ff02::/16", "99"} <= permit_vals


def test_wfp_engine_defers_to_existing_wireguard_or_mullvad_kill_switch(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(wfp_engine, "is_admin", lambda: True)
    conflict = detect_vpn_wfp_conflict(["Windows Firewall", "WireGuard Tunnel Kill Switch"])
    assert conflict["conflict"] is True
    assert conflict["managed_by"] == "Wireguard"

    driver = _FakeWFPDriver(sublayers=["WireGuard Tunnel Sublayer"])
    engine = WFPEngine(driver=driver, store=StateStore(tmp_path / "state.json"))
    res = engine.enable_kill_switch(lan_exclusion=True, vpn_luid=7)
    assert res["deferred"] is True
    assert res["enabled"] is False
    assert engine.kill_switch_active is False
    assert driver.installed_filters == []
    assert driver.opened_flags == [FWPM_SESSION_FLAG_DYNAMIC]


def test_wfp_engine_uses_dynamic_session_and_aborts_tx_on_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(wfp_engine, "is_admin", lambda: True)
    # Failure mid-transaction must abort cleanly and close handle.
    bad_driver = _FakeWFPDriver(fail_on_filter_idx=3)
    engine_fail = WFPEngine(driver=bad_driver, store=StateStore(tmp_path / "s1.json"))
    with pytest.raises(OSError, match="Simulated WFP filter error"):
        engine_fail.enable_ipv6_guard(allow_tunneled_v6=False)
    assert bad_driver.tx_events == ["begin", "abort"]
    assert len(bad_driver.closed_handles) == 1
    assert engine_fail.ipv6_guard_active is False

    # Happy path commits dynamically and closes cleanly on disable.
    good_driver = _FakeWFPDriver()
    engine = WFPEngine(driver=good_driver, store=StateStore(tmp_path / "s2.json"))
    res = engine.enable_kill_switch(mode="proxy_app_allowlist", vpn_app_paths=[r"C:\VPN\xray.exe"])
    assert res["enabled"] is True
    assert res["dynamic_session"] is True
    assert good_driver.opened_flags == [FWPM_SESSION_FLAG_DYNAMIC]
    assert good_driver.tx_events == ["begin", "commit"]
    assert engine.kill_switch_active is True

    engine.disable_kill_switch()
    assert engine.kill_switch_active is False
    assert len(good_driver.closed_handles) == 1


def test_audit_ipv6_transitions_parses_netsh_output(monkeypatch: pytest.MonkeyPatch) -> None:
    outputs = {
        "teredo": "Type                    : disabled\nState                   : offline\n",
        "6to4": "6to4 Service State      :\nState                   : default\n",
        "isatap": "ISATAP State            :\nState                   : default\n",
    }
    monkeypatch.setattr(
        wfp_engine,
        "run_system_cmd",
        lambda _exe, args, *, timeout=10.0: subprocess.CompletedProcess(
            [], 0, outputs[args[1]], ""
        ),
    )
    assert wfp_engine.audit_ipv6_transitions() == {
        "teredo": "offline",
        "6to4": "default",
        "isatap": "default",
    }


def test_wfp_driver_guid_cidr_and_condition_marshaling() -> None:
    u = uuid.UUID("c38d57d1-05a7-4c33-904f-7fbceee60e82")
    g = wfp_engine._guid_from_uuid(u)
    assert g.Data1 == 0xC38D57D1
    assert g.Data2 == 0x05A7
    assert g.Data3 == 0x4C33
    assert bytes(g.Data4) == bytes.fromhex("904f7fbceee60e82")

    addr, mask = wfp_engine.ipv4_cidr_to_addr_mask("192.168.1.5/24")
    assert addr == 0xC0A80100
    assert mask == 0xFFFFFF00

    v6_bytes, prefix_len = wfp_engine.ipv6_cidr_to_addr_prefix("2000::/3")
    assert len(v6_bytes) == 16
    assert v6_bytes[0] == 0x20
    assert prefix_len == 3

    # Every filter produced by kill switch & IPv6 guard must marshal cleanly with valid layer GUIDs
    full_plan = build_kill_switch_plan(
        mode="tunnel",
        lan_exclusion=True,
        lan_mdns_allow=True,
        custom_lan_cidrs=["10.99.0.0/16", "fd12::/64"],
        vpn_luid=123456,
        vpn_app_paths=[r"C:\Program Files\WireGuard\wireguard.exe"],
    ) + build_ipv6_guard_plan(allow_tunneled_v6=True, vpn_luid=123456)

    seen_value_types: set[int] = set()
    for spec in full_plan:
        assert spec.layer in wfp_engine.LAYER_GUIDS
        descs = wfp_engine.build_wfp_condition_descriptors(spec)
        assert len(descs) == len(spec.conditions)
        for d in descs:
            seen_value_types.add(int(d["value_type"]))

    assert {
        wfp_engine.FWP_V4_ADDR_MASK,
        wfp_engine.FWP_V6_ADDR_MASK,
        wfp_engine.FWP_UINT8,
        wfp_engine.FWP_UINT16,
        wfp_engine.FWP_UINT64,
        wfp_engine.FWP_BYTE_BLOB_TYPE,
    } <= seen_value_types


def test_win32_wfp_driver_sets_uint32_restypes_and_handles_already_exists() -> None:
    import ctypes
    import sys

    if sys.platform == "win32":
        # Read-only DLL symbol inspection (zero WFP engine calls)
        real_drv = wfp_engine.Win32WFPDriver()
        for fn_name in wfp_engine.Win32WFPDriver._DWORD_FUNCS:
            assert getattr(real_drv._fwpuclnt, fn_name).restype is ctypes.c_uint32

    class _FakeFwpuclnt:
        def FwpmSubLayerAdd0(self, _h: object, _sub: object, _sd: object) -> int:
            return wfp_engine.FWP_E_ALREADY_EXISTS

    drv = wfp_engine.Win32WFPDriver(fwpuclnt=_FakeFwpuclnt())
    # Must tolerate unsigned FWP_E_ALREADY_EXISTS (0x80320009) without raising
    drv.install_sublayer(1, wfp_engine.VEIL_WFP_SUBLAYER_GUID, "Veil Test Sublayer")


def test_wfp_data_types_and_x64_struct_layouts_match_windows_sdk() -> None:
    import ctypes

    # Exact fwptypes.h FWP_DATA_TYPE enum values (prevent FWP_SID / TOKEN / UNICODE mismatch).
    assert wfp_engine.FWP_UINT8 == 1
    assert wfp_engine.FWP_UINT16 == 2
    assert wfp_engine.FWP_UINT64 == 4
    assert wfp_engine.FWP_BYTE_BLOB_TYPE == 12
    assert wfp_engine.FWP_V4_ADDR_MASK == 0x100
    assert wfp_engine.FWP_V6_ADDR_MASK == 0x101

    assert wfp_engine.FWP_ACTION_BLOCK == 0x00001001
    assert wfp_engine.FWP_ACTION_PERMIT == 0x00001002
    assert wfp_engine.FWP_MATCH_EQUAL == 0
    assert wfp_engine.FWPM_SESSION_FLAG_DYNAMIC == 0x00000001

    if ctypes.sizeof(ctypes.c_void_p) == 8:
        assert ctypes.sizeof(wfp_engine._GUID) == 16
        assert ctypes.sizeof(wfp_engine._FWPM_SESSION0) == 72
        assert ctypes.sizeof(wfp_engine._FWPM_SUBLAYER0) == 72
        assert ctypes.sizeof(wfp_engine._FWPM_ACTION0) == 20
        assert ctypes.sizeof(wfp_engine._FWPM_FILTER_CONDITION0) == 40
        assert ctypes.sizeof(wfp_engine._FWP_VALUE0) == 16
        assert ctypes.sizeof(wfp_engine._FWP_BYTE_BLOB) == 16
        assert ctypes.sizeof(wfp_engine._FWP_V4_ADDR_AND_MASK) == 8
        assert ctypes.sizeof(wfp_engine._FWP_V6_ADDR_AND_MASK) == 17

        # FWPM_FILTER0 includes union { UINT64 rawContext; GUID providerContextKey; } (16 bytes).
        assert ctypes.sizeof(wfp_engine._FWPM_FILTER0) == 200
        assert wfp_engine._FWPM_FILTER0.context.offset == 152
        assert wfp_engine._FWPM_FILTER0.context.size == 16
        assert wfp_engine._FWPM_FILTER0.reserved.offset == 168
        assert wfp_engine._FWPM_FILTER0.filterId.offset == 176
        assert wfp_engine._FWPM_FILTER0.effectiveWeight.offset == 184


def test_wfp_distinct_sublayers_auto_luid_and_anti_blackhole_guard(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(wfp_engine, "is_admin", lambda: True)
    assert wfp_engine.VEIL_WFP_SUBLAYER_GUID != wfp_engine.VEIL_WFP_IPV6_SUBLAYER_GUID

    # Tunnel mode with no detected VPN LUID and no app paths must refuse to avoid blackhole.
    drv_empty = _FakeWFPDriver()
    eng_empty = WFPEngine(
        driver=drv_empty,
        store=StateStore(tmp_path / "empty.json"),
        detect_vpn_luid=lambda: None,
    )
    with pytest.raises(RuntimeError, match="No active VPN tunnel interface"):
        eng_empty.enable_kill_switch(mode="tunnel")
    with pytest.raises(RuntimeError, match="allowlisted proxy executable"):
        eng_empty.enable_kill_switch(mode="proxy_app_allowlist")

    # Auto-detected VPN LUID permits tunnel in both Kill Switch and IPv6 Guard with distinct GUIDs.
    drv = _FakeWFPDriver()
    eng = WFPEngine(
        driver=drv,
        store=StateStore(tmp_path / "ok.json"),
        detect_vpn_luid=lambda: 0x0035008000000000,
    )
    res_ks = eng.enable_kill_switch(mode="tunnel")
    res_v6 = eng.enable_ipv6_guard(allow_tunneled_v6=True)
    assert res_ks["enabled"] is True
    assert res_ks["vpn_luid"] == 0x0035008000000000
    assert res_v6["enabled"] is True
    assert res_v6["vpn_luid"] == 0x0035008000000000
    assert drv.installed_sublayers == [
        wfp_engine.VEIL_WFP_SUBLAYER_GUID,
        wfp_engine.VEIL_WFP_IPV6_SUBLAYER_GUID,
    ]
    cond_vals = {v for f in drv.installed_filters for _k, v in f.conditions}
    assert str(0x0035008000000000) in cond_vals
