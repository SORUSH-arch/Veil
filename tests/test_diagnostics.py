"""Unit tests for core.diagnostics (One-Click Leak Self-Test)."""

from __future__ import annotations

from core.diagnostics import (
    check_dns_resolvers,
    check_ipv6_egress,
    check_local_integrity,
    check_timezone_parity,
    run_leak_self_test,
)
from core.ip_detector import ExitInfo


def _sample_exit(
    *,
    ip: str = "185.220.101.1",
    country_code: str = "DE",
    iana_tz: str = "Europe/Berlin",
    isp: str = "Mullvad VPN AB",
) -> ExitInfo:
    return ExitInfo(
        ip=ip,
        city="Frankfurt",
        country_name="Germany",
        country_code=country_code,
        iana_tz=iana_tz,
        utc_offset="UTC+01:00",
        lat=50.1109,
        lon=8.6821,
        isp=isp,
        provider="ipapi",
    )


def test_timezone_parity_exact_equivalent_and_mismatch() -> None:
    exit_de = _sample_exit()
    # Exact Windows TZ ID match
    exact = check_timezone_parity(exit_de, "W. Europe Standard Time")
    assert exact.status == "pass"
    assert exact.fix_action is None

    # Different Windows TZ ID with identical effective UTC offset (Central Europe == Europe/Berlin)
    equiv = check_timezone_parity(exit_de, "Central Europe Standard Time")
    assert equiv.status == "pass"
    assert "Equivalent UTC offset" in equiv.summary

    # Clear mismatch
    mismatch = check_timezone_parity(exit_de, "Iran Standard Time")
    assert mismatch.status == "fail"
    assert mismatch.fix_action == "sync_timezone"

    # Missing exit info -> warn
    missing = check_timezone_parity(None, "W. Europe Standard Time")
    assert missing.status == "warn"
    assert missing.fix_action == "refresh_ip"


def test_dns_resolvers_tri_state_and_proxy_disclaimer() -> None:
    exit_de = _sample_exit()

    # Proxy mode returns explicit informational disclaimer
    proxy_res = check_dns_resolvers(exit_de, proxy_mode=True)
    assert proxy_res.status == "info"
    assert "Proxy mode" in proxy_res.summary

    # Unreachable probe returns warn (never false fail)
    def _boom() -> list[dict[str, object]]:
        raise OSError("timeout")

    warn_res = check_dns_resolvers(exit_de, probe_fn=_boom)
    assert warn_res.status == "warn"
    assert "unreachable" in warn_res.summary.lower()

    # Public privacy DNS (Cloudflare ASN 13335) -> pass, not false fail
    pub = check_dns_resolvers(
        exit_de,
        probe_fn=lambda: [
            {"ip": "1.1.1.1", "asn": 13335, "org": "Cloudflare, Inc.", "country_code": "US"}
        ],
    )
    assert pub.status == "pass"
    assert "Public / Privacy DNS" in pub.summary

    # VPN ASN/org match -> pass
    vpn = check_dns_resolvers(
        exit_de,
        probe_fn=lambda: [
            {"ip": "185.220.101.2", "asn": 198093, "org": "Mullvad VPN", "country_code": "DE"}
        ],
    )
    assert vpn.status == "pass"
    assert "VPN DNS active" in vpn.summary

    # SMHNR / Split DNS leak (DE + IR residential ISP) -> fail with enable_smhnr fix
    smhnr = check_dns_resolvers(
        exit_de,
        probe_fn=lambda: [
            {"ip": "185.220.101.2", "asn": 198093, "org": "Mullvad VPN", "country_code": "DE"},
            {"ip": "5.160.1.1", "asn": 12880, "org": "Local Residential ISP", "country_code": "IR"},
        ],
    )
    assert smhnr.status == "fail"
    assert smhnr.fix_action == "enable_smhnr"
    assert "SMHNR" in smhnr.summary

    # Single foreign ISP resolver -> fail
    isp_leak = check_dns_resolvers(
        exit_de,
        probe_fn=lambda: [
            {"ip": "5.160.1.1", "asn": 12880, "org": "Local Residential ISP", "country_code": "IR"}
        ],
    )
    assert isp_leak.status == "fail"
    assert isp_leak.fix_action == "enable_smhnr"


def test_ipv6_egress_blocked_tunneled_variance_and_leak() -> None:
    exit_de = _sample_exit()

    blocked = check_ipv6_egress(exit_de, probe_fn=lambda: None)
    assert blocked.status == "pass"
    assert "blocked" in blocked.summary.lower()

    tunneled = check_ipv6_egress(
        exit_de,
        probe_fn=lambda: {"ip": "2a03:1b20::1", "org": "Mullvad VPN", "country_code": "DE"},
    )
    assert tunneled.status == "pass"
    assert "Tunneled IPv6" in tunneled.summary

    variance = check_ipv6_egress(
        exit_de,
        probe_fn=lambda: {"ip": "2a03:1b20::1", "org": "Mullvad VPN", "country_code": "SE"},
    )
    assert variance.status == "warn"
    assert "GeoIP variance" in variance.summary

    leak = check_ipv6_egress(
        exit_de,
        probe_fn=lambda: {"ip": "2001:db8::55", "org": "Residential ISP", "country_code": "IR"},
    )
    assert leak.status == "fail"
    assert leak.fix_action == "enable_ipv6_guard"


def test_local_integrity_and_full_report() -> None:
    exit_de = _sample_exit()
    status = {
        "active_tz": "W. Europe Standard Time",
        "hosts_blocker": True,
        "browser_policies": {"Chrome": True, "Edge": True, "Firefox": False},
        "webrtc_firewall": True,
        "smhnr_disabled": True,
        "location_blocked": True,
        "wfp": {"kill_switch_active": True, "kill_switch_filters": 24},
    }

    ok_check = check_local_integrity(
        status,
        resolve_host_fn=lambda _h: ["0.0.0.0", "::"],  # noqa: S104
    )
    assert ok_check.status == "pass"
    assert "Hosts active" in ok_check.detail

    win_sinkhole_check = check_local_integrity(status, resolve_host_fn=lambda _h: [])
    assert win_sinkhole_check.status == "pass"
    assert "Hosts active" in win_sinkhole_check.detail

    drift_check = check_local_integrity(status, resolve_host_fn=lambda _h: ["142.250.180.1"])
    assert drift_check.status == "fail"
    assert drift_check.fix_action == "reapply_hosts"

    report = run_leak_self_test(
        exit_de,
        status,
        dns_probe_fn=lambda: [
            {"ip": "1.1.1.1", "asn": 13335, "org": "Cloudflare", "country_code": "DE"}
        ],
        ipv6_probe_fn=lambda: None,
        resolve_host_fn=lambda _h: ["0.0.0.0"],  # noqa: S104
    )
    assert report.overall == "pass"
    assert len(report.checks) == 4


def test_default_dns_probe_parses_bash_ws_and_ipv6_transition_warns() -> None:
    import json

    import httpx

    from core.diagnostics import _default_dns_probe

    resolved_hosts: list[str] = []

    def _fake_resolve(host: str, _port: object) -> list[object]:
        resolved_hosts.append(host)
        return []

    payload = [
        {"ip": "185.220.101.1", "country": "DE", "asn": "AS198093 Mullvad", "type": "ip"},
        {"ip": "1.1.1.1", "country": "US", "asn": "AS13335 Cloudflare, Inc.", "type": "dns"},
        {"ip": "185.220.101.2", "country": "DE", "asn": "AS198093 Mullvad VPN", "type": "dns"},
    ]
    transport = httpx.MockTransport(
        lambda req: httpx.Response(200, content=json.dumps(payload).encode("utf-8"))
    )
    resolvers = _default_dns_probe(transport=transport, resolve_fn=_fake_resolve)
    assert len(resolved_hosts) == 4
    assert len(resolvers) == 2
    assert resolvers[0]["asn"] == 13335
    assert resolvers[1]["country_code"] == "DE"

    # Active Teredo transition must trigger a warn in local integrity check
    tr_check = check_local_integrity(
        {
            "hosts_blocker": False,
            "browser_policies": {},
            "wfp": {},
            "ipv6_transitions": {"teredo": "qualified", "6to4": "default", "isatap": "default"},
        }
    )
    assert tr_check.status == "warn"
    assert tr_check.fix_action == "enable_ipv6_guard"
    assert "teredo=qualified" in tr_check.detail
