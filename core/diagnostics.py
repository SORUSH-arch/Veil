"""User-initiated One-Click Leak Self-Test diagnostics (TZ, DNS, IPv6, local layer integrity)."""

from __future__ import annotations

import contextlib
import json
import secrets
import socket
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx

from core.ip_detector import ExitInfo
from core.platform_protocol import PlatformCapabilities
from core.tz_data import (
    effective_utc_offset_minutes,
    iana_to_windows_tz,
    is_valid_iana_tz,
    windows_tz_to_sample_iana,
)

MAX_DNS_PROBE_BYTES = 65_536

KNOWN_PUBLIC_DNS_ASNS: dict[int, str] = {
    13335: "Cloudflare",
    15169: "Google",
    19281: "Quad9",
    34939: "NextDNS",
    36692: "OpenDNS",
    20940: "Akamai",
}

_PUBLIC_DNS_ORG_KEYWORDS: tuple[str, ...] = (
    "cloudflare",
    "google",
    "quad9",
    "nextdns",
    "adguard",
    "opendns",
    "cisco",
)


@dataclass(frozen=True)
class DiagnosticCheck:
    key: str
    title: str
    status: str  # "pass" | "warn" | "fail" | "info"
    summary: str
    detail: str
    fix_action: str | None = None


@dataclass(frozen=True)
class DiagnosticsReport:
    ran_at_utc: str
    overall: str  # "pass" | "warn" | "fail"
    checks: list[DiagnosticCheck]


def _windows_tz_to_sample_iana(win_tz_id: str) -> str | None:
    return windows_tz_to_sample_iana(win_tz_id)


def check_timezone_parity(
    exit_info: ExitInfo | None,
    active_os_tz: str,
) -> DiagnosticCheck:
    """Compare effective UTC offset + DST of VPN exit vs active OS timezone (IANA or Windows)."""
    if exit_info is None or not exit_info.iana_tz:
        return DiagnosticCheck(
            key="timezone",
            title="Timezone Parity",
            status="warn",
            summary="Exit IP not yet detected",
            detail="Refresh exit IP first to verify timezone parity.",
            fix_action="refresh_ip",
        )

    # 1. Direct IANA match (Linux/macOS or normalized IANA status).
    if active_os_tz and active_os_tz == exit_info.iana_tz:
        return DiagnosticCheck(
            key="timezone",
            title="Timezone Parity",
            status="pass",
            summary=f"Matched ({active_os_tz})",
            detail=f"Active OS timezone matches VPN exit {exit_info.iana_tz}.",
        )

    exit_off = effective_utc_offset_minutes(exit_info.iana_tz)

    # 2. Direct IANA effective UTC offset parity (e.g., Europe/Berlin vs Europe/Paris).
    if active_os_tz and is_valid_iana_tz(active_os_tz):
        active_iana_off = effective_utc_offset_minutes(active_os_tz)
        if exit_off is not None and active_iana_off is not None and exit_off == active_iana_off:
            return DiagnosticCheck(
                key="timezone",
                title="Timezone Parity",
                status="pass",
                summary=f"Equivalent UTC offset ({exit_info.utc_offset})",
                detail=(
                    f"Active OS TZ '{active_os_tz}' matches the effective UTC offset of "
                    f"{exit_info.iana_tz}."
                ),
            )
        return DiagnosticCheck(
            key="timezone",
            title="Timezone Parity",
            status="fail",
            summary=f"Mismatch: OS is '{active_os_tz}', VPN is '{exit_info.iana_tz}'",
            detail=(
                f"Detected exit {exit_info.iana_tz} ({exit_info.utc_offset}) does not match "
                f"active OS TZ '{active_os_tz}'."
            ),
            fix_action="sync_timezone",
        )

    # 3. Windows CLDR mapping parity.
    target_win_tz = iana_to_windows_tz(exit_info.iana_tz, exit_info.country_code)
    if target_win_tz and target_win_tz == active_os_tz:
        return DiagnosticCheck(
            key="timezone",
            title="Timezone Parity",
            status="pass",
            summary=f"Matched ({active_os_tz})",
            detail=f"Exit {exit_info.iana_tz} maps directly to active OS TZ {active_os_tz}.",
        )

    active_iana = _windows_tz_to_sample_iana(active_os_tz)
    active_off = effective_utc_offset_minutes(active_iana) if active_iana else None

    if exit_off is not None and active_off is not None and exit_off == active_off:
        return DiagnosticCheck(
            key="timezone",
            title="Timezone Parity",
            status="pass",
            summary=f"Equivalent UTC offset ({exit_info.utc_offset})",
            detail=(
                f"Active OS TZ '{active_os_tz}' matches the effective UTC offset of "
                f"{exit_info.iana_tz} (target '{target_win_tz}')."
            ),
        )

    return DiagnosticCheck(
        key="timezone",
        title="Timezone Parity",
        status="fail",
        summary=(
            f"Mismatch: OS is '{active_os_tz}', VPN is '{target_win_tz or exit_info.iana_tz}'"
        ),
        detail=(
            f"Detected exit {exit_info.iana_tz} ({exit_info.utc_offset}) does not match "
            f"active OS TZ '{active_os_tz}'."
        ),
        fix_action="sync_timezone",
    )


def _is_public_privacy_dns(asn: int | None, org: str) -> bool:
    if asn is not None and asn in KNOWN_PUBLIC_DNS_ASNS:
        return True
    low = org.lower()
    return any(kw in low for kw in _PUBLIC_DNS_ORG_KEYWORDS)


def _org_tokens_overlap(a: str, b: str) -> bool:
    stop = {"inc", "llc", "ltd", "corp", "gmbh", "b.v.", "bv", "network", "networks", "as", "the"}
    toks_a = {t for t in a.lower().replace(",", " ").split() if len(t) >= 3 and t not in stop}
    toks_b = {t for t in b.lower().replace(",", " ").split() if len(t) >= 3 and t not in stop}
    return bool(toks_a & toks_b)


def _default_dns_probe(
    *,
    transport: httpx.BaseTransport | None = None,
    resolve_fn: Callable[[str, Any], Any] = socket.getaddrinfo,
) -> list[dict[str, Any]]:
    """Query active recursive DNS resolvers via bash.ws randomized subdomain reflector."""
    test_id = secrets.token_hex(8)
    for idx in range(1, 5):
        with contextlib.suppress(OSError):
            resolve_fn(f"{idx}.{test_id}.bash.ws", None)

    kwargs: dict[str, Any] = {
        "timeout": 12.0,
        "trust_env": False,
        "follow_redirects": False,
        "headers": {"User-Agent": "Veil/2.0", "Accept": "application/json"},
    }
    if transport is not None:
        kwargs["transport"] = transport

    with httpx.Client(**kwargs) as client:
        resp = client.get(f"https://bash.ws/dnsleak/test/{test_id}?json")
        resp.raise_for_status()
        raw = resp.content
        if len(raw) > MAX_DNS_PROBE_BYTES:
            raise ValueError(f"DNS reflector response exceeds {MAX_DNS_PROBE_BYTES} bytes")
        data = json.loads(raw.decode("utf-8"))

    if not isinstance(data, list):
        return []

    resolvers: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict) or item.get("type") != "dns":
            continue
        ip = str(item.get("ip") or "").strip()
        if not ip:
            continue
        cc = str(item.get("country") or item.get("country_code") or "").strip().upper()
        org = str(item.get("asn") or item.get("org") or "").strip()
        asn_num: int | None = None
        if isinstance(item.get("asn"), int):
            asn_num = item["asn"]
        elif isinstance(org, str) and org.upper().startswith("AS"):
            first = org.split()[0][2:]
            if first.isdigit():
                asn_num = int(first)
        resolvers.append({"ip": ip, "country_code": cc, "org": org, "asn": asn_num})
    return resolvers


def check_dns_resolvers(
    exit_info: ExitInfo | None,
    *,
    proxy_mode: bool = False,
    probe_fn: Callable[[], list[dict[str, Any]]] | None = None,
    capabilities: PlatformCapabilities | None = None,
) -> DiagnosticCheck:
    """Classify active recursive DNS resolvers without false-failing on public privacy DNS."""
    if proxy_mode:
        return DiagnosticCheck(
            key="dns",
            title="DNS Resolver Check",
            status="info",
            summary="Proxy mode: OS DNS is un-tunneled",
            detail=(
                "Local SOCKS5/HTTP proxy mode does not tunnel raw OS DNS queries. "
                "Ensure browsers resolve DNS remotely (e.g., socks5h:// or proxy DNS)."
            ),
        )

    fn = probe_fn if probe_fn is not None else _default_dns_probe

    try:
        resolvers = fn()
    except Exception as exc:
        return DiagnosticCheck(
            key="dns",
            title="DNS Resolver Check",
            status="warn",
            summary="Inconclusive — DNS probe unreachable",
            detail=f"DNS reflector request failed cleanly (no false leak alarm): {exc}",
        )

    if not resolvers:
        return DiagnosticCheck(
            key="dns",
            title="DNS Resolver Check",
            status="warn",
            summary="Inconclusive — no resolvers returned",
            detail="DNS reflector returned an empty resolver list.",
        )

    exit_cc = (exit_info.country_code if exit_info else "").upper()
    exit_isp = exit_info.isp if exit_info else ""
    countries = {str(r.get("country_code", "")).upper() for r in resolvers if r.get("country_code")}
    non_public_foreign: list[str] = []
    saw_public = False
    saw_vpn_match = False

    for r in resolvers:
        org = str(r.get("org") or "")
        asn_raw = r.get("asn")
        asn = int(asn_raw) if isinstance(asn_raw, int) else None
        cc = str(r.get("country_code") or "").upper()
        ip = str(r.get("ip") or "")

        if exit_isp and _org_tokens_overlap(exit_isp, org):
            saw_vpn_match = True
            continue
        if _is_public_privacy_dns(asn, org):
            saw_public = True
            continue
        if exit_cc and cc and cc != exit_cc:
            non_public_foreign.append(f"{ip} ({org or 'Unknown'}, {cc})")

    if capabilities is None or capabilities.os_name == "windows":
        dns_fix: str | None = "enable_smhnr"
        split_summary = "SMHNR / Split DNS leak detected"
    elif capabilities.supports_dns_racing_guard:
        dns_fix = "enable_dns_guard"
        split_summary = "Split DNS / Multi-interface leak detected"
    else:
        dns_fix = "flush_dns"
        split_summary = "Split DNS leak detected (manage via VPN DNS / pf)"

    if non_public_foreign and len(countries) > 1:
        return DiagnosticCheck(
            key="dns",
            title="DNS Resolver Check",
            status="fail",
            summary=split_summary,
            detail="Mixed resolvers across countries: " + ", ".join(non_public_foreign),
            fix_action=dns_fix,
        )
    if non_public_foreign:
        return DiagnosticCheck(
            key="dns",
            title="DNS Resolver Check",
            status="fail",
            summary="Possible ISP DNS leak detected",
            detail="Foreign residential/ISP resolver(s): " + ", ".join(non_public_foreign),
            fix_action=dns_fix,
        )
    if saw_vpn_match:
        return DiagnosticCheck(
            key="dns",
            title="DNS Resolver Check",
            status="pass",
            summary="VPN DNS active",
            detail=f"Verified {len(resolvers)} resolver(s) matching VPN ASN/organization.",
        )
    if saw_public:
        return DiagnosticCheck(
            key="dns",
            title="DNS Resolver Check",
            status="pass",
            summary="Public / Privacy DNS resolver detected",
            detail="Queries resolved via known public/anycast DNS (Cloudflare/Google/Quad9/etc.).",
        )
    return DiagnosticCheck(
        key="dns",
        title="DNS Resolver Check",
        status="pass",
        summary="DNS resolvers match exit region",
        detail=f"Observed {len(resolvers)} resolver(s) within {exit_cc or 'current'} region.",
    )


def _default_ipv6_probe() -> dict[str, Any] | None:
    try:
        with httpx.Client(timeout=3.0, trust_env=False, follow_redirects=False) as client:
            r = client.get("https://[2606:4700:4700::1111]/cdn-cgi/trace")
            if r.status_code != 200:
                return None
            ip_val = ""
            loc_val = ""
            for line in r.text.splitlines():
                if line.startswith("ip="):
                    ip_val = line.split("=", 1)[1].strip()
                elif line.startswith("loc="):
                    loc_val = line.split("=", 1)[1].strip().upper()
            return {"ip": ip_val, "country_code": loc_val, "org": ""} if ip_val else None
    except Exception:
        return None


def check_ipv6_egress(
    exit_info: ExitInfo | None,
    *,
    proxy_mode: bool = False,
    probe_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> DiagnosticCheck:
    """Verify IPv6 egress is blocked or tunneled via the same VPN org/ASN."""
    fn = probe_fn if probe_fn is not None else _default_ipv6_probe
    try:
        v6 = fn()
    except Exception:
        v6 = None

    if not v6 or not v6.get("ip"):
        return DiagnosticCheck(
            key="ipv6",
            title="IPv6 Egress",
            status="pass",
            summary="IPv6 blocked / unavailable",
            detail="Direct IPv6 probe did not reach the internet (no IPv6 leak).",
        )

    v6_ip = str(v6.get("ip"))
    v6_org = str(v6.get("org") or "")
    v6_cc = str(v6.get("country_code") or "").upper()
    exit_org = exit_info.isp if exit_info else ""
    exit_cc = (exit_info.country_code if exit_info else "").upper()

    if exit_org and v6_org and _org_tokens_overlap(exit_org, v6_org):
        if exit_cc and v6_cc and v6_cc != exit_cc:
            return DiagnosticCheck(
                key="ipv6",
                title="IPv6 Egress",
                status="warn",
                summary=f"Tunneled IPv6 with GeoIP variance ({v6_cc} vs {exit_cc})",
                detail=(
                    f"IPv6 {v6_ip} belongs to same VPN org ({v6_org}) but geolocates to {v6_cc}."
                ),
            )
        return DiagnosticCheck(
            key="ipv6",
            title="IPv6 Egress",
            status="pass",
            summary=f"Tunneled IPv6 ({v6_ip})",
            detail=f"IPv6 egress matches VPN organization ({v6_org}).",
        )

    if exit_cc and v6_cc and v6_cc == exit_cc and not v6_org:
        return DiagnosticCheck(
            key="ipv6",
            title="IPv6 Egress",
            status="pass",
            summary=f"IPv6 exit in same region ({v6_cc})",
            detail=f"IPv6 address {v6_ip} exited in {v6_cc}.",
        )

    prefix = "Direct OS IPv6 egress reachable (proxy mode)" if proxy_mode else "IPv6 leak detected"
    return DiagnosticCheck(
        key="ipv6",
        title="IPv6 Egress",
        status="fail",
        summary=f"{prefix}: {v6_ip} ({v6_cc or 'Unknown'})",
        detail=(
            f"IPv6 egress {v6_ip} ({v6_org or 'unknown org'}, {v6_cc}) differs from IPv4 exit "
            f"({exit_org or 'unknown'}, {exit_cc})."
        ),
        fix_action="enable_ipv6_guard",
    )


def _default_resolve_host(hostname: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, None)
        return sorted({str(item[4][0]) for item in infos})
    except OSError:
        return []


def check_local_integrity(
    backend_status: dict[str, Any],
    *,
    resolve_host_fn: Callable[[str], list[str]] = _default_resolve_host,
) -> DiagnosticCheck:
    """Verify active hosts via live OS resolution, plus browser policies, firewall, and WFP."""
    issues: list[str] = []
    notes: list[str] = []

    if backend_status.get("hosts_blocker"):
        resolved = resolve_host_fn("doubleclick.net")
        if any(ip in ("0.0.0.0", "::") for ip in resolved):  # noqa: S104
            notes.append("Hosts active (doubleclick.net -> 0.0.0.0/::)")
        elif not resolved:
            # Windows DNS Client (Dnscache) returns WSANO_DATA (Errno 11004 -> [])
            # for 0.0.0.0 / :: hosts-file sinkhole entries.
            notes.append("Hosts active (doubleclick.net blocked / unresolvable)")
        else:
            issues.append(f"Hosts marker present but doubleclick.net resolved to {resolved}")

    pol = backend_status.get("browser_policies") or {}
    active_browsers = [k for k, v in pol.items() if v]
    if active_browsers:
        notes.append(f"Browser policies: {', '.join(active_browsers)}")
    else:
        notes.append("Browser policies: OFF")

    if backend_status.get("webrtc_firewall"):
        notes.append("WebRTC UDP block: ON")
    if backend_status.get("smhnr_disabled"):
        notes.append("SMHNR: Disabled")
    elif backend_status.get("dns_guard_active"):
        notes.append("DNS Leak Guard: ON")
    if backend_status.get("location_blocked"):
        notes.append("OS Location: Blocked")

    fw = backend_status.get("firewall") or backend_status.get("wfp") or {}
    fw_engine = str(fw.get("engine") or "WFP")
    vpn_tun = backend_status.get("vpn_tunnel") or {}
    if isinstance(vpn_tun, dict) and vpn_tun.get("active"):
        iface_lbl = str(vpn_tun.get("interface") or "TUN")
        dns_lbl = str(vpn_tun.get("dns_mode") or "in-tunnel DoH")
        notes.append(f"Veil Built-in VPN: Active ({iface_lbl}, {dns_lbl})")
    if fw.get("kill_switch_active"):
        notes.append(f"{fw_engine} Kill Switch: ON ({fw.get('kill_switch_filters', 0)} filters)")
    elif (fw.get("vpn_coexistence") or {}).get("conflict"):
        notes.append(f"Kill Switch: Managed by {fw['vpn_coexistence'].get('managed_by')}")

    transitions = backend_status.get("ipv6_transitions") or {}
    inactive_states = {"", "offline", "disabled", "default", "unknown", "error"}
    active_transitions = [
        f"{name}={state}"
        for name, state in transitions.items()
        if str(state).strip().lower() not in inactive_states
    ]
    if active_transitions:
        notes.append("IPv6 transition active: " + ", ".join(active_transitions))

    if issues:
        return DiagnosticCheck(
            key="integrity",
            title="Local Layer Integrity",
            status="fail",
            summary="Hosts or policy drift detected",
            detail="; ".join(issues),
            fix_action="reapply_hosts",
        )
    if active_transitions:
        return DiagnosticCheck(
            key="integrity",
            title="Local Layer Integrity",
            status="warn",
            summary="Active IPv6 transition interface detected",
            detail=" | ".join(notes),
            fix_action="enable_ipv6_guard",
        )
    return DiagnosticCheck(
        key="integrity",
        title="Local Layer Integrity",
        status="pass",
        summary="Active local layers verified",
        detail=" | ".join(notes) if notes else "No protection layers currently enabled.",
    )


def run_leak_self_test(
    exit_info: ExitInfo | None,
    backend_status: dict[str, Any],
    *,
    proxy_mode: bool = False,
    dns_probe_fn: Callable[[], list[dict[str, Any]]] | None = None,
    ipv6_probe_fn: Callable[[], dict[str, Any] | None] | None = None,
    resolve_host_fn: Callable[[str], list[str]] = _default_resolve_host,
    capabilities: PlatformCapabilities | None = None,
) -> DiagnosticsReport:
    """Execute all 4 leak self-test checks and return a structured DiagnosticsReport."""
    active_tz = str(backend_status.get("active_iana_tz") or backend_status.get("active_tz") or "")
    checks = [
        check_timezone_parity(exit_info, active_tz),
        check_dns_resolvers(
            exit_info,
            proxy_mode=proxy_mode,
            probe_fn=dns_probe_fn,
            capabilities=capabilities,
        ),
        check_ipv6_egress(exit_info, proxy_mode=proxy_mode, probe_fn=ipv6_probe_fn),
        check_local_integrity(backend_status, resolve_host_fn=resolve_host_fn),
    ]
    statuses = {c.status for c in checks}
    if "fail" in statuses:
        overall = "fail"
    elif "warn" in statuses:
        overall = "warn"
    else:
        overall = "pass"
    return DiagnosticsReport(
        ran_at_utc=datetime.now(UTC).isoformat(),
        overall=overall,
        checks=checks,
    )
