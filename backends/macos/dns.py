"""macOS DNS audit (`scutil --dns`) and cache flush (`dscacheutil` + `mDNSResponder`)."""

from __future__ import annotations

import re
from typing import Any

from backends.macos.runner import MacCommandRunner, SubprocessMacCommandRunner

_NAMESERVER_RE = re.compile(r"nameserver\[\d+\]\s*:\s*(\S+)")
_IF_INDEX_RE = re.compile(r"if_index\s*:\s*\d+\s*\(([^)]+)\)")


def parse_scutil_dns_resolvers(scutil_stdout: str) -> list[dict[str, Any]]:
    """Parse `scutil --dns` into structured resolver dicts (nameservers, interface, scoped)."""
    resolvers: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    in_scoped = False

    for raw_line in scutil_stdout.splitlines():
        line = raw_line.strip()
        if "DNS configuration (for scoped queries)" in line:
            in_scoped = True
            continue
        if line.startswith("resolver #"):
            if current is not None:
                resolvers.append(current)
            current = {
                "id": line,
                "scoped": in_scoped,
                "nameservers": [],
                "interface": None,
            }
            continue
        if current is None:
            continue
        ns_match = _NAMESERVER_RE.search(line)
        if ns_match:
            current["nameservers"].append(ns_match.group(1))
            continue
        if_match = _IF_INDEX_RE.search(line)
        if if_match:
            current["interface"] = if_match.group(1).strip()

    if current is not None:
        resolvers.append(current)
    return resolvers


class MacosDnsManager:
    """Read-only DNS resolver audit and mDNSResponder cache flushing on macOS."""

    def __init__(self, *, runner: MacCommandRunner | None = None) -> None:
        self.runner: MacCommandRunner = (
            runner if runner is not None else SubprocessMacCommandRunner()
        )

    def audit_dns_state(self) -> dict[str, Any]:
        try:
            res = self.runner.run("scutil", ["--dns"], timeout=5.0)
            if res.returncode == 0:
                resolvers = parse_scutil_dns_resolvers(res.stdout)
                all_servers = sorted(
                    {ns for r in resolvers for ns in r["nameservers"] if isinstance(ns, str)}
                )
                return {"ok": True, "resolvers": resolvers, "nameservers": all_servers}
        except (OSError, FileNotFoundError):
            pass
        return {"ok": False, "resolvers": [], "nameservers": []}

    def flush_dns(self) -> bool:
        flushed = False
        try:
            r1 = self.runner.run("dscacheutil", ["-flushcache"], timeout=5.0)
            flushed = r1.returncode == 0
        except (OSError, FileNotFoundError):
            pass
        try:
            r2 = self.runner.run("killall", ["-HUP", "mDNSResponder"], timeout=5.0)
            flushed = flushed or (r2.returncode == 0)
        except (OSError, FileNotFoundError):
            pass
        return flushed
