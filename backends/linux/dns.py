"""Linux DNS leak guard (systemd-resolved ~. routing domain) and DNS cache flushing."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from backends.linux.runner import (
    CommandRunner,
    SubprocessCommandRunner,
    detect_active_vpn_interfaces,
    validate_interface_name,
)
from core.paths import get_service_state_file
from core.state_store import StateStore


class LinuxDnsManager:
    """Manages systemd-resolved per-link routing domains (~.) and cache flushes."""

    def __init__(
        self,
        *,
        store: StateStore | None = None,
        runner: CommandRunner | None = None,
        detect_vpn_fn: Callable[[], list[str]] | None = None,
        stub_resolv_path: Path = Path("/run/systemd/resolve/stub-resolv.conf"),
    ) -> None:
        self.store = store if store is not None else StateStore(get_service_state_file())
        self.runner: CommandRunner = runner if runner is not None else SubprocessCommandRunner()
        self._detect_vpn = (
            detect_vpn_fn if detect_vpn_fn is not None else detect_active_vpn_interfaces
        )
        self._stub_resolv_path = stub_resolv_path
        self._guard_active = False

    def detect_dns_stack(self) -> str:
        """Identify active Linux DNS stack: systemd-resolved, networkmanager, or resolv.conf."""
        if self._stub_resolv_path.exists():
            return "systemd-resolved"
        try:
            res = self.runner.run("systemctl", ["is-active", "--quiet", "systemd-resolved"])
            if res.returncode == 0:
                return "systemd-resolved"
        except (OSError, FileNotFoundError):
            pass
        try:
            res = self.runner.run("systemctl", ["is-active", "--quiet", "NetworkManager"])
            if res.returncode == 0:
                return "networkmanager"
        except (OSError, FileNotFoundError):
            pass
        return "resolv.conf"

    def is_guard_active(self) -> bool:
        entry = self.store.get_subsystem("dns_guard")
        return bool(self._guard_active or (entry and entry.get("applied")))

    def enable_dns_leak_guard(self, *, vpn_interface: str | None = None) -> dict[str, Any]:
        stack = self.detect_dns_stack()
        if stack != "systemd-resolved":
            return {
                "ok": False,
                "enabled": False,
                "supported": False,
                "dns_stack": stack,
                "reason": (
                    f"Active DNS stack is {stack!r}; systemd-resolved (~. routing domain) "
                    "is unavailable. Configure tunnel DNS in NetworkManager or your VPN client."
                ),
            }

        vpns = self._detect_vpn()
        iface = (
            validate_interface_name(vpn_interface)
            if vpn_interface
            else (validate_interface_name(vpns[0]) if vpns else None)
        )
        if not iface:
            return {
                "ok": False,
                "enabled": False,
                "deferred": True,
                "reason": "No active Linux VPN interface detected for systemd-resolved ~. routing.",
            }

        prev_res = self.runner.run("resolvectl", ["domain", iface])
        prev_domains: list[str] = []
        if prev_res.returncode == 0 and ":" in prev_res.stdout:
            rhs = prev_res.stdout.split(":", 1)[1].strip()
            prev_domains = [tok for tok in rhs.split() if tok]

        apply_res = self.runner.run("resolvectl", ["domain", iface, "~."])
        if apply_res.returncode != 0:
            raise RuntimeError(
                apply_res.stderr.strip() or apply_res.stdout.strip() or "resolvectl domain failed"
            )
        self.store.record_apply(
            "dns_guard",
            {"iface": iface, "previous_domains": prev_domains},
            veil_owned=True,
        )
        self._guard_active = True
        self.flush_dns()
        return {"ok": True, "enabled": True, "iface": iface, "dns_stack": stack}

    def disable_dns_leak_guard(self) -> dict[str, Any]:
        entry = self.store.get_subsystem("dns_guard")
        if entry and entry.get("veil_owned"):
            baseline = entry.get("baseline") or {}
            iface = baseline.get("iface")
            prev_domains = list(baseline.get("previous_domains") or ())
            if isinstance(iface, str) and iface:
                safe_iface = validate_interface_name(iface)
                args = ["domain", safe_iface, *(prev_domains if prev_domains else [""])]
                res = self.runner.run("resolvectl", args)
                if res.returncode != 0:
                    err_low = (res.stderr + res.stdout).lower()
                    vanished = any(
                        tok in err_low
                        for tok in ("no such device", "unknown interface", "does not exist")
                    )
                    if not vanished:
                        raise RuntimeError(
                            res.stderr.strip() or res.stdout.strip() or "resolvectl restore failed"
                        )
                self.flush_dns()
            self.store.clear_after_restore("dns_guard")
        self._guard_active = False
        return {"ok": True, "enabled": False}

    def flush_dns(self) -> bool:
        """Flush Linux DNS cache via systemd-resolved, nscd, or dnsmasq."""
        for tool, args in (
            ("resolvectl", ["flush-caches"]),
            ("nscd", ["-i", "hosts"]),
            ("pkill", ["-HUP", "dnsmasq"]),
        ):
            try:
                res = self.runner.run(tool, args, timeout=5.0)
                if res.returncode == 0:
                    return True
            except (OSError, FileNotFoundError):
                continue
        return False
