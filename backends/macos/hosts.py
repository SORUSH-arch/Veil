"""macOS atomic /private/etc/hosts tracker blocker with O_NOFOLLOW guard and mDNSResponder flush."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from core.hosts_common import (
    TRACKER_DOMAINS,
    build_enabled_hosts_content,
    has_veil_marker,
    read_posix_hosts_safe,
    strip_veil_blocks,
    write_posix_hosts_atomic,
)
from core.paths import get_hosts_file_path, get_service_state_file
from core.state_store import StateStore


class MacosHostsBlocker:
    """Marker-delimited IPv4 + IPv6 blocker for macOS /private/etc/hosts."""

    def __init__(
        self,
        *,
        hosts_path: Path | None = None,
        store: StateStore | None = None,
        flush_dns_fn: Callable[[], bool] | None = None,
    ) -> None:
        self._hosts_path = hosts_path
        self.store = store if store is not None else StateStore(get_service_state_file())
        self._flush_dns = flush_dns_fn if flush_dns_fn is not None else (lambda: True)

    @property
    def hosts_path(self) -> Path:
        return (
            self._hosts_path
            if self._hosts_path is not None
            else get_hosts_file_path(platform="darwin")
        )

    def is_enabled(self) -> bool:
        try:
            return has_veil_marker(read_posix_hosts_safe(self.hosts_path))
        except (OSError, RuntimeError):
            return False

    def enable(self) -> int:
        original = read_posix_hosts_safe(self.hosts_path)
        new_content = build_enabled_hosts_content(original, domains=TRACKER_DOMAINS)
        self.store.record_apply(
            "hosts",
            {"had_veil_block": has_veil_marker(original), "domain_count": len(TRACKER_DOMAINS)},
            veil_owned=True,
        )
        write_posix_hosts_atomic(self.hosts_path, new_content)
        self._flush_dns()
        return len(TRACKER_DOMAINS)

    def disable(self) -> None:
        if not self.hosts_path.exists():
            self.store.clear_after_restore("hosts")
            return
        current = read_posix_hosts_safe(self.hosts_path)
        if has_veil_marker(current):
            cleaned = strip_veil_blocks(current)
            write_posix_hosts_atomic(self.hosts_path, cleaned)
            self._flush_dns()
        self.store.clear_after_restore("hosts")
