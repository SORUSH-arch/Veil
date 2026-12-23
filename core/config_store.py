"""Versioned user configuration store with schema validation and import/export."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

CONFIG_SCHEMA_VERSION = 1
VALID_PRESETS: frozenset[str] = frozenset({"standard", "strict", "custom"})
VALID_VPN_ENGINES: frozenset[str] = frozenset({"warp_unlimited", "firefox_vpn"})
VALID_VPN_MODES: frozenset[str] = frozenset({"whole_system", "proxy_only"})
KNOWN_PROVIDERS: tuple[str, ...] = ("geojs", "ipwho", "ipapi", "ipinfo")


@dataclass
class UserConfig:
    schema_version: int = CONFIG_SCHEMA_VERSION
    preset: str = "standard"
    auto_sync_tz: bool = False
    use_lookup_proxy: bool = False
    proxy_url: str = ""
    align_cdp_locale: bool = True
    browser_doh_disable: bool = False
    browser_quic_disable: bool = False
    browser_geo_block: bool = True
    browser_telemetry_disable: bool = True
    lan_exclusion: bool = True
    lan_mdns_allow: bool = False
    custom_lan_cidrs: list[str] = field(default_factory=list)
    vpn_app_paths: list[str] = field(default_factory=list)
    provider_order: list[str] = field(default_factory=lambda: list(KNOWN_PROVIDERS))
    electron_apps: list[str] = field(default_factory=lambda: ["ChatGPT", "Claude"])
    start_minimized: bool = True
    restore_on_quit: bool = False
    window_geometry_b64: str = ""
    vpn_engine: str = "warp_unlimited"
    vpn_warp_force_http2: bool = False
    vpn_warp_endpoint: str = ""
    vpn_tunnel_mode: str = "whole_system"
    vpn_location: str = "fastest"
    vpn_proxy_port: int = 1080
    vpn_auto_kill_switch: bool = True
    vpn_masque_udp: bool = True
    vpn_block_trackers_in_tunnel: bool = True
    vpn_bridge_url: str = ""
    vpn_bypass_domains: list[str] = field(default_factory=list)
    vpn_share_lan: bool = False

    def validate(self, *, target_os: str | None = None) -> None:
        if self.schema_version != CONFIG_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported config schema_version: {self.schema_version} "
                f"(expected {CONFIG_SCHEMA_VERSION})"
            )
        if self.preset not in VALID_PRESETS:
            raise ValueError(f"Invalid preset: {self.preset!r}")

        validated_cidrs: list[str] = []
        for raw_cidr in self.custom_lan_cidrs:
            if not isinstance(raw_cidr, str):
                raise ValueError(f"CIDR entry must be a string: {raw_cidr!r}")
            net = ipaddress.ip_network(raw_cidr.strip(), strict=False)
            validated_cidrs.append(str(net))
        self.custom_lan_cidrs = validated_cidrs

        plat = (target_os or sys.platform).lower()
        is_windows = plat.startswith("win")
        validated_apps: list[str] = []
        for raw_app in self.vpn_app_paths:
            if not isinstance(raw_app, str):
                raise ValueError(f"VPN app path must be a string: {raw_app!r}")
            cleaned = raw_app.strip()
            if not cleaned:
                continue
            if ".." in cleaned or any(ord(c) < 32 for c in cleaned):
                raise ValueError(f"Invalid characters in VPN app path: {raw_app!r}")
            if is_windows:
                p_win = PureWindowsPath(cleaned)
                if not p_win.is_absolute() or p_win.suffix.lower() != ".exe":
                    raise ValueError(f"VPN app path must be an absolute .exe path: {raw_app!r}")
                validated_apps.append(str(p_win))
            else:
                p_posix = PurePosixPath(cleaned)
                if not p_posix.is_absolute() or not p_posix.name:
                    raise ValueError(f"VPN app path must be an absolute POSIX path: {raw_app!r}")
                validated_apps.append(str(p_posix))
        self.vpn_app_paths = validated_apps

        if not self.provider_order:
            raise ValueError("provider_order cannot be empty")
        deduped_providers: list[str] = []
        for provider in self.provider_order:
            if provider not in KNOWN_PROVIDERS:
                raise ValueError(f"Unknown IP provider: {provider!r}")
            if provider not in deduped_providers:
                deduped_providers.append(provider)
        self.provider_order = deduped_providers

        self.electron_apps = [
            app.strip() for app in self.electron_apps if isinstance(app, str) and app.strip()
        ]

        if self.vpn_engine not in VALID_VPN_ENGINES:
            raise ValueError(f"Invalid vpn_engine: {self.vpn_engine!r}")
        self.vpn_warp_endpoint = self.vpn_warp_endpoint.strip()[:128]
        if self.vpn_tunnel_mode not in VALID_VPN_MODES:
            raise ValueError(f"Invalid vpn_tunnel_mode: {self.vpn_tunnel_mode!r}")
        if not (1024 <= self.vpn_proxy_port <= 65535):
            raise ValueError(f"vpn_proxy_port must be in 1024..65535: {self.vpn_proxy_port}")
        self.vpn_location = self.vpn_location.strip() or "fastest"
        self.vpn_bridge_url = self.vpn_bridge_url.strip()
        if self.vpn_bridge_url and not self.vpn_bridge_url.lower().startswith("https://"):
            raise ValueError("vpn_bridge_url must start with https://")
        self.vpn_bypass_domains = [
            d.strip().lower().lstrip("*.")
            for d in self.vpn_bypass_domains
            if isinstance(d, str) and d.strip()
        ]

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> UserConfig:
        if not isinstance(raw, dict):
            raise ValueError("Config payload must be a JSON object")
        defaults = asdict(cls())
        merged: dict[str, Any] = {}
        for key, default_val in defaults.items():
            val = raw.get(key, default_val)
            if isinstance(default_val, bool):
                if not isinstance(val, bool):
                    raise ValueError(f"Field {key!r} must be a boolean")
            elif isinstance(default_val, int):
                if isinstance(val, bool) or not isinstance(val, int):
                    raise ValueError(f"Field {key!r} must be an integer")
            elif isinstance(default_val, str):
                if not isinstance(val, str):
                    raise ValueError(f"Field {key!r} must be a string")
            elif isinstance(default_val, list) and not isinstance(val, list):
                raise ValueError(f"Field {key!r} must be a list")
            merged[key] = val
        cfg = cls(**merged)
        cfg.validate()
        return cfg


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=f".{path.stem}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


class ConfigStore:
    """Atomic loader/saver for per-user Veil configuration."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> UserConfig:
        if not self.path.exists():
            return UserConfig()
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        return UserConfig.from_dict(raw)

    def save(self, config: UserConfig) -> None:
        _atomic_write_json(self.path, config.to_dict())

    def export_to(self, dest: Path, config: UserConfig | None = None) -> None:
        cfg = config if config is not None else self.load()
        _atomic_write_json(dest, cfg.to_dict())

    def import_from(self, src: Path) -> UserConfig:
        raw = json.loads(src.read_text(encoding="utf-8"))
        cfg = UserConfig.from_dict(raw)
        self.save(cfg)
        return cfg
