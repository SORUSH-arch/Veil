"""Unit tests for core.config_store schema validation and atomic import/export."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.config_store import ConfigStore, UserConfig


def test_config_round_trip_and_export_import(tmp_path: Path) -> None:
    store = ConfigStore(tmp_path / "config.json")
    cfg = UserConfig(
        preset="strict",
        auto_sync_tz=True,
        use_lookup_proxy=True,
        proxy_url="socks5://127.0.0.1:10808",
        custom_lan_cidrs=["192.168.50.0/24"],
        provider_order=["ipwho", "geojs"],
    )
    store.save(cfg)
    loaded = store.load()
    assert loaded == cfg

    exported = tmp_path / "export.json"
    store.export_to(exported)
    store2 = ConfigStore(tmp_path / "config2.json")
    imported = store2.import_from(exported)
    assert imported == cfg


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"preset": "ultra"}, "Invalid preset"),
        ({"custom_lan_cidrs": ["not-a-cidr"]}, "does not appear"),
        ({"provider_order": ["ip-api-http"]}, "Unknown IP provider"),
        ({"provider_order": []}, "cannot be empty"),
        ({"schema_version": 99}, "Unsupported config schema_version"),
    ],
)
def test_config_rejects_invalid_values(kwargs: dict[str, object], match: str) -> None:
    cfg = UserConfig(**kwargs)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=match):
        cfg.validate()
