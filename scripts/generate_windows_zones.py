"""Generate bundled static assets/windows_zones.json from a CLDR windowsZones.xml file."""

from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def convert_cldr_xml(xml_path: Path) -> dict[str, object]:
    """Parse CLDR windowsZones.xml into a deterministic static JSON mapping."""
    root = ET.parse(xml_path).getroot()  # noqa: S314 - offline build-time generator only
    by_iana_territory: dict[str, str] = {}
    by_iana_default: dict[str, str] = {}

    zones = root.findall(".//mapZone")
    # First pass: populate explicit territory mappings and prioritize 001 defaults.
    for mz in zones:
        win_id = mz.attrib.get("other", "").strip()
        territory = mz.attrib.get("territory", "").strip().upper()
        iana_list = mz.attrib.get("type", "").split()
        if not win_id or not territory:
            continue
        for iana in iana_list:
            by_iana_territory[f"{iana}|{territory}"] = win_id
            if territory == "001":
                by_iana_default[iana] = win_id

    # Second pass: ensure every IANA zone has a deterministic fallback default.
    for mz in zones:
        win_id = mz.attrib.get("other", "").strip()
        iana_list = mz.attrib.get("type", "").split()
        if not win_id:
            continue
        for iana in iana_list:
            by_iana_default.setdefault(iana, win_id)

    return {
        "schema_version": 1,
        "source": "unicode-cldr-windowsZones",
        "by_iana_territory": dict(sorted(by_iana_territory.items())),
        "by_iana_default": dict(sorted(by_iana_default.items())),
    }


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    repo_root = Path(__file__).resolve().parent.parent
    src = (
        Path(args[0])
        if len(args) >= 1
        else Path.home() / "AppData" / "Local" / "Veil" / "windowsZones.xml"
    )
    dst = Path(args[1]) if len(args) >= 2 else repo_root / "assets" / "windows_zones.json"

    data = convert_cldr_xml(src)
    by_default = data["by_iana_default"]
    assert isinstance(by_default, dict)  # noqa: S101
    if len(by_default) < 350:
        raise RuntimeError(f"Expected >= 350 IANA defaults, got {len(by_default)}")

    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(
        f"Wrote {dst} ({len(by_default)} IANA defaults, "
        f"{len(data['by_iana_territory'])} territory mappings)"  # type: ignore[arg-type]
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
