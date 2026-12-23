"""Fetch and SHA-256 verify pinned MIT VPN binaries (tun2socks v2.7.0, usque v5.0.0, wintun).

Stdlib-only helper used by desktop release builds and CI workflows.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import stat
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

TUN2SOCKS_VERSION = "v2.7.0"
USQUE_VERSION = "v5.0.0"
WINTUN_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
WINTUN_SHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
WINTUN_MEMBER = "wintun/bin/amd64/wintun.dll"

TUN2SOCKS_TARGETS: dict[str, tuple[str, str, str]] = {
    "windows-amd64": (
        f"https://github.com/xjasonlyu/tun2socks/releases/download/{TUN2SOCKS_VERSION}/tun2socks-windows-amd64.zip",
        "c5d46e9452f6c9cc7c15ab9158d6d6a0169ceecd6bca019ce476b49337d2be43",
        "tun2socks.exe",
    ),
    "linux-amd64": (
        f"https://github.com/xjasonlyu/tun2socks/releases/download/{TUN2SOCKS_VERSION}/tun2socks-linux-amd64.zip",
        "a612baa287a3b6de6221f74fd02b442a50888508227ecf51e1288a5ccbb77381",
        "tun2socks",
    ),
    "linux-arm64": (
        f"https://github.com/xjasonlyu/tun2socks/releases/download/{TUN2SOCKS_VERSION}/tun2socks-linux-arm64.zip",
        "3931476c9cfa8fa236d23aeaf36767df0eb27cc11ecaab699faba57744450f49",
        "tun2socks",
    ),
    "darwin-arm64": (
        f"https://github.com/xjasonlyu/tun2socks/releases/download/{TUN2SOCKS_VERSION}/tun2socks-darwin-arm64.zip",
        "7c5ebfe2ffb60ecf6e958cc5bbf3e06e74b8b33575ffbb4ba4f6f785a647f1ad",
        "tun2socks",
    ),
    "darwin-amd64": (
        f"https://github.com/xjasonlyu/tun2socks/releases/download/{TUN2SOCKS_VERSION}/tun2socks-darwin-amd64.zip",
        "6e654da8bab9ca1645862f0e251a69980e0966680713011feea7b1e5901b2a95",
        "tun2socks",
    ),
}

USQUE_TARGETS: dict[str, tuple[str, str, str]] = {
    "windows-amd64": (
        f"https://github.com/Diniboy1123/usque/releases/download/{USQUE_VERSION}/usque_5.0.0_windows_amd64.zip",
        "0d0f9d9083386a3e73922839d9ade8bcdd1347d12534a5b944e1850865484dd3",
        "usque.exe",
    ),
    "linux-amd64": (
        f"https://github.com/Diniboy1123/usque/releases/download/{USQUE_VERSION}/usque_5.0.0_linux_amd64.zip",
        "5a59df1db181e4bb3b8f362534c033d5a547477656c231b6bea906b01ce7be72",
        "usque",
    ),
    "linux-arm64": (
        f"https://github.com/Diniboy1123/usque/releases/download/{USQUE_VERSION}/usque_5.0.0_linux_arm64.zip",
        "8139041c0eaf372c2dd5408c3be0bfee56b736d50aba4d03ef1856b135783531",
        "usque",
    ),
    "darwin-arm64": (
        f"https://github.com/Diniboy1123/usque/releases/download/{USQUE_VERSION}/usque_5.0.0_darwin_arm64.zip",
        "839cf55b34e16ea3b5746c5a097b569f3f89302681cd1cf293e42d5928ec6fa0",
        "usque",
    ),
    "darwin-amd64": (
        f"https://github.com/Diniboy1123/usque/releases/download/{USQUE_VERSION}/usque_5.0.0_darwin_amd64.zip",
        "c8e9e9aafdda82d3c38a1a18032dc59d47fcd520e280e88bd9aa599e34a495a9",
        "usque",
    ),
}


def detect_current_target() -> str:
    sys_name = sys.platform
    machine = platform.machine().lower()
    is_arm64 = machine in ("arm64", "aarch64")
    if sys_name.startswith("win"):
        return "windows-amd64"
    if sys_name == "darwin":
        return "darwin-arm64" if is_arm64 else "darwin-amd64"
    return "linux-arm64" if is_arm64 else "linux-amd64"


def _download_verified(url: str, expected_sha256: str, dest_zip: Path) -> None:
    if not url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "Veil-Release-Builder/2.2.0"})  # noqa: S310
    dest_zip.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest_zip.with_suffix(".tmp")
    last_exc: Exception | None = None
    for attempt in range(3):
        digest = hashlib.sha256()
        try:
            with urllib.request.urlopen(req, timeout=60) as resp, tmp.open("wb") as fh:  # noqa: S310
                while True:
                    chunk = resp.read(65_536)
                    if not chunk:
                        break
                    digest.update(chunk)
                    fh.write(chunk)
            actual = digest.hexdigest().lower()
            if actual != expected_sha256.lower():
                raise ValueError(
                    f"SHA-256 mismatch for {url}: expected {expected_sha256}, got {actual}"
                )
            tmp.replace(dest_zip)
            return
        except (OSError, urllib.error.URLError) as exc:
            last_exc = exc
            if tmp.exists():
                tmp.unlink(missing_ok=True)
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
        except Exception:
            if tmp.exists():
                tmp.unlink(missing_ok=True)
            raise
    if last_exc is not None:
        raise last_exc


def _extract_single_binary(
    zip_path: Path, out_file: Path, match_suffix: str, *, match_prefix: str = "tun2socks"
) -> None:
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        chosen = None
        for info in zf.infolist():
            if info.is_dir():
                continue
            norm = info.filename.replace("\\", "/")
            name_low = Path(norm).name.lower()
            if name_low.endswith((".md", ".txt", ".json")):
                continue
            if norm.endswith(match_suffix) or (match_prefix and name_low.startswith(match_prefix)):
                chosen = info
                if norm == match_suffix or name_low == Path(match_suffix).name.lower():
                    break
        if chosen is None:
            raise FileNotFoundError(f"Could not find {match_suffix} inside {zip_path}")
        tmp = out_file.with_suffix(out_file.suffix + ".tmp")
        with zf.open(chosen, "r") as src, tmp.open("wb") as dst:
            while True:
                chunk = src.read(65_536)
                if not chunk:
                    break
                dst.write(chunk)
        tmp.replace(out_file)
    if os.name != "nt":
        out_file.chmod(
            stat.S_IRUSR
            | stat.S_IWUSR
            | stat.S_IXUSR
            | stat.S_IRGRP
            | stat.S_IXGRP
            | stat.S_IROTH
            | stat.S_IXOTH
        )  # noqa: S103


def fetch_for_target(target: str, out_dir: Path, *, force: bool = False) -> list[Path]:
    if target == "current":
        target = detect_current_target()
    if target not in TUN2SOCKS_TARGETS:
        raise ValueError(f"Unknown target {target!r}; expected one of {sorted(TUN2SOCKS_TARGETS)}")

    url, sha, bin_name = TUN2SOCKS_TARGETS[target]
    out_dir.mkdir(parents=True, exist_ok=True)
    produced: list[Path] = []

    tun_out = out_dir / bin_name
    if force or not (tun_out.is_file() and tun_out.stat().st_size > 100_000):
        zip_path = out_dir / f"tun2socks-{target}.zip"
        print(f"[fetch_vpn_binaries] Downloading tun2socks ({target})...")
        _download_verified(url, sha, zip_path)
        _extract_single_binary(zip_path, tun_out, bin_name, match_prefix="tun2socks")
        zip_path.unlink(missing_ok=True)
        print(f"[fetch_vpn_binaries] Verified & extracted {tun_out}")
    else:
        print(f"[fetch_vpn_binaries] Using cached {tun_out}")
    produced.append(tun_out)

    usque_url, usque_sha, usque_name = USQUE_TARGETS[target]
    usque_out = out_dir / usque_name
    if force or not (usque_out.is_file() and usque_out.stat().st_size > 100_000):
        usque_zip = out_dir / f"usque-{target}.zip"
        print(f"[fetch_vpn_binaries] Downloading usque {USQUE_VERSION} ({target})...")
        _download_verified(usque_url, usque_sha, usque_zip)
        _extract_single_binary(usque_zip, usque_out, usque_name, match_prefix="usque")
        usque_zip.unlink(missing_ok=True)
        print(f"[fetch_vpn_binaries] Verified & extracted {usque_out}")
    else:
        print(f"[fetch_vpn_binaries] Using cached {usque_out}")
    produced.append(usque_out)

    if target == "windows-amd64":
        wintun_out = out_dir / "wintun.dll"
        if force or not (wintun_out.is_file() and wintun_out.stat().st_size > 50_000):
            wintun_zip = out_dir / "wintun-0.14.1.zip"
            print("[fetch_vpn_binaries] Downloading wintun 0.14.1 (amd64)...")
            _download_verified(WINTUN_URL, WINTUN_SHA256, wintun_zip)
            _extract_single_binary(wintun_zip, wintun_out, WINTUN_MEMBER, match_prefix="wintun.dll")
            wintun_zip.unlink(missing_ok=True)
            print(f"[fetch_vpn_binaries] Verified & extracted {wintun_out}")
        else:
            print(f"[fetch_vpn_binaries] Using cached {wintun_out}")
        produced.append(wintun_out)

    return produced


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch SHA-256 verified Veil VPN helper binaries.")
    parser.add_argument(
        "--target",
        default="current",
        choices=["current", *sorted(TUN2SOCKS_TARGETS)],
        help="Target OS/arch (default: current)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("build/vpn_bin"),
        help="Output directory (default: build/vpn_bin)",
    )
    parser.add_argument("--force", action="store_true", help="Re-download even if cached")
    args = parser.parse_args(argv)
    fetch_for_target(args.target, args.out, force=args.force)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
