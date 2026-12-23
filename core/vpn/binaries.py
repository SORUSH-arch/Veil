"""Pinned SHA-256 locator and verified downloader for tun2socks v2.7.0, usque v5.0.0, and wintun."""

from __future__ import annotations

import hashlib
import io
import os
import platform
import shutil
import stat
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from core.paths import get_user_data_dir, resource_path

TUN2SOCKS_VERSION = "v2.7.0"
USQUE_VERSION = "v5.0.0"
WINTUN_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
WINTUN_SHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"


@dataclass(frozen=True)
class BinaryArtifact:
    target: str
    url: str
    sha256: str
    exe_name: str


TUN2SOCKS_ARTIFACTS: dict[str, BinaryArtifact] = {
    "windows-amd64": BinaryArtifact(
        target="windows-amd64",
        url=f"https://github.com/xjasonlyu/tun2socks/releases/download/{TUN2SOCKS_VERSION}/tun2socks-windows-amd64.zip",
        sha256="c5d46e9452f6c9cc7c15ab9158d6d6a0169ceecd6bca019ce476b49337d2be43",
        exe_name="tun2socks.exe",
    ),
    "linux-amd64": BinaryArtifact(
        target="linux-amd64",
        url=f"https://github.com/xjasonlyu/tun2socks/releases/download/{TUN2SOCKS_VERSION}/tun2socks-linux-amd64.zip",
        sha256="a612baa287a3b6de6221f74fd02b442a50888508227ecf51e1288a5ccbb77381",
        exe_name="tun2socks",
    ),
    "linux-arm64": BinaryArtifact(
        target="linux-arm64",
        url=f"https://github.com/xjasonlyu/tun2socks/releases/download/{TUN2SOCKS_VERSION}/tun2socks-linux-arm64.zip",
        sha256="3931476c9cfa8fa236d23aeaf36767df0eb27cc11ecaab699faba57744450f49",
        exe_name="tun2socks",
    ),
    "darwin-arm64": BinaryArtifact(
        target="darwin-arm64",
        url=f"https://github.com/xjasonlyu/tun2socks/releases/download/{TUN2SOCKS_VERSION}/tun2socks-darwin-arm64.zip",
        sha256="7c5ebfe2ffb60ecf6e958cc5bbf3e06e74b8b33575ffbb4ba4f6f785a647f1ad",
        exe_name="tun2socks",
    ),
    "darwin-amd64": BinaryArtifact(
        target="darwin-amd64",
        url=f"https://github.com/xjasonlyu/tun2socks/releases/download/{TUN2SOCKS_VERSION}/tun2socks-darwin-amd64.zip",
        sha256="6e654da8bab9ca1645862f0e251a69980e0966680713011feea7b1e5901b2a95",
        exe_name="tun2socks",
    ),
}

USQUE_ARTIFACTS: dict[str, BinaryArtifact] = {
    "windows-amd64": BinaryArtifact(
        target="windows-amd64",
        url=f"https://github.com/Diniboy1123/usque/releases/download/{USQUE_VERSION}/usque_5.0.0_windows_amd64.zip",
        sha256="0d0f9d9083386a3e73922839d9ade8bcdd1347d12534a5b944e1850865484dd3",
        exe_name="usque.exe",
    ),
    "linux-amd64": BinaryArtifact(
        target="linux-amd64",
        url=f"https://github.com/Diniboy1123/usque/releases/download/{USQUE_VERSION}/usque_5.0.0_linux_amd64.zip",
        sha256="5a59df1db181e4bb3b8f362534c033d5a547477656c231b6bea906b01ce7be72",
        exe_name="usque",
    ),
    "linux-arm64": BinaryArtifact(
        target="linux-arm64",
        url=f"https://github.com/Diniboy1123/usque/releases/download/{USQUE_VERSION}/usque_5.0.0_linux_arm64.zip",
        sha256="8139041c0eaf372c2dd5408c3be0bfee56b736d50aba4d03ef1856b135783531",
        exe_name="usque",
    ),
    "darwin-arm64": BinaryArtifact(
        target="darwin-arm64",
        url=f"https://github.com/Diniboy1123/usque/releases/download/{USQUE_VERSION}/usque_5.0.0_darwin_arm64.zip",
        sha256="839cf55b34e16ea3b5746c5a097b569f3f89302681cd1cf293e42d5928ec6fa0",
        exe_name="usque",
    ),
    "darwin-amd64": BinaryArtifact(
        target="darwin-amd64",
        url=f"https://github.com/Diniboy1123/usque/releases/download/{USQUE_VERSION}/usque_5.0.0_darwin_amd64.zip",
        sha256="c8e9e9aafdda82d3c38a1a18032dc59d47fcd520e280e88bd9aa599e34a495a9",
        exe_name="usque",
    ),
}


def current_target_key(*, plat: str | None = None, machine: str | None = None) -> str:
    """Return canonical artifact key (e.g. 'windows-amd64', 'darwin-arm64', 'linux-amd64')."""
    p = (plat or sys.platform).lower()
    m = (machine or platform.machine()).lower()
    os_part = (
        "windows" if p.startswith("win") else ("darwin" if p in ("darwin", "macos") else "linux")
    )
    arch_part = "arm64" if m in ("arm64", "aarch64") else "amd64"
    return f"{os_part}-{arch_part}"


def _verify_bytes_sha256(data: bytes, expected_hex: str, label: str) -> None:
    actual = hashlib.sha256(data).hexdigest().lower()
    if actual != expected_hex.lower():
        raise ValueError(
            f"SHA-256 mismatch for {label}: expected {expected_hex.lower()}, got {actual}"
        )


def locate_bundled_tun2socks(*, plat: str | None = None) -> Path | None:
    """Locate pre-bundled tun2socks binary beside Veil executable or in repo build/vpn_bin."""
    p = (plat or sys.platform).lower()
    exe_name = "tun2socks.exe" if p.startswith("win") else "tun2socks"
    candidates = [
        Path(sys.executable).resolve().parent / "bin" / exe_name,
        Path(sys.executable).resolve().parent / exe_name,
        resource_path(f"bin/{exe_name}"),
        Path(__file__).resolve().parents[2] / "build" / "vpn_bin" / exe_name,
        get_user_data_dir(platform=p) / "bin" / exe_name,
    ]
    if p == "darwin":
        candidates.insert(0, Path("/Library/Application Support/Veil/bin") / exe_name)
    elif p == "linux":
        candidates.insert(0, Path("/opt/veil/bin") / exe_name)
    for cand in candidates:
        if cand.is_file():
            if p.startswith("win") and not (cand.parent / "wintun.dll").is_file():
                continue
            return cand
    if not p.startswith("win"):
        on_path = shutil.which("tun2socks")
        if on_path:
            return Path(on_path)
    return None


def ensure_tun2socks_binary(
    *,
    dest_dir: Path | None = None,
    target: str | None = None,
    proxy_url: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> Path:
    """Locate or download & SHA-256 verify tun2socks (+ wintun.dll on Windows)."""
    if dest_dir is None:
        existing = locate_bundled_tun2socks()
        if existing is not None:
            return existing
        out_dir = get_user_data_dir() / "bin"
    else:
        out_dir = dest_dir

    key = target or current_target_key()
    artifact = TUN2SOCKS_ARTIFACTS.get(key)
    if artifact is None:
        raise ValueError(f"Unsupported tun2socks target platform: {key!r}")

    out_dir.mkdir(parents=True, exist_ok=True)
    exe_path = out_dir / artifact.exe_name

    kwargs: dict[str, Any] = {"timeout": 60.0, "trust_env": False, "follow_redirects": True}
    if transport is not None:
        kwargs["transport"] = transport
    elif proxy_url:
        kwargs["proxy"] = proxy_url

    if not exe_path.is_file():
        with httpx.Client(**kwargs) as client:
            resp = client.get(artifact.url)
            resp.raise_for_status()
            zip_bytes = resp.content
        _verify_bytes_sha256(zip_bytes, artifact.sha256, artifact.url)
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            bin_member = next(
                (
                    n
                    for n in zf.namelist()
                    if Path(n).name.lower().startswith("tun2socks")
                    and not n.lower().endswith((".md", ".txt", "/"))
                ),
                None,
            )
            if bin_member is None:
                raise RuntimeError("tun2socks binary not found inside downloaded archive")
            exe_path.write_bytes(zf.read(bin_member))
        if not key.startswith("windows"):
            os.chmod(
                exe_path,
                os.stat(exe_path).st_mode | stat.S_IXUSR | stat.S_IXGRP,  # noqa: S103
            )

    if key.startswith("windows"):
        dll_path = out_dir / "wintun.dll"
        if not dll_path.is_file():
            with httpx.Client(**kwargs) as client:
                wresp = client.get(WINTUN_URL)
                wresp.raise_for_status()
                wzip = wresp.content
            _verify_bytes_sha256(wzip, WINTUN_SHA256, WINTUN_URL)
            arch_dir = "arm64" if key.endswith("arm64") else "amd64"
            wanted = f"wintun/bin/{arch_dir}/wintun.dll"
            with zipfile.ZipFile(io.BytesIO(wzip)) as wzf:
                dll_path.write_bytes(wzf.read(wanted))

    return exe_path


def locate_bundled_usque(*, plat: str | None = None) -> Path | None:
    """Locate pre-bundled usque (Cloudflare WARP MASQUE) binary beside Veil or in repo cache."""
    p = (plat or sys.platform).lower()
    exe_name = "usque.exe" if p.startswith("win") else "usque"
    candidates = [
        Path(sys.executable).resolve().parent / "bin" / exe_name,
        Path(sys.executable).resolve().parent / exe_name,
        resource_path(f"bin/{exe_name}"),
        Path(__file__).resolve().parents[2] / "build" / "vpn_bin" / exe_name,
        get_user_data_dir(platform=p) / "bin" / exe_name,
    ]
    if p == "darwin":
        candidates.insert(0, Path("/Library/Application Support/Veil/bin") / exe_name)
    elif p == "linux":
        candidates.insert(0, Path("/opt/veil/bin") / exe_name)
    for cand in candidates:
        if cand.is_file():
            return cand
    if not p.startswith("win"):
        on_path = shutil.which("usque")
        if on_path:
            return Path(on_path)
    return None


def ensure_usque_binary(
    *,
    dest_dir: Path | None = None,
    target: str | None = None,
    proxy_url: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> Path:
    """Locate or download & SHA-256 verify MIT usque v5.0.0 binary for Unlimited WARP MASQUE."""
    if dest_dir is None:
        existing = locate_bundled_usque()
        if existing is not None:
            return existing
        out_dir = get_user_data_dir() / "bin"
    else:
        out_dir = dest_dir

    key = target or current_target_key()
    artifact = USQUE_ARTIFACTS.get(key)
    if artifact is None:
        raise ValueError(f"Unsupported usque target platform: {key!r}")

    out_dir.mkdir(parents=True, exist_ok=True)
    exe_path = out_dir / artifact.exe_name

    kwargs: dict[str, Any] = {"timeout": 60.0, "trust_env": False, "follow_redirects": True}
    if transport is not None:
        kwargs["transport"] = transport
    elif proxy_url:
        kwargs["proxy"] = proxy_url

    if not exe_path.is_file():
        with httpx.Client(**kwargs) as client:
            resp = client.get(artifact.url)
            resp.raise_for_status()
            zip_bytes = resp.content
        _verify_bytes_sha256(zip_bytes, artifact.sha256, artifact.url)
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            bin_member = next(
                (
                    n
                    for n in zf.namelist()
                    if Path(n).name.lower().startswith("usque")
                    and not n.lower().endswith((".md", ".txt", ".json", "/"))
                ),
                None,
            )
            if bin_member is None:
                raise RuntimeError("usque binary not found inside downloaded archive")
            exe_path.write_bytes(zf.read(bin_member))
        if not key.startswith("windows"):
            os.chmod(
                exe_path,
                os.stat(exe_path).st_mode | stat.S_IXUSR | stat.S_IXGRP,  # noqa: S103
            )

    return exe_path
