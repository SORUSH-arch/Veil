"""Reproducible Veil v2 release builder (--onedir PyInstaller + bloat audit + SHA256SUMS)."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = ROOT / "dist"
BUNDLE_DIR = DIST_DIR / "Veil"
SPEC_FILE = ROOT / "Veil.spec"
ISS_FILE = ROOT / "installer" / "Veil.iss"

V1_UNPACKED_BYTES = 116_029_337  # 110.65 MiB baseline from v1 --onefile audit
FORBIDDEN_BLOAT_DLLS = (
    "opengl32sw.dll",
    "qt6qml.dll",
    "qt6quick.dll",
    "qt6pdf.dll",
    "qt6opengl.dll",
    "qt6network.dll",
    "qdirect2d.dll",
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65_536):
            h.update(chunk)
    return h.hexdigest()


def _find_iscc() -> Path | None:
    which = shutil.which("ISCC") or shutil.which("iscc")
    if which:
        return Path(which)
    for candidate in (
        Path(r"C:\Program Files\Inno Setup 7\ISCC.exe"),
        Path(r"C:\Program Files (x86)\Inno Setup 7\ISCC.exe"),
        Path(r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"),
        Path(r"C:\Program Files\Inno Setup 6\ISCC.exe"),
    ):
        if candidate.is_file():
            return candidate
    return None


def main() -> int:
    print(f"[build_release] Building Veil v2 from {SPEC_FILE} ...")
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        str(SPEC_FILE),
        "--noconfirm",
        "--clean",
    ]
    res = subprocess.run(cmd, cwd=str(ROOT), check=False)  # noqa: S603
    if res.returncode != 0:
        print(
            f"[build_release] PyInstaller failed with exit code {res.returncode}", file=sys.stderr
        )
        return res.returncode

    tray_exe = BUNDLE_DIR / "VeilTray.exe"
    svc_exe = BUNDLE_DIR / "VeilService.exe"
    for req in (tray_exe, svc_exe):
        if not req.is_file():
            print(f"[build_release] Missing expected binary: {req}", file=sys.stderr)
            return 2

    all_files = sorted(p for p in BUNDLE_DIR.rglob("*") if p.is_file())
    found_bloat = [
        p.relative_to(BUNDLE_DIR).as_posix()
        for p in all_files
        if p.name.lower() in FORBIDDEN_BLOAT_DLLS
    ]
    if found_bloat:
        print(
            "[build_release] ERROR: Forbidden Qt bloat binaries leaked into dist/Veil: "
            + ", ".join(found_bloat),
            file=sys.stderr,
        )
        return 3

    total_bytes = sum(p.stat().st_size for p in all_files)
    total_mib = total_bytes / (1024 * 1024)
    v1_mib = V1_UNPACKED_BYTES / (1024 * 1024)
    delta_pct = ((total_bytes - V1_UNPACKED_BYTES) / V1_UNPACKED_BYTES) * 100.0

    # Write deterministic SHA256SUMS.txt for both dist/Veil/ and dist/
    checksum_lines: list[str] = []
    for exe in (tray_exe, svc_exe):
        checksum_lines.append(f"{_sha256_file(exe)}  Veil/{exe.name}")
    bundle_manifest_lines = [
        f"{_sha256_file(p)}  {p.relative_to(BUNDLE_DIR).as_posix()}" for p in all_files
    ]
    (BUNDLE_DIR / "SHA256SUMS.txt").write_text(
        "\n".join(bundle_manifest_lines) + "\n", encoding="utf-8"
    )
    (DIST_DIR / "SHA256SUMS.txt").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    print(f"[build_release] Built {len(all_files)} files in {BUNDLE_DIR}")
    print(f"[build_release] VeilTray.exe:    {tray_exe.stat().st_size / (1024 * 1024):.2f} MiB")
    print(f"[build_release] VeilService.exe: {svc_exe.stat().st_size / (1024 * 1024):.2f} MiB")
    print(
        f"[build_release] Total --onedir:  {total_mib:.2f} MiB "
        f"(v1 unpacked baseline: {v1_mib:.2f} MiB, delta: {delta_pct:+.1f}%)"
    )
    print(f"[build_release] Wrote {DIST_DIR / 'SHA256SUMS.txt'}")

    iscc = _find_iscc()
    if iscc is not None and ISS_FILE.is_file():
        print(f"[build_release] Compiling installer via {iscc} ...")
        inst_res = subprocess.run([str(iscc), str(ISS_FILE)], cwd=str(ROOT), check=False)  # noqa: S603
        if inst_res.returncode != 0:
            print(
                f"[build_release] Inno Setup failed with exit code {inst_res.returncode}",
                file=sys.stderr,
            )
            return inst_res.returncode
        for setup_exe in sorted((DIST_DIR / "installer").glob("Veil-Setup-*.exe")):
            line = f"{_sha256_file(setup_exe)}  installer/{setup_exe.name}"
            with (DIST_DIR / "SHA256SUMS.txt").open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            print(f"[build_release] Built installer: {setup_exe}")
    else:
        print(
            "[build_release] Inno Setup (ISCC.exe) not installed locally; skipped .exe installer. "
            "Install Inno Setup 6 and run: ISCC.exe installer\\Veil.iss"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
