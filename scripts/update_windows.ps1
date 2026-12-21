# Veil one-command updater for Windows (PowerShell 5.1+ / 7+)
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

Write-Host "[Veil Update] Pulling latest changes from GitHub..." -ForegroundColor Cyan
git pull --ff-only
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[Veil Update] Syncing Python dependencies..." -ForegroundColor Cyan
uv sync --frozen
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[Veil Update] Building Veil v2 release & installer..." -ForegroundColor Cyan
uv run python scripts/build_release.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$Installer = Get-ChildItem -Path (Join-Path $RepoRoot "dist\installer\Veil-Setup-*.exe") |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1

if ($null -eq $Installer) {
    Write-Error "Installer not found in dist\installer\. Ensure Inno Setup 6/7 is installed."
    exit 1
}

Write-Host "[Veil Update] Launching installer: $($Installer.FullName)" -ForegroundColor Green
Start-Process -FilePath $Installer.FullName
