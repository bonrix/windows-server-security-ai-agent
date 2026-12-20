<#
.SYNOPSIS
    Builds the standalone Windows executable (WinServerSecurityAgent.exe) using PyInstaller.
#>
$ErrorActionPreference = "Stop"
$AppDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $AppDir

$PyInstaller = Join-Path $AppDir ".venv\Scripts\pyinstaller.exe"
if (-not (Test-Path $PyInstaller)) {
    throw "PyInstaller not found at $PyInstaller. Create .venv and install requirements.txt + requirements-dev.txt first."
}

# Sync latest static audit scripts from repo root into bundled_scripts
$RepoAuditScripts = Resolve-Path (Join-Path $AppDir "..\..\audit-scripts") -ErrorAction SilentlyContinue
if ($RepoAuditScripts) {
    New-Item -ItemType Directory -Force -Path (Join-Path $AppDir "app\bundled_scripts") | Out-Null
    Copy-Item -Path (Join-Path $RepoAuditScripts "*.ps1") -Destination (Join-Path $AppDir "app\bundled_scripts\") -Force
}

Write-Host "[+] Building standalone Windows executable with PyInstaller..." -ForegroundColor Cyan
& $PyInstaller --clean --noconfirm "WinServerSecurityAgent.spec"
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller build failed with exit code $LASTEXITCODE"
}

$ExePath = Join-Path $AppDir "dist\WinServerSecurityAgent.exe"
if (-not (Test-Path $ExePath)) {
    throw "Build completed but $ExePath was not found."
}

$SizeMB = [math]::Round((Get-Item $ExePath).Length / 1MB, 2)
Write-Host "[DONE] Built executable: $ExePath ($SizeMB MB)" -ForegroundColor Green
