# ============================================================================
# Aegis RMM — Windows .EXE Installer Builder (Tauri v2 + NSIS)
# Output: dist-installers\Aegis-RMM-Setup.exe
# ============================================================================
$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RootDir "dist-installers"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

Write-Host "[1/4] Checking Rust & Cargo toolchain..." -ForegroundColor Cyan
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Error "Rust/Cargo is not installed. Install from https://rustup.rs (or run winget install Rustlang.Rustup) then re-run this script."
}

Write-Host "[2/4] Building Admin Dashboard frontend bundle..." -ForegroundColor Cyan
Push-Location (Join-Path $RootDir "admin-dashboard")
npm install
npm run build
Pop-Location

Write-Host "[3/4] Checking Tauri CLI v2..." -ForegroundColor Cyan
if (-not (Get-Command cargo-tauri -ErrorAction SilentlyContinue)) {
    cargo install tauri-cli --version "^2.0"
}

Write-Host "[4/4] Building Windows Release Binary & NSIS .exe Installer..." -ForegroundColor Cyan
Push-Location (Join-Path $RootDir "desktop-app")
cargo tauri build --bundles nsis
Pop-Location

$Exe = Get-ChildItem -Path (Join-Path $RootDir "target\release\bundle\nsis") -Filter "*.exe" | Select-Object -First 1
if ($Exe) {
    Copy-Item $Exe.FullName (Join-Path $OutDir "Aegis-RMM-Setup.exe") -Force
    Write-Host "SUCCESS: Windows installer ready at $OutDir\Aegis-RMM-Setup.exe" -ForegroundColor Green
} else {
    Write-Warning "NSIS bundle not found; checking raw release binary..."
    $Bin = Join-Path $RootDir "target\release\aegis-desktop.exe"
    if (Test-Path $Bin) {
        Copy-Item $Bin (Join-Path $OutDir "aegis-desktop.exe") -Force
        Write-Host "SUCCESS: Portable Windows binary ready at $OutDir\aegis-desktop.exe" -ForegroundColor Green
    }
}
