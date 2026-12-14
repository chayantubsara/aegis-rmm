# ============================================================================
# Aegis RMM — Android .APK Builder (Rust JNI via cargo-ndk + Gradle Release)
# Output: dist-installers\Aegis-RMM-Android.apk
# ============================================================================
$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RootDir "dist-installers"
$AndroidDir = Join-Path $RootDir "mobile-android"
$JniLibsDir = Join-Path $AndroidDir "kotlin-plugin\src\main\jniLibs"
New-Item -ItemType Directory -Force -Path $OutDir, $JniLibsDir | Out-Null

Write-Host "[1/4] Checking Rust, Android NDK, and JDK 17+..." -ForegroundColor Cyan
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Error "Rust/Cargo not found. Install via https://rustup.rs"
}
if (-not $env:ANDROID_HOME -and -not $env:ANDROID_SDK_ROOT) {
    Write-Error "ANDROID_HOME is not set. Install Android Studio / Android SDK + NDK and set ANDROID_HOME."
}

Write-Host "[2/4] Ensuring Android Rust targets & cargo-ndk..." -ForegroundColor Cyan
rustup target add aarch64-linux-android armv7-linux-androideabi
if (-not (Get-Command cargo-ndk -ErrorAction SilentlyContinue)) {
    cargo install cargo-ndk
}

Write-Host "[3/4] Compiling libaegis_core.so for arm64-v8a & armeabi-v7a..." -ForegroundColor Cyan
Push-Location (Join-Path $RootDir "core-rust")
cargo ndk -t arm64-v8a -t armeabi-v7a -o $JniLibsDir build --release
Pop-Location

Write-Host "[4/4] Assembling Android Release APK via Gradle..." -ForegroundColor Cyan
Push-Location $AndroidDir
if (Test-Path ".\gradlew.bat") {
    .\gradlew.bat :kotlin-plugin:assembleRelease
} elseif (Get-Command gradle -ErrorAction SilentlyContinue) {
    gradle :kotlin-plugin:assembleRelease
} else {
    Write-Error "Gradle not found. Open mobile-android in Android Studio or install Gradle 8.x."
}
Pop-Location

$Apk = Get-ChildItem -Path (Join-Path $AndroidDir "kotlin-plugin\build\outputs\apk\release") -Filter "*.apk" | Select-Object -First 1
if ($Apk) {
    Copy-Item $Apk.FullName (Join-Path $OutDir "Aegis-RMM-Android.apk") -Force
    Write-Host "SUCCESS: Android APK ready at $OutDir\Aegis-RMM-Android.apk" -ForegroundColor Green
}
