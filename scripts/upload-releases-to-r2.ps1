# ============================================================================
# Aegis RMM — Upload Release Installers (.EXE & .APK) + SHA-256 to Cloudflare R2
# ============================================================================
param(
    [Parameter(Mandatory=$true)]
    [string]$AccountId,
    [string]$BucketName = "aegis-rmm-releases"
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $RootDir "dist-installers"
$env:CLOUDFLARE_ACCOUNT_ID = $AccountId

$manifest = @{
    version = "0.1.0"
    updated_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    windows = $null
    android = $null
}

$exePath = Join-Path $DistDir "Aegis-RMM-Setup.exe"
if (Test-Path $exePath) {
    $hash = (Get-FileHash $exePath -Algorithm SHA256).Hash.ToLower()
    $shaFile = "$exePath.sha256"
    "$hash  Aegis-RMM-Setup.exe" | Set-Content -Path $shaFile -NoNewline
    $sizeMb = [math]::Round((Get-Item $exePath).Length / 1MB, 2)
    $manifest.windows = @{ file = "Aegis-RMM-Setup.exe"; sha256 = $hash; size_mb = $sizeMb }

    npx --prefix (Join-Path $RootDir "cloudflare-backend") wrangler r2 object put "$BucketName/Aegis-RMM-Setup.exe" --file $exePath
    npx --prefix (Join-Path $RootDir "cloudflare-backend") wrangler r2 object put "$BucketName/Aegis-RMM-Setup.exe.sha256" --file $shaFile
}

$apkPath = Join-Path $DistDir "Aegis-RMM-Android.apk"
if (Test-Path $apkPath) {
    $hash = (Get-FileHash $apkPath -Algorithm SHA256).Hash.ToLower()
    $shaFile = "$apkPath.sha256"
    "$hash  Aegis-RMM-Android.apk" | Set-Content -Path $shaFile -NoNewline
    $sizeMb = [math]::Round((Get-Item $apkPath).Length / 1MB, 2)
    $manifest.android = @{ file = "Aegis-RMM-Android.apk"; sha256 = $hash; size_mb = $sizeMb }

    npx --prefix (Join-Path $RootDir "cloudflare-backend") wrangler r2 object put "$BucketName/Aegis-RMM-Android.apk" --file $apkPath
    npx --prefix (Join-Path $RootDir "cloudflare-backend") wrangler r2 object put "$BucketName/Aegis-RMM-Android.apk.sha256" --file $shaFile
}

$manifestPath = Join-Path $DistDir "manifest.json"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
$manifest | ConvertTo-Json -Depth 4 | Set-Content -Path $manifestPath -Encoding UTF8
npx --prefix (Join-Path $RootDir "cloudflare-backend") wrangler r2 object put "$BucketName/manifest.json" --file $manifestPath

Write-Host "Uploaded release artifacts & manifest.json to R2 bucket '$BucketName'." -ForegroundColor Green
