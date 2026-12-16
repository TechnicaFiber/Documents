# ==============================================================================
#   Sinnov8 FireRakshak (FRMC) - Encrypted USB Update Packager
#   - Signs FireRakshak.FRMC.Host using frmc_private.pem (RSA-2048 SHA-256)
#   - Encrypts FireRakshak.FRMC.Host -> FireRakshak.FRMC.Host.pkg (AES-256-CBC)
#   - Packages runtime DLLs/SOs/config.json (never includes plaintext binary,
#     license files, localhost.pfx, PDBs, createdump, or log directories)
#   - Outputs <DeviceId>.zip or <DeviceId>_f.zip for FireRakshak.FRMC.UpdateAgent
# ==============================================================================
param(
    [string]$DeviceId     = "ABCD123",
    [string]$DllDir       = "",
    [string]$PrivKey      = "",
    [string]$OutDir       = "",
    [string]$TransportKey = "Sinnov8_FRMC_USB_Pkg_2026",
    [switch]$Force,
    [switch]$IncludeAppSettings,
    [switch]$IncludeConfigs
)

$ErrorActionPreference = "Stop"

$BaseDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (-not $PrivKey) { $PrivKey = Join-Path $BaseDir "frmc_private.pem" }
if (-not $DllDir)  { $DllDir  = Join-Path $BaseDir "FRMC_CODE" }
if (-not $OutDir)  { $OutDir  = $BaseDir }

$BinPath        = Join-Path $DllDir "FireRakshak.FRMC.Host"
$ConfigJsonPath = Join-Path $DllDir "config.json"

# Ensure OpenSSL 3.x/4.x is preferred over older bundled tools
if (Test-Path "C:\Program Files\OpenSSL-Win64\bin\openssl.exe") {
    $env:PATH = "C:\Program Files\OpenSSL-Win64\bin;" + $env:PATH
}

Write-Host "`n==================================================================" -ForegroundColor Cyan
Write-Host "    FRMC ENCRYPTED USB UPDATE PACKAGER                             " -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

# Pre-flight validation
if ([string]::IsNullOrWhiteSpace($DeviceId)) { Write-Error "DeviceId cannot be empty." }
if (-not (Test-Path $PrivKey))        { Write-Error "Master private key not found at $PrivKey" }
if (-not (Test-Path $DllDir))         { Write-Error "FRMC publish directory not found at $DllDir" }
if (-not (Test-Path $BinPath))        { Write-Error "Host binary not found at $BinPath" }
if (-not (Test-Path $ConfigJsonPath)) { Write-Error "Required config.json (with SoftwareVersion) not found at $ConfigJsonPath" }
if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) {
    Write-Error "openssl.exe not found in PATH or C:\Program Files\OpenSSL-Win64\bin"
}

$ZipName = if ($Force) { "${DeviceId}_f.zip" } else { "${DeviceId}.zip" }
if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}
$OutZipPath = Join-Path $OutDir $ZipName
$StageDir   = Join-Path $env:TEMP ("frmc_usb_pkg_" + [Guid]::NewGuid().ToString("N"))

try {
    New-Item -ItemType Directory -Path $StageDir -Force | Out-Null

    Write-Host "`n[1/4] Signing Host binary with RSA-2048 private key..." -ForegroundColor Yellow
    $SigOut = Join-Path $StageDir "FireRakshak.FRMC.Host.sig"
    openssl dgst -sha256 -sign "$PrivKey" -out "$SigOut" "$BinPath"
    if ($LASTEXITCODE -ne 0) { Write-Error "OpenSSL signing failed." }

    Write-Host "[2/4] Encrypting Host binary for USB transport (.pkg)..." -ForegroundColor Yellow
    $PkgOut = Join-Path $StageDir "FireRakshak.FRMC.Host.pkg"
    openssl enc -aes-256-cbc -salt -pbkdf2 -in "$BinPath" -out "$PkgOut" -pass "pass:$TransportKey"
    if ($LASTEXITCODE -ne 0) { Write-Error "OpenSSL encryption failed." }

    Write-Host "[3/4] Staging runtime assets from $DllDir..." -ForegroundColor Yellow
    $ExcludedFiles = @(
        "FireRakshak.FRMC.Host",
        "FireRakshak.FRMC.Host.sig",
        "FireRakshak.FRMC.Host.enc",
        "FireRakshak.FRMC.Host.pkg",
        "license.json",
        "license.sig",
        "localhost.pfx",
        "createdump"
    )
    $ExcludedDirs = @(
        "AuditLogs",
        "EventHistory",
        "AlarmLogs",
        "Logs",
        "binReleasenet8.0-optimized-delays"
    )

    Get-ChildItem -Path $DllDir -File | ForEach-Object {
        $Name = $_.Name
        if ($ExcludedFiles -contains $Name) { return }
        if ($Name -like "*.pdb" -or $Name -like "*.zip" -or $Name -like "*.enc" -or $Name -like "*.sig" -or $Name -like "*.pkg") { return }
        if (-not $IncludeAppSettings -and $Name -like "appsettings*.json") { return }
        Copy-Item -Path $_.FullName -Destination (Join-Path $StageDir $Name) -Force
    }

    Get-ChildItem -Path $DllDir -Directory | ForEach-Object {
        $DirName = $_.Name
        if ($ExcludedDirs -contains $DirName) { return }
        if (($DirName -eq "Config" -or $DirName -eq "Scripts") -and (-not $IncludeConfigs)) { return }
        Copy-Item -Path $_.FullName -Destination (Join-Path $StageDir $DirName) -Recurse -Force
    }

    $StagedScriptsDir = Join-Path $StageDir "Scripts"
    if (Test-Path $StagedScriptsDir) {
        Get-ChildItem -Path $StagedScriptsDir -Filter "*.sh" -File | ForEach-Object {
            $Text = [IO.File]::ReadAllText($_.FullName) -replace "`r`n", "`n" -replace "`r", ""
            [IO.File]::WriteAllText($_.FullName, $Text, [Text.UTF8Encoding]::new($false))
        }
    }

    Write-Host "[4/4] Building $OutZipPath..." -ForegroundColor Yellow
    if (Test-Path $OutZipPath) {
        Remove-Item -Path $OutZipPath -Force
    }
    Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $OutZipPath -Force

    Write-Host "`n>>> USB Update Package ready: $OutZipPath" -ForegroundColor Green
    Write-Host "    Copy ONLY $ZipName to the root of your authorized USB pendrive." -ForegroundColor Gray
}
finally {
    if (Test-Path $StageDir) {
        Remove-Item -Path $StageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
