# ==============================================================================
#   Sinnov8 FireRakshak (FRMC) - USB Update Package Entropy & Security QA Script
#   - Verifies <DeviceId>.zip / <DeviceId>_f.zip without modifying board or USB
#   - Checks NO plaintext binary, license.*, localhost.pfx, *.pdb, or createdump
#   - Checks FireRakshak.FRMC.Host.pkg entropy > 7.0 & Salted__ header
#   - Verifies decryption, ELF magic, wrong-key rejection, and optional RSA/hash
# ==============================================================================
param(
    [string]$ZipPath      = "",
    [string]$DeviceId     = "ABCD123",
    [string]$TransportKey = "Sinnov8_FRMC_USB_Pkg_2026",
    [string]$OrigBin      = "",
    [string]$PubKey       = "",
    [string]$PrivKey      = "",
    [double]$MinEntropy   = 7.0
)

$ErrorActionPreference = "Stop"

$BaseDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }

if (Test-Path "C:\Program Files\OpenSSL-Win64\bin\openssl.exe") {
    $env:PATH = "C:\Program Files\OpenSSL-Win64\bin;" + $env:PATH
}
if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) {
    Write-Error "openssl.exe not found in PATH or C:\Program Files\OpenSSL-Win64\bin"
}

if (-not $ZipPath) {
    $ForceZip = Join-Path $BaseDir "${DeviceId}_f.zip"
    $NormZip  = Join-Path $BaseDir "${DeviceId}.zip"
    if (Test-Path $ForceZip)     { $ZipPath = $ForceZip }
    elseif (Test-Path $NormZip)  { $ZipPath = $NormZip }
    else { Write-Error "No USB package ZIP found ($ForceZip or $NormZip). Specify -ZipPath." }
}
if (-not (Test-Path $ZipPath)) { Write-Error "ZIP file not found at $ZipPath" }

if (-not $OrigBin) { $OrigBin = Join-Path $BaseDir "FRMC_CODE\FireRakshak.FRMC.Host" }
if (-not $PubKey)  { $PubKey  = Join-Path $BaseDir "frmc_pubkey.pem" }
if (-not $PrivKey) { $PrivKey = Join-Path $BaseDir "frmc_private.pem" }

function Get-ShannonEntropy([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -eq 0) { throw "Empty file: $Path" }
    $counts = New-Object long[] 256
    foreach ($b in $bytes) { $counts[$b]++ }
    $h = 0.0; $n = [double]$bytes.Length
    foreach ($c in $counts) {
        if ($c -gt 0) {
            $p = $c / $n
            $h -= $p * [Math]::Log($p, 2)
        }
    }
    return [Math]::Round($h, 4)
}

Write-Host "`n==================================================================" -ForegroundColor Cyan
Write-Host "  FRMC USB PACKAGE ENTROPY & SECURITY QA TEST" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "ZIP File   : $ZipPath"
Write-Host "Min Entropy: > $MinEntropy"
Write-Host "------------------------------------------------------------------"

$Tmp = Join-Path $env:TEMP ("frmc_usb_qa_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Tmp -Force | Out-Null

$Failures = 0
function Assert-Check([string]$Label, [bool]$Condition, [string]$Detail = "") {
    $Suffix = if ($Detail) { " ($Detail)" } else { "" }
    if ($Condition) {
        Write-Host "[PASS] $Label$Suffix" -ForegroundColor Green
    } else {
        Write-Host "[FAIL] $Label$Suffix" -ForegroundColor Red
        $script:Failures++
    }
}

try {
    Expand-Archive -Path $ZipPath -DestinationPath $Tmp -Force

    $Pkg = Join-Path $Tmp "FireRakshak.FRMC.Host.pkg"
    $Sig = Join-Path $Tmp "FireRakshak.FRMC.Host.sig"
    $Cfg = Join-Path $Tmp "config.json"
    $Dec = Join-Path $Tmp "FireRakshak.FRMC.Host.dec"
    $Bad = Join-Path $Tmp "FireRakshak.FRMC.Host.bad"

    # 1. Leakage checks
    Assert-Check "No plaintext FireRakshak.FRMC.Host in ZIP" (-not (Test-Path (Join-Path $Tmp "FireRakshak.FRMC.Host")))
    Assert-Check "No license.json or license.sig in ZIP" ((-not (Test-Path (Join-Path $Tmp "license.json"))) -and (-not (Test-Path (Join-Path $Tmp "license.sig"))))
    Assert-Check "No localhost.pfx in ZIP" (-not (Test-Path (Join-Path $Tmp "localhost.pfx")))
    Assert-Check "No *.pdb debug symbols in ZIP" ((Get-ChildItem $Tmp -Filter "*.pdb" -Recurse).Count -eq 0)
    Assert-Check "No createdump in ZIP" ((Get-ChildItem $Tmp -Filter "createdump" -Recurse).Count -eq 0)

    # 2. Required encrypted package assets
    Assert-Check "Required files present (.pkg, .sig, config.json)" ((Test-Path $Pkg) -and (Test-Path $Sig) -and (Test-Path $Cfg))
    if (-not (Test-Path $Pkg)) { throw "Missing FireRakshak.FRMC.Host.pkg inside ZIP." }

    # 3. Entropy & Salted__ check on .pkg
    $PkgEntropy = Get-ShannonEntropy $Pkg
    $MagicBytes = [IO.File]::ReadAllBytes($Pkg)[0..7]
    $MagicStr   = [Text.Encoding]::ASCII.GetString($MagicBytes)
    Assert-Check "Package starts with OpenSSL Salted__ header" ($MagicStr -eq "Salted__") "Header=$MagicStr"
    Assert-Check "Encrypted .pkg entropy > $MinEntropy" ($PkgEntropy -gt $MinEntropy) "Entropy=$PkgEntropy"

    # 4. Decrypt + ELF + wrong-key rejection
    openssl enc -d -aes-256-cbc -pbkdf2 -in $Pkg -out $Dec -pass "pass:$TransportKey"
    $DecryptOk = ($LASTEXITCODE -eq 0 -and (Test-Path $Dec))
    Assert-Check "Decrypt .pkg with transport key succeeded" $DecryptOk

    if ($DecryptOk) {
        $DecEntropy = Get-ShannonEntropy $Dec
        $ElfHex     = [BitConverter]::ToString([IO.File]::ReadAllBytes($Dec)[0..3])
        Assert-Check "Decrypted payload is valid Linux ELF binary" ($ElfHex -eq "7F-45-4C-46") "Magic=$ElfHex, PlainEntropy=$DecEntropy"
    }

    $prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    openssl enc -d -aes-256-cbc -pbkdf2 -in $Pkg -out $Bad -pass "pass:wrong_transport_key" 2>$null
    $WrongKeyRejected = ($LASTEXITCODE -ne 0)
    $ErrorActionPreference = $prev
    Assert-Check "Wrong transport key rejected" $WrongKeyRejected

    # 5. Optional RSA signature check (uses frmc_pubkey.pem if present, else derives from frmc_private.pem)
    $VerifyPub = $null
    if (Test-Path $PubKey) {
        $VerifyPub = $PubKey
    } elseif (Test-Path $PrivKey) {
        $VerifyPub = Join-Path $Tmp "derived_pub.pem"
        openssl rsa -in $PrivKey -pubout -out $VerifyPub 2>$null
    }
    if ($VerifyPub -and (Test-Path $Sig) -and $DecryptOk) {
        $prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"
        $RsaOut = (openssl dgst -sha256 -verify $VerifyPub -signature $Sig $Dec 2>&1 | Out-String).Trim()
        $RsaPass = ($LASTEXITCODE -eq 0 -and $RsaOut -match "Verified OK")
        $ErrorActionPreference = $prev
        Assert-Check "RSA-2048 signature verified OK" $RsaPass $RsaOut
    } else {
        Write-Host "[SKIP] RSA signature check (supply -PubKey frmc_pubkey.pem or run where frmc_private.pem exists)" -ForegroundColor Yellow
    }

    # 6. Optional SHA-256 hash match vs FRMC_CODE binary
    if ((Test-Path $OrigBin) -and $DecryptOk) {
        $Match = ((Get-FileHash $OrigBin -Algorithm SHA256).Hash -eq (Get-FileHash $Dec -Algorithm SHA256).Hash)
        Assert-Check "Decrypted binary SHA-256 matches FRMC_CODE\FireRakshak.FRMC.Host" $Match
    } else {
        Write-Host "[SKIP] Binary hash comparison (FRMC_CODE\FireRakshak.FRMC.Host not present)" -ForegroundColor Yellow
    }

    Write-Host "------------------------------------------------------------------"
    if ($Failures -eq 0) {
        Write-Host "[RESULT] ALL USB PACKAGE CHECKS PASSED." -ForegroundColor Green
        exit 0
    } else {
        Write-Host "[RESULT] USB PACKAGE QA FAILED ($Failures failure(s))." -ForegroundColor Red
        exit 1
    }
}
finally {
    if (Test-Path $Tmp) {
        Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
