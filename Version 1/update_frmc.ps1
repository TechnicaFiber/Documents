# ==============================================================================
#   Sinnov8 FireRakshak (FRMC) - Clean FRMC Code Update Script (V1 / V2 / V3)
#   - Preserves OS & LUKS2 encrypted SSD partitions (does NOT format/re-clone)
#   - Wipes target FRMC app directory & removes leftover /opt/frmc on V2/V3
#   - Signs license + binary, encrypts with hardware AES-256, deploys from FRMC_CODE\
# ==============================================================================
param(
    [string]$BoardIP  = "192.168.1.50",
    [string]$Salt     = "Sinnov8_FRMC_Industrial_2026",
    [string]$PrivKey  = "",
    [string]$BinPath  = "",
    [string]$DllDir   = "",
    [string]$SudoPass = "Sinnov8@123"
)

$ErrorActionPreference = "Stop"

$BaseDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (-not $PrivKey) { $PrivKey = Join-Path $BaseDir "frmc_private.pem" }
if (-not $DllDir)  { $DllDir  = Join-Path $BaseDir "FRMC_CODE" }
if (-not $BinPath) { $BinPath = Join-Path $DllDir  "FireRakshak.FRMC.Host" }

$LicenseJsonPath = Join-Path $BaseDir "license.json"
$LicenseSigPath  = Join-Path $BaseDir "license.sig"
$BinSigPath      = Join-Path $BaseDir "FireRakshak.FRMC.Host.sig"
$BinEncPath      = Join-Path $BaseDir "FireRakshak.FRMC.Host.enc"

# Ensure OpenSSL 3.x/4.x is preferred over older bundled tools
if (Test-Path "C:\Program Files\OpenSSL-Win64\bin\openssl.exe") {
    $env:PATH = "C:\Program Files\OpenSSL-Win64\bin;" + $env:PATH
}

Write-Host "`n==================================================================" -ForegroundColor Cyan
Write-Host "    FRMC CLEAN CODE UPDATE (DEPLOY FROM FRMC_CODE\ TO PI)         " -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

# Pre-flight checks on Windows before touching the board
if (-not (Test-Path $PrivKey)) { Write-Error "Master private key not found at $PrivKey" }
if (-not (Test-Path $BinPath)) { Write-Error "Host binary not found at $BinPath" }
foreach ($ReqItem in @("appsettings.json", "localhost.pfx", "Config")) {
    $ReqPath = Join-Path $DllDir $ReqItem
    if (-not (Test-Path $ReqPath)) {
        Write-Error "Required item '$ReqItem' missing in $DllDir. Refusing to wipe board directory."
    }
}

# Clear any stale SSH host key
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
ssh-keygen -R $BoardIP *> $null
$ErrorActionPreference = $prevEap

# 1. Wait for board to be reachable
Write-Host "`n[1/6] Checking connectivity to $BoardIP..." -ForegroundColor Yellow
if (-not (Test-Connection -ComputerName $BoardIP -Count 1 -Quiet)) {
    Write-Host "Waiting for board at $BoardIP..."
    while (-not (Test-Connection -ComputerName $BoardIP -Count 1 -Quiet)) {
        Start-Sleep -Seconds 1
    }
}
Write-Host ">>> Board is ONLINE!" -ForegroundColor Green

# 2. Read Broadcom CPU Silicon Serial & detect target directory
Write-Host "`n[2/6] Reading Hardware CPU Serial & Detecting Target Directory..." -ForegroundColor Yellow
$BoardSerial = (ssh -o StrictHostKeyChecking=no admin@$BoardIP "cat /proc/cpuinfo | grep Serial | awk '{print `$3}'").Trim()
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($BoardSerial)) {
    Write-Error "Failed to retrieve CPU serial from board."
}

$TargetDir = (ssh -o StrictHostKeyChecking=no admin@$BoardIP "if [ -d /data/frmc ] || [ -b /dev/nvme0n1p1 ]; then echo '/data/frmc'; else echo '/opt/frmc'; fi").Trim()
if ($LASTEXITCODE -ne 0 -or ($TargetDir -ne "/data/frmc" -and $TargetDir -ne "/opt/frmc")) {
    Write-Error "Failed to detect target FRMC directory on board (got '$TargetDir')."
}
Write-Host ">>> CPU Serial: $BoardSerial | Target Directory: $TargetDir" -ForegroundColor Green

try {
    # 3. Sign License & Encrypt New Binary on Windows
    Write-Host "`n[3/6] Signing License & Encrypting Binary for Serial $BoardSerial..." -ForegroundColor Yellow
    $EncKey = (Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes("${BoardSerial}_${Salt}"))) -Algorithm SHA256).Hash.ToLower()

    $LicenseJson = @"
{
  "AuthorizedSerial": "$BoardSerial",
  "Product": "FireRakshak-FRMC",
  "Vendor": "Sinnov8"
}
"@
    $LicenseJson | Out-File -FilePath $LicenseJsonPath -Encoding ascii
    openssl dgst -sha256 -sign "$PrivKey" -out "$LicenseSigPath" "$LicenseJsonPath"
    if ($LASTEXITCODE -ne 0) { Write-Error "OpenSSL license signing failed." }

    openssl dgst -sha256 -sign "$PrivKey" -out "$BinSigPath" "$BinPath"
    if ($LASTEXITCODE -ne 0) { Write-Error "OpenSSL binary signing failed." }

    openssl enc -aes-256-cbc -salt -pbkdf2 -in "$BinPath" -out "$BinEncPath" -pass "pass:$EncKey"
    if ($LASTEXITCODE -ne 0) { Write-Error "OpenSSL AES-256 encryption failed." }
    Write-Host ">>> Signatures & AES-256 Encryption Ready!" -ForegroundColor Green

    # 4. Stop frmc.service, wipe $TargetDir cleanly, and remove /opt/frmc on V2/V3
    Write-Host "`n[4/6] Stopping frmc.service & Cleaning $TargetDir on Pi..." -ForegroundColor Yellow
    $PrepCmd = @"
cat << 'UPDEOF' > /tmp/frmc_upd_prep.sh
#!/bin/bash
set -e
trap 'rm -f /tmp/frmc_upd_prep.sh' EXIT
systemctl stop frmc.service 2>/dev/null || true

if [ "$TargetDir" = "/data/frmc" ]; then
    if ! mountpoint -q /data; then
        echo "ERROR: /data is not mounted! Aborting update."
        exit 1
    fi
    rm -rf /opt/frmc
    if findmnt -n -o SOURCE / | grep -q nvme0n1 && [ -b /dev/mmcblk0p2 ] && ! findmnt -n /dev/mmcblk0p2 >/dev/null 2>&1; then
        mkdir -p /mnt/emmc_clean
        mount /dev/mmcblk0p2 /mnt/emmc_clean
        rm -rf /mnt/emmc_clean/opt/frmc
        umount /mnt/emmc_clean
        rmdir /mnt/emmc_clean
    fi
fi

mkdir -p "$TargetDir"
find "$TargetDir" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
chown -R admin:admin "$TargetDir"
chmod 755 "$TargetDir"
UPDEOF
echo '$SudoPass' | sudo -S -p '' bash /tmp/frmc_upd_prep.sh
"@
    $PrepCmd = $PrepCmd -replace "`r`n", "`n"

    ssh -o StrictHostKeyChecking=no admin@$BoardIP "$PrepCmd"
    if ($LASTEXITCODE -ne 0) { Write-Error "Failed to clean $TargetDir on board." }
    Write-Host ">>> Clean Target Prepared!" -ForegroundColor Green

    # 5. Upload Encrypted Binary, License, Runtime & Config Files from FRMC_CODE\
    Write-Host "`n[5/6] Deploying Clean Build from FRMC_CODE\ to $TargetDir..." -ForegroundColor Yellow
    scp -o StrictHostKeyChecking=no "$LicenseJsonPath" "$LicenseSigPath" "$BinEncPath" "$BinSigPath" admin@${BoardIP}:${TargetDir}/
    if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of encrypted assets failed." }

    scp -o StrictHostKeyChecking=no "$DllDir\*.dll" admin@${BoardIP}:${TargetDir}/
    if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of DLLs failed." }

    if (Test-Path "$DllDir\*.so") {
        scp -o StrictHostKeyChecking=no "$DllDir\*.so" admin@${BoardIP}:${TargetDir}/
        if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of .so files failed." }
    }
    if (Test-Path "$DllDir\*.json") {
        scp -o StrictHostKeyChecking=no "$DllDir\*.json" admin@${BoardIP}:${TargetDir}/
        if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of .json files failed." }
    }
    if (Test-Path "$DllDir\*.pfx") {
        scp -o StrictHostKeyChecking=no "$DllDir\*.pfx" admin@${BoardIP}:${TargetDir}/
        if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of .pfx files failed." }
    }
    foreach ($SubDir in @("Config", "Scripts")) {
        $SubPath = Join-Path $DllDir $SubDir
        if (Test-Path $SubPath) {
            scp -r -o StrictHostKeyChecking=no "$SubPath" admin@${BoardIP}:${TargetDir}/
            if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of $SubDir failed." }
        }
    }
    Write-Host ">>> Clean Deployment Uploaded!" -ForegroundColor Green

    # 6. Fix serial port / permissions, restart frmc.service, and verify
    Write-Host "`n[6/6] Finalizing Permissions, Restarting frmc.service & Verifying..." -ForegroundColor Yellow
    $FinishCmd = @"
cat << 'FINEOF' > /tmp/frmc_upd_fin.sh
#!/bin/bash
set -e
trap 'rm -f /tmp/frmc_upd_fin.sh' EXIT
if [ -f "$TargetDir/appsettings.json" ]; then
    sed -i -E 's|\x22PortName\x22[[:space:]]*:[[:space:]]*\x22com[^\x22]*\x22|\x22PortName\x22: \x22/dev/ttyUSB0\x22|gI' "$TargetDir/appsettings.json"
fi
if [ -d "$TargetDir/Scripts" ]; then
    sed -i 's/\r$//' "$TargetDir/Scripts/"*.sh 2>/dev/null || true
    chmod +x "$TargetDir/Scripts/"*.sh 2>/dev/null || true
fi
chown -R admin:admin "$TargetDir"
chmod 755 "$TargetDir"
systemctl start frmc.service
sleep 4
if ! systemctl is-active --quiet frmc.service; then
    echo "ERROR: frmc.service failed to stay active!"
    systemctl status frmc.service --no-pager || true
    journalctl -u frmc.service -n 25 --no-pager || true
    exit 1
fi
FINEOF
echo '$SudoPass' | sudo -S -p '' bash /tmp/frmc_upd_fin.sh
"@
    $FinishCmd = $FinishCmd -replace "`r`n", "`n"

    ssh -o StrictHostKeyChecking=no admin@$BoardIP "$FinishCmd"
    if ($LASTEXITCODE -ne 0) { Write-Error "frmc.service failed verification after update (see log above)." }

    $VerifyOut = ssh -o StrictHostKeyChecking=no admin@$BoardIP "systemctl status frmc.service --no-pager | grep -E 'Active|Main PID'; ls -lh /dev/shm/FireRakshak.FRMC.Host 2>/dev/null || true; grep PortName $TargetDir/appsettings.json; ss -tln | grep -E ':502|:6164'; ls -ld /opt/frmc 2>&1"
    Write-Host "`n$VerifyOut" -ForegroundColor Green

    Write-Host "`n==================================================================" -ForegroundColor Cyan
    Write-Host "    [SUCCESS] FRMC CODE UPDATED CLEANLY IN $TargetDir!            " -ForegroundColor Green
    Write-Host "==================================================================" -ForegroundColor Cyan
}
finally {
    # Always remove temporary generated assets from Windows PC folder
    foreach ($TmpFile in @($LicenseJsonPath, $LicenseSigPath, $BinSigPath, $BinEncPath)) {
        if (Test-Path $TmpFile) { Remove-Item -Force $TmpFile }
    }
}
