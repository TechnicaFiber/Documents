# ==============================================================================
#   Sinnov8 FireRakshak (FRMC) - Old Carrier Board Provisioning Automation Script
#   Target: Waveshare Dual ETH 4G/5G Base + CM4 (16GB eMMC) -> /opt/frmc/
# ==============================================================================
param(
    [string]$BoardIP      = "192.168.1.50",
    [string]$Salt         = "Sinnov8_FRMC_Industrial_2026",
    [string]$PrivKey      = "",
    [string]$BinPath      = "",
    [string]$DllDir       = "",
    [string]$AgentDir     = "",
    [string]$AgentBinPath = "",
    [string]$SudoPass     = "Sinnov8@123"
)

$ErrorActionPreference = "Stop"

$BaseDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (-not $PrivKey)      { $PrivKey      = Join-Path $BaseDir "frmc_private.pem" }
if (-not $DllDir)       { $DllDir       = Join-Path $BaseDir "FRMC_CODE" }
if (-not $BinPath)      { $BinPath      = Join-Path $DllDir  "FireRakshak.FRMC.Host" }
if (-not $AgentDir)     { $AgentDir     = Join-Path $BaseDir "UPDATE_AGENT_CODE" }
if (-not $AgentBinPath) { $AgentBinPath = Join-Path $AgentDir "FireRakshak.FRMC.UpdateAgent" }

$LicenseJsonPath = Join-Path $BaseDir "license.json"
$LicenseSigPath  = Join-Path $BaseDir "license.sig"
$BinSigPath      = Join-Path $BaseDir "FireRakshak.FRMC.Host.sig"
$BinEncPath      = Join-Path $BaseDir "FireRakshak.FRMC.Host.enc"
$AgentSigPath    = Join-Path $BaseDir "FireRakshak.FRMC.UpdateAgent.sig"
$AgentEncPath    = Join-Path $BaseDir "FireRakshak.FRMC.UpdateAgent.enc"

# Ensure OpenSSL 3.x/4.x is preferred over older bundled tools
if (Test-Path "C:\Program Files\OpenSSL-Win64\bin\openssl.exe") {
    $env:PATH = "C:\Program Files\OpenSSL-Win64\bin;" + $env:PATH
}

Write-Host "`n==================================================================" -ForegroundColor Cyan
Write-Host "    OLD CARRIER BOARD (eMMC) FACTORY PROVISIONING & SECURITY       " -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

# Pre-flight check on Windows before touching the board
if (-not (Test-Path $PrivKey))      { Write-Error "Master private key not found at $PrivKey!" }
if (-not (Test-Path $BinPath))      { Write-Error "Host binary not found at $BinPath!" }
if (-not (Test-Path $AgentBinPath)) { Write-Error "UpdateAgent binary not found at $AgentBinPath!" }
if (-not (Test-Path (Join-Path $AgentDir "appsettings.json"))) {
    Write-Error "Required item 'appsettings.json' missing in $AgentDir!"
}

$DecryptAgentScriptB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((@'
#!/bin/bash
set -e

PUBKEY="/etc/frmc/keys/frmc_pubkey.pem"
APP_DIR="/opt/update_agent"
LIC_DIR="/opt/frmc"
if [ ! -f "$LIC_DIR/license.json" ] && [ -f "/data/frmc/license.json" ]; then
    LIC_DIR="/data/frmc"
fi
RAM_DIR="/dev/shm/update_agent"
RAM_BIN="$RAM_DIR/FireRakshak.FRMC.UpdateAgent"
SECRET_SALT="Sinnov8_FRMC_Industrial_2026"

BOARD_SERIAL=$(grep -m1 "^Serial" /proc/cpuinfo | awk '{print $3}')
AUTH_SERIAL=$(grep -o '"AuthorizedSerial": "[^"]*' "$LIC_DIR/license.json" | cut -d'"' -f4)

openssl dgst -sha256 -verify "$PUBKEY" -signature "$LIC_DIR/license.sig" "$LIC_DIR/license.json" > /dev/null 2>&1 || {
    echo "SECURITY ALERT: License signature invalid! Aborting UpdateAgent."
    exit 1
}

if [ "$BOARD_SERIAL" != "$AUTH_SERIAL" ]; then
    echo "CLONE ALERT: Hardware Mismatch! Board CPU: $BOARD_SERIAL does not match License: $AUTH_SERIAL"
    exit 1
fi

AES_KEY=$(echo -n "${BOARD_SERIAL}_${SECRET_SALT}" | sha256sum | awk '{print $1}')
rm -rf "$RAM_DIR"
mkdir -p "$RAM_DIR"
chmod 755 "$RAM_DIR"

openssl enc -d -aes-256-cbc -pbkdf2 -in "$APP_DIR/FireRakshak.FRMC.UpdateAgent.enc" -out "$RAM_BIN" -pass pass:"$AES_KEY"
chmod 755 "$RAM_BIN"
ln -sf /opt/update_agent/*.dll "$RAM_DIR"/ 2>/dev/null || true
ln -sf /opt/update_agent/*.so "$RAM_DIR"/ 2>/dev/null || true
ln -sf /opt/update_agent/*.json "$RAM_DIR"/ 2>/dev/null || true

openssl dgst -sha256 -verify "$PUBKEY" -signature "$APP_DIR/FireRakshak.FRMC.UpdateAgent.sig" "$RAM_BIN" > /dev/null 2>&1 || {
    echo "SECURITY ALERT: UpdateAgent signature invalid! Aborting."
    rm -rf "$RAM_DIR"
    exit 1
}

echo "SUCCESS: UpdateAgent verified and decrypted into RAM."
exit 0
'@ -replace "`r`n", "`n")))

$UpdateAgentServiceB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((@'
[Unit]
Description=FireRakshak Update Agent Service
After=network.target

[Service]
Type=simple
User=admin
WorkingDirectory=/opt/update_agent
ExecStartPre=/usr/local/bin/decrypt-and-verify-agent.sh
ExecStart=/dev/shm/update_agent/FireRakshak.FRMC.UpdateAgent
ExecStopPost=-/bin/rm -rf /dev/shm/update_agent
Restart=always
RestartSec=5
Environment=DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1

[Install]
WantedBy=multi-user.target
'@ -replace "`r`n", "`n")))

$UsbMountScriptB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((@'
#!/bin/bash
ACTION="$1"
DEVNAME="$2"
[ -z "$DEVNAME" ] && exit 0
MNT="/usb/$DEVNAME"
DEV="/dev/$DEVNAME"

if [ "$ACTION" = "add" ]; then
    mkdir -p "$MNT"
    FSTYPE=$(blkid -o value -s TYPE "$DEV" 2>/dev/null || true)
    if [ "$FSTYPE" = "vfat" ] || [ "$FSTYPE" = "exfat" ] || [ "$FSTYPE" = "ntfs" ] || [ "$FSTYPE" = "ntfs3" ]; then
        systemd-mount --no-block --automount=no -o uid=1000,gid=1000,umask=0002 "$DEV" "$MNT" >/dev/null 2>&1 || true
    else
        systemd-mount --no-block --automount=no "$DEV" "$MNT" >/dev/null 2>&1 || true
    fi
elif [ "$ACTION" = "remove" ]; then
    systemd-mount --umount "$MNT" >/dev/null 2>&1 || umount -l "$MNT" >/dev/null 2>&1 || true
    rmdir "$MNT" >/dev/null 2>&1 || true
fi
'@ -replace "`r`n", "`n")))

$UsbUdevRuleB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((@'
ACTION=="add", SUBSYSTEM=="block", ENV{ID_BUS}=="usb", ENV{DEVTYPE}=="partition", RUN+="/usr/local/bin/frmc-usb-mount.sh add %k"
ACTION=="remove", SUBSYSTEM=="block", ENV{ID_BUS}=="usb", ENV{DEVTYPE}=="partition", RUN+="/usr/local/bin/frmc-usb-mount.sh remove %k"
'@ -replace "`r`n", "`n")))

# Clear any stale SSH host key from a previously flashed board
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
ssh-keygen -R $BoardIP *> $null
$ErrorActionPreference = $prevEap

# 1. Wait for board to be reachable
Write-Host "`n[1/6] Waiting for Old Carrier Board at $BoardIP..." -ForegroundColor Yellow
while (-not (Test-Connection -ComputerName $BoardIP -Count 1 -Quiet)) {
    Start-Sleep -Seconds 1
}
Write-Host ">>> Old Carrier Board is ONLINE!" -ForegroundColor Green

# 2. Automatically retrieve board's Broadcom CPU Serial
Write-Host "`n[2/6] Reading Hardware CPU Silicon Serial over SSH..." -ForegroundColor Yellow
$BoardSerial = (ssh -o StrictHostKeyChecking=no admin@$BoardIP "cat /proc/cpuinfo | grep Serial | awk '{print `$3}'").Trim()
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($BoardSerial)) {
    Write-Error "Failed to retrieve CPU serial from the board."
}
Write-Host ">>> Found Unique Broadcom CPU Serial: $BoardSerial" -ForegroundColor Green

# 3. Derive Cryptographic Key & Prepare /opt/frmc + /opt/update_agent on Internal eMMC
Write-Host "`n[3/6] Deriving Hardware Key & Preparing eMMC Storage (/opt/frmc + /opt/update_agent)..." -ForegroundColor Yellow
$HardwareKey = (Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes("${BoardSerial}_${Salt}"))) -Algorithm SHA256).Hash.ToLower()

$PrepCmd = @"
cat << 'PREPEOF' > /tmp/frmc_old_prep.sh
#!/bin/bash
set -e
trap 'rm -f /tmp/frmc_old_prep.sh' EXIT
systemctl stop frmc.service update_agent.service 2>/dev/null || true
mkdir -p /opt/frmc /opt/update_agent /opt/frmc_backup /usb /etc/polkit-1/rules.d
rm -f /opt/frmc/FireRakshak.FRMC.Host /opt/frmc/*.pdb /opt/frmc/createdump
rm -f /opt/update_agent/FireRakshak.FRMC.UpdateAgent /opt/update_agent/*.pdb /opt/update_agent/createdump
touch /var/log/frmc_security_audit.log
chown admin:admin /var/log/frmc_security_audit.log
chmod 644 /var/log/frmc_security_audit.log
if [ -f /usr/local/bin/decrypt-and-verify.sh ] && ! grep -q '/opt/frmc/\*\.so' /usr/local/bin/decrypt-and-verify.sh; then
    sed -i 's#ln -sf /opt/frmc/\*.dll /dev/shm/.*#&\nln -sf /opt/frmc/*.so /dev/shm/ 2>/dev/null || true\nln -sf /opt/frmc/*.json /dev/shm/ 2>/dev/null || true#' /usr/local/bin/decrypt-and-verify.sh
fi
chown -R admin:admin /opt/frmc /opt/update_agent /opt/frmc_backup /usb
chmod 755 /opt/frmc /opt/update_agent /opt/frmc_backup /usb
if [ -f /opt/frmc/appsettings.json ]; then
    sed -i -E 's|\x22PortName\x22[[:space:]]*:[[:space:]]*\x22com[^\x22]*\x22|\x22PortName\x22: \x22/dev/ttyUSB0\x22|gI' /opt/frmc/appsettings.json
fi
echo '$DecryptAgentScriptB64' | base64 -d > /usr/local/bin/decrypt-and-verify-agent.sh
chmod 755 /usr/local/bin/decrypt-and-verify-agent.sh
echo '$UpdateAgentServiceB64' | base64 -d > /etc/systemd/system/update_agent.service
chmod 644 /etc/systemd/system/update_agent.service
echo '$UsbMountScriptB64' | base64 -d > /usr/local/bin/frmc-usb-mount.sh
chmod 755 /usr/local/bin/frmc-usb-mount.sh
echo '$UsbUdevRuleB64' | base64 -d > /etc/udev/rules.d/99-frmc-usb.rules
chmod 644 /etc/udev/rules.d/99-frmc-usb.rules
systemctl daemon-reload
systemctl enable update_agent.service 2>/dev/null || true
udevadm control --reload-rules 2>/dev/null || true
cat << 'PKTEOF' > /etc/polkit-1/rules.d/50-frmc-timedate.rules
polkit.addRule(function(action, subject) {
    if (subject.user == 'admin' && (
        action.id == 'org.freedesktop.timedate1.set-time' ||
        action.id == 'org.freedesktop.timedate1.set-ntp' ||
        action.id == 'org.freedesktop.timedate1.set-timezone' ||
        action.id == 'org.freedesktop.timedate1.set-local-rtc'
    )) {
        return polkit.Result.YES;
    }
});
PKTEOF
if getent group polkitd >/dev/null 2>&1; then chown root:polkitd /etc/polkit-1/rules.d/50-frmc-timedate.rules; else chown root:root /etc/polkit-1/rules.d/50-frmc-timedate.rules; fi
chmod 644 /etc/polkit-1/rules.d/50-frmc-timedate.rules
systemctl restart polkit.service 2>/dev/null || true
cat << 'SUDEOF' > /tmp/020-frmc-scripts
admin ALL=(ALL) NOPASSWD: /usr/bin/chmod +x /opt/frmc/Scripts/discover_dts.sh, /usr/bin/chmod +x /opt/frmc/Scripts/setup_ip.sh, /usr/bin/chmod +x /data/frmc/Scripts/discover_dts.sh, /usr/bin/chmod +x /data/frmc/Scripts/setup_ip.sh
admin ALL=(ALL) NOPASSWD: /usr/bin/bash /opt/frmc/Scripts/discover_dts.sh, /usr/bin/bash /opt/frmc/Scripts/discover_dts.sh *, /usr/bin/bash /opt/frmc/Scripts/setup_ip.sh, /usr/bin/bash /opt/frmc/Scripts/setup_ip.sh *
admin ALL=(ALL) NOPASSWD: /usr/bin/bash /data/frmc/Scripts/discover_dts.sh, /usr/bin/bash /data/frmc/Scripts/discover_dts.sh *, /usr/bin/bash /data/frmc/Scripts/setup_ip.sh, /usr/bin/bash /data/frmc/Scripts/setup_ip.sh *
admin ALL=(ALL) NOPASSWD: /opt/frmc/Scripts/discover_dts.sh, /opt/frmc/Scripts/discover_dts.sh *, /opt/frmc/Scripts/setup_ip.sh, /opt/frmc/Scripts/setup_ip.sh *
admin ALL=(ALL) NOPASSWD: /data/frmc/Scripts/discover_dts.sh, /data/frmc/Scripts/discover_dts.sh *, /data/frmc/Scripts/setup_ip.sh, /data/frmc/Scripts/setup_ip.sh *
admin ALL=(ALL) NOPASSWD: /usr/bin/systemctl stop frmc.service, /usr/bin/systemctl start frmc.service, /usr/bin/systemctl restart frmc.service, /bin/systemctl stop frmc.service, /bin/systemctl start frmc.service, /bin/systemctl restart frmc.service
admin ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart update_agent.service, /bin/systemctl restart update_agent.service
admin ALL=(ALL) NOPASSWD: /usr/bin/ss -tlnp, /bin/ss -tlnp, /usr/bin/test -f /etc/sudoers.d/020-frmc-scripts, /usr/bin/test -f /etc/polkit-1/rules.d/50-frmc-timedate.rules
SUDEOF
visudo -cf /tmp/020-frmc-scripts
mv /tmp/020-frmc-scripts /etc/sudoers.d/020-frmc-scripts
chown root:root /etc/sudoers.d/020-frmc-scripts
chmod 0440 /etc/sudoers.d/020-frmc-scripts
PREPEOF
echo '$SudoPass' | sudo -S -p '' bash /tmp/frmc_old_prep.sh
"@
$PrepCmd = $PrepCmd -replace "`r`n", "`n"
ssh -o StrictHostKeyChecking=no admin@$BoardIP "$PrepCmd"
if ($LASTEXITCODE -ne 0) { Write-Error "Failed to prepare /opt/frmc and /opt/update_agent on the board." }
Write-Host ">>> Internal eMMC (/opt/frmc + /opt/update_agent) Prepared & Assigned to admin user!" -ForegroundColor Green

# 4. Generate Signed License & Encrypt FRMC + UpdateAgent Binaries
Write-Host "`n[4/6] Signing License & Encrypting FRMC + UpdateAgent for Serial $BoardSerial..." -ForegroundColor Yellow

try {
    # Generate hardware-locked license.json
    $LicenseJson = @"
{
  "AuthorizedSerial": "$BoardSerial",
  "Product": "FireRakshak-FRMC",
  "Vendor": "Sinnov8"
}
"@
    $LicenseJson | Out-File -FilePath $LicenseJsonPath -Encoding ascii

    # Sign license with Company RSA Private Key
    openssl dgst -sha256 -sign "$PrivKey" -out "$LicenseSigPath" "$LicenseJsonPath"
    if ($LASTEXITCODE -ne 0) { Write-Error "OpenSSL license signing failed." }

    # Sign & encrypt FRMC binary
    openssl dgst -sha256 -sign "$PrivKey" -out "$BinSigPath" "$BinPath"
    if ($LASTEXITCODE -ne 0) { Write-Error "OpenSSL FRMC binary signing failed." }
    openssl enc -aes-256-cbc -salt -pbkdf2 -in "$BinPath" -out "$BinEncPath" -pass "pass:$HardwareKey"
    if ($LASTEXITCODE -ne 0) { Write-Error "OpenSSL FRMC AES-256 encryption failed (ensure OpenSSL 1.1.1+ / 3.x+ is installed)." }

    # Sign & encrypt UpdateAgent binary
    openssl dgst -sha256 -sign "$PrivKey" -out "$AgentSigPath" "$AgentBinPath"
    if ($LASTEXITCODE -ne 0) { Write-Error "OpenSSL UpdateAgent signing failed." }
    openssl enc -aes-256-cbc -salt -pbkdf2 -in "$AgentBinPath" -out "$AgentEncPath" -pass "pass:$HardwareKey"
    if ($LASTEXITCODE -ne 0) { Write-Error "OpenSSL UpdateAgent AES-256 encryption failed." }
    Write-Host ">>> Cryptographic Signatures & AES-256 Hardware Encryption Complete (FRMC + UpdateAgent)!" -ForegroundColor Green

    # 5. Push Encrypted FRMC & UpdateAgent Assets Directly to /opt/*
    Write-Host "`n[5/6] Deploying Secure Application Assets to /opt/frmc/ and /opt/update_agent/..." -ForegroundColor Yellow
    scp -o StrictHostKeyChecking=no "$LicenseJsonPath" "$LicenseSigPath" "$BinEncPath" "$BinSigPath" admin@${BoardIP}:/opt/frmc/
    if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of encrypted FRMC assets failed." }
    scp -o StrictHostKeyChecking=no "$DllDir\*.dll" admin@${BoardIP}:/opt/frmc/
    if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of FRMC DLL files failed." }
    if (Test-Path "$DllDir\*.so") {
        scp -o StrictHostKeyChecking=no "$DllDir\*.so" admin@${BoardIP}:/opt/frmc/
        if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of FRMC .so files failed." }
    }
    if (Test-Path "$DllDir\*.json") {
        scp -o StrictHostKeyChecking=no "$DllDir\*.json" admin@${BoardIP}:/opt/frmc/
        if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of FRMC .json files failed." }
    }
    if (Test-Path "$DllDir\*.pfx") {
        scp -o StrictHostKeyChecking=no "$DllDir\*.pfx" admin@${BoardIP}:/opt/frmc/
        if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of FRMC .pfx files failed." }
    }
    foreach ($SubDir in @("Config", "Scripts")) {
        $SubPath = Join-Path $DllDir $SubDir
        if (Test-Path $SubPath) {
            scp -r -o StrictHostKeyChecking=no "$SubPath" admin@${BoardIP}:/opt/frmc/
            if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of $SubDir failed." }
        }
    }

    scp -o StrictHostKeyChecking=no "$AgentEncPath" "$AgentSigPath" admin@${BoardIP}:/opt/update_agent/
    if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of encrypted UpdateAgent assets failed." }
    scp -o StrictHostKeyChecking=no "$AgentDir\*.dll" admin@${BoardIP}:/opt/update_agent/
    if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of UpdateAgent DLL files failed." }
    if (Test-Path "$AgentDir\*.so") {
        scp -o StrictHostKeyChecking=no "$AgentDir\*.so" admin@${BoardIP}:/opt/update_agent/
        if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of UpdateAgent .so files failed." }
    }
    if (Test-Path "$AgentDir\*.json") {
        scp -o StrictHostKeyChecking=no "$AgentDir\*.json" admin@${BoardIP}:/opt/update_agent/
        if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of UpdateAgent .json files failed." }
    }

    $PostDeployCmd = @"
cat << 'PDEOF' > /tmp/frmc_old_post.sh
#!/bin/bash
set -e
trap 'rm -f /tmp/frmc_old_post.sh' EXIT
if [ -f /opt/frmc/appsettings.json ]; then
    sed -i -E 's|\x22PortName\x22[[:space:]]*:[[:space:]]*\x22com[^\x22]*\x22|\x22PortName\x22: \x22/dev/ttyUSB0\x22|gI' /opt/frmc/appsettings.json
fi
if [ -d /opt/frmc/Scripts ]; then
    sed -i 's/\r$//' /opt/frmc/Scripts/*.sh 2>/dev/null || true
    chmod +x /opt/frmc/Scripts/*.sh 2>/dev/null || true
    if [ -x /opt/frmc/Scripts/setup_ip.sh ]; then
        /opt/frmc/Scripts/setup_ip.sh setup_system
    fi
fi
chown -R admin:admin /opt/frmc /opt/update_agent /opt/frmc_backup /usb
chmod 755 /opt/frmc /opt/update_agent /opt/frmc_backup /usb
PDEOF
echo '$SudoPass' | sudo -S -p '' bash /tmp/frmc_old_post.sh
"@
    $PostDeployCmd = $PostDeployCmd -replace "`r`n", "`n"
    ssh -o StrictHostKeyChecking=no admin@$BoardIP "$PostDeployCmd"
    if ($LASTEXITCODE -ne 0) { Write-Error "Failed to finalize permissions on /opt/frmc and /opt/update_agent." }
}
finally {
    foreach ($TmpFile in @($LicenseJsonPath, $LicenseSigPath, $BinSigPath, $BinEncPath, $AgentSigPath, $AgentEncPath)) {
        if (Test-Path $TmpFile) { Remove-Item -Force $TmpFile }
    }
}
Write-Host ">>> Software Deployed to Internal eMMC (/opt/frmc/ + /opt/update_agent/)!" -ForegroundColor Green

# 6. Reboot and Verify Live Production Runtime
Write-Host "`n[6/6] Rebooting Board and Verifying Live In-RAM Decryption..." -ForegroundColor Yellow
$ErrorActionPreference = "Continue"
ssh -o StrictHostKeyChecking=no admin@$BoardIP "echo '$SudoPass' | sudo -S -p '' reboot" *> $null
$ErrorActionPreference = $prevEap
Start-Sleep -Seconds 15

# Wait for board to boot back online and SSH (port 22) to be ready
while (-not (Test-Connection -ComputerName $BoardIP -Count 1 -Quiet)) {
    Start-Sleep -Seconds 2
}
while ($true) {
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect($BoardIP, 22, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(1000) -and $tcp.Connected) {
            $tcp.Close()
            break
        }
        $tcp.Close()
    } catch {}
    Start-Sleep -Seconds 2
}
Start-Sleep -Seconds 4

# Verify frmc.service and update_agent.service are active and unencrypted binaries are absent
$ServiceCheck = ssh -o StrictHostKeyChecking=no admin@$BoardIP "systemctl is-active --quiet frmc.service && systemctl is-active --quiet update_agent.service && [ ! -f /opt/frmc/FireRakshak.FRMC.Host ] && [ ! -f /opt/update_agent/FireRakshak.FRMC.UpdateAgent ] && systemctl status frmc.service update_agent.service --no-pager | grep -E '●|Active:|Main PID:' && grep PortName /opt/frmc/appsettings.json"
if ($LASTEXITCODE -ne 0) { Write-Error "Failed to verify frmc.service / update_agent.service after reboot." }
Write-Host "`n$ServiceCheck" -ForegroundColor Green

Write-Host "`n==================================================================" -ForegroundColor Cyan
Write-Host "    [SUCCESS] OLD BOARD IS 100% SECURED, LICENSED & RUNNING!      " -ForegroundColor Green
Write-Host "==================================================================" -ForegroundColor Cyan
