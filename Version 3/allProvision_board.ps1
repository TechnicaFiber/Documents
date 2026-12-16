# ==============================================================================
#   Sinnov8 FireRakshak (FRMC) - Full SSD OS & Data Provisioning Script
#   Target: New Carrier Board + 128GB NVMe SSD (Whole OS + Encrypted Data on SSD)
#   Storage: Bootloader on eMMC/MicroSD -> Full OS on /dev/nvme0n1p2 -> Data on /dev/nvme0n1p1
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
Write-Host "    FRMC FULL SSD PROVISIONING (WHOLE OS + ENCRYPTED DATA ON SSD) " -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

# Pre-flight check on Windows before touching the board
if (-not (Test-Path $PrivKey))      { Write-Error "Master private key not found at $PrivKey!" }
if (-not (Test-Path $BinPath))      { Write-Error "Host binary not found at $BinPath!" }
if (-not (Test-Path $AgentBinPath)) { Write-Error "UpdateAgent binary not found at $AgentBinPath!" }
foreach ($ReqItem in @("appsettings.json", "localhost.pfx", "Config")) {
    $ReqPath = Join-Path $DllDir $ReqItem
    if (-not (Test-Path $ReqPath)) {
        Write-Error "Required item '$ReqItem' missing in $DllDir!"
    }
}
if (-not (Test-Path (Join-Path $AgentDir "appsettings.json"))) {
    Write-Error "Required item 'appsettings.json' missing in $AgentDir!"
}

$DecryptAgentScriptB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((@'
#!/bin/bash
set -e

PUBKEY="/etc/frmc/keys/frmc_pubkey.pem"
APP_DIR="/data/update_agent"
LIC_DIR="/data/frmc"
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
ln -sf /data/update_agent/*.dll "$RAM_DIR"/ 2>/dev/null || true
ln -sf /data/update_agent/*.so "$RAM_DIR"/ 2>/dev/null || true
ln -sf /data/update_agent/*.json "$RAM_DIR"/ 2>/dev/null || true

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
After=network.target frmc-unlock-data.service
Wants=frmc-unlock-data.service

[Service]
Type=simple
User=admin
WorkingDirectory=/data/update_agent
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
Write-Host "`n[1/7] Waiting for board at $BoardIP..." -ForegroundColor Yellow
while (-not (Test-Connection -ComputerName $BoardIP -Count 1 -Quiet)) {
    Start-Sleep -Seconds 1
}
Write-Host ">>> Board is ONLINE!" -ForegroundColor Green

# 2. Automatically retrieve hardware CPU Silicon Serial over SSH
Write-Host "`n[2/7] Reading Hardware Broadcom CPU Silicon Serial over SSH..." -ForegroundColor Yellow
$BoardSerial = (ssh -o StrictHostKeyChecking=no admin@$BoardIP "cat /proc/cpuinfo | grep Serial | awk '{print `$3}'").Trim()
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($BoardSerial)) {
    Write-Error "Failed to retrieve CPU serial from the board."
}
Write-Host ">>> Found Unique Broadcom CPU Serial: $BoardSerial" -ForegroundColor Green

# 3. Derive Cryptographic Key & Partition NVMe SSD
Write-Host "`n[3/7] Partitioning 128GB NVMe SSD into Dual Slices (Data + OS)..." -ForegroundColor Yellow
$LuksKey = (Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes("${BoardSerial}_${Salt}"))) -Algorithm SHA256).Hash.ToLower()

$PartitionCmd = @"
cat << 'FMTEOF' > /tmp/frmc_full_part.sh
#!/bin/bash
set -e
trap 'rm -f /tmp/frmc_full_part.sh' EXIT
if findmnt -n -o SOURCE / | grep -q nvme0n1; then
    echo 'ERROR: OS is already booted from NVMe! Reflash eMMC first to re-partition NVMe.'
    exit 1
fi
systemctl stop frmc.service update_agent.service 2>/dev/null || true
sleep 1
fuser -km /data 2>/dev/null || true
systemctl stop data.mount 2>/dev/null || true
if mountpoint -q /data; then umount -f /data 2>/dev/null || umount -l /data 2>/dev/null || true; fi
if mountpoint -q /mnt/ssd_root; then umount -f /mnt/ssd_root 2>/dev/null || umount -l /mnt/ssd_root 2>/dev/null || true; fi
if [ -e /dev/mapper/frmc_data ]; then
    cryptsetup close frmc_data 2>/dev/null || dmsetup remove -f frmc_data 2>/dev/null || true
fi
if [ -e /dev/mapper/frmc_data ]; then
    echo 'ERROR: frmc_data is still locked. Reboot and retry.'
    exit 1
fi
partprobe /dev/nvme0n1 2>/dev/null || true
if [ ! -b /dev/nvme0n1 ]; then
    echo 'ERROR: NVMe SSD /dev/nvme0n1 not detected!'
    exit 1
fi
if ! command -v cryptsetup >/dev/null 2>&1 || ! command -v rsync >/dev/null 2>&1; then
    apt-get update && apt-get install -y cryptsetup rsync
fi
parted /dev/nvme0n1 --script mklabel gpt
parted /dev/nvme0n1 --script mkpart primary 1MiB 32GiB
parted /dev/nvme0n1 --script mkpart primary 32GiB 100%
partprobe /dev/nvme0n1 2>/dev/null || true
udevadm settle
sleep 2

echo -n '$LuksKey' | cryptsetup -q luksFormat --type luks2 --cipher aes-xts-plain64 --key-size 512 --pbkdf pbkdf2 /dev/nvme0n1p1 -d -
echo -n '$LuksKey' | cryptsetup open /dev/nvme0n1p1 frmc_data -d -
mkfs.ext4 -F -L FRMC_DATA /dev/mapper/frmc_data
mkdir -p /data
mount /dev/mapper/frmc_data /data
mkdir -p /data/frmc /data/update_agent /data/backup /data/var_log /usb
rm -rf /opt/frmc /opt/update_agent
if [ -f /usr/local/bin/decrypt-and-verify.sh ] && ! grep -q '/data/frmc/\*\.so' /usr/local/bin/decrypt-and-verify.sh; then
    sed -i 's#ln -sf /data/frmc/\*.dll /dev/shm/.*#&\nln -sf /data/frmc/*.so /dev/shm/ 2>/dev/null || true\nln -sf /data/frmc/*.json /dev/shm/ 2>/dev/null || true#' /usr/local/bin/decrypt-and-verify.sh
fi
chown -R admin:admin /data/frmc /data/update_agent /data/backup /data/var_log /usb
chmod 755 /data/frmc /data/update_agent /data/backup /data/var_log /usb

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
mkdir -p /etc/polkit-1/rules.d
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
admin ALL=(ALL) NOPASSWD: /usr/sbin/cryptsetup status frmc_data, /sbin/cryptsetup status frmc_data, /usr/bin/ss -tlnp, /bin/ss -tlnp, /usr/bin/test -f /etc/sudoers.d/020-frmc-scripts, /usr/bin/test -f /etc/polkit-1/rules.d/50-frmc-timedate.rules
SUDEOF
visudo -cf /tmp/020-frmc-scripts
mv /tmp/020-frmc-scripts /etc/sudoers.d/020-frmc-scripts
chown root:root /etc/sudoers.d/020-frmc-scripts
chmod 0440 /etc/sudoers.d/020-frmc-scripts

mkfs.ext4 -F -L ROOTFS /dev/nvme0n1p2
FMTEOF
echo '$SudoPass' | sudo -S -p '' bash /tmp/frmc_full_part.sh
"@
$PartitionCmd = $PartitionCmd -replace "`r`n", "`n"

ssh -o StrictHostKeyChecking=no admin@$BoardIP "$PartitionCmd"
if ($LASTEXITCODE -ne 0) { Write-Error "Failed to partition or encrypt NVMe SSD on the board." }
Write-Host ">>> SSD Partitioned: /dev/nvme0n1p1 (32GB Encrypted Data) + /dev/nvme0n1p2 (~90GB OS Root)!" -ForegroundColor Green

# 4. Clone Operating System to NVMe SSD Rootfs
Write-Host "`n[4/7] Transferring Linux OS Rootfs to 128GB NVMe SSD (/dev/nvme0n1p2)..." -ForegroundColor Yellow
$CloneCmd = @"
cat << 'CLONEEOF' > /tmp/frmc_full_clone.sh
#!/bin/bash
set -e
trap 'rm -f /tmp/frmc_full_clone.sh' EXIT
mkdir -p /mnt/ssd_root
mount /dev/nvme0n1p2 /mnt/ssd_root
rsync -aAX --exclude='/dev/*' --exclude='/proc/*' --exclude='/sys/*' --exclude='/tmp/*' --exclude='/run/*' --exclude='/mnt/*' --exclude='/media/*' --exclude='/usb/*' --exclude='/lost+found' --exclude='/data/*' --exclude='/boot/firmware/*' / /mnt/ssd_root/
mkdir -p /mnt/ssd_root/dev /mnt/ssd_root/proc /mnt/ssd_root/sys /mnt/ssd_root/tmp /mnt/ssd_root/run /mnt/ssd_root/mnt /mnt/ssd_root/media /mnt/ssd_root/usb /mnt/ssd_root/data /mnt/ssd_root/boot/firmware
chown admin:admin /mnt/ssd_root/usb
chmod 1777 /mnt/ssd_root/tmp

sed -i 's|PARTUUID=[^[:space:]]*-02|/dev/nvme0n1p2|g; s|/dev/mmcblk0p2|/dev/nvme0n1p2|g' /mnt/ssd_root/etc/fstab
if [ -f /boot/firmware/cmdline.txt ]; then
    sed -i 's|root=PARTUUID=[^[:space:]]*|root=/dev/nvme0n1p2|g; s|root=/dev/mmcblk0p2|root=/dev/nvme0n1p2|g' /boot/firmware/cmdline.txt
elif [ -f /boot/cmdline.txt ]; then
    sed -i 's|root=PARTUUID=[^[:space:]]*|root=/dev/nvme0n1p2|g; s|root=/dev/mmcblk0p2|root=/dev/nvme0n1p2|g' /boot/cmdline.txt
fi

sync
umount /mnt/ssd_root
CLONEEOF
echo '$SudoPass' | sudo -S -p '' bash /tmp/frmc_full_clone.sh
"@
$CloneCmd = $CloneCmd -replace "`r`n", "`n"

ssh -o StrictHostKeyChecking=no admin@$BoardIP "$CloneCmd"
if ($LASTEXITCODE -ne 0) { Write-Error "Failed to clone OS rootfs to NVMe SSD." }
Write-Host ">>> Operating System Successfully Transferred to High-Speed NVMe SSD!" -ForegroundColor Green

try {
    # 5. Sign License & Encrypt Application + UpdateAgent Binaries
    Write-Host "`n[5/7] Signing License & Encrypting FRMC + UpdateAgent for Serial $BoardSerial..." -ForegroundColor Yellow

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
    if ($LASTEXITCODE -ne 0) { Write-Error "OpenSSL FRMC binary signing failed." }
    openssl enc -aes-256-cbc -salt -pbkdf2 -in "$BinPath" -out "$BinEncPath" -pass "pass:$LuksKey"
    if ($LASTEXITCODE -ne 0) { Write-Error "OpenSSL FRMC AES-256 encryption failed." }

    openssl dgst -sha256 -sign "$PrivKey" -out "$AgentSigPath" "$AgentBinPath"
    if ($LASTEXITCODE -ne 0) { Write-Error "OpenSSL UpdateAgent signing failed." }
    openssl enc -aes-256-cbc -salt -pbkdf2 -in "$AgentBinPath" -out "$AgentEncPath" -pass "pass:$LuksKey"
    if ($LASTEXITCODE -ne 0) { Write-Error "OpenSSL UpdateAgent AES-256 encryption failed." }

    Write-Host ">>> Cryptographic Signatures & AES-256 Encryption Complete (FRMC + UpdateAgent)!" -ForegroundColor Green

    # 6. Deploy Encrypted Assets to /data/frmc/ and /data/update_agent/
    Write-Host "`n[6/7] Uploading Secure Applications to /data/frmc/ and /data/update_agent/..." -ForegroundColor Yellow
    scp -o StrictHostKeyChecking=no "$LicenseJsonPath" "$LicenseSigPath" "$BinEncPath" "$BinSigPath" admin@${BoardIP}:/data/frmc/
    if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of encrypted FRMC assets failed." }
    scp -o StrictHostKeyChecking=no "$DllDir\*.dll" admin@${BoardIP}:/data/frmc/
    if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of FRMC DLL files failed." }
    if (Test-Path "$DllDir\*.so") {
        scp -o StrictHostKeyChecking=no "$DllDir\*.so" admin@${BoardIP}:/data/frmc/
        if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of FRMC .so files failed." }
    }
    if (Test-Path "$DllDir\*.json") {
        scp -o StrictHostKeyChecking=no "$DllDir\*.json" admin@${BoardIP}:/data/frmc/
        if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of FRMC .json files failed." }
    }
    if (Test-Path "$DllDir\*.pfx") {
        scp -o StrictHostKeyChecking=no "$DllDir\*.pfx" admin@${BoardIP}:/data/frmc/
        if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of FRMC .pfx files failed." }
    }
    foreach ($SubDir in @("Config", "Scripts")) {
        $SubPath = Join-Path $DllDir $SubDir
        if (Test-Path $SubPath) {
            scp -r -o StrictHostKeyChecking=no "$SubPath" admin@${BoardIP}:/data/frmc/
            if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of $SubDir failed." }
        }
    }

    scp -o StrictHostKeyChecking=no "$AgentEncPath" "$AgentSigPath" admin@${BoardIP}:/data/update_agent/
    if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of encrypted UpdateAgent assets failed." }
    scp -o StrictHostKeyChecking=no "$AgentDir\*.dll" admin@${BoardIP}:/data/update_agent/
    if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of UpdateAgent DLL files failed." }
    if (Test-Path "$AgentDir\*.so") {
        scp -o StrictHostKeyChecking=no "$AgentDir\*.so" admin@${BoardIP}:/data/update_agent/
        if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of UpdateAgent .so files failed." }
    }
    if (Test-Path "$AgentDir\*.json") {
        scp -o StrictHostKeyChecking=no "$AgentDir\*.json" admin@${BoardIP}:/data/update_agent/
        if ($LASTEXITCODE -ne 0) { Write-Error "SCP transfer of UpdateAgent .json files failed." }
    }

    $PostDeployCmd = @"
cat << 'PDEOF' > /tmp/frmc_post.sh
#!/bin/bash
set -e
trap 'rm -f /tmp/frmc_post.sh' EXIT
if [ -f /data/frmc/appsettings.json ]; then
    sed -i -E 's|\x22PortName\x22[[:space:]]*:[[:space:]]*\x22com[^\x22]*\x22|\x22PortName\x22: \x22/dev/ttyUSB0\x22|gI' /data/frmc/appsettings.json
fi
if [ -d /data/frmc/Scripts ]; then
    sed -i 's/\r$//' /data/frmc/Scripts/*.sh 2>/dev/null || true
    chmod +x /data/frmc/Scripts/*.sh 2>/dev/null || true
fi
chown -R admin:admin /data/frmc /data/update_agent /data/backup /usb
chmod 755 /data/frmc /data/update_agent /data/backup /usb
PDEOF
echo '$SudoPass' | sudo -S -p '' bash /tmp/frmc_post.sh
"@
    $PostDeployCmd = $PostDeployCmd -replace "`r`n", "`n"
    ssh -o StrictHostKeyChecking=no admin@$BoardIP "$PostDeployCmd"
    if ($LASTEXITCODE -ne 0) { Write-Error "Failed to finalize permissions on /data/frmc and /data/update_agent." }
    Write-Host ">>> Both FRMC & UpdateAgent Deployed to Encrypted Storage!" -ForegroundColor Green
}
finally {
    foreach ($TmpFile in @($LicenseJsonPath, $LicenseSigPath, $BinSigPath, $BinEncPath, $AgentSigPath, $AgentEncPath)) {
        if (Test-Path $TmpFile) { Remove-Item -Force $TmpFile }
    }
}

# 7. Reboot Board & Verify Full SSD Execution
Write-Host "`n[7/7] Rebooting Board and Verifying Live NVMe SSD OS & Services..." -ForegroundColor Yellow
$ErrorActionPreference = "Continue"
ssh -o StrictHostKeyChecking=no admin@$BoardIP "echo '$SudoPass' | sudo -S -p '' reboot" *> $null
$ErrorActionPreference = $prevEap
Start-Sleep -Seconds 15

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
Start-Sleep -Seconds 5

# Verify root filesystem is now running from NVMe SSD
$RootDiskCheck = ssh -o StrictHostKeyChecking=no admin@$BoardIP "df -h / | tail -n 1"
Write-Host "`nRoot Filesystem Mount:" -ForegroundColor Cyan
Write-Host "$RootDiskCheck" -ForegroundColor Green

# Verify /data is mounted on encrypted NVMe partition
$DataDiskCheck = ssh -o StrictHostKeyChecking=no admin@$BoardIP "df -h /data | tail -n 1"
Write-Host "`nEncrypted Data Mount:" -ForegroundColor Cyan
Write-Host "$DataDiskCheck" -ForegroundColor Green

# Install persistent network service (frcm-network.service) directly onto booted NVMe OS
$NetSvcSetupCmd = "if [ -x /data/frmc/Scripts/setup_ip.sh ]; then echo '$SudoPass' | sudo -S -p '' /data/frmc/Scripts/setup_ip.sh setup_system; fi"
ssh -o StrictHostKeyChecking=no admin@$BoardIP "$NetSvcSetupCmd"
if ($LASTEXITCODE -ne 0) { Write-Error "Failed to install frcm-network.service via setup_ip.sh setup_system." }

# Verify frmc.service and update_agent.service are active and /opt/* copies are removed
$ServiceCheck = ssh -o StrictHostKeyChecking=no admin@$BoardIP "systemctl is-active --quiet frmc.service && systemctl is-active --quiet update_agent.service && systemctl list-unit-files | grep -q '^frcm-network.service' && [ ! -d /opt/frmc ] && [ ! -d /opt/update_agent ] && systemctl status frmc.service update_agent.service --no-pager | grep -E '●|Active:|Main PID:' && grep PortName /data/frmc/appsettings.json && echo 'OK: /opt/frmc and /opt/update_agent removed'"
if ($LASTEXITCODE -ne 0) { Write-Error "Failed to verify frmc.service / update_agent.service after reboot." }
Write-Host "`nService Status:" -ForegroundColor Cyan
Write-Host "$ServiceCheck" -ForegroundColor Green

Write-Host "`n==================================================================" -ForegroundColor Cyan
Write-Host "    [SUCCESS] BOARD IS 100% OPERATIONAL ON 128GB NVMe SSD!         " -ForegroundColor Green
Write-Host "==================================================================" -ForegroundColor Cyan
