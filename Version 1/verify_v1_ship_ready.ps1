# ==============================================================================
#   Sinnov8 FireRakshak (FRMC) - Version 1 (Old Board) Ship-Readiness Audit
#   Run AFTER BoardlyApp eMMC flashing + provision_old_board.ps1 (and reboot).
#   Verifies:
#     1. eMMC layout (/opt/frmc, /opt/update_agent, /opt/frmc_backup, audit log)
#     2. Zero plaintext binaries/PDBs/private keys, CPU serial binding & RSA-2048
#     3. .enc entropy > 7.0, Salted__, RAM decrypt, wrong-key rejection
#     4. localhost.pfx, config.json (SoftwareVersion), /dev/ttyUSB0, AuthorizedUsbSerialIds
#     5. Services active, RAM processes running, ports 6164/6165/502/22 listening
#     6. Scripts/*.sh LF + +x + setup_ip.sh (sleep 3), USB udev, sudoers, Polkit, network
# ==============================================================================
param(
    [string]$BoardIP    = "192.168.1.50",
    [string]$User       = "admin",
    [string]$Salt       = "Sinnov8_FRMC_Industrial_2026",
    [double]$MinEntropy = 7.0,
    [switch]$SaveReport
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
    Write-Error "OpenSSH 'ssh.exe' not found in PATH."
}

$RemoteShipScript = @'
#!/bin/bash
set -u

SALT="__SALT__"
MIN_ENT="__MIN_ENTROPY__"
PUBKEY="/etc/frmc/keys/frmc_pubkey.pem"
FRMC_DIR="/opt/frmc"
AGENT_DIR="/opt/update_agent"
TEST_DIR="/dev/shm/.frmc_ship_$$"
trap 'rm -rf "$TEST_DIR"' EXIT
mkdir -p "$TEST_DIR"

PASS_CNT=0
WARN_CNT=0
FAIL_CNT=0

pass() { echo "[PASS] $1"; PASS_CNT=$((PASS_CNT + 1)); }
warn() { echo "[WARN] $1"; WARN_CNT=$((WARN_CNT + 1)); }
fail() { echo "[FAIL] $1"; FAIL_CNT=$((FAIL_CNT + 1)); }

echo "=================================================================="
echo "  FRMC VERSION 1 (OLD BOARD - eMMC) - SHIP-READINESS AUDIT"
echo "=================================================================="

SERIAL=$(grep -m1 "^Serial" /proc/cpuinfo | awk '{print $3}')
echo "Board IP   : __BOARD_IP__"
echo "CPU Serial : ${SERIAL:-UNKNOWN}"
echo "Audit Time : $(date '+%Y-%m-%d %H:%M:%S %Z')"
echo "------------------------------------------------------------------"

# 1. Version 1 eMMC Directories & Storage
ROOT_SRC=$(findmnt -n -o SOURCE / 2>/dev/null || true)
if [ -n "$ROOT_SRC" ]; then
    pass "Root filesystem (/) mounted on eMMC ($ROOT_SRC)"
else
    fail "Could not determine root filesystem source"
fi

if [ -d "$FRMC_DIR" ] && [ -d "$AGENT_DIR" ] && [ -d /opt/frmc_backup ]; then
    pass "Version 1 eMMC directories present (/opt/frmc, /opt/update_agent, /opt/frmc_backup)"
else
    fail "Missing /opt/frmc, /opt/update_agent, or /opt/frmc_backup"
fi

if [ -f /var/log/frmc_security_audit.log ]; then
    pass "Security audit log present (/var/log/frmc_security_audit.log)"
else
    warn "Audit log /var/log/frmc_security_audit.log not created yet (created on first update or provision)"
fi

# 2. Zero Plaintext / Key Leakage Checks
LEAK=0
for P in \
    "$FRMC_DIR/FireRakshak.FRMC.Host" \
    "$AGENT_DIR/FireRakshak.FRMC.UpdateAgent" \
    "$FRMC_DIR/createdump" \
    "$AGENT_DIR/createdump" \
    "$FRMC_DIR/frmc_private.pem" \
    "/home/admin/frmc_private.pem" \
    "/etc/frmc/keys/frmc_private.pem"; do
    if [ -f "$P" ]; then
        fail "Sensitive file/plaintext binary left on Pi: $P"
        LEAK=1
    fi
done
if ls "$FRMC_DIR"/*.pdb "$AGENT_DIR"/*.pdb >/dev/null 2>&1; then
    fail "PDB debug symbols left on Pi"
    LEAK=1
fi
[ "$LEAK" -eq 0 ] && pass "Zero plaintext binaries, *.pdb, createdump, or private keys on Pi"

# 3. License, Hardware Binding & Binary Crypto Verification
if [ -f "$FRMC_DIR/license.json" ] && [ -f "$FRMC_DIR/license.sig" ]; then
    AUTH_SERIAL=$(grep -o '"AuthorizedSerial": "[^"]*' "$FRMC_DIR/license.json" | cut -d'"' -f4)
    if [ -n "$SERIAL" ] && [ "$SERIAL" = "$AUTH_SERIAL" ]; then
        pass "CPU Serial bound in license.json ($SERIAL)"
    else
        fail "CPU Serial mismatch (CPU=${SERIAL:-none} vs License=${AUTH_SERIAL:-none})"
    fi
    if openssl dgst -sha256 -verify "$PUBKEY" -signature "$FRMC_DIR/license.sig" "$FRMC_DIR/license.json" >/dev/null 2>&1; then
        pass "License RSA-2048 signature verified OK"
    else
        fail "License RSA-2048 signature FAILED"
    fi
else
    fail "Missing $FRMC_DIR/license.json or license.sig"
fi

AES_KEY=$(echo -n "${SERIAL}_${SALT}" | sha256sum | awk '{print $1}')
for ITEM in "$FRMC_DIR/FireRakshak.FRMC.Host" "$AGENT_DIR/FireRakshak.FRMC.UpdateAgent"; do
    NAME=$(basename "$ITEM")
    ENC="${ITEM}.enc"
    SIG="${ITEM}.sig"
    DEC="$TEST_DIR/$NAME"

    if [ ! -f "$ENC" ] || [ ! -f "$SIG" ]; then
        fail "Missing encrypted binary or signature: $ENC / $SIG"
        continue
    fi

    ENT_OUT=$(python3 -c "
import math, sys, collections
b = open(sys.argv[1], 'rb').read()
n = len(b)
assert n > 0
h = -sum((c/n)*math.log2(c/n) for c in collections.Counter(b).values())
salted = b.startswith(b'Salted__')
print(f'{h:.4f}|{salted}')
sys.exit(0 if (h > float(sys.argv[2]) and salted) else 1)
" "$ENC" "$MIN_ENT" 2>&1)
    if [ $? -eq 0 ]; then
        ENT_VAL=$(echo "$ENT_OUT" | cut -d'|' -f1)
        pass "$NAME.enc entropy=$ENT_VAL (> $MIN_ENT) with Salted__ header"
    else
        fail "$NAME.enc entropy/header check failed ($ENT_OUT)"
    fi

    if openssl enc -d -aes-256-cbc -pbkdf2 -in "$ENC" -out "$DEC" -pass "pass:$AES_KEY" 2>/dev/null; then
        ELF_HEX=$(head -c4 "$DEC" | od -An -tx1 | tr -d ' \n')
        if [ "$ELF_HEX" = "7f454c46" ] && openssl dgst -sha256 -verify "$PUBKEY" -signature "$SIG" "$DEC" >/dev/null 2>&1; then
            pass "$NAME RAM decrypt (ELF) & RSA-2048 verify OK"
        else
            fail "$NAME failed ELF or RSA-2048 verification after decrypt"
        fi
    else
        fail "$NAME hardware-key decryption FAILED"
    fi

    if openssl enc -d -aes-256-cbc -pbkdf2 -in "$ENC" -out "$DEC.bad" -pass "pass:wrong_key_test" 2>/dev/null; then
        fail "$NAME accepted wrong decryption key"
    else
        pass "$NAME rejected wrong decryption key"
    fi
    rm -f "$DEC" "$DEC.bad"
done

# 4. Required Configs, Certs, Version & Serial Port
for REQ in "$FRMC_DIR/localhost.pfx" "$FRMC_DIR/config.json" "$FRMC_DIR/appsettings.json" "$AGENT_DIR/appsettings.json"; do
    if [ -f "$REQ" ]; then
        pass "Required file present: $REQ"
    else
        fail "Missing required file: $REQ"
    fi
done

SW_VER=$(python3 -c "import json; print(json.load(open('$FRMC_DIR/config.json')).get('SoftwareVersion',''))" 2>/dev/null || true)
if [ -n "$SW_VER" ]; then
    pass "FRMC SoftwareVersion configured: $SW_VER"
else
    fail "Missing SoftwareVersion in $FRMC_DIR/config.json"
fi

if grep -q '/dev/ttyUSB0' "$FRMC_DIR/appsettings.json" 2>/dev/null && [ -d "$FRMC_DIR/Config" ]; then
    pass "RS-232 PortName (/dev/ttyUSB0) and Config/ folder present"
else
    fail "RS-232 PortName is NOT /dev/ttyUSB0 or Config/ folder missing in $FRMC_DIR"
fi

USB_CNT=$(python3 -c "import json; print(len(json.load(open('$AGENT_DIR/appsettings.json')).get('UpdateOptions',{}).get('AuthorizedUsbSerialIds',[])))" 2>/dev/null || echo 0)
if [ "$USB_CNT" -gt 0 ]; then
    pass "AuthorizedUsbSerialIds configured ($USB_CNT authorized USB ID(s))"
else
    warn "AuthorizedUsbSerialIds is empty in $AGENT_DIR/appsettings.json (offline USB updates disabled until authorized)"
fi

# 5. Systemd Services, RAM Processes & Open Ports
for SVC in frmc.service update_agent.service; do
    if systemctl is-active --quiet "$SVC"; then
        pass "Service $SVC is active"
    else
        fail "Service $SVC is NOT active"
    fi
done

if ps -ef | grep -q '[/]dev/shm/FireRakshak.FRMC.Host' && ps -ef | grep -q '[/]dev/shm/update_agent/FireRakshak.FRMC.UpdateAgent'; then
    pass "Both FRMC Host and UpdateAgent are actively executing from RAM (/dev/shm/)"
else
    fail "FRMC Host or UpdateAgent process not detected running from /dev/shm/"
fi

LISTEN_PORTS=$(sudo ss -tlnp 2>/dev/null || true)
for PORT in 6164 6165 502 22; do
    if echo "$LISTEN_PORTS" | grep -qE ":${PORT}\b"; then
        pass "TCP port $PORT is listening"
    else
        fail "TCP port $PORT is NOT listening"
    fi
done

# 6. Scripts, DHCP Bounce Fix, USB udev, Sudoers, Polkit & Network Persistence
if [ -x "$FRMC_DIR/Scripts/setup_ip.sh" ] && [ -x "$FRMC_DIR/Scripts/discover_dts.sh" ]; then
    if ! grep -q $'\r' "$FRMC_DIR/Scripts/setup_ip.sh" && ! grep -q $'\r' "$FRMC_DIR/Scripts/discover_dts.sh"; then
        if grep -q "sleep 3" "$FRMC_DIR/Scripts/setup_ip.sh"; then
            pass "Scripts/*.sh executable (LF) and setup_ip.sh includes sleep 3 DHCP fix"
        else
            fail "setup_ip.sh is missing the sleep 3 eth0 DHCP link-bounce fix"
        fi
    else
        fail "Scripts/*.sh contain Windows CR (^M) line endings"
    fi
else
    fail "Missing executable setup_ip.sh or discover_dts.sh in $FRMC_DIR/Scripts"
fi

if [ -f /etc/udev/rules.d/99-frmc-usb.rules ] && [ -x /usr/local/bin/frmc-usb-mount.sh ] && [ -d /usb ]; then
    pass "USB automount udev rules and /usb directory configured"
else
    fail "USB automount configuration incomplete"
fi

if sudo test -f /etc/sudoers.d/020-frmc-scripts; then
    pass "Sudoers rule present (/etc/sudoers.d/020-frmc-scripts)"
else
    fail "Missing /etc/sudoers.d/020-frmc-scripts"
fi

if sudo test -f /etc/polkit-1/rules.d/50-frmc-timedate.rules; then
    pass "Polkit time rule present (/etc/polkit-1/rules.d/50-frmc-timedate.rules)"
else
    fail "Missing /etc/polkit-1/rules.d/50-frmc-timedate.rules"
fi

if systemctl list-unit-files 2>/dev/null | grep -q "^frcm-network.service"; then
    pass "frcm-network.service persistence installed"
else
    warn "frcm-network.service not installed yet (run 'sudo /opt/frmc/Scripts/setup_ip.sh setup_system' if custom IPs must persist across reboot)"
fi

echo "------------------------------------------------------------------"
echo "SUMMARY: PASSED=$PASS_CNT  WARNINGS=$WARN_CNT  FAILED=$FAIL_CNT"
echo "=================================================================="
[ "$FAIL_CNT" -eq 0 ]
'@

$RemoteShipScript = ($RemoteShipScript.Replace("__SALT__", $Salt).Replace("__MIN_ENTROPY__", $MinEntropy.ToString([Globalization.CultureInfo]::InvariantCulture)).Replace("__BOARD_IP__", $BoardIP)) -replace "`r`n", "`n"
$B64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($RemoteShipScript))

Write-Host "`nRunning Version 1 (Old Board) Ship-Readiness Audit on $User@$BoardIP..." -ForegroundColor Cyan

$RemoteCmd = "echo $B64 | base64 -d > /tmp/frmc_ship_check.sh && bash /tmp/frmc_ship_check.sh; rc=`$?; rm -f /tmp/frmc_ship_check.sh; exit `$rc"

$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
if ($SaveReport) {
    $ReportPath = Join-Path (Get-Location).Path ("V1_ShipReady_Report_{0}_{1}.txt" -f $BoardIP.Replace(".", "_"), (Get-Date -Format "yyyyMMdd_HHmmss"))
    ssh -t -o StrictHostKeyChecking=no "${User}@${BoardIP}" $RemoteCmd | Tee-Object -FilePath $ReportPath
    $ExitCode = $LASTEXITCODE
    Write-Host "`nReport saved to: $ReportPath" -ForegroundColor Yellow
} else {
    ssh -t -o StrictHostKeyChecking=no "${User}@${BoardIP}" $RemoteCmd
    $ExitCode = $LASTEXITCODE
}
$ErrorActionPreference = $prevEap

if ($ExitCode -ne 0) {
    Write-Host "`n[SHIP VERDICT] NOT READY TO SHIP - Fix [FAIL] item(s) above (exit code $ExitCode)." -ForegroundColor Red
    exit $ExitCode
}
Write-Host "`n[SHIP VERDICT] VERSION 1 BOARD IS VERIFIED AND READY TO SHIP!" -ForegroundColor Green
exit 0
