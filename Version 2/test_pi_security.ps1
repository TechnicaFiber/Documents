# ==============================================================================
#   Sinnov8 FireRakshak (FRMC) - Live Raspberry Pi Security & Entropy QA Script
#   - Auto-detects V1 (eMMC /opt/*) vs V2 (Full-SSD + LUKS2 /data/*)
#   - Checks plaintext absence, .enc entropy > 7.0, Salted__ header, license,
#     in-RAM (/dev/shm) decrypt + RSA verify + ELF magic + wrong-key rejection,
#     active services, port 502, Scripts/*.sh LF + chmod +x, and USB udev setup
#   - Requires NO private keys on tester PC or Pi (uses /etc/frmc/keys/frmc_pubkey.pem)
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

$RemoteQaScript = @'
#!/bin/bash
set -u

SALT="__SALT__"
MIN_ENT="__MIN_ENTROPY__"
PUBKEY="/etc/frmc/keys/frmc_pubkey.pem"
TEST_DIR="/dev/shm/.frmc_qa_$$"
trap 'rm -rf "$TEST_DIR"' EXIT
mkdir -p "$TEST_DIR"

PASS_CNT=0
FAIL_CNT=0

pass() { echo "[PASS] $1"; PASS_CNT=$((PASS_CNT + 1)); }
fail() { echo "[FAIL] $1"; FAIL_CNT=$((FAIL_CNT + 1)); }

echo "=================================================================="
echo "  FRMC LIVE BOARD ENCRYPTION, ENTROPY & RUNTIME QA AUDIT"
echo "=================================================================="

# Detect V2 (/data/frmc) vs V1 (/opt/frmc)
if [ -d /data/frmc ] || [ -b /dev/nvme0n1p1 ]; then
    MODE="V2 (NVMe SSD + LUKS2)"
    FRMC_DIR="/data/frmc"
    AGENT_DIR="/data/update_agent"
else
    MODE="V1 (eMMC Only)"
    FRMC_DIR="/opt/frmc"
    AGENT_DIR="/opt/update_agent"
fi

SERIAL=$(grep -m1 "^Serial" /proc/cpuinfo | awk '{print $3}')
echo "Board Mode : $MODE"
echo "CPU Serial : ${SERIAL:-UNKNOWN}"
echo "FRMC Dir   : $FRMC_DIR"
echo "Agent Dir  : $AGENT_DIR"
echo "Min Entropy: > $MIN_ENT"
echo "------------------------------------------------------------------"

# 1. V2 Storage & LUKS2 Checks
if [ "$FRMC_DIR" = "/data/frmc" ]; then
    ROOT_SRC=$(findmnt -n -o SOURCE / 2>/dev/null || true)
    if echo "$ROOT_SRC" | grep -q "/dev/nvme0n1p2"; then
        pass "Root filesystem (/) is on NVMe SSD ($ROOT_SRC)"
    elif [ -n "$ROOT_SRC" ]; then
        echo "[INFO] Root filesystem (/) is on $ROOT_SRC (V1 eMMC OS + /data SSD layout)"
    else
        fail "Could not determine root filesystem source"
    fi

    DATA_SRC=$(findmnt -n -o SOURCE /data 2>/dev/null | sort -u | tr '\n' ' ' | sed 's/ *$//' || true)
    if [ "$DATA_SRC" = "/dev/mapper/frmc_data" ]; then
        pass "/data is mounted on encrypted LUKS mapper ($DATA_SRC)"
    else
        fail "/data is NOT mounted on /dev/mapper/frmc_data (got: ${DATA_SRC:-none})"
    fi

    if LUKS_INFO=$(sudo cryptsetup status frmc_data 2>/dev/null); then
        if echo "$LUKS_INFO" | grep -q "type:.*LUKS2" && echo "$LUKS_INFO" | grep -q "aes-xts-plain64"; then
            pass "LUKS2 AES-XTS encryption active on frmc_data"
        else
            fail "cryptsetup status frmc_data missing expected LUKS2 / aes-xts-plain64"
        fi
    else
        fail "Unable to verify cryptsetup status frmc_data"
    fi

    if [ ! -d /opt/frmc ] && [ ! -d /opt/update_agent ]; then
        pass "Unencrypted /opt/frmc and /opt/update_agent removed"
    else
        fail "Legacy /opt/frmc or /opt/update_agent directory still exists on V2 SSD board"
    fi
fi

# 2. Check no plaintext binaries, PDBs, or createdump on disk
LEAK_FOUND=0
for P in \
    "$FRMC_DIR/FireRakshak.FRMC.Host" \
    "$AGENT_DIR/FireRakshak.FRMC.UpdateAgent" \
    "$FRMC_DIR/createdump" \
    "$AGENT_DIR/createdump"; do
    if [ -f "$P" ]; then
        fail "Plaintext binary or dump tool left on disk: $P"
        LEAK_FOUND=1
    fi
done
if ls "$FRMC_DIR"/*.pdb "$AGENT_DIR"/*.pdb >/dev/null 2>&1; then
    fail "PDB debug files left on disk"
    LEAK_FOUND=1
fi
[ "$LEAK_FOUND" -eq 0 ] && pass "No plaintext executables, *.pdb, or createdump on disk"

# 3. Hardware License & RSA Signature Verification
if [ -f "$FRMC_DIR/license.json" ] && [ -f "$FRMC_DIR/license.sig" ]; then
    AUTH_SERIAL=$(grep -o '"AuthorizedSerial": "[^"]*' "$FRMC_DIR/license.json" | cut -d'"' -f4)
    if [ -n "$SERIAL" ] && [ "$SERIAL" = "$AUTH_SERIAL" ]; then
        pass "Hardware CPU serial matches license.json ($SERIAL)"
    else
        fail "Serial mismatch: CPU=$SERIAL vs License=$AUTH_SERIAL"
    fi
    if openssl dgst -sha256 -verify "$PUBKEY" -signature "$FRMC_DIR/license.sig" "$FRMC_DIR/license.json" >/dev/null 2>&1; then
        pass "License RSA-2048 signature verified OK"
    else
        fail "License RSA-2048 signature FAILED"
    fi
else
    fail "Missing $FRMC_DIR/license.json or license.sig"
fi

# 4. Entropy > 7.0, Salted__ header, In-RAM Decrypt, RSA Verify, Wrong-Key Reject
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
print(f'{h:.4f}|{salted}|{n}')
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
        DEC_ENT=$(python3 -c "import math,sys,collections; b=open(sys.argv[1],'rb').read(); n=len(b); print(f'{-sum((c/n)*math.log2(c/n) for c in collections.Counter(b).values()):.4f}')" "$DEC" 2>/dev/null || echo "N/A")
        if [ "$ELF_HEX" = "7f454c46" ]; then
            pass "$NAME in-RAM decrypt OK (ELF=0x$ELF_HEX, plaintext entropy=$DEC_ENT)"
        else
            fail "$NAME decrypted output is not a valid ELF binary (magic=0x$ELF_HEX)"
        fi
        if openssl dgst -sha256 -verify "$PUBKEY" -signature "$SIG" "$DEC" >/dev/null 2>&1; then
            pass "$NAME RSA-2048 signature verified OK"
        else
            fail "$NAME RSA-2048 signature verification FAILED"
        fi
    else
        fail "$NAME decryption with board hardware key FAILED"
    fi

    if openssl enc -d -aes-256-cbc -pbkdf2 -in "$ENC" -out "$DEC.bad" -pass "pass:wrong_key_test" 2>/dev/null; then
        fail "$NAME accepted wrong decryption key"
    else
        pass "$NAME rejected wrong decryption key"
    fi
    rm -f "$DEC" "$DEC.bad"
done

# 5. Live Services, Port 502, Scripts & USB Automount
for SVC in frmc.service update_agent.service; do
    if systemctl is-active --quiet "$SVC"; then
        pass "Service $SVC is active (running)"
    else
        fail "Service $SVC is NOT active"
    fi
done

if sudo ss -tlnp | grep -qE ':502\b.*FireRakshak'; then
    pass "Port 502 is actively listening under FireRakshak.FRMC.Host"
else
    fail "Port 502 is NOT listening under FireRakshak.FRMC.Host"
fi

if [ -d "$FRMC_DIR/Scripts" ]; then
    SCRIPT_ERR=0
    for S in "$FRMC_DIR/Scripts"/*.sh; do
        [ -e "$S" ] || continue
        if [ ! -x "$S" ]; then
            fail "Script not executable (+x missing): $S"
            SCRIPT_ERR=1
        fi
        if grep -q $'\r' "$S"; then
            fail "Script contains Windows CR (^M) line endings: $S"
            SCRIPT_ERR=1
        fi
    done
    [ "$SCRIPT_ERR" -eq 0 ] && pass "All Scripts/*.sh are executable with clean LF line endings"
fi

if [ -f /etc/udev/rules.d/99-frmc-usb.rules ] && [ -x /usr/local/bin/frmc-usb-mount.sh ] && [ -d /usb ]; then
    pass "USB automount udev rules and /usb directory configured"
else
    fail "USB automount configuration incomplete (/usb or 99-frmc-usb.rules missing)"
fi

echo "------------------------------------------------------------------"
echo "SUMMARY: PASSED=$PASS_CNT  FAILED=$FAIL_CNT"
echo "=================================================================="
[ "$FAIL_CNT" -eq 0 ]
'@

$RemoteQaScript = ($RemoteQaScript.Replace("__SALT__", $Salt).Replace("__MIN_ENTROPY__", $MinEntropy.ToString([Globalization.CultureInfo]::InvariantCulture))) -replace "`r`n", "`n"
$B64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($RemoteQaScript))

Write-Host "`nRunning FRMC Live Board QA Audit on $User@$BoardIP..." -ForegroundColor Cyan

$RemoteCmd = "echo $B64 | base64 -d > /tmp/frmc_qa.sh && bash /tmp/frmc_qa.sh; rc=`$?; rm -f /tmp/frmc_qa.sh; exit `$rc"

if ($SaveReport) {
    $ReportPath = Join-Path (Get-Location).Path ("QA_Pi_Report_{0}_{1}.txt" -f $BoardIP.Replace(".", "_"), (Get-Date -Format "yyyyMMdd_HHmmss"))
    $Output = ssh -t -o StrictHostKeyChecking=no "${User}@${BoardIP}" $RemoteCmd 2>&1
    $ExitCode = $LASTEXITCODE
    $Output | Tee-Object -FilePath $ReportPath
    Write-Host "`nReport saved to: $ReportPath" -ForegroundColor Yellow
} else {
    ssh -t -o StrictHostKeyChecking=no "${User}@${BoardIP}" $RemoteCmd
    $ExitCode = $LASTEXITCODE
}

if ($ExitCode -ne 0) {
    Write-Host "`n[RESULT] QA AUDIT FAILED (exit code $ExitCode)." -ForegroundColor Red
    exit $ExitCode
}
Write-Host "`n[RESULT] ALL LIVE BOARD QA CHECKS PASSED." -ForegroundColor Green
exit 0
