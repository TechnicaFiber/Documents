#!/bin/bash
# ==============================================================================
# discover_dts.sh - Dynamic Layer-2 DTS Hardware Discovery (Zero Hardcoding)
#
# Runs on Linux (Raspberry Pi CM4 / Netra host).
# Prioritizes dedicated sensor ports (eth1) and verifies that TCP port 3000
# is OPEN before confirming a genuine DTS device.
# ==============================================================================

set -o pipefail

# Clean up any leftover temporary .250 probe aliases across all interfaces
cleanup_stale_aliases() {
    for iface in /sys/class/net/*; do
        local dev
        dev=$(basename "$iface")
        [[ "$dev" =~ ^(lo|docker.*|veth.*|br-.*|virbr.*|wlan.*|wlp.*|bond.*)$ ]] && continue
        for stale_ip in $(ip -4 addr show dev "$dev" 2>/dev/null | awk '/inet 192\.168\..*\.250\// {print $2}'); do
            ip addr del "$stale_ip" dev "$dev" >/dev/null 2>&1 || true
        done
    done
}

# Clean stale aliases before scanning
cleanup_stale_aliases

scan_interface() {
    local IFACE="$1"
    [ -z "$IFACE" ] && return 1

    ip link set "$IFACE" up >/dev/null 2>&1
    sleep 0.2

    local HOST_MAC
    HOST_MAC=$(cat "/sys/class/net/$IFACE/address" 2>/dev/null | tr '[:upper:]' '[:lower:]')
    [ -z "$HOST_MAC" ] && return 1

    local SUBNETS=("192.168.20" "192.168.24" "192.168.33" "192.168.0" "192.168.1" "192.168.10" "192.168.100" "192.168.2")
    
    local EXISTING_IP
    EXISTING_IP=$(ip -4 addr show dev "$IFACE" 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1 | head -n1)
    if [ -n "$EXISTING_IP" ]; then
        local LOCAL_SUB
        LOCAL_SUB=$(echo "$EXISTING_IP" | cut -d. -f1-3)
        if [[ ! " ${SUBNETS[*]} " =~ " ${LOCAL_SUB} " ]]; then
            SUBNETS+=("$LOCAL_SUB")
        fi
    fi

    local DISCOVERED_IP=""
    local DISCOVERED_MAC=""
    local ACTIVE_ALIAS_IP=""

    for sub in "${SUBNETS[@]}"; do
        local ALIAS_IP="$sub.250"
        local ADDED_ALIAS=0

        if ! ip -4 addr show dev "$IFACE" | grep -q "$sub\."; then
            if ip addr add "$ALIAS_IP/24" dev "$IFACE" >/dev/null 2>&1; then
                ADDED_ALIAS=1
            fi
        else
            ALIAS_IP=$(ip -4 addr show dev "$IFACE" | awk "/inet $sub\./ {print \$2}" | cut -d/ -f1 | head -n1)
        fi

        # Probe priority DTS host IPs
        local PRIORITY_HOSTS=(14 12 11 1 2 10 20 24 33 50 100 200 254)
        for h in "${PRIORITY_HOSTS[@]}"; do
            local TARGET="$sub.$h"
            local ARP_OUT
            ARP_OUT=$(arping -c 1 -w 1 -I "$IFACE" -s "$ALIAS_IP" "$TARGET" 2>/dev/null || true)

            if echo "$ARP_OUT" | grep -qi "reply from"; then
                # Device answered ARP; verify TCP port 3000 is open (genuine DTS requirement)
                if nc -z -w 2 "$TARGET" 3000 >/dev/null 2>&1; then
                    DISCOVERED_IP="$TARGET"
                    DISCOVERED_MAC=$(echo "$ARP_OUT" | grep -oE "([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}" | head -n1 | tr '[:lower:]' '[:upper:]')
                    ACTIVE_ALIAS_IP="$ALIAS_IP"
                    break 2
                fi
            fi
        done

        # If priority hosts didn't match, sweep subnet
        if [ -z "$DISCOVERED_IP" ]; then
            for h in $(seq 1 254); do
                arping -c 1 -w 1 -I "$IFACE" -s "$ALIAS_IP" "$sub.$h" >/dev/null 2>&1 &
                if (( h % 32 == 0 )); then
                    sleep 0.1
                fi
            done
            sleep 1

            for neigh_ip in $(ip neigh show dev "$IFACE" 2>/dev/null | grep "^$sub\." | grep -v "FAILED" | grep -vi "$HOST_MAC" | awk '{print $1}'); do
                if nc -z -w 2 "$neigh_ip" 3000 >/dev/null 2>&1; then
                    DISCOVERED_IP="$neigh_ip"
                    DISCOVERED_MAC=$(ip neigh show dev "$IFACE" | grep "^$neigh_ip " | awk '{print $5}' | tr '[:lower:]' '[:upper:]')
                    ACTIVE_ALIAS_IP="$ALIAS_IP"
                    break 2
                fi
            done
        fi

        # Clean up temporary alias if no genuine DTS found on this subnet
        if [ "$ADDED_ALIAS" -eq 1 ] && [ -z "$DISCOVERED_IP" ]; then
            ip addr del "$ALIAS_IP/24" dev "$IFACE" >/dev/null 2>&1 || true
        fi
    done

    # If genuine DTS found with open port 3000, report SUCCESS
    if [ -n "$DISCOVERED_IP" ] && [ -n "$DISCOVERED_MAC" ]; then
        echo "SUCCESS|$DISCOVERED_IP|$DISCOVERED_MAC|OPEN|$IFACE"
        return 0
    fi

    # Clean up any alias left on this interface
    if [ -n "$ACTIVE_ALIAS_IP" ]; then
        ip addr del "$ACTIVE_ALIAS_IP/24" dev "$IFACE" >/dev/null 2>&1 || true
    fi

    return 1
}

# Main entry point
SPECIFIED_IFACE="$1"
if [ -n "$SPECIFIED_IFACE" ]; then
    if scan_interface "$SPECIFIED_IFACE"; then
        exit 0
    else
        echo "FAILED|No DTS device responded on interface $SPECIFIED_IFACE"
        exit 1
    fi
fi

# Detect active interfaces
# Dedicated sensor port (eth1) is scanned FIRST
# Management port (eth0) is scanned LAST
CANDIDATES=()
for iface_path in /sys/class/net/*; do
    iface=$(basename "$iface_path")
    [[ "$iface" =~ ^(lo|docker.*|veth.*|br-.*|virbr.*|wlan.*|wlp.*|bond.*)$ ]] && continue

    if [ -f "$iface_path/carrier" ] && [ "$(cat "$iface_path/carrier" 2>/dev/null)" = "1" ]; then
        if [ "$iface" != "eth0" ]; then
            CANDIDATES=("$iface" "${CANDIDATES[@]}")
        else
            CANDIDATES+=("$iface")
        fi
    fi
done

if [ ${#CANDIDATES[@]} -eq 0 ]; then
    for iface_path in /sys/class/net/*; do
        iface=$(basename "$iface_path")
        [[ "$iface" =~ ^(lo|docker.*|veth.*|br-.*|virbr.*|wlan.*|wlp.*|bond.*)$ ]] && continue
        [ "$(cat "$iface_path/operstate" 2>/dev/null)" = "up" ] && CANDIDATES+=("$iface")
    done
fi

if [ ${#CANDIDATES[@]} -eq 0 ]; then
    echo "FAILED|No physical Ethernet adapter with active link found"
    exit 1
fi

for target in "${CANDIDATES[@]}"; do
    if scan_interface "$target"; then
        exit 0
    fi
done

echo "FAILED|No DTS device responded on tested interfaces: ${CANDIDATES[*]}"
exit 1
