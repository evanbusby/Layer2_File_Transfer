#!/bin/bash
# Put a wireless adapter in monitor mode on the L2FT channel.
#   sudo scripts/setup-monitor.sh wlan1 [channel]    (default channel 6)
#   sudo scripts/setup-monitor.sh wlan1 off          (back to managed mode)
set -e
IFACE=${1:?usage: $0 <iface> [channel|off]}
CHANNEL=${2:-6}

if [ "$CHANNEL" = "off" ]; then
    ip link set "$IFACE" down
    iwconfig "$IFACE" mode managed
    ip link set "$IFACE" up
    nmcli device set "$IFACE" managed yes 2>/dev/null || true
    echo "$IFACE back in managed mode"
    exit 0
fi

# stop NetworkManager from reconfiguring the adapter
nmcli device set "$IFACE" managed no 2>/dev/null || true
ip link set "$IFACE" down
iwconfig "$IFACE" mode monitor
ip link set "$IFACE" up
iwconfig "$IFACE" channel "$CHANNEL"
iwconfig "$IFACE"
