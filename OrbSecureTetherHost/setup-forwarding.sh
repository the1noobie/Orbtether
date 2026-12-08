#!/system/bin/sh
# Configure IPv4 forwarding/NAT for the SecureTether tunnel after tun0 exists.
# Run as root on the Orbic: WAN_IFACE=rmnet_data0 ./setup-forwarding.sh
set -eu

WAN_IFACE=${WAN_IFACE:-}
TUN_IFACE=${TUN_IFACE:-tun0}
TUN_CIDR=${TUN_CIDR:-10.77.0.0/30}
WAIT_SECONDS=${WAIT_SECONDS:-120}

if [ "$(id -u)" -ne 0 ]; then
    echo "Run this script as root." >&2
    exit 1
fi
if [ -z "$WAN_IFACE" ]; then
    echo "Set WAN_IFACE to the Orbic cellular data interface (for example rmnet_data0)." >&2
    exit 2
fi
if ! command -v iptables >/dev/null 2>&1; then
    echo "iptables is required but was not found." >&2
    exit 2
fi

# The host creates tun0 only after a client completes the Noise handshake.
waited=0
while ! ip link show "$TUN_IFACE" >/dev/null 2>&1; do
    if [ "$waited" -ge "$WAIT_SECONDS" ]; then
        echo "Timed out waiting for $TUN_IFACE. Start the host and connect a client first." >&2
        exit 1
    fi
    sleep 1
    waited=$((waited + 1))
done

# Enable IPv4 forwarding for this running system.
if [ -w /proc/sys/net/ipv4/ip_forward ]; then
    echo 1 > /proc/sys/net/ipv4/ip_forward
else
    echo "Cannot enable IPv4 forwarding via /proc/sys/net/ipv4/ip_forward." >&2
    exit 1
fi

add_filter_rule() {
    if ! iptables -C FORWARD "$@" >/dev/null 2>&1; then
        iptables -A FORWARD "$@"
    fi
}

add_nat_rule() {
    if ! iptables -t nat -C POSTROUTING "$@" >/dev/null 2>&1; then
        iptables -t nat -A POSTROUTING "$@"
    fi
}

add_filter_rule -i "$TUN_IFACE" -o "$WAN_IFACE" -s "$TUN_CIDR" -j ACCEPT
add_filter_rule -i "$WAN_IFACE" -o "$TUN_IFACE" -d "$TUN_CIDR" -m state --state RELATED,ESTABLISHED -j ACCEPT
add_nat_rule -s "$TUN_CIDR" -o "$WAN_IFACE" -j MASQUERADE

# Make the tunnel route explicit; fail rather than silently claiming setup worked.
ip route replace "$TUN_CIDR" dev "$TUN_IFACE"
echo "Forwarding configured: $TUN_IFACE ($TUN_CIDR) -> $WAN_IFACE"
echo "IPv6 forwarding is not configured by this script. The current host daemon is IPv4-only."
