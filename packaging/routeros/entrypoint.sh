#!/bin/sh
set -eu

CONFIG_DIR="${HYPHA_CONFIG_DIR:-/config}"
export HYPHA_PLATFORM_HINT=routeros
export HYPHA_CONFIG="${HYPHA_CONFIG:-${CONFIG_DIR}/node.toml}"
export HYPHA_SOCKET="${HYPHA_SOCKET:-/run/hypha/hypha.sock}"
mkdir -p "$(dirname "$HYPHA_CONFIG")" "$(dirname "$HYPHA_SOCKET")" /dev/net

if [ ! -c /dev/net/tun ]; then
    mknod /dev/net/tun c 10 200 || { echo '[hypha-container] Cannot create /dev/net/tun; grant the container TUN access.' >&2; exit 1; }
fi

if [ ! -f "$HYPHA_CONFIG" ]; then
    if [ -z "${HYPHA_JOIN_TOKEN:-}" ]; then
        echo "[hypha-container] Mount $HYPHA_CONFIG or provide HYPHA_JOIN_TOKEN." >&2
        exit 1
    fi
    echo '[hypha-container] Joining the mesh.'
    set -- /usr/local/bin/hyphactl join "$HYPHA_JOIN_TOKEN"
    if [ -n "${HYPHA_NODE_NAME:-}" ]; then set -- "$@" --name "$HYPHA_NODE_NAME"; fi
    if [ -n "${HYPHA_DOMAIN:-}" ]; then set -- "$@" --domain "$HYPHA_DOMAIN"; fi
    if [ -n "${HYPHA_TCP_FALLBACK:-}" ]; then set -- "$@" --tcp-fallback "$HYPHA_TCP_FALLBACK"; fi
    "$@"
fi

if [ "${HYPHA_MASQUERADE:-0}" = 1 ]; then
    mesh_cidr=$(awk -F '"' '/^[[:space:]]*cidr[[:space:]]*=/ { print $2; exit }' "$HYPHA_CONFIG")
    egress="${HYPHA_EGRESS_IFACE:-eth0}"
    if ! command -v iptables >/dev/null 2>&1 || [ -z "$mesh_cidr" ]; then
        echo '[hypha-container] Container NAT requested but iptables or the mesh CIDR is unavailable; configure NAT on the router.' >&2
    elif iptables -t nat -C POSTROUTING -s "$mesh_cidr" -o "$egress" -j MASQUERADE 2>/dev/null ||
         iptables -t nat -A POSTROUTING -s "$mesh_cidr" -o "$egress" -j MASQUERADE; then
        echo "[hypha-container] Container NAT enabled: $mesh_cidr via $egress."
    else
        echo '[hypha-container] Container NAT could not be enabled; configure NAT on the router.' >&2
    fi
else
    echo '[hypha-container] Container NAT disabled; forwarding and masquerade are managed by RouterOS.'
fi

if [ -n "${HYPHA_ADVERTISE_ROUTES:-}" ] || [ "${HYPHA_ADVERTISE_EXIT_NODE:-0}" = 1 ]; then
    if ! (echo 1 > /proc/sys/net/ipv4/ip_forward) 2>/dev/null && ! sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1; then
        echo '[hypha-container] Could not enable IPv4 forwarding in this container.' >&2
    fi
fi

set -- /usr/local/bin/hyphad --config "$HYPHA_CONFIG" --socket "$HYPHA_SOCKET"
if [ -n "${HYPHA_ADVERTISE_ROUTES:-}" ]; then set -- "$@" --advertise-routes "$HYPHA_ADVERTISE_ROUTES"; fi
if [ "${HYPHA_ACCEPT_ROUTES:-0}" = 1 ]; then set -- "$@" --accept-routes; fi
if [ "${HYPHA_ADVERTISE_EXIT_NODE:-0}" = 1 ]; then set -- "$@" --advertise-exit-node; fi
if [ -n "${HYPHA_EXIT_NODE:-}" ]; then set -- "$@" --exit-node "$HYPHA_EXIT_NODE"; fi
if [ -n "${HYPHA_API_LISTEN:-}" ]; then set -- "$@" --api-listen "$HYPHA_API_LISTEN"; fi
if [ -n "${HYPHA_TCP_FALLBACK:-}" ]; then set -- "$@" --tcp-fallback "$HYPHA_TCP_FALLBACK"; fi
if [ -n "${HYPHA_TCP_LISTEN:-}" ]; then set -- "$@" --tcp-listen "$HYPHA_TCP_LISTEN"; fi

dns="${HYPHA_DNS_LISTEN:-}"
if [ "$dns" = auto ]; then
    # whoami reads and decodes the certificate in node.toml without a running daemon.
    identity=$(/usr/local/bin/hyphactl whoami --json)
    ip=$(printf '%s\n' "$identity" | awk -F '"' '$2 == "virtual_ip" { print $4; exit }')
    case "$ip" in
        ''|*[!0-9.]*) echo '[hypha-container] Cannot read the virtual IPv4 address for MagicDNS.' >&2; exit 1 ;;
    esac
    dns="${ip}:53"
fi
if [ -n "$dns" ]; then set -- "$@" --dns-listen "$dns"; fi

echo '[hypha-container] Starting hyphad.'
exec "$@"
