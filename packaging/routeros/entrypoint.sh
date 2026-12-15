#!/bin/sh
set -eu

CONFIG_DIR="${HYPHA_CONFIG_DIR:-/config}"
NODE_TOML="${CONFIG_DIR}/node.toml"
SOCK_FILE="/run/hypha/hypha.sock"

mkdir -p "${CONFIG_DIR}" /run/hypha /dev/net

# Ensure /dev/net/tun exists inside RouterOS 7 / Docker containers
if [ ! -c /dev/net/tun ]; then
    mknod /dev/net/tun c 10 200 2>/dev/null || true
    chmod 0666 /dev/net/tun 2>/dev/null || true
fi

# Auto-join on first boot if HYPHA_JOIN_TOKEN is provided and node.toml does not exist
if [ ! -f "${NODE_TOML}" ]; then
    if [ -n "${HYPHA_JOIN_TOKEN:-}" ]; then
        echo "[hypha-container] Joining mesh using HYPHA_JOIN_TOKEN..."
        set -- /usr/local/bin/hyphactl --config "${NODE_TOML}" --socket "${SOCK_FILE}" join "${HYPHA_JOIN_TOKEN}"
        if [ -n "${HYPHA_NODE_NAME:-}" ]; then
            set -- "$@" --name "${HYPHA_NODE_NAME}"
        fi
        if [ -n "${HYPHA_DOMAIN:-}" ]; then
            set -- "$@" --domain "${HYPHA_DOMAIN}"
        fi
        if [ -n "${HYPHA_TCP_FALLBACK:-}" ]; then
            set -- "$@" --tcp-fallback "${HYPHA_TCP_FALLBACK}"
        fi
        "$@"
    else
        echo "[hypha-container] ERROR: ${NODE_TOML} not found and HYPHA_JOIN_TOKEN is empty."
        echo "[hypha-container] Mount node.toml to ${NODE_TOML} or set HYPHA_JOIN_TOKEN env var."
        exit 1
    fi
fi

# Enable IPv4 forwarding and NAT MASQUERADE for Subnet Router / Exit Node
if [ -n "${HYPHA_ADVERTISE_ROUTES:-}" ] || [ "${HYPHA_ADVERTISE_EXIT_NODE:-0}" = "1" ]; then
    echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || sysctl -w net.ipv4.ip_forward=1 2>/dev/null || true

    if [ "${HYPHA_MASQUERADE:-1}" = "1" ] && command -v iptables >/dev/null 2>&1; then
        MESH_CIDR=$(grep -E '^[[:space:]]*cidr[[:space:]]*=' "${NODE_TOML}" 2>/dev/null | head -n 1 | cut -d'"' -f2)
        [ -z "${MESH_CIDR}" ] && MESH_CIDR="100.64.0.0/10"

        # Masquerade traffic coming from the Mesh CIDR heading out to LAN / WAN via eth0
        iptables -t nat -C POSTROUTING -s "${MESH_CIDR}" -o eth0 -j MASQUERADE 2>/dev/null || \
            iptables -t nat -A POSTROUTING -s "${MESH_CIDR}" -o eth0 -j MASQUERADE 2>/dev/null || true
        iptables -C FORWARD -s "${MESH_CIDR}" -j ACCEPT 2>/dev/null || \
            iptables -I FORWARD 1 -s "${MESH_CIDR}" -j ACCEPT 2>/dev/null || true
        iptables -C FORWARD -d "${MESH_CIDR}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
            iptables -I FORWARD 1 -d "${MESH_CIDR}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
    fi
fi

set -- /usr/local/bin/hyphad --config "${NODE_TOML}" --socket "${SOCK_FILE}"

if [ -n "${HYPHA_ADVERTISE_ROUTES:-}" ]; then
    set -- "$@" --advertise-routes "${HYPHA_ADVERTISE_ROUTES}"
fi
if [ "${HYPHA_ACCEPT_ROUTES:-0}" = "1" ]; then
    set -- "$@" --accept-routes
fi
if [ "${HYPHA_ADVERTISE_EXIT_NODE:-0}" = "1" ]; then
    set -- "$@" --advertise-exit-node
fi
if [ -n "${HYPHA_EXIT_NODE:-}" ]; then
    set -- "$@" --exit-node "${HYPHA_EXIT_NODE}"
fi
if [ -n "${HYPHA_API_LISTEN:-}" ]; then
    set -- "$@" --api-listen "${HYPHA_API_LISTEN}"
fi
if [ -n "${HYPHA_DNS_LISTEN:-}" ]; then
    set -- "$@" --dns-listen "${HYPHA_DNS_LISTEN}"
fi
if [ -n "${HYPHA_TCP_FALLBACK:-}" ]; then
    set -- "$@" --tcp-fallback "${HYPHA_TCP_FALLBACK}"
fi
if [ -n "${HYPHA_TCP_LISTEN:-}" ]; then
    set -- "$@" --tcp-listen "${HYPHA_TCP_LISTEN}"
fi

echo "[hypha-container] Launching: $*"
exec "$@"
