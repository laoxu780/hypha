#!/usr/bin/env bash
set -euo pipefail

# Builds the Unraid Slackware .txz package and native .plg manifests from static musl binaries.
# Usage: ./build_unraid_pkg.sh <hyphad_musl_bin> <hyphactl_musl_bin> <output_dir>
umask 022

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
VERSION="$(awk '/^\[workspace\.package\]$/ { workspace=1; next } /^\[/ { workspace=0 } workspace && /^version[[:space:]]*=/ { split($0, fields, "\""); print fields[2]; exit }' "${SCRIPT_DIR}/../../Cargo.toml")"
[[ "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Unable to read workspace version" >&2; exit 1; }
[[ $# -eq 3 ]] || { echo "Usage: $0 <hyphad> <hyphactl> <out>" >&2; exit 2; }
HYPHAD_BIN="$1"
HYPHACTL_BIN="$2"
OUT_DIR="$3"
BASE_URL="${HYPHA_UNRAID_BASE_URL:-https://github.com/laoxu780/hypha/releases/download/v${VERSION}}"
PLUGIN_BASE_URL="${HYPHA_UNRAID_BASE_URL:-https://github.com/laoxu780/hypha/releases/latest/download}"
PLUGIN_URL="${HYPHA_UNRAID_PLUGIN_URL:-${PLUGIN_BASE_URL}/hypha.plg}"

PKG_NAME="hypha-unraid-${VERSION}-x86_64-1"
TXZ_FILE="${OUT_DIR}/${PKG_NAME}.txz"
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT
# Slackware applies the ./ archive entry's mode to the filesystem root.
chmod 0755 "${STAGE_DIR}"

mkdir -p "${OUT_DIR}"
mkdir -p "${STAGE_DIR}/usr/local/bin"
mkdir -p "${STAGE_DIR}/etc/rc.d" "${STAGE_DIR}/etc/profile.d"
mkdir -p "${STAGE_DIR}/usr/local/emhttp/plugins/hypha/include"
mkdir -p "${STAGE_DIR}/usr/local/emhttp/plugins/hypha/images"
mkdir -p "${STAGE_DIR}/usr/local/emhttp/plugins/hypha/event"
mkdir -p "${STAGE_DIR}/install"

cp "${HYPHAD_BIN}" "${STAGE_DIR}/usr/local/bin/hyphad"
cp "${HYPHACTL_BIN}"  "${STAGE_DIR}/usr/local/bin/hyphactl"
chmod 0755 "${STAGE_DIR}/usr/local/bin/hyphad" "${STAGE_DIR}/usr/local/bin/hyphactl"

cp "${SCRIPT_DIR}/rc.hypha" "${STAGE_DIR}/etc/rc.d/rc.hypha"
chmod 0755 "${STAGE_DIR}/etc/rc.d/rc.hypha"

cp "${SCRIPT_DIR}/Hypha.page" "${STAGE_DIR}/usr/local/emhttp/plugins/hypha/Hypha.page"
cp "${SCRIPT_DIR}/include/action.php" "${STAGE_DIR}/usr/local/emhttp/plugins/hypha/include/action.php"
chmod 0644 "${STAGE_DIR}/usr/local/emhttp/plugins/hypha/Hypha.page" "${STAGE_DIR}/usr/local/emhttp/plugins/hypha/include/action.php"

python3 "${SCRIPT_DIR}/gen_icon.py" "${STAGE_DIR}/usr/local/emhttp/plugins/hypha/images/hypha.png"
chmod 0644 "${STAGE_DIR}/usr/local/emhttp/plugins/hypha/images/hypha.png"

cat > "${STAGE_DIR}/etc/profile.d/hypha.sh" <<'EOF'
export HYPHA_CONFIG="${HYPHA_CONFIG:-/boot/config/plugins/hypha/node.toml}"
export HYPHA_SOCKET="${HYPHA_SOCKET:-/var/run/hypha.sock}"
EOF
chmod 0644 "${STAGE_DIR}/etc/profile.d/hypha.sh"

# Clean stop hook on Unraid shutdown / stopping services
cat > "${STAGE_DIR}/usr/local/emhttp/plugins/hypha/event/stopping_svcs" <<'EOF'
#!/bin/bash
[ -x /etc/rc.d/rc.hypha ] && /etc/rc.d/rc.hypha stop
EOF
chmod 0755 "${STAGE_DIR}/usr/local/emhttp/plugins/hypha/event/stopping_svcs"

# Standard Slackware package description
cat > "${STAGE_DIR}/install/slack-desc" <<'EOF'
hypha-unraid: hypha-unraid (Hypha Decentralized Mesh VPN & Subnet Router for Unraid)
hypha-unraid:
hypha-unraid: Hypha combines Tailscale zero-config UX with tinc multi-hop self-healing
hypha-unraid: mesh networking, Noise IK E2EE, and built-in LAN Subnet Router support.
hypha-unraid:
hypha-unraid: Starts early at Unraid boot before Array & Docker services.
hypha-unraid:
hypha-unraid:
hypha-unraid:
hypha-unraid:
hypha-unraid:
EOF

# Build reproducible Slackware .txz with root:root ownership
COPYFILE_DISABLE=1 tar -C "${STAGE_DIR}" --owner=0 --group=0 -cJf "${TXZ_FILE}" .

if command -v md5sum >/dev/null 2>&1; then
    PKG_MD5="$(md5sum "${TXZ_FILE}" | awk '{print $1}')"
else
    PKG_MD5="$(md5 -q "${TXZ_FILE}")"
fi

# 1) Offline / local USB installable manifest (`hypha-local.plg`)
cat > "${OUT_DIR}/hypha-local.plg" <<EOF
<?xml version='1.0' standalone='yes'?>
<!DOCTYPE PLUGIN [
  <!ENTITY name      "hypha">
  <!ENTITY author    "Hypha Project">
  <!ENTITY version   "${VERSION}">
  <!ENTITY launch    "Settings/Hypha">
  <!ENTITY plugdir   "/boot/config/plugins/&name;">
  <!ENTITY pkgname   "${PKG_NAME}">
  <!ENTITY pkgmd5    "${PKG_MD5}">
]>

<PLUGIN name="&name;" author="&author;" version="&version;" launch="&launch;" min="6.10.0" icon="sitemap">

<CHANGES>
### &version;
- Live subnet and exit settings, peer ping, invitations and ACL status
- Static x86_64-musl binaries (zero glibc dependency, starts before Array &amp; Docker)
- Built-in Subnet Router with automatic IP forwarding and iptables MASQUERADE
- Native Unraid WebGUI settings page (Settings -> Network Services -> Hypha Mesh VPN)
</CHANGES>

<FILE Name="&plugdir;/&pkgname;.txz" Run="upgradepkg --install-new --reinstall">
  <MD5>&pkgmd5;</MD5>
</FILE>

<FILE Run="/bin/bash">
<INLINE>
mkdir -p &plugdir;

if [ ! -f &plugdir;/hypha.cfg ]; then
cat &lt;&lt;'CFG' &gt; &plugdir;/hypha.cfg
SERVICE="enable"
ADVERTISE_ROUTES=""
ADVERTISE_EXIT_NODE="0"
EXIT_NODE=""
ACCEPT_ROUTES="0"
ENABLE_MASQUERADE="1"
DNS_LISTEN=""
API_LISTEN=""
TCP_FALLBACK=""
CFG
fi

if ! grep -q '^SERVICE="disable"$' &plugdir;/hypha.cfg &amp;&amp; [ -f &plugdir;/node.toml ]; then
  /etc/rc.d/rc.hypha restart
else
  echo "Hypha plugin installed! Open Settings -> Network Services -> Hypha Mesh VPN to paste your invite token."
fi
</INLINE>
</FILE>

<FILE Run="/bin/bash" Method="remove">
<INLINE>
[ -x /etc/rc.d/rc.hypha ] &amp;&amp; /etc/rc.d/rc.hypha stop
removepkg &pkgname; || true
rm -rf /usr/local/emhttp/plugins/&name;
echo "Hypha plugin removed. Persistent config kept at &plugdir;/node.toml (delete manually if desired)."
</INLINE>
</FILE>

</PLUGIN>
EOF

# 2) Online URL-installable manifest template (`hypha.plg`)
cat > "${OUT_DIR}/hypha.plg" <<EOF
<?xml version='1.0' standalone='yes'?>
<!DOCTYPE PLUGIN [
  <!ENTITY name      "hypha">
  <!ENTITY author    "Hypha Project">
  <!ENTITY version   "${VERSION}">
  <!ENTITY launch    "Settings/Hypha">
  <!ENTITY plugdir   "/boot/config/plugins/&name;">
  <!ENTITY baseURL   "${BASE_URL}">
  <!ENTITY pluginURL "${PLUGIN_URL}">
  <!ENTITY pkgname   "${PKG_NAME}">
  <!ENTITY pkgmd5    "${PKG_MD5}">
]>

<PLUGIN name="&name;" author="&author;" version="&version;" launch="&launch;" pluginURL="&pluginURL;" min="6.10.0" icon="sitemap">

<CHANGES>
### &version;
- Live subnet and exit settings, peer ping, invitations and ACL status
- Static x86_64-musl binaries (zero glibc dependency, starts before Array &amp; Docker)
- Built-in Subnet Router with automatic IP forwarding and iptables MASQUERADE
- Native Unraid WebGUI settings page (Settings -> Network Services -> Hypha Mesh VPN)
</CHANGES>

<FILE Name="&plugdir;/&pkgname;.txz" Run="upgradepkg --install-new --reinstall">
  <URL>&baseURL;/&pkgname;.txz</URL>
  <MD5>&pkgmd5;</MD5>
</FILE>

<FILE Run="/bin/bash">
<INLINE>
mkdir -p &plugdir;

if [ ! -f &plugdir;/hypha.cfg ]; then
cat &lt;&lt;'CFG' &gt; &plugdir;/hypha.cfg
SERVICE="enable"
ADVERTISE_ROUTES=""
ADVERTISE_EXIT_NODE="0"
EXIT_NODE=""
ACCEPT_ROUTES="0"
ENABLE_MASQUERADE="1"
DNS_LISTEN=""
API_LISTEN=""
TCP_FALLBACK=""
CFG
fi

if ! grep -q '^SERVICE="disable"$' &plugdir;/hypha.cfg &amp;&amp; [ -f &plugdir;/node.toml ]; then
  /etc/rc.d/rc.hypha restart
else
  echo "Hypha plugin installed! Open Settings -> Network Services -> Hypha Mesh VPN to paste your invite token."
fi
</INLINE>
</FILE>

<FILE Run="/bin/bash" Method="remove">
<INLINE>
[ -x /etc/rc.d/rc.hypha ] &amp;&amp; /etc/rc.d/rc.hypha stop
removepkg &pkgname; || true
rm -rf /usr/local/emhttp/plugins/&name;
echo "Hypha plugin removed. Persistent config kept at &plugdir;/node.toml (delete manually if desired)."
</INLINE>
</FILE>

</PLUGIN>
EOF

# 3) One-command local installer for Unraid SSH / Terminal
cat > "${OUT_DIR}/install-unraid.sh" <<EOF
#!/bin/bash
set -euo pipefail
SRC_DIR="\$(cd "\$(dirname "\$0")" && pwd)"
mkdir -p /boot/config/plugins/hypha
cp -f "\${SRC_DIR}/${PKG_NAME}.txz" /boot/config/plugins/hypha/
cp -f "\${SRC_DIR}/hypha-local.plg" /tmp/hypha.plg
plugin install /tmp/hypha.plg
rm -f /tmp/hypha.plg
echo ""
echo "=============================================================="
echo " Hypha Unraid 原生插件安装完成！"
echo " 请打开 Unraid WebUI -> Settings -> Network Services -> Hypha Mesh VPN"
echo " 粘贴邀请码即可一键入网，并勾选通告局域网子网（Subnet Router）！"
echo "=============================================================="
EOF
chmod 0755 "${OUT_DIR}/install-unraid.sh"

echo "Built Unraid plugin package:"
echo "  TXZ : ${TXZ_FILE} (MD5: ${PKG_MD5})"
echo "  PLG : ${OUT_DIR}/hypha-local.plg"
echo "  PLG : ${OUT_DIR}/hypha.plg"
