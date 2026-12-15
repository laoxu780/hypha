#!/bin/sh
set -eu

usage() {
    printf '%s\n' 'Usage: install.sh [--desktop] [--version VERSION] [--base-url HTTPS_URL] [--prefix DIRECTORY]'
}

fail() { printf 'Hypha: %s\n' "$*" >&2; exit 1; }

prefix=/usr/local
base_url=https://github.com/laoxu780/hypha/releases/latest/download
variant=core
while [ "$#" -gt 0 ]; do
    case "$1" in
        --desktop) variant=desktop ;;
        --version) shift; [ "$#" -gt 0 ] || fail 'missing version'; case "$1" in ''|*[!0-9.v-]*) fail 'invalid version';; esac
            base_url="https://github.com/laoxu780/hypha/releases/download/v${1#v}" ;;
        --base-url) shift; [ "$#" -gt 0 ] || fail 'missing base URL'; base_url=$1 ;;
        --prefix) shift; [ "$#" -gt 0 ] || fail 'missing prefix'; prefix=$1 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "unknown option $1" ;;
    esac
    shift
done

[ "$(uname -s)" = Linux ] || fail 'this installer targets Linux'
case "$(uname -m)" in
    x86_64|amd64) arch=x64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) fail 'supported architectures: x86_64 and aarch64' ;;
esac
case "$base_url" in https://*) ;; *) fail 'the release URL must use HTTPS' ;; esac
case "$prefix" in /*) ;; *) fail 'the install prefix must be absolute' ;; esac
if [ "$prefix" = /usr/local ] && [ "$(id -u)" -ne 0 ]; then fail 'run with sudo to install in /usr/local'; fi

platform="linux-$arch-$variant"
archive="hypha-$platform.tar.gz"
work=$(mktemp -d "${TMPDIR:-/tmp}/hypha-install.XXXXXXXX")
cleanup() { rm -rf "$work"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fetch() {
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
      --retry 2 --connect-timeout 15 --output "$2" "${base_url%/}/$1"
}
fetch SHA256SUMS "$work/SHA256SUMS"
fetch "$archive" "$work/$archive"
expected=$(awk -v file="$archive" '$2 == file || $2 == "*" file { print $1 }' "$work/SHA256SUMS")
[ "${#expected}" -eq 64 ] || fail "missing or ambiguous SHA-256 for $archive"
case "$expected" in *[!0-9a-fA-F]*) fail 'invalid SHA-256 digest' ;; esac
actual=$(sha256sum "$work/$archive" | awk '{ print $1 }')
expected=$(printf '%s' "$expected" | tr 'A-F' 'a-f')
[ "$actual" = "$expected" ] || fail "$archive failed SHA-256 verification"

# Stream only the known regular archive members into fresh files. Never extract the tree as root.
extract() {
    path=$1
    dest=$2
    mode=$3
    member="hypha-$platform/$path"
    if ! tar -xOzf "$work/$archive" "$member" > "$work/file" || [ ! -s "$work/file" ]; then
        fail "missing release file $member"
    fi
    install -d "$(dirname "$dest")"
    temporary=$(mktemp "$(dirname "$dest")/.hypha.XXXXXXXX")
    [ ! -d "$dest" ] || { rm -f "$temporary"; fail "$dest is a directory"; }
    if ! install -m "$mode" "$work/file" "$temporary" || ! mv -f "$temporary" "$dest"; then
        rm -f "$temporary"
        fail "could not replace $dest"
    fi
}

# Verify the complete package layout before replacing any installed binary.
if [ "$variant" = desktop ]; then
    set -- hyphactl hyphad hypha-ca hypha share/hypha-desktop.desktop share/hypha.png
else
    set -- hyphactl hyphad hypha-ca
fi
for file do
    tar -xOzf "$work/$archive" "hypha-$platform/$file" > "$work/file" || fail "archive is missing $file"
    [ -s "$work/file" ] || fail "empty release file $file"
done
for name in hyphactl hyphad hypha-ca; do extract "$name" "$prefix/bin/$name" 0755; done
if [ "$variant" = desktop ]; then
    extract hypha "$prefix/bin/hypha" 0755
    extract share/hypha-desktop.desktop "$prefix/share/applications/hypha-desktop.desktop" 0644
    extract share/hypha.png "$prefix/share/icons/hicolor/256x256/apps/hypha.png" 0644
fi
printf 'Installed Hypha in %s. Run %s/bin/hyphactl --version.\n' "$prefix" "$prefix"
