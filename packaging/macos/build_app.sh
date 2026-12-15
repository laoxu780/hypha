#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
cd "$repo"

arch=${HYPHA_MACOS_ARCH:-$(uname -m)}
output=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      shift
      arch=${1:?missing value for --arch}
      shift
      ;;
    --arch=*)
      arch=${1#--arch=}
      shift
      ;;
    *)
      if [[ -z "$output" ]]; then
        output=$1
        shift
      else
        echo "Unexpected argument: $1" >&2
        exit 2
      fi
      ;;
  esac
done

case "$arch" in
  arm64|aarch64)
    arch=arm64
    target=aarch64-apple-darwin
    default_out="$repo/dist/hypha-macos-arm64/Hypha.app"
    ;;
  x86_64|x64|amd64)
    arch=x86_64
    target=x86_64-apple-darwin
    default_out="$repo/dist/hypha-macos-x64/Hypha.app"
    ;;
  *)
    echo "Unsupported macOS arch '$arch' (expected arm64 or x86_64)." >&2
    exit 2
    ;;
esac

output=${output:-$default_out}
identity=${HYPHA_SIGNING_IDENTITY:--}
profile=${HYPHA_NOTARY_PROFILE:-}
if [[ -n "$profile" && "$identity" == - ]]; then
  echo 'Notarization requires HYPHA_SIGNING_IDENTITY with a Developer ID Application identity.' >&2
  exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/hypha-macos-${arch}.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
app="$work/Hypha.app"
mkdir -p "$app/Contents/MacOS"
cp "$repo/packaging/macos/Info.plist" "$app/Contents/Info.plist"

cargo build --release --locked --target "$target" -p hyphactl -p hyphad
cargo build --release --locked --target "$target" --manifest-path bins/hypha-desktop/Cargo.toml

sign_options=()
if [[ "$identity" != - ]]; then
  sign_options=(--options runtime --timestamp)
fi
core_target=${CARGO_TARGET_DIR:-target}
desktop_target=${CARGO_TARGET_DIR:-bins/hypha-desktop/target}
cp "$core_target/$target/release/hyphactl" "$core_target/$target/release/hyphad" "$app/Contents/MacOS/"
cp "$desktop_target/$target/release/hypha" "$app/Contents/MacOS/Hypha"
for binary in hyphactl hyphad Hypha; do
  executable="$app/Contents/MacOS/$binary"
  chmod 755 "$executable"
  actual_archs=$(lipo -archs "$executable")
  if [[ "$actual_archs" != "$arch" ]]; then
    echo "Expected single architecture '$arch' for $binary, got '$actual_archs'" >&2
    exit 1
  fi
  codesign --force --sign "$identity" ${sign_options[@]+"${sign_options[@]}"} "$executable"
done
codesign --force --sign "$identity" ${sign_options[@]+"${sign_options[@]}"} "$app"
plutil -lint "$app/Contents/Info.plist"
codesign --verify --strict --deep "$app"

if [[ -n "$profile" ]]; then
  ditto -c -k --keepParent --norsrc "$app" "$work/Hypha.zip"
  xcrun notarytool submit "$work/Hypha.zip" --keychain-profile "$profile" --wait
  xcrun stapler staple "$app"
  xcrun stapler validate "$app"
  spctl --assess --type execute "$app"
fi

if [[ "$(uname -m)" == "$arch" ]]; then
  "$app/Contents/MacOS/hyphactl" --version
  "$app/Contents/MacOS/hyphad" --version
  "$app/Contents/MacOS/Hypha" --version
fi

mkdir -p "$(dirname "$output")"
if [[ -e "$output" ]]; then
  mv "$output" "$work/previous.app"
fi
if ! mv "$app" "$output"; then
  if [[ -e "$work/previous.app" ]]; then
    mv "$work/previous.app" "$output"
  fi
  exit 1
fi
echo "Verified macOS ($arch) bundle: $output"
