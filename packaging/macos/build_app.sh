#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
cd "$repo"

arch=${HYPHA_MACOS_ARCH:-$(uname -m)}
output=""
dmg=""
zip=""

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
    --dmg)
      shift
      dmg=${1:?missing output path for --dmg}
      shift
      ;;
    --zip)
      shift
      zip=${1:?missing output path for --zip}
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
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
python3 "$repo/packaging/macos/gen_icon.py" "$app/Contents/Resources/AppIcon.icns"
cp "$repo/packaging/macos/Info.plist" "$app/Contents/Info.plist"

cargo build --release --locked --target "$target" -p hyphactl -p hyphad -p hypha-ca
cargo build --release --locked --target "$target" --manifest-path bins/hypha-desktop/Cargo.toml

sign_options=()
if [[ "$identity" != - ]]; then
  sign_options=(--options runtime --timestamp)
fi
core_target=${CARGO_TARGET_DIR:-target}
desktop_target=${CARGO_TARGET_DIR:-bins/hypha-desktop/target}
for helper in hyphactl hyphad hypha-ca; do
  cp "$core_target/$target/release/$helper" "$app/Contents/MacOS/"
done
cp "$desktop_target/$target/release/hypha" "$app/Contents/MacOS/Hypha"
for binary in hyphactl hyphad hypha-ca Hypha; do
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
  "$app/Contents/MacOS/hypha-ca" --version
  "$app/Contents/MacOS/Hypha" --version
fi

if [[ -n "$zip" ]]; then
  mkdir -p "$(dirname "$zip")"
  ditto -c -k --keepParent --norsrc "$app" "$work/update.zip"
  mv -f "$work/update.zip" "$zip"
fi

if [[ -n "$dmg" ]]; then
  mkdir -p "$work/image" "$(dirname "$dmg")"
  ditto "$app" "$work/image/Hypha.app"
  ln -s /Applications "$work/image/Applications"
  hdiutil create -volname "Hypha" -srcfolder "$work/image" -format UDZO -ov "$work/Hypha.dmg"
  if [[ "$identity" != - ]]; then
    codesign --sign "$identity" --timestamp "$work/Hypha.dmg"
  fi
  if [[ -n "$profile" ]]; then
    xcrun notarytool submit "$work/Hypha.dmg" --keychain-profile "$profile" --wait
    xcrun stapler staple "$work/Hypha.dmg"
    xcrun stapler validate "$work/Hypha.dmg"
  fi
  hdiutil verify "$work/Hypha.dmg"
  mv -f "$work/Hypha.dmg" "$dmg"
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
