#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
cd "$repo"
output=${1:-"$repo/dist/Hypha.app"}
identity=${HYPHA_SIGNING_IDENTITY:--}
profile=${HYPHA_NOTARY_PROFILE:-}
if [[ -n "$profile" && "$identity" == - ]]; then
  echo 'Notarization requires HYPHA_SIGNING_IDENTITY with a Developer ID Application identity.' >&2
  exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/hypha-macos.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
app="$work/Hypha.app"
mkdir -p "$app/Contents/MacOS"
cp "$repo/packaging/macos/Info.plist" "$app/Contents/Info.plist"

for target in aarch64-apple-darwin x86_64-apple-darwin; do
  cargo build --release --locked --target "$target" -p hypha -p hyphad
  cargo build --release --locked --target "$target" --manifest-path bins/hypha-tray/Cargo.toml
done

sign_options=()
if [[ "$identity" != - ]]; then
  sign_options=(--options runtime --timestamp)
fi
for binary in hypha hyphad hypha-tray; do
  target_root=${CARGO_TARGET_DIR:-target}
  if [[ "$binary" == hypha-tray && -z ${CARGO_TARGET_DIR:-} ]]; then
    target_root=bins/hypha-tray/target
  fi
  executable="$app/Contents/MacOS/$binary"
  lipo -create "$target_root/aarch64-apple-darwin/release/$binary" \
    "$target_root/x86_64-apple-darwin/release/$binary" -output "$executable"
  chmod 755 "$executable"
  lipo "$executable" -verify_arch arm64
  lipo "$executable" -verify_arch x86_64
  codesign --force --sign "$identity" ${sign_options[@]+"${sign_options[@]}"} "$executable"
done
codesign --force --sign "$identity" ${sign_options[@]+"${sign_options[@]}"} "$app"
plutil -lint "$app/Contents/Info.plist"
codesign --verify --strict --deep "$app"

if [[ -n "$profile" ]]; then
  ditto -c -k --keepParent "$app" "$work/Hypha.zip"
  xcrun notarytool submit "$work/Hypha.zip" --keychain-profile "$profile" --wait
  xcrun stapler staple "$app"
  xcrun stapler validate "$app"
  spctl --assess --type execute "$app"
fi

"$app/Contents/MacOS/hypha" --version
"$app/Contents/MacOS/hyphad" --version
"$app/Contents/MacOS/hypha-tray" --version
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
echo "Verified universal bundle: $output"
