#!/usr/bin/env bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
output=${1:?output directory required}
abi=${HYPHA_ANDROID_ABI:-arm64-v8a}
case "$abi" in
    arm64-v8a|armeabi-v7a|x86_64) ;;
    *) echo "Unsupported Android ABI: $abi" >&2; exit 2 ;;
esac
manifest="$repo/crates/hypha-android/Cargo.toml"
mkdir -p "$output/kotlin" "$output/jniLibs"
cd "$repo"
cargo ndk --platform 26 -t "$abi" -o "$output/jniLibs" build --manifest-path "$manifest" --release --locked --lib
cargo run --manifest-path "$manifest" --locked --features bindgen --bin uniffi-bindgen -- generate \
    --library "$output/jniLibs/$abi/libhypha_android.so" --language kotlin --no-format \
    --config "$repo/crates/hypha-android/uniffi.toml" --out-dir "$output/kotlin"
find "$output/jniLibs/$abi" -maxdepth 1 -type f -name '*.so' ! -name libhypha_android.so -delete
