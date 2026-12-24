#!/usr/bin/env bash
# Compile le noyau Rust pour Android dans target/android-libs/<abi>/.
# Usage : ANDROID_NDK_HOME=... tools/mobile/build_native.sh [abi...]
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${ANDROID_NDK_HOME:?chemin du NDK Android requis}"
BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
API=26
[ $# -gt 0 ] || set -- arm64-v8a armeabi-v7a x86_64
for abi in "$@"; do
  case "$abi" in
    arm64-v8a)   target=aarch64-linux-android;   clang=aarch64-linux-android$API-clang ;;
    armeabi-v7a) target=armv7-linux-androideabi; clang=armv7a-linux-androideabi$API-clang ;;
    x86_64)      target=x86_64-linux-android;    clang=x86_64-linux-android$API-clang ;;
    *) echo "abi inconnue : $abi" >&2; exit 1 ;;
  esac
  rustup target add "$target"
  under=${target//-/_}
  export "CC_$under=$BIN/$clang" "AR_$under=$BIN/llvm-ar"
  export "CARGO_TARGET_$(echo "$under" | tr a-z A-Z)_LINKER=$BIN/$clang"
  # Pages de 16 Ko : exigées par les téléphones récents.
  RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" cargo build --release -p nguba-mobile --lib --target "$target"
  mkdir -p "target/android-libs/$abi"
  cp "target/$target/release/libnguba_mobile.so" "target/android-libs/$abi/"
  ls -l "target/android-libs/$abi/libnguba_mobile.so"
done
