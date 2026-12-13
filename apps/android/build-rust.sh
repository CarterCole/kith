#!/usr/bin/env bash
# Builds crates/kith-mobile for Android and generates its Kotlin bindings into the app.
# Needs: rustup targets aarch64-linux-android and x86_64-linux-android, cargo-ndk
# (`cargo install cargo-ndk`) and the Android NDK (ANDROID_NDK_HOME, or the newest one
# under $ANDROID_HOME/ndk).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
profile="${PROFILE:-release}"

if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
  ANDROID_NDK_HOME="$(ls -d "$sdk"/ndk/* 2>/dev/null | sort -V | tail -1 || true)"
  export ANDROID_NDK_HOME
fi
[[ -d "${ANDROID_NDK_HOME:-}" ]] || { echo "no Android NDK found; set ANDROID_NDK_HOME" >&2; exit 1; }

cd "$root"
rustup target add aarch64-linux-android x86_64-linux-android >/dev/null
cargo ndk -t arm64-v8a -t x86_64 --platform 30 -o "$here/app/src/main/jniLibs" \
  build -p kith-mobile --profile "$profile"

# Bindings from the host build of the same crate: the interface is the same on every target.
cargo build -p kith-mobile --features bindgen --bin uniffi-bindgen
cargo build -p kith-mobile
lib="$(ls target/debug/libkith_mobile.{dylib,so} 2>/dev/null | head -1)"
target/debug/uniffi-bindgen generate --library "$lib" --language kotlin --no-format \
  --out-dir "$here/app/src/main/java"
echo "built: $here/app/src/main/jniLibs, $here/app/src/main/java/uniffi/kith_mobile"
