#!/usr/bin/env bash
# Build kith-mobile for iOS and wrap it as the KithMobile Swift package that the app uses:
# KithMobile/kith_mobileFFI.xcframework (device + Apple Silicon simulator) and the Swift
# bindings UniFFI generates, KithMobile/Sources/KithMobile/kith_mobile.swift. Both are
# build outputs and not committed. Needs macOS with Xcode and rustup.
#
#   apps/ios/build-rust.sh            # release
#   PROFILE=debug apps/ios/build-rust.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
pkg="$root/apps/ios/KithMobile"
profile=${PROFILE:-release}
flag=$([ "$profile" = release ] && echo --release || true)
export IPHONEOS_DEPLOYMENT_TARGET=16.0

cd "$root"
rustup target add aarch64-apple-ios aarch64-apple-ios-sim >/dev/null
for t in aarch64-apple-ios aarch64-apple-ios-sim; do
  cargo build -p kith-mobile --lib $flag --target "$t"
done

# The bindings come from the library's own metadata; the host build has the same.
cargo build -p kith-mobile --lib $flag
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cargo run -q -p kith-mobile --features bindgen --bin uniffi-bindgen -- \
  generate --library "target/$profile/libkith_mobile.dylib" --language swift --out-dir "$tmp/gen"

mkdir -p "$tmp/headers" "$pkg/Sources/KithMobile"
cp "$tmp/gen/kith_mobileFFI.h" "$tmp/headers/"
cp "$tmp/gen/kith_mobileFFI.modulemap" "$tmp/headers/module.modulemap"
cp "$tmp/gen/kith_mobile.swift" "$pkg/Sources/KithMobile/kith_mobile.swift"

rm -rf "$pkg/kith_mobileFFI.xcframework"
xcodebuild -create-xcframework \
  -library "target/aarch64-apple-ios/$profile/libkith_mobile.a" -headers "$tmp/headers" \
  -library "target/aarch64-apple-ios-sim/$profile/libkith_mobile.a" -headers "$tmp/headers" \
  -output "$pkg/kith_mobileFFI.xcframework" >/dev/null
echo "built $pkg/kith_mobileFFI.xcframework ($profile)"
