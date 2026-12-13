#!/bin/sh
# Build kith for one target and archive it for a release.
#
#   packaging/archive.sh [target]
#
# The target is a Rust triple (default: this machine's) and has to be installed
# (rustup target add <target>). Writes dist/release/kith-<version>-<target>.tar.gz
# with the binary and the README, or a .zip with kith.exe for a Windows target (run
# it from Git Bash, which has 7-Zip's 7z on GitHub's Windows runners). The version is the workspace's in Cargo.toml,
# which is what `kith --version` prints. A release needs one archive per target
# the formula names: see packaging/homebrew/formula.sh.
set -eu
cd "$(dirname "$0")/.."

target=${1:-$(rustc -vV | sed -n 's/^host: //p')}
version=$(cargo pkgid -p kith-cli | sed 's/.*[#@]//')
name=kith-$version-$target

cargo build --release --locked -p kith-cli --target "$target"
rm -rf "dist/release/$name"
mkdir -p "dist/release/$name"
case $target in
  *windows*)
    cp "target/$target/release/kith.exe" README.md "dist/release/$name/"
    rm -f "dist/release/$name.zip"
    (cd dist/release && 7z a -tzip -bso0 "$name.zip" "$name")
    out=dist/release/$name.zip
    ;;
  *)
    cp "target/$target/release/kith" README.md "dist/release/$name/"
    COPYFILE_DISABLE=1 tar -C dist/release -czf "dist/release/$name.tar.gz" "$name"
    out=dist/release/$name.tar.gz
    ;;
esac
rm -r "dist/release/$name"
echo "$out"
