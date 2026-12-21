#!/bin/bash
# Build every release file for Linux (x86-64 and ARM64) and Windows into dist/.
# Linux binaries target glibc 2.28, so they run on Debian 10, Ubuntu 18.10,
# RHEL 8 and anything newer.
#
# Needs: cargo-zigbuild with zig, x86_64-w64-mingw32-gcc, cmake, node, python3.11+,
#        dpkg-deb, rpmbuild. Nothing is uploaded.
set -euo pipefail
cd "$(dirname "$0")/.."
GLIBC=2.28
TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/target}
export DIST=${DIST:-$PWD/dist}
packaging/version-check.sh
V=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export SOURCE_DATE_EPOCH
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$PWD=/build --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
rm -rf "$DIST"; mkdir -p "$DIST"
if command -v rustup >/dev/null; then
  rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-pc-windows-gnu
fi

for arch in x86_64 aarch64; do
  t=$arch-unknown-linux-gnu
  cargo zigbuild --release --locked --workspace --target "$t.$GLIBC"
  bin=$TARGET_DIR/$t/release
  BIN_DIR=$bin ARCH=$arch packaging/build-release.sh
  case $arch in x86_64) deb=amd64;; aarch64) deb=arm64;; esac
  OUT=$DIST packaging/linux/build-deb.sh "$bin" "$V" "$deb"
  OUT=$DIST packaging/linux/build-rpm.sh "$bin" "$V" "$arch"
  python3 packaging/pypi/build_wheel.py --bin-dir "$bin" --out "$DIST"
done

win=$TARGET_DIR/x86_64-pc-windows-gnu/release
packaging/windows/build-windows.sh
python3 packaging/pypi/build_wheel.py --windows --bin-dir "$win" --out "$DIST"

node packaging/npm/build.js --out "$DIST/npm" \
  --target "linux-x64=$TARGET_DIR/x86_64-unknown-linux-gnu/release" \
  --target "linux-arm64=$TARGET_DIR/aarch64-unknown-linux-gnu/release" \
  --target "win32-x64=$win"
for p in "$DIST"/npm/*/; do (cd "$p" && npm pack --silent --pack-destination "$DIST"); done

# Keep only the files people download.
find "$DIST" -mindepth 1 -maxdepth 1 -type d -exec rm -rf {} +
rm -f "$DIST"/*.sha256
# The release doubles as a flat apt repository (signed by the maintainer later).
python3 packaging/linux/apt-index.py "$DIST"
(cd "$DIST" && sha256sum -- * >SHA256SUMS && cat SHA256SUMS)
