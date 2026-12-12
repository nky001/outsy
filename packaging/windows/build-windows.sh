#!/bin/bash
# Cross-build the Windows admin CLI and package it: dist/outsy-<ver>-x86_64-windows.zip (+ .sha256).
# Needs: rustup target x86_64-pc-windows-gnu, gcc-mingw-w64-x86-64, cmake, python3.
set -eu
cd "$(dirname "$0")/../.."
TARGET_DIR=${CARGO_TARGET_DIR:-target}
T=x86_64-pc-windows-gnu
cargo build --release --locked --target $T -p outsy
ver=$(cargo pkgid -p outsy | sed 's/.*[#@]//')
DIST=${DIST:-dist}
stage=$DIST/outsy-$ver-x86_64-windows
rm -rf "$stage"; mkdir -p "$stage"
cp "$TARGET_DIR/$T/release/outsy.exe" "$stage/outsy.exe"
cp packaging/windows/outsy-wsl.cmd packaging/windows/install-wsl.ps1 "$stage/"
python3 - "$stage" "$stage.zip" <<'PY'
import sys, zipfile, os
src, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for f in sorted(os.listdir(src)):
        z.write(os.path.join(src, f), f)
PY
(cd "$DIST" && sha256sum "outsy-$ver-x86_64-windows.zip" >"outsy-$ver-x86_64-windows.zip.sha256")
echo "$stage.zip"
