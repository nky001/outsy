#!/bin/bash
# Build a .deb from already-built binaries.
# usage: build-deb.sh <bin-dir> [version] [arch]   output: dist/outsy_<version>_<arch>.deb
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${1:?bin dir with the five outsy binaries}
VERSION=${2:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$HERE/../../Cargo.toml" | head -1)}
ARCH=${3:-$(dpkg --print-architecture)}
OUT=${OUT:-$HERE/../../dist}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
P=$W/pkg
install -d "$P/DEBIAN" "$P/usr/bin" "$P/lib/systemd/system" "$P/etc/outsy" "$P/usr/share/man/man1" "$P/usr/share/man/man8" "$P/usr/share/doc/outsy"
for b in outsy outsyd outsy-helper outsy-control outsy-relay; do install -m 755 "$BIN/$b" "$P/usr/bin/$b"; done
install -m 644 "$HERE"/units/*.service "$P/lib/systemd/system/"
install -m 644 "$HERE/../node.toml.template" "$P/etc/outsy/node.toml"
gzip -9n -c "$HERE/man/outsy.1" >"$P/usr/share/man/man1/outsy.1.gz"
for m in outsyd outsy-helper outsy-control outsy-relay; do gzip -9n -c "$HERE/man/$m.8" >"$P/usr/share/man/man8/$m.8.gz"; done
printf 'Outsy: self-hosted authorized access between sites.\nLicense: MIT OR Apache-2.0\n' >"$P/usr/share/doc/outsy/copyright"
# The newest GLIBC symbol the binaries use is the oldest libc they run on.
GLIBC=$(readelf -VW "$BIN"/outsy "$BIN"/outsyd "$BIN"/outsy-helper "$BIN"/outsy-control "$BIN"/outsy-relay \
  | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -Vu | tail -1)
[ -n "$GLIBC" ] || { echo "cannot tell which glibc the binaries need" >&2; exit 1; }
sed -e "s/@VERSION@/$VERSION/" -e "s/@GLIBC@/$GLIBC/" -e "s/@ARCH@/$ARCH/" "$HERE/deb/control.in" >"$P/DEBIAN/control"
echo "Installed-Size: $(du -sk "$P" | cut -f1)" >>"$P/DEBIAN/control"
install -m 644 "$HERE/deb/conffiles" "$P/DEBIAN/conffiles"
for s in postinst prerm postrm; do install -m 755 "$HERE/deb/$s" "$P/DEBIAN/$s"; done
mkdir -p "$OUT"
dpkg-deb --root-owner-group -Zxz -z9 --build "$P" "$OUT/outsy_${VERSION}_${ARCH}.deb" >/dev/null
echo "$OUT/outsy_${VERSION}_${ARCH}.deb"
