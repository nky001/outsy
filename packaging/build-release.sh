#!/bin/bash
# Build a release tarball with checksums, an SBOM and (optionally) signatures.
#
#   packaging/build-release.sh            -> dist/outsy-<version>-<arch>.tar.gz
#
# Environment:
#   DIST               output directory (default: dist)
#   CARGO_TARGET_DIR   cargo target directory (default: target)
#   SOURCE_DATE_EPOCH  timestamp for archive members (default: last commit time
#                      if this is a git checkout, else the Cargo.toml mtime)
#   MINISIGN_KEY       path to a minisign secret key file: signs the tarball
#   COSIGN_KEY         path to a cosign private key: signs the tarball (cosign sign-blob)
# Signing keys are only ever read from files; nothing secret is taken from argv.
# Without a key the signing step is skipped and says so.
set -eu
cd "$(dirname "$0")/.."
TARGET_DIR=${CARGO_TARGET_DIR:-target}
DIST=${DIST:-dist}

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
  SOURCE_DATE_EPOCH=$(git log -1 --format=%ct 2>/dev/null || stat -c %Y Cargo.toml)
fi
export SOURCE_DATE_EPOCH
# Strip the build directory out of any embedded paths so two checkouts agree.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$PWD=/build --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"

packaging/version-check.sh
# BIN_DIR and ARCH package binaries that were built elsewhere (see release.sh).
if [ -z "${BIN_DIR:-}" ]; then
  cargo build --release --locked --workspace
  BIN_DIR=$TARGET_DIR/release
fi
ver=$(cargo pkgid -p outsy | sed 's/.*[#@]//')
arch=${ARCH:-$(uname -m)}
name=outsy-$ver-$arch
stage=$DIST/$name
rm -rf "$stage"; mkdir -p "$stage"
bins="outsy outsyd outsy-helper outsy-control outsy-relay"
for b in $bins; do install -m 755 "$BIN_DIR/$b" "$stage/$b"; done
cp -r packaging/systemd packaging/node.toml.template packaging/install.sh "$stage/"
mkdir -p "$stage/man" && cp packaging/linux/man/* "$stage/man/" 2>/dev/null || true
cp LICENSE-MIT LICENSE-APACHE "$stage/" 2>/dev/null || true

# SBOM: CycloneDX when the tool exists, otherwise the resolved dependency graph
# from `cargo metadata` (always available, lists exact versions from Cargo.lock).
if command -v cargo-cyclonedx >/dev/null 2>&1; then
  cargo cyclonedx --format json --override-filename sbom >/dev/null 2>&1 || true
  [ -f sbom.json ] && mv sbom.json "$stage/sbom.cdx.json"
fi
if [ ! -f "$stage/sbom.cdx.json" ]; then
  cargo metadata --locked --format-version 1 \
    | python3 -c '
import json, sys
m = json.load(sys.stdin)
members = set(m["workspace_members"])
comps = []
for p in sorted(m["packages"], key=lambda p: (p["name"], p["version"])):
    comps.append({"type": "library", "name": p["name"], "version": p["version"],
                  "purl": "pkg:cargo/%s@%s" % (p["name"], p["version"]),
                  "licenses": [{"expression": p["license"]}] if p.get("license") else [],
                  "scope": "required",
                  "properties": [{"name": "outsy:workspace-member", "value": str(p["id"] in members).lower()}]})
print(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
                  "metadata": {"component": {"type": "application", "name": "outsy"}},
                  "components": comps}, indent=1))' >"$stage/sbom.cdx.json"
fi

(cd "$stage" && find . -type f ! -name SHA256SUMS | sort | sed 's|^\./||' | xargs sha256sum >SHA256SUMS)

# Deterministic archive: sorted names, fixed owner and mtime, no gzip timestamp.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
    -C "$DIST" -cf - "$name" | gzip -n -9 >"$stage.tar.gz"
(cd "$DIST" && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256")

signed=0
if [ -n "${MINISIGN_KEY:-}" ]; then
  if command -v minisign >/dev/null 2>&1; then
    minisign -S -s "$MINISIGN_KEY" -m "$stage.tar.gz" && signed=1
  else
    echo "MINISIGN_KEY is set but minisign is not installed: tarball NOT signed" >&2
  fi
fi
if [ -n "${COSIGN_KEY:-}" ]; then
  if command -v cosign >/dev/null 2>&1; then
    cosign sign-blob --yes --key "$COSIGN_KEY" --output-signature "$stage.tar.gz.cosign.sig" "$stage.tar.gz" >/dev/null && signed=1
  else
    echo "COSIGN_KEY is set but cosign is not installed: tarball NOT signed" >&2
  fi
fi
[ $signed = 1 ] || echo "note: tarball not signed (set MINISIGN_KEY or COSIGN_KEY to a key file to sign)" >&2

echo "$stage.tar.gz"
