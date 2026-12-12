#!/bin/bash
# Fill the package-manager templates with real release URLs and hashes.
#   make-manifests.sh --version 0.1.0 --win-url URL --win-sha256 HEX \
#       [--homepage URL] [--publisher NAME] [--winget-id Pub.Name] [--out dist/pkg]
# Fails if any placeholder is left unfilled, so nothing half-templated can be submitted.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
OUT=$ROOT/dist/pkg
HOMEPAGE=https://outsy.niti.life
PUBLISHER=Nitish
WINGET_ID=Outsy.Outsy
VERSION= WIN_URL= WIN_SHA256=
die() { echo "make-manifests: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case $1 in
    --version) VERSION=$2;; --win-url) WIN_URL=$2;; --win-sha256) WIN_SHA256=$2;;
    --homepage) HOMEPAGE=$2;;
    --publisher) PUBLISHER=$2;; --winget-id) WINGET_ID=$2;; --out) OUT=$2;;
    *) die "unknown option $1";;
  esac
  shift 2 || die "option needs a value"
done
[ -n "$VERSION" ] && [ -n "$WIN_URL" ] && [ -n "$WIN_SHA256" ] || die "--version, --win-url and --win-sha256 are required"
case $WIN_URL in https://*) ;; *) die "--win-url must be https";; esac
hex64() { printf '%s' "$1" | grep -Eq '^[0-9a-fA-F]{64}$'; }
hex64 "$WIN_SHA256" || die "--win-sha256 must be 64 hex characters"
WIN_SHA256=$(printf '%s' "$WIN_SHA256" | tr a-f A-F)   # winget wants upper case

render() { # render <template> <dest>
  mkdir -p "$(dirname "$2")"
  sed -e "s|@VERSION@|$VERSION|g" -e "s|@WIN_URL@|$WIN_URL|g" -e "s|@WIN_SHA256@|$WIN_SHA256|g" \
      -e "s|@HOMEPAGE@|$HOMEPAGE|g" \
      -e "s|@PUBLISHER@|$PUBLISHER|g" -e "s|@WINGET_ID@|$WINGET_ID|g" "$1" >"$2"
  if grep -q '@[A-Z_0-9]*@' "$2"; then die "unfilled placeholder in $2: $(grep -o '@[A-Z_0-9]*@' "$2" | sort -u | tr '\n' ' ')"; fi
}
T=$HERE/templates
W=$OUT/winget/$VERSION
render "$T/winget.version.yaml.tmpl"   "$W/$WINGET_ID.yaml"
render "$T/winget.installer.yaml.tmpl" "$W/$WINGET_ID.installer.yaml"
render "$T/winget.locale.yaml.tmpl"    "$W/$WINGET_ID.locale.en-US.yaml"
render "$T/scoop.json.tmpl"            "$OUT/scoop/outsy.json"
render "$T/choco.nuspec.tmpl"          "$OUT/choco/outsy.nuspec"
render "$T/choco.install.ps1.tmpl"     "$OUT/choco/tools/chocolateyinstall.ps1"
render "$T/choco.uninstall.ps1.tmpl"   "$OUT/choco/tools/chocolateyuninstall.ps1"
echo "$OUT"
