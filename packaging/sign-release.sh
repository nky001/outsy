#!/bin/bash
# Sign a published release with the maintainer's minisign key. Run it on the
# maintainer's own machine (Git Bash on Windows works): the secret key and its
# password never reach CI.
#
#   packaging/sign-release.sh <tag> [secret-key-file]     (default ~/outsy.key)
#
# Downloads the release, checks every file against SHA256SUMS, signs SHA256SUMS
# (Minisign 2, SLH-DSA: SHA256SUMS.minisig2) and the apt index (GPG: InRelease
# and Release.gpg), verifies both against packaging/minisign.pub and
# packaging/outsy-archive.gpg, and uploads them to the release.
set -eu
tag=${1:?usage: sign-release.sh <tag> [secret-key-file]}
key=${2:-$HOME/outsy.key}
repo=${OUTSY_REPO:-nky001/outsy}
here=$(cd "$(dirname "$0")" && pwd)
ms=${MINISIGN:-minisign}
# winget installs minisign without putting it on PATH.
if ! command -v "$ms" >/dev/null && [ -n "${LOCALAPPDATA:-}" ]; then
  for f in "$LOCALAPPDATA"/Microsoft/WinGet/Packages/jedisct1.minisign_*/minisign-win64/x86_64/minisign.exe; do
    [ -x "$f" ] && ms=$f
  done
fi
command -v "$ms" >/dev/null || { echo "minisign not found (set MINISIGN=path/to/minisign)" >&2; exit 1; }
command -v gh >/dev/null || { echo "gh not found" >&2; exit 1; }
[ -f "$key" ] || { echo "no secret key at $key" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
echo "downloading $tag"
gh release download "$tag" --repo "$repo" --dir "$work" --pattern '*'
rm -f "$work"/SHA256SUMS.minisig* "$work"/InRelease "$work"/Release.gpg
(cd "$work" && sha256sum -c --quiet SHA256SUMS) || { echo "a release file does not match SHA256SUMS: not signing" >&2; exit 1; }
"$ms" -S -s "$key" -m "$work/SHA256SUMS" -t "outsy $tag SHA256SUMS"
sig=$(ls "$work"/SHA256SUMS.minisig2 "$work"/SHA256SUMS.minisig 2>/dev/null | head -1)
[ -n "$sig" ] || { echo "minisign wrote no signature" >&2; exit 1; }
"$ms" -V -p "$here/minisign.pub" -m "$work/SHA256SUMS" -x "$sig"
upload=("$sig")
if [ -f "$work/Release" ]; then
  gpg=${GPG:-gpg}
  fpr=${OUTSY_GPG_KEY:-CDB1368ACA7C8AEC7D2441284C9B914886F217DF}
  command -v "$gpg" >/dev/null || { echo "gpg not found (set GPG=path/to/gpg)" >&2; exit 1; }
  echo "signing the apt index with GPG key $fpr"
  "$gpg" --local-user "$fpr" --digest-algo SHA512 --clearsign -o "$work/InRelease" "$work/Release"
  "$gpg" --local-user "$fpr" --digest-algo SHA512 --armor --detach-sign -o "$work/Release.gpg" "$work/Release"
  gpgv=${GPGV:-gpgv}
  "$gpgv" --keyring "$here/outsy-archive.gpg" "$work/InRelease"
  "$gpgv" --keyring "$here/outsy-archive.gpg" "$work/Release.gpg" "$work/Release"
  upload+=("$work/InRelease" "$work/Release.gpg")
fi
gh release upload "$tag" "${upload[@]}" --repo "$repo" --clobber
echo "signed $tag: $(for f in "${upload[@]}"; do basename "$f"; done | tr '\n' ' ')uploaded"
