#!/bin/bash
# Build the container images from the release tarballs in dist/ and push them for
# Intel and ARM: publish.sh <registry> <version> <revision>
set -euo pipefail
cd "$(dirname "$0")/../.."
registry=${1:?registry, e.g. ghcr.io/owner} version=${2:?version} revision=${3:?revision}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for pair in amd64:x86_64 arm64:aarch64; do
  mkdir -p "$work/${pair%%:*}/out"
  tar -xzf "dist/outsy-$version-${pair##*:}.tar.gz" -C "$work/${pair%%:*}/out" --strip-components=1
done
for target in cli node helper control relay; do
  case $target in cli) name=outsy;; *) name=outsy-$target;; esac
  image=$registry/$name
  refs=()
  for arch in amd64 arm64; do
    # The prebuilt binaries stand in for the Dockerfile's compile stage.
    docker buildx build -f packaging/container/Dockerfile --target "$target" \
      --platform "linux/$arch" --build-context "build=$work/$arch" --provenance=false \
      --build-arg "VERSION=$version" --build-arg "REVISION=$revision" \
      -t "$image:$version-$arch" --push .
    refs+=("$image:$version-$arch")
  done
  docker buildx imagetools create -t "$image:$version" -t "$image:latest" "${refs[@]}"
done
