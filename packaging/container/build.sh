#!/bin/sh
# Build the Outsy images with buildx. Nothing is pushed unless PUSH=1.
#   packaging/container/build.sh                       # host arch, loaded locally
#   PLATFORMS=linux/amd64,linux/arm64 PUSH=1 REGISTRY=registry.example/outsy \
#     packaging/container/build.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
registry=${REGISTRY:-outsy}
version=${VERSION:-$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)}
version=${version:-dev}
revision=${REVISION:-$(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo unknown)}
platforms=${PLATFORMS:-}
targets=${TARGETS:-cli node helper control relay}
runner=${CONTAINER_CLI:-docker}

for t in $targets; do
  set -- build -f "$here/Dockerfile" --target "$t" \
    --build-arg "VERSION=$version" --build-arg "REVISION=$revision" \
    -t "$registry/$t:$version" -t "$registry/$t:latest"
  if [ -n "$platforms" ]; then set -- "$@" --platform "$platforms"; fi
  if [ "${PUSH:-0}" = 1 ]; then
    set -- "$@" --push
  elif [ -z "$platforms" ] || [ "$platforms" = "${platforms%,*}" ]; then
    set -- "$@" --load   # --load only supports a single platform
  fi
  if [ "$runner" = docker ]; then set -- buildx "$@"; fi
  echo "== $runner $*"
  "$runner" "$@" "$root"
done
