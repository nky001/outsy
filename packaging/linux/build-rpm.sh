#!/bin/bash
# Build an .rpm from already-built binaries.
# usage: build-rpm.sh <bin-dir> [version] [arch]   output: dist/outsy-<version>-1.<arch>.rpm
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
BIN=$(cd "${1:?bin dir with the five outsy binaries}" && pwd)
VERSION=${2:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)}
ARCH=${3:-$(uname -m)}
OUT=${OUT:-$ROOT/dist}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$OUT"
cat >"$W/outsy.spec" <<SPEC
%global debug_package %{nil}
%global __strip /bin/true
%global _build_id_links none
%global units outsy-helper.service outsyd.service outsy-control.service outsy-relay.service
Name:     outsy
Version:  $VERSION
Release:  1
Summary:  Reach specific devices on networks you run, without joining the whole network
License:  MIT OR Apache-2.0
URL:      https://outsy.niti.life
Vendor:   Nitish <hello@niti.life>
Packager: Nitish <hello@niti.life>
Requires: nftables, iproute, systemd
Recommends: openssh-clients

%description
Outsy connects people and sites to specific services, even when their networks
use the same addresses. It is self-hosted and uses post-quantum hybrid key
agreement for every connection.

%install
for b in outsy outsyd outsy-helper outsy-control outsy-relay; do install -Dm755 "$BIN/\$b" "%{buildroot}/usr/bin/\$b"; done
for u in %{units}; do install -Dm644 "$HERE/units/\$u" "%{buildroot}/usr/lib/systemd/system/\$u"; done
install -Dm644 "$HERE/../node.toml.template" "%{buildroot}/etc/outsy/node.toml"
install -Dm644 "$HERE/man/outsy.1" "%{buildroot}/usr/share/man/man1/outsy.1"
for m in "$HERE"/man/*.8; do install -Dm644 "\$m" "%{buildroot}/usr/share/man/man8/\$(basename "\$m")"; done
install -Dm644 "$ROOT/LICENSE-MIT" "%{buildroot}/usr/share/licenses/outsy/LICENSE-MIT"
install -Dm644 "$ROOT/LICENSE-APACHE" "%{buildroot}/usr/share/licenses/outsy/LICENSE-APACHE"

%pre
getent group outsy >/dev/null || groupadd -r outsy
getent passwd outsy >/dev/null || useradd -r -g outsy -s /sbin/nologin -M outsy
exit 0

%post
install -d -m 0750 -o outsy -g outsy /var/lib/outsy
install -d -m 0700 /var/lib/outsy-helper
printf 'OUTSY_HELPER_ALLOW="--allow-uid %%s --allow-gid %%s"\n' "\$(id -u outsy)" "\$(getent group outsy | cut -d: -f3)" >/etc/outsy/helper.env
if [ -d /run/systemd/system ]; then systemctl daemon-reload || :; fi

%preun
if [ \$1 -eq 0 ]; then
  if [ -d /run/systemd/system ]; then systemctl disable --now %{units} >/dev/null 2>&1 || :; fi
  # Removes only what the helper journaled as its own; other routes and tables stay.
  /usr/bin/outsy-helper teardown --journal /var/lib/outsy-helper/journal.json >/dev/null 2>&1 || :
fi

%postun
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || :
  if [ \$1 -ge 1 ]; then systemctl try-restart %{units} || :; fi
fi
if [ \$1 -eq 0 ]; then rm -f /etc/outsy/helper.env; fi

%files
/usr/bin/outsy*
/usr/lib/systemd/system/outsy*.service
%dir /etc/outsy
%config(noreplace) /etc/outsy/node.toml
/usr/share/man/man1/outsy.1*
/usr/share/man/man8/outsy*.8*
/usr/share/licenses/outsy
SPEC
rpmbuild -bb --quiet --target "$ARCH" --define "_topdir $W/rpm" --define "_rpmdir $W/out" --define "_buildhost reproducible" \
  --define "use_source_date_epoch_as_buildtime 1" --define "clamp_mtime_to_source_date_epoch 1" "$W/outsy.spec" >&2
cp "$W/out/$ARCH/"*.rpm "$OUT/"
echo "$OUT/outsy-$VERSION-1.$ARCH.rpm"
