#!/usr/bin/env python3
"""Index the .deb files in a release directory as a flat apt repository.

Writes Packages, Packages.gz and Release next to the packages. The release on
GitHub is then the repository:

    deb [signed-by=/usr/share/keyrings/outsy.gpg] https://github.com/nky001/outsy/releases/latest/download/ ./

Release is signed later, on the maintainer's machine (packaging/sign-release.sh
adds InRelease and Release.gpg). Output depends only on the packages and
SOURCE_DATE_EPOCH, so it is reproducible.
"""
import argparse
import email.utils
import gzip
import hashlib
import io
import os
import subprocess
import sys
from pathlib import Path


def hashes(data: bytes) -> dict:
    return {
        "MD5sum": hashlib.md5(data).hexdigest(),
        "SHA1": hashlib.sha1(data).hexdigest(),
        "SHA256": hashlib.sha256(data).hexdigest(),
    }


def entry(deb: Path) -> str:
    control = subprocess.run(
        ["dpkg-deb", "-f", str(deb)], check=True, capture_output=True, text=True
    ).stdout.rstrip("\n")
    data = deb.read_bytes()
    lines = [control, f"Filename: {deb.name}", f"Size: {len(data)}"]
    lines += [f"{k}: {v}" for k, v in hashes(data).items()]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dist", type=Path)
    a = ap.parse_args()
    debs = sorted(a.dist.glob("*.deb"))
    if not debs:
        print("no .deb files", file=sys.stderr)
        return 1
    packages = "\n".join(entry(d) for d in debs).encode()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, filename="") as gz:
        gz.write(packages)
    packages_gz = buf.getvalue()
    archs = sorted(
        {
            subprocess.run(
                ["dpkg-deb", "-f", str(d), "Architecture"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            for d in debs
        }
    )
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0") or 0)
    release = [
        "Origin: Outsy",
        "Label: Outsy",
        "Suite: stable",
        "Codename: stable",
        f"Date: {email.utils.formatdate(epoch, usegmt=True)}",
        f"Architectures: {' '.join(archs)}",
        "Description: Outsy releases",
    ]
    files = {"Packages": packages, "Packages.gz": packages_gz}
    for field, key in (("MD5Sum", "MD5sum"), ("SHA1", "SHA1"), ("SHA256", "SHA256")):
        release.append(f"{field}:")
        for name, data in files.items():
            release.append(f" {hashes(data)[key]} {len(data):>16} {name}")
    (a.dist / "Packages").write_bytes(packages)
    (a.dist / "Packages.gz").write_bytes(packages_gz)
    (a.dist / "Release").write_text("\n".join(release) + "\n")
    print(f"apt index for {len(debs)} packages ({' '.join(archs)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
