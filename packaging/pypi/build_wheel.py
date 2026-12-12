#!/usr/bin/env python3
"""Assemble a platform wheel around prebuilt outsy binaries.

    python3 build_wheel.py --bin-dir DIR --out DIR [--version X.Y.Z] [--platform-tag TAG]

The platform tag defaults to manylinux_<glibc>_<arch>, where glibc is the newest
GLIBC symbol version the binaries need and arch comes from the ELF header. A
release meant for old distributions must be built on an old glibc (for example
a manylinux2014 container) so that the detected tag is honest.

With --windows the wheel carries outsy.exe only (the node runs on Linux) and is
tagged win_amd64.
Nothing is uploaded.
"""

import argparse
import base64
import csv
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
BINS = ["outsy", "outsyd", "outsy-helper"]
ELF_MACHINES = {0x3E: "x86_64", 0xB7: "aarch64"}


def project():
    try:
        import tomllib
    except ImportError:  # Python < 3.11
        sys.exit("build_wheel.py needs Python 3.11+ (tomllib) to read pyproject.toml")
    with open(os.path.join(HERE, "pyproject.toml"), "rb") as f:
        return tomllib.load(f)["project"]


def elf_arch(path):
    with open(path, "rb") as f:
        head = f.read(20)
    if head[:4] != b"\x7fELF":
        sys.exit("%s is not an ELF binary" % path)
    machine = int.from_bytes(head[18:20], "little")
    if machine not in ELF_MACHINES:
        sys.exit("unsupported ELF machine 0x%x in %s" % (machine, path))
    return ELF_MACHINES[machine]


def glibc_floor(paths):
    best = (2, 17)
    for p in paths:
        out = subprocess.run(["readelf", "-VW", p], capture_output=True, text=True)
        if out.returncode != 0:
            sys.exit("readelf failed on %s; pass --platform-tag explicitly" % p)
        for m in re.finditer(r"GLIBC_(\d+)\.(\d+)", out.stdout):
            best = max(best, (int(m.group(1)), int(m.group(2))))
    return best


def b64(digest):
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--version")
    ap.add_argument("--platform-tag")
    ap.add_argument("--windows", action="store_true")
    a = ap.parse_args()

    meta = project()
    version = a.version or meta["version"]
    bins = {n: os.path.join(a.bin_dir, n) for n in (["outsy.exe"] if a.windows else BINS)}
    for n, p in bins.items():
        if not os.path.exists(p):
            sys.exit("missing " + p)
    tag = a.platform_tag
    if not tag and a.windows:
        tag = "win_amd64"
    if not tag:
        major, minor = glibc_floor(bins.values())
        tag = "manylinux_%d_%d_%s" % (major, minor, elf_arch(bins["outsy"]))

    files = {}  # wheel path -> (bytes, mode)
    src = os.path.join(HERE, "src", "outsy")
    for fn in sorted(os.listdir(src)):
        if fn.endswith(".py"):
            with open(os.path.join(src, fn), "rb") as f:
                files["outsy/" + fn] = (f.read(), 0o644)
    sums = {}
    for n, p in bins.items():
        with open(p, "rb") as f:
            data = f.read()
        sums[n] = hashlib.sha256(data).hexdigest()
        files["outsy/bin/" + n] = (data, 0o755)
    files["outsy/_checksums.json"] = (json.dumps(sums, indent=2).encode() + b"\n", 0o644)

    dist = "outsy-" + version + ".dist-info"
    lic = meta.get("license", {}).get("text", "")
    lines = [
        "Metadata-Version: 2.1",
        "Name: " + meta["name"],
        "Version: " + version,
        "Summary: " + meta["description"],
        "License: " + lic,
        "Keywords: " + ",".join(meta.get("keywords", [])),
        "Requires-Python: " + meta["requires-python"],
        "Author-email: Nitish <hello@niti.life>",
        "Project-URL: Homepage, https://outsy.niti.life",
        "Project-URL: Quick start, https://outsy.niti.life/quickstart/",
        "Project-URL: Source, https://github.com/nky001/outsy",
        "Description-Content-Type: text/markdown",
    ]
    lines += ["Classifier: " + c for c in meta.get("classifiers", [])]
    with open(os.path.join(HERE, "..", "REGISTRY.md"), encoding="utf-8") as f:
        readme = f.read()
    files[dist + "/METADATA"] = (("\n".join(lines) + "\n\n" + readme).encode(), 0o644)
    files[dist + "/WHEEL"] = (
        ("Wheel-Version: 1.0\nGenerator: outsy-build-wheel\nRoot-Is-Purelib: false\nTag: py3-none-%s\n" % tag).encode(),
        0o644,
    )
    eps = "[console_scripts]\n" + "".join("%s = %s\n" % kv for kv in meta["scripts"].items())
    files[dist + "/entry_points.txt"] = (eps.encode(), 0o644)
    files[dist + "/top_level.txt"] = (b"outsy\n", 0o644)

    rec = io.StringIO()
    w = csv.writer(rec, lineterminator="\n")
    for path, (data, _) in files.items():
        w.writerow([path, "sha256=" + b64(hashlib.sha256(data).digest()), len(data)])
    w.writerow([dist + "/RECORD", "", ""])
    files[dist + "/RECORD"] = (rec.getvalue().encode(), 0o644)

    os.makedirs(a.out, exist_ok=True)
    name = "outsy-%s-py3-none-%s.whl" % (version, tag)
    target = os.path.join(a.out, name)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
        for path, (data, mode) in files.items():
            zi = zipfile.ZipInfo(path, date_time=(2026, 1, 1, 0, 0, 0))
            zi.external_attr = (0o100000 | mode) << 16
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, data)
    print(target)


if __name__ == "__main__":
    main()
