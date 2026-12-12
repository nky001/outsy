import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _die(code, msg):
    sys.stderr.write("outsy: " + msg + "\n")
    sys.exit(code)


def _executable(path):
    if os.access(path, os.X_OK):
        return path
    try:
        os.chmod(path, 0o755)
        return path
    except OSError:
        pass
    # Read-only install without the executable bit: run a private verified copy.
    d = os.path.join(tempfile.gettempdir(), "outsy-%d-%s" % (os.getuid(), _sha256(path)[:16]))
    os.makedirs(d, mode=0o700, exist_ok=True)
    dest = os.path.join(d, os.path.basename(path))
    with open(path, "rb") as s, open(dest, "wb") as t:
        t.write(s.read())
    os.chmod(dest, stat.S_IRWXU)
    return dest


_WINDOWS = os.name == "nt"


def run(name):
    """Verify the bundled binary against the digests pinned at build time, then exec it."""
    if _WINDOWS and name != "outsy":
        _die(18, "%s runs on Linux only; on Windows run the node inside WSL2" % name)
    name += ".exe" if _WINDOWS else ""
    try:
        with open(os.path.join(_HERE, "_checksums.json")) as f:
            want = json.load(f).get(name)
    except (OSError, ValueError):
        want = None
    path = os.path.join(_HERE, "bin", name)
    if want is None or not os.path.exists(path):
        _die(18, "%s is not bundled in this wheel" % name)
    got = _sha256(path)
    if got != want:
        _die(70, "checksum mismatch for %s (expected %s, got %s); refusing to run it" % (path, want, got))
    if _WINDOWS:
        # execv on Windows detaches from the console; wait for the child instead.
        try:
            sys.exit(subprocess.call([path] + sys.argv[1:]))
        except KeyboardInterrupt:
            sys.exit(130)
    path = _executable(path)
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        os.execv(path, [name] + sys.argv[1:])
    except OSError as e:
        _die(127, "cannot run %s: %s" % (path, e))
