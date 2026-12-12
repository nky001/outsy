'use strict';
// Resolves the prebuilt binary for this platform from the matching optional
// dependency, verifies its SHA-256 against the digest pinned in this package
// (platforms.json, written at build time), then runs it. Nothing is downloaded
// at install or run time.

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

function isMusl() {
  if (process.platform !== 'linux') return false;
  try {
    const h = process.report.getReport().header;
    return !h.glibcVersionRuntime;
  } catch (_) {
    return false;
  }
}

function sha256(file) {
  const h = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  const buf = Buffer.allocUnsafe(1 << 20);
  try {
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      h.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return h.digest('hex');
}

function die(code, msg) {
  process.stderr.write('outsy: ' + msg + '\n');
  process.exit(code);
}

function locate(name) {
  const platforms = require('../platforms.json');
  const key = process.platform + '-' + process.arch;
  const supported = Object.keys(platforms).join(', ');
  if (isMusl()) {
    die(18, 'this build needs glibc; musl-based systems (Alpine) are not supported. Supported: ' + supported);
  }
  const entry = platforms[key];
  if (!entry) {
    die(18, 'no prebuilt binary for ' + key + '. Supported: ' + supported +
      '. Build from source on other systems.');
  }
  const want = entry.bins[name];
  if (!want) {
    die(18, name + ' runs on Linux only' + (process.platform === 'win32' ? '; on Windows run the node inside WSL2 (the `outsy` command works here)' : ''));
  }
  let dir;
  try {
    dir = path.dirname(require.resolve(entry.package + '/package.json'));
  } catch (_) {
    die(18, 'the platform package ' + entry.package + ' is not installed (was it skipped with --omit=optional?). Reinstall without that flag.');
  }
  const file = path.join(dir, 'bin', name + (process.platform === 'win32' ? '.exe' : ''));
  if (!fs.existsSync(file)) die(18, 'missing binary ' + file);
  const got = sha256(file);
  if (got !== want) {
    die(70, 'checksum mismatch for ' + file + ' (expected ' + want + ', got ' + got + '); refusing to run it');
  }
  return file;
}

// npm does not keep the executable bit on files outside "bin"; set it, or fall
// back to a private verified copy when the install directory is read-only.
function executable(file) {
  if (process.platform === 'win32') return file;
  try {
    fs.accessSync(file, fs.constants.X_OK);
    return file;
  } catch (_) { /* fall through */ }
  try {
    fs.chmodSync(file, 0o755);
    return file;
  } catch (_) { /* read-only install: copy */ }
  const sum = sha256(file).slice(0, 16);
  const dest = path.join(os.tmpdir(), 'outsy-' + (process.getuid ? process.getuid() : 'u') + '-' + sum, path.basename(file));
  fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 });
  fs.copyFileSync(file, dest);
  fs.chmodSync(dest, 0o755);
  return dest;
}

module.exports = function run(name) {
  const bin = executable(locate(name));
  const r = spawnSync(bin, process.argv.slice(2), { stdio: 'inherit' });
  if (r.error) die(127, 'cannot run ' + bin + ': ' + r.error.message);
  if (r.signal) {
    process.kill(process.pid, r.signal);
    return;
  }
  process.exit(r.status === null ? 1 : r.status);
};
