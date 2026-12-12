#!/usr/bin/env node
'use strict';
// Stage the npm packages for a release.
//
//   node build.js --out DIR [--version X.Y.Z] --target linux-x64=BINDIR [--target linux-arm64=BINDIR]
//                 [--target win32-x64=BINDIR]
//
// BINDIR holds the built outsy, outsyd and outsy-helper (Windows: outsy.exe only,
// the node itself runs on Linux). Output in DIR:
//   outsy/                the main package (shim + pinned checksums)
//   outsy-<target>/       one platform package per --target
// Run `npm pack` in each directory to get the tarballs. Nothing is published.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const BINS = ['outsy', 'outsyd', 'outsy-helper'];
const TARGETS = {
  'linux-x64': { os: 'linux', cpu: 'x64', bins: BINS, ext: '' },
  'linux-arm64': { os: 'linux', cpu: 'arm64', bins: BINS, ext: '' },
  'win32-x64': { os: 'win32', cpu: 'x64', bins: ['outsy'], ext: '.exe' },
};
const DESCRIPTION = 'Reach one device on another network, not the whole network. Self-hosted, with access that expires by itself';
const LICENSE = 'MIT OR Apache-2.0';
const ABOUT = {
  homepage: 'https://outsy.niti.life',
  author: 'Nitish <hello@niti.life> (https://niti.life)',
  repository: { type: 'git', url: 'git+https://github.com/nky001/outsy.git' },
};

function args(argv) {
  const o = { targets: [] };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--out') o.out = argv[++i];
    else if (a === '--version') o.version = argv[++i];
    else if (a === '--target') o.targets.push(argv[++i]);
    else throw new Error('unknown argument ' + a);
  }
  return o;
}

function workspaceVersion() {
  const t = fs.readFileSync(path.join(__dirname, '..', '..', 'Cargo.toml'), 'utf8');
  const m = /\[workspace\.package\][^[]*?version\s*=\s*"([^"]+)"/s.exec(t);
  if (!m) throw new Error('cannot read the workspace version; pass --version');
  return m[1];
}

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function copyDir(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const e of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, e.name);
    const d = path.join(dst, e.name);
    if (e.isDirectory()) copyDir(s, d);
    else fs.copyFileSync(s, d);
  }
}

function writeJson(file, obj) {
  fs.writeFileSync(file, JSON.stringify(obj, null, 2) + '\n');
}

function main() {
  const o = args(process.argv);
  if (!o.out || o.targets.length === 0) {
    throw new Error('usage: node build.js --out DIR [--version V] --target linux-x64=BINDIR ...');
  }
  const version = o.version || workspaceVersion();
  fs.rmSync(o.out, { recursive: true, force: true });
  const platforms = {};
  const optional = {};

  for (const spec of o.targets) {
    const [key, binDir] = spec.split('=');
    const t = TARGETS[key];
    if (!t || !binDir) throw new Error('bad --target ' + spec + ' (known: ' + Object.keys(TARGETS).join(', ') + ')');
    const pkg = 'outsy-' + key; // unscoped: no npm organization needed
    const dir = path.join(o.out, 'outsy-' + key);
    fs.mkdirSync(path.join(dir, 'bin'), { recursive: true });
    const bins = {};
    for (const b of t.bins) {
      const src = path.join(binDir, b + t.ext);
      if (!fs.existsSync(src)) throw new Error('missing ' + src);
      const dst = path.join(dir, 'bin', b + t.ext);
      fs.copyFileSync(src, dst);
      fs.chmodSync(dst, 0o755);
      bins[b] = sha256(dst);
    }
    writeJson(path.join(dir, 'package.json'), {
      name: pkg,
      version,
      description: DESCRIPTION + ' (' + key + ' binaries)',
      license: LICENSE,
      ...ABOUT,
      os: [t.os],
      cpu: [t.cpu],
      ...(t.os === 'linux' ? { libc: ['glibc'] } : {}),
      files: ['bin/'],
      publishConfig: { access: 'public' },
    });
    platforms[key] = { package: pkg, bins };
    optional[pkg] = version;
  }

  const main = path.join(o.out, 'outsy');
  copyDir(path.join(__dirname, 'main'), main);
  for (const f of fs.readdirSync(path.join(main, 'bin'))) fs.chmodSync(path.join(main, 'bin', f), 0o755);
  fs.copyFileSync(path.join(__dirname, '..', 'REGISTRY.md'), path.join(main, 'README.md'));
  writeJson(path.join(main, 'platforms.json'), platforms);
  writeJson(path.join(main, 'package.json'), {
    name: 'outsy',
    version,
    description: DESCRIPTION,
    license: LICENSE,
    ...ABOUT,
    bin: { outsy: 'bin/outsy.js', outsyd: 'bin/outsyd.js', 'outsy-helper': 'bin/outsy-helper.js' },
    files: ['bin/', 'lib/', 'platforms.json'],
    optionalDependencies: optional,
    engines: { node: '>=16' },
    keywords: ['vpn', 'networking', 'post-quantum', 'self-hosted', 'lan'],
    publishConfig: { access: 'public' },
  });
  process.stdout.write('staged ' + (Object.keys(platforms).length + 1) + ' packages at version ' + version + ' in ' + o.out + '\n');
}

try {
  main();
} catch (e) {
  process.stderr.write('build.js: ' + e.message + '\n');
  process.exit(2);
}
