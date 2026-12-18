#!/usr/bin/env node
/**
 * Stage prebuilt Rust binaries into npm platform packages and sync semver versions.
 *
 * Designed for `.github/workflows/release-npm-binaries.yml` and local dry-run staging:
 *
 *   node npm/scripts/stage-npm-packages.mjs \
 *     --package approuter-rs \
 *     --version 0.1.0 \
 *     --artifacts ./artifacts \
 *     --release-assets ./release-assets
 */

import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const NPM_ROOT = path.resolve(__dirname, '..');

const SUPPORTED_PACKAGES = {
  'approuter-rs': {
    binBase: 'sap-approuter-rs',
    scope: '@sap-tutorials',
  },
  'cap-edge-rs': {
    binBase: 'sap-cap-edge-rs',
    scope: '@sap-tutorials',
  },
};

const PLATFORMS = [
  { suffix: 'linux-x64-musl', target: 'x86_64-unknown-linux-musl', ext: '' },
  { suffix: 'linux-arm64-musl', target: 'aarch64-unknown-linux-musl', ext: '' },
  { suffix: 'win32-x64-msvc', target: 'x86_64-pc-windows-msvc', ext: '.exe' },
  { suffix: 'darwin-arm64', target: 'aarch64-apple-darwin', ext: '' },
  { suffix: 'darwin-x64', target: 'x86_64-apple-darwin', ext: '' },
];

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith('--')) continue;
    const key = token.slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith('--')) {
      args[key] = true;
    } else {
      args[key] = next;
      i += 1;
    }
  }
  return args;
}

function sha256File(filePath) {
  const hash = createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

function resolveArtifactBinary(artifactsDir, pkgName, binBase, platform) {
  const binFile = `${binBase}${platform.ext}`;
  const altFile = `${pkgName}${platform.ext}`;
  const candidates = [
    path.join(artifactsDir, `bin-${pkgName}-${platform.suffix}`, binFile),
    path.join(artifactsDir, `bin-${pkgName}-${platform.suffix}`, altFile),
    path.join(artifactsDir, platform.suffix, binFile),
    path.join(artifactsDir, platform.target, 'release', binFile),
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }

  throw new Error(
    `Missing prebuilt binary for ${pkgName} (${platform.suffix}). Checked:\n` +
      candidates.map((c) => `  - ${c}`).join('\n')
  );
}

function writeJson(filePath, data) {
  fs.writeFileSync(filePath, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const pkgName = args.package;
  const version = args.version;
  const artifactsDir = args.artifacts ? path.resolve(args.artifacts) : null;
  const releaseAssetsDir = args['release-assets']
    ? path.resolve(args['release-assets'])
    : null;
  const syncOnly = Boolean(args['sync-only']);

  if (!pkgName || !SUPPORTED_PACKAGES[pkgName]) {
    console.error(
      `Usage: stage-npm-packages.mjs --package <${Object.keys(SUPPORTED_PACKAGES).join('|')}> --version <semver> [--artifacts <dir>] [--release-assets <dir>] [--sync-only]`
    );
    process.exit(1);
  }

  if (!version || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) {
    console.error(`Invalid semver version: '${version ?? ''}'`);
    process.exit(1);
  }

  if (!syncOnly && !artifactsDir) {
    console.error('Missing required --artifacts <dir> (or pass --sync-only to only sync versions).');
    process.exit(1);
  }

  const { binBase, scope } = SUPPORTED_PACKAGES[pkgName];
  const pkgRoot = path.join(NPM_ROOT, pkgName);
  const checksumLines = [];

  if (releaseAssetsDir && !syncOnly) {
    fs.mkdirSync(releaseAssetsDir, { recursive: true });
  }

  for (const platform of PLATFORMS) {
    const platformDir = path.join(pkgRoot, 'platforms', platform.suffix);
    const platformPkgJsonPath = path.join(platformDir, 'package.json');

    if (!fs.existsSync(platformPkgJsonPath)) {
      throw new Error(`Missing platform template: ${platformPkgJsonPath}`);
    }

    const platformPkg = JSON.parse(fs.readFileSync(platformPkgJsonPath, 'utf8'));
    platformPkg.version = version;
    writeJson(platformPkgJsonPath, platformPkg);

    if (!syncOnly) {
      const srcBin = resolveArtifactBinary(artifactsDir, pkgName, binBase, platform);
      const dstBinDir = path.join(platformDir, 'bin');
      const dstBin = path.join(dstBinDir, `${binBase}${platform.ext}`);
      fs.mkdirSync(dstBinDir, { recursive: true });
      fs.copyFileSync(srcBin, dstBin);
      if (!platform.ext) {
        fs.chmodSync(dstBin, 0o755);
      }

      if (releaseAssetsDir) {
        const assetName = `${binBase}-${platform.suffix}${platform.ext}`;
        const assetPath = path.join(releaseAssetsDir, assetName);
        fs.copyFileSync(srcBin, assetPath);
        checksumLines.push(`${sha256File(assetPath)}  ${assetName}`);
      }

      console.log(`Staged ${platformPkg.name}@${version} -> ${path.relative(NPM_ROOT, dstBin)}`);
    } else {
      console.log(`Synced ${platformPkg.name}@${version}`);
    }
  }

  if (releaseAssetsDir && !syncOnly) {
    const sumsPath = path.join(releaseAssetsDir, 'SHA256SUMS.txt');
    fs.writeFileSync(sumsPath, `${checksumLines.join('\n')}\n`, 'utf8');
    console.log(`Wrote checksums -> ${sumsPath}`);
  }

  const wrapperPkgJsonPath = path.join(pkgRoot, 'package.json');
  const wrapperPkg = JSON.parse(fs.readFileSync(wrapperPkgJsonPath, 'utf8'));
  const depPrefix = `${scope}/${pkgName}-`;
  wrapperPkg.version = version;
  if (wrapperPkg.optionalDependencies) {
    for (const dep of Object.keys(wrapperPkg.optionalDependencies)) {
      if (dep.startsWith(depPrefix)) {
        wrapperPkg.optionalDependencies[dep] = version;
      }
    }
  }
  writeJson(wrapperPkgJsonPath, wrapperPkg);
  console.log(`Synced wrapper ${wrapperPkg.name}@${version}`);
}

main();
