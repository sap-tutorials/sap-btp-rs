#!/usr/bin/env node
'use strict';

const { spawn } = require('node:child_process');

const DEFAULT_CHILD_CMD = ['node', 'server.js'];

const PLATFORM_PACKAGES = {
  'linux-x64': {
    pkg: '@sap-tutorials/approuter-rs-linux-x64-musl',
    bin: 'bin/sap-approuter-rs',
  },
  'linux-arm64': {
    pkg: '@sap-tutorials/approuter-rs-linux-arm64-musl',
    bin: 'bin/sap-approuter-rs',
  },
  'win32-x64': {
    pkg: '@sap-tutorials/approuter-rs-win32-x64-msvc',
    bin: 'bin/sap-approuter-rs.exe',
  },
  'darwin-arm64': {
    pkg: '@sap-tutorials/approuter-rs-darwin-arm64',
    bin: 'bin/sap-approuter-rs',
  },
  'darwin-x64': {
    pkg: '@sap-tutorials/approuter-rs-darwin-x64',
    bin: 'bin/sap-approuter-rs',
  },
};

function extractBypassCommand(argv) {
  const sepIndex = argv.indexOf('--');
  if (sepIndex !== -1 && sepIndex + 1 < argv.length) {
    return argv.slice(sepIndex + 1);
  }
  return DEFAULT_CHILD_CMD.slice();
}

function spawnAndForward(command, args) {
  const isWinCmd =
    process.platform === 'win32' &&
    (command === 'npm' || command === 'npx' || /\.(cmd|bat)$/i.test(command));

  const child = spawn(command, args, {
    stdio: 'inherit',
    shell: isWinCmd,
  });

  const forwardSignal = (signal) => {
    if (!child.killed) {
      try {
        child.kill(signal);
      } catch {
        // Ignore if child already exited.
      }
    }
  };

  process.on('SIGTERM', () => forwardSignal('SIGTERM'));
  process.on('SIGINT', () => forwardSignal('SIGINT'));

  child.on('error', (err) => {
    process.stderr.write(
      `[sap-approuter-rs] Failed to spawn '${command}': ${err.message}\n`
    );
    process.exit(1);
  });

  child.on('exit', (code, signal) => {
    if (signal) {
      process.kill(process.pid, signal);
      return;
    }
    process.exit(code ?? 1);
  });
}

function resolveBinary() {
  const override = process.env.SAP_APPROUTER_RS_BIN;
  if (override && override.trim().length > 0) {
    return override.trim();
  }

  const key = `${process.platform}-${process.arch}`;
  const entry = PLATFORM_PACKAGES[key];
  if (!entry) {
    process.stderr.write(
      `[sap-approuter-rs] Unsupported platform '${key}'.\n` +
        `Supported targets: ${Object.keys(PLATFORM_PACKAGES).join(', ')}.\n` +
        `Set SAP_APPROUTER_RS_BIN=/path/to/sap-approuter-rs for a custom binary, ` +
        `or set APPROUTER_RS_BYPASS=true to fall back directly to Node.js.\n`
    );
    process.exit(1);
  }

  const specifier = `${entry.pkg}/${entry.bin}`;
  try {
    return require.resolve(specifier);
  } catch (err) {
    process.stderr.write(
      `[sap-approuter-rs] Could not resolve prebuilt binary package '${specifier}'.\n` +
        `Make sure optionalDependencies were not skipped (avoid '--omit=optional' or '--no-optional').\n` +
        `For local development, set SAP_APPROUTER_RS_BIN=/path/to/sap-approuter-rs, ` +
        `or set APPROUTER_RS_BYPASS=true to run Node.js directly.\n` +
        `Cause: ${err.message}\n`
    );
    process.exit(1);
  }
}

const rawArgs = process.argv.slice(2);

if (process.env.APPROUTER_RS_BYPASS === 'true') {
  const [cmd, ...args] = extractBypassCommand(rawArgs);
  spawnAndForward(cmd, args);
} else {
  const binPath = resolveBinary();
  spawnAndForward(binPath, rawArgs);
}
