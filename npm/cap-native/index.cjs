'use strict';

const fs = require('node:fs');
const path = require('node:path');

const PLATFORM_PACKAGES = {
  'linux-x64': [
    '@sap-tutorials/cap-native-linux-x64-gnu',
    '@sap-tutorials/cap-native-linux-x64-musl',
  ],
  'linux-arm64': ['@sap-tutorials/cap-native-linux-arm64-musl'],
  'win32-x64': ['@sap-tutorials/cap-native-win32-x64-msvc'],
  'darwin-arm64': ['@sap-tutorials/cap-native-darwin-arm64'],
  'darwin-x64': ['@sap-tutorials/cap-native-darwin-x64'],
};

function loadNativeAddon() {
  const attempted = [];

  // 1. Explicit local override for development/testing
  const envOverride = process.env.SAP_CAP_NATIVE_ADDON;
  if (envOverride && envOverride.trim().length > 0) {
    const resolved = path.resolve(envOverride.trim());
    attempted.push(`SAP_CAP_NATIVE_ADDON=${resolved}`);
    return require(resolved);
  }

  // 2. Local build outputs inside the package directory
  const key = `${process.platform}-${process.arch}`;
  const localCandidates = [
    path.join(__dirname, `cap-native.${key}.node`),
    path.join(__dirname, 'cap-native.node'),
  ];
  for (const candidate of localCandidates) {
    attempted.push(candidate);
    if (fs.existsSync(candidate)) {
      return require(candidate);
    }
  }

  // 3. Prebuilt platform optionalDependencies
  const packages = PLATFORM_PACKAGES[key] || [];
  const loadErrors = [];
  for (const pkgName of packages) {
    attempted.push(pkgName);
    try {
      return require(pkgName);
    } catch (err) {
      loadErrors.push(`${pkgName}: ${err.message}`);
    }
  }

  const details =
    loadErrors.length > 0 ? `\nLoad errors:\n  - ${loadErrors.join('\n  - ')}` : '';

  throw new Error(
    `[@sap-tutorials/cap-native] Native '.node' addon is not built or installed for platform '${key}'.\n` +
      `Attempted locations:\n  - ${attempted.join('\n  - ')}${details}\n\n` +
      `To build locally from the sap-btp-rs workspace:\n` +
      `  cargo build --release -p sap-cap-native\n` +
      `and set SAP_CAP_NATIVE_ADDON=/path/to/cap-native.node (or copy it to '${__dirname}').`
  );
}

const nativeBinding = loadNativeAddon();

module.exports = {
  checkMemoryGuardrails: nativeBinding.checkMemoryGuardrails,
  sanitizeMemoryText: nativeBinding.sanitizeMemoryText,
  computeMemoryHash: nativeBinding.computeMemoryHash,
  jaccardSimilarity: nativeBinding.jaccardSimilarity,
  isMemoryDuplicate: nativeBinding.isMemoryDuplicate,
  validateSelectSql: nativeBinding.validateSelectSql,
  validateReadonlySparql: nativeBinding.validateReadonlySparql,
  aggregateCoCompletions: nativeBinding.aggregateCoCompletions,
  computePagerank: nativeBinding.computePagerank,
  computeWcc: nativeBinding.computeWcc,
  extractStepText: nativeBinding.extractStepText,
  parseSparqlExploreGraph: nativeBinding.parseSparqlExploreGraph,
  findNearDuplicates: nativeBinding.findNearDuplicates,
  findExploreBfsPath: nativeBinding.findExploreBfsPath,
  validateAndRewriteSelectSql: nativeBinding.validateAndRewriteSelectSql,
  validateAndRewriteReadonlySparql: nativeBinding.validateAndRewriteReadonlySparql,
  parseRdfQuads: nativeBinding.parseRdfQuads,
  convertRdfFormat: nativeBinding.convertRdfFormat,
  parseRssXml: nativeBinding.parseRssXml,
  sanitizeTutorialHtml: nativeBinding.sanitizeTutorialHtml,
  stripHtmlToText: nativeBinding.stripHtmlToText,
  redactSecrets: nativeBinding.redactSecrets,
  isPrivateIpAddress: nativeBinding.isPrivateIpAddress,
  safeFetchUrl: nativeBinding.safeFetchUrl,
  sliceTutorialSteps: nativeBinding.sliceTutorialSteps,
  findGraphCycles: nativeBinding.findGraphCycles,
  buildCsvZip: nativeBinding.buildCsvZip,
  buildAnalyticsXlsx: nativeBinding.buildAnalyticsXlsx,
};
