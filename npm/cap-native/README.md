# `@sap-tutorials/cap-native`

Native Rust guardrails addon for SAP CAP Node.js services, backed by the pure-Rust `sap-cap-guardrails` crate (`sqlparser` + `spargebra`).

## Exported Functions

- **`checkMemoryGuardrails(text, options?)`** — Screens agent/user memory text for secret leakage, prompt-injection patterns, and length constraints.
- **`jaccardSimilarity(a, b)`** — Computes fast token-set Jaccard similarity in `[0.0, 1.0]`.
- **`validateSelectSql(sql, options?)`** — AST-verifies via `sqlparser` that a SQL string is strictly a read-only `SELECT` query.
- **`validateReadonlySparql(sparql, options?)`** — AST-verifies via `spargebra` that a SPARQL string is strictly a read-only query (`SELECT` / `ASK` / `CONSTRUCT` / `DESCRIBE`).

## Usage

```js
const {
  checkMemoryGuardrails,
  jaccardSimilarity,
  validateSelectSql,
  validateReadonlySparql,
} = require('@sap-tutorials/cap-native');

const sqlCheck = validateSelectSql('SELECT ID, TITLE FROM TUTORIALS LIMIT 20');
if (!sqlCheck.valid) {
  throw new Error(`Rejected SQL: ${sqlCheck.reason}`);
}

const sparqlCheck = validateReadonlySparql('SELECT ?s ?p ?o WHERE { ?s ?p ?o } LIMIT 10');
const memCheck = checkMemoryGuardrails(userNote, { maxLength: 4000, blockSecrets: true });
const score = jaccardSimilarity('sap btp cloud foundry', 'sap btp cap cloud foundry');
```

## Local Development

When developing before prebuilt platform `.node` binaries are published, point the loader at your locally compiled `.node` addon:

```sh
SAP_CAP_NATIVE_ADDON=./target/release/cap_native.node node -e "console.log(require('./npm/cap-native'))"
```

If the native `.node` addon has not been built or installed for your platform yet, `require('@sap-tutorials/cap-native')` throws an explicit diagnostic error listing all checked paths and how to supply `SAP_CAP_NATIVE_ADDON`.
