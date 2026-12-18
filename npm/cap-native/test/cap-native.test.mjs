import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const capNative = require('../index.cjs');

// 1. Clean memory passes
const clean = capNative.checkMemoryGuardrails('Prefers CAP Node.js on SAP BTP Cloud Foundry');
assert.equal(clean.allowed, true);
assert.deepEqual(clean.reasons, []);
assert.equal(clean.normalized, 'Prefers CAP Node.js on SAP BTP Cloud Foundry');

// 2. Invisible zero-width characters splitting SAP user ID / prompt injection still blocked!
const splitSapId = 'My account is I\u200B809\u200C764 on internal host';
const pii = capNative.checkMemoryGuardrails(splitSapId);
assert.equal(pii.allowed, false);
assert.ok(pii.reasons.includes('sap_user_id'), `expected sap_user_id in ${pii.reasons}`);

const jwt = ['eyJhbGciOiJSUzI1NiJ9', 'eyJzdWIiOiJ0ZXN0In0', 'c2lnbmF0dXJlMTIzNDU2'].join('.');
const sec = capNative.checkMemoryGuardrails(`token=${jwt}`);
assert.equal(sec.allowed, false);
assert.ok(sec.reasons.includes('jwt_token'));

// 3. Sanitize, hash, Jaccard, duplicate check
assert.equal(capNative.sanitizeMemoryText('  Hello\u200B   World  '), 'Hello World');
assert.equal(capNative.computeMemoryHash('CAP Node.js').length, 64);
assert.ok(capNative.jaccardSimilarity('CAP Node.js on BTP', 'BTP on Node.js CAP') > 0.99);
assert.equal(
  capNative.isMemoryDuplicate('Prefers CAP Node.js', ['Prefers CAP Node.js on BTP'], 0.6),
  true
);

// 4. SQL SELECT-only AST guard (sqlparser)
const sqlOk = capNative.validateSelectSql(
  'WITH active AS (SELECT slug, title FROM Tutorials WHERE status = \'ACTIVE\') SELECT * FROM active LIMIT 25',
  { allowedTables: ['Tutorials'], maxLimit: 1000 }
);
assert.equal(sqlOk.valid, true);
assert.deepEqual(sqlOk.tablesReferenced, ['Tutorials']);
assert.equal(sqlOk.hasLimit, true);

const sqlSys = capNative.validateSelectSql('SELECT * FROM SYS.USERS');
assert.equal(sqlSys.valid, false);
assert.ok(sqlSys.reason);

const sqlMulti = capNative.validateSelectSql('SELECT 1; DROP TABLE Tutorials');
assert.equal(sqlMulti.valid, false);

// 5. SPARQL 1.1 read-only AST guard (spargebra)
const sparqlOk = capNative.validateReadonlySparql(
  'SELECT ?s ?label WHERE { ?s <http://www.w3.org/2000/01/rdf-schema#label> ?label } LIMIT 20'
);
assert.equal(sparqlOk.valid, true);
assert.equal(sparqlOk.queryKind, 'SELECT');
assert.equal(sparqlOk.hasServiceClause, false);

const sparqlSsrf = capNative.validateReadonlySparql(
  'SELECT ?s WHERE { OPTIONAL { SERVICE <http://169.254.169.254/latest> { ?s ?p ?o } } }'
);
assert.equal(sparqlSsrf.valid, false);
assert.equal(sparqlSsrf.hasServiceClause, true);

const sparqlMut = capNative.validateReadonlySparql('DELETE WHERE { ?s ?p ?o }');
assert.equal(sparqlMut.valid, false);

// 6. Micro-benchmark (5,000 calls across all 3 engines directly from Node.js!)
const N = 5000;
const tMem = performance.now();
for (let i = 0; i < N; i++) capNative.checkMemoryGuardrails('Prefers CAP Node.js on SAP BTP Cloud Foundry');
const memUs = (((performance.now() - tMem) * 1000) / N).toFixed(2);

const tSql = performance.now();
for (let i = 0; i < N; i++) capNative.validateSelectSql('SELECT slug, title FROM Tutorials WHERE status = \'ACTIVE\' LIMIT 50', { allowedTables: ['Tutorials'] });
const sqlUs = (((performance.now() - tSql) * 1000) / N).toFixed(2);

const tSparql = performance.now();
for (let i = 0; i < N; i++) capNative.validateReadonlySparql('SELECT ?s ?p ?o WHERE { ?s ?p ?o } LIMIT 50');
const sparqlUs = (((performance.now() - tSparql) * 1000) / N).toFixed(2);

console.log(
  `[@sap-tutorials/cap-native] ALL ASSERTIONS PASSED! ` +
    `Avg latency over ${N} Node->Rust N-API calls: ` +
    `memory=${memUs}us | sql-AST=${sqlUs}us | sparql-AST=${sparqlUs}us`
);
