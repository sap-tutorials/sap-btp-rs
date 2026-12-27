import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { gzipSync } from 'node:zlib';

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

// 6. Track 5 off-heap compute & HTML step-text extractor
const coRows = capNative.aggregateCoCompletions(
  [
    { userId: 'u1', slug: 'cap-a' },
    { userId: 'u1', slug: 'cap-b' },
    { userId: 'u1', slug: 'cap-a' },
    { userId: 'u2', slug: 'cap-a' },
    { userId: 'u2', slug: 'cap-b' },
  ],
  10
);
assert.deepEqual(coRows, [
  { sourceSlug: 'cap-a', targetSlug: 'cap-b', score: 2 },
  { sourceSlug: 'cap-b', targetSlug: 'cap-a', score: 2 },
]);

const pr = capNative.computePagerank(
  ['hub', 's1', 's2', 's3'],
  [
    { source: 'hub', target: 's1' },
    { source: 'hub', target: 's2' },
    { source: 'hub', target: 's3' },
  ]
);
assert.equal(pr.converged, true);
const prMap = new Map(pr.scores.map((s) => [s.vertexKey, s.score]));
assert.ok(prMap.get('hub') > prMap.get('s1'));

const wcc = capNative.computeWcc(['a', 'b', 'c'], [{ source: 'a', target: 'b' }]);
assert.equal(wcc.componentCount, 2);

const gzHtml = gzipSync(
  Buffer.from(
    '<main><section data-step="1"><h2>Init</h2><p>Run cds &amp; test.</p><button data-step="1">Done</button></section></main>'
  )
);
const steps = capNative.extractStepText(gzHtml, 8000);
assert.equal(steps.length, 1);
assert.equal(steps[0].stepNumber, 1);
assert.ok(steps[0].text.includes('Run cds & test.'));

// 6b. Streaming off-heap SPARQL explore-graph parser
const exploreJson = JSON.stringify({
  results: {
    bindings: [
      {
        s: { type: 'uri', value: 'https://developers.sap.com/kg/tutorial/cap-1' },
        p: { type: 'uri', value: 'https://developers.sap.com/kg/teaches' },
        o: { type: 'uri', value: 'https://developers.sap.com/kg/concept/cds' },
        sTitle: { type: 'literal', value: 'CAP 1' },
        oName: { type: 'literal', value: 'CDS' },
      },
      {
        s: { type: 'uri', value: 'https://developers.sap.com/kg/tutorial/cap-1' },
        p: { type: 'uri', value: 'https://developers.sap.com/kg/teaches' },
        o: { type: 'uri', value: 'https://developers.sap.com/kg/concept/cds' },
      },
    ],
  },
});
const explore = capNative.parseSparqlExploreGraph(exploreJson, 'https://developers.sap.com/kg/', [
  { segment: 'tutorial/', type: 'tutorial', short: 't' },
  { segment: 'concept/', type: 'concept', short: 'c' },
]);
assert.equal(explore.droppedBindings, 0);
assert.equal(explore.nodes.length, 2);
assert.equal(explore.nodes[0].id, 't:cap-1');
assert.equal(explore.nodes[0].type, 'tutorial');
assert.equal(explore.nodes[0].label, 'CAP 1');
assert.equal(explore.edges.length, 1);
assert.deepEqual(explore.edges[0], { s: 't:cap-1', p: 'teaches', o: 'c:cds' });

// 6c. Off-heap pairwise cosine similarity near-duplicate detector
const flatVecs = new Float32Array([1, 0, 0, 0.99, 0.141, 0, 0, 1, 0]);
const dups = capNative.findNearDuplicates(flatVecs, 3, 0.95);
assert.equal(dups.length, 1);
assert.equal(dups[0].i, 0);
assert.equal(dups[0].j, 1);
assert.ok(dups[0].similarity > 0.98);

// 6d. Off-heap bounded undirected BFS shortest path
const bfsPath = capNative.findExploreBfsPath(
  explore.nodes,
  explore.edges,
  't:cap-1',
  'c:cds',
  6,
  ['tag', 'category']
);
assert.ok(bfsPath);
assert.equal(bfsPath.vertices.length, 2);
assert.equal(bfsPath.edges.length, 1);

// 7. Micro-benchmark (5,000 calls across all 3 engines directly from Node.js!)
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
