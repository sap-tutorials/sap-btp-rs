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

// 6e. Wave-2 SQL & SPARQL canonical rewriters (Item #1)
const sqlRewrite = capNative.validateAndRewriteSelectSql(
  'SELECT slug FROM Tutorials LIMIT 999',
  {
    allowedTables: ['Tutorials'],
    allowedColumns: { Tutorials: ['slug'] },
    maxLimit: 50,
  }
);
assert.equal(sqlRewrite.valid, true);
assert.ok(sqlRewrite.canonicalSql?.includes('LIMIT 50'));
assert.equal(capNative.validateAndRewriteSelectSql('SELECT SYSTEM_USER FROM Tutorials').valid, false);

const sparqlGraph = 'https://developers.sap.com/kg/ontology/core';
const sparqlRewrite = capNative.validateAndRewriteReadonlySparql(
  'SELECT ?s WHERE { ?s <http://example.org/p> ?o }',
  {
    allowedGraphs: [sparqlGraph],
    defaultFromGraphs: [sparqlGraph],
    maxLimit: 25,
  }
);
assert.equal(sparqlRewrite.valid, true);
assert.ok(sparqlRewrite.rewrittenSparql?.includes(`FROM <${sparqlGraph}>`));
assert.ok(sparqlRewrite.rewrittenSparql?.includes('LIMIT 25'));

// 6f. Wave-2 RDF, RSS, HTML5 sanitizer & comment stripper (Item #3)
const ttlSrc = '@prefix ex: <https://example.org/> .\nex:a ex:b "hello"@en .';
const rdfQuads = capNative.parseRdfQuads(ttlSrc, 'ttl');
assert.equal(rdfQuads.quads.length, 1);
const rdfJsonLd = capNative.convertRdfFormat(ttlSrc, 'ttl', 'jsonld');
assert.equal(rdfJsonLd.quadCount, 1);
assert.ok(rdfJsonLd.output.includes('"@graph"'));

const rssItems = capNative.parseRssXml(
  '<rss><channel><language>en</language><item><title>Hi</title><link>https://example.org/1</link><category>CAP</category></item></channel></rss>'
);
assert.equal(rssItems.length, 1);
assert.equal(rssItems[0].language, 'en');

const cleanHtml = capNative.sanitizeTutorialHtml(
  '<p>Safe</p><script>alert(1)</script>{{< tut-ui "Go" >}}'
);
assert.ok(cleanHtml.includes('<p>Safe</p>'));
assert.ok(!cleanHtml.includes('alert(1)'));
assert.ok(cleanHtml.includes('{{< tut-ui "Go" >}}'));
assert.equal(capNative.stripHtmlToText('<b>Hi</b><script>bad()</script>'), 'Hi');

// 6g. Wave-2 single-pass secret redactor, private-IP check, step slicer, cycles, exports (Items #4, #5, #7, #11)
const redacted = capNative.redactSecrets(
  'host build.wdf.sap.corp password=mySecretValue123',
  { checkHighEntropy: true, checkPaymentCards: true, preserveIndentation: true }
);
assert.equal(redacted.text, 'host {{SAP_SYSTEM_HOST}} password=[REDACTED_SECRET]');
assert.equal(redacted.redactions.length, 2);

assert.equal(capNative.isPrivateIpAddress('169.254.169.254'), true);
assert.equal(capNative.isPrivateIpAddress('::ffff:7f00:1'), true);
assert.equal(capNative.isPrivateIpAddress('1.1.1.1'), false);

const sliced = capNative.sliceTutorialSteps(gzHtml);
assert.equal(sliced.totalSteps, 1);
assert.equal(sliced.steps[0].stepNumber, 1);
assert.ok(sliced.steps[0].plainText.includes('Run cds & test.'));

const cycles = capNative.findGraphCycles([
  { id: 'e1', source: 'a', target: 'b', confidence: 0.9 },
  { id: 'e2', source: 'b', target: 'a', confidence: 0.2 },
]);
assert.equal(cycles.cycles.length, 1);
assert.deepEqual(cycles.weakestEdges, ['e2']);

const zipBuf = capNative.buildCsvZip([
  { name: 'report.csv', headers: ['id', 'name'], rows: [['1', 'CAP, "Rust"']] },
]);
assert.ok(Buffer.isBuffer(zipBuf) && zipBuf.length > 4 && zipBuf[0] === 0x50 && zipBuf[1] === 0x4b);

const xlsxBuf = capNative.buildAnalyticsXlsx('Summary', ['slug', 'views'], [['cap-intro', '42']]);
assert.ok(Buffer.isBuffer(xlsxBuf) && xlsxBuf.length > 4 && xlsxBuf[0] === 0x50 && xlsxBuf[1] === 0x4b);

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
