/**
 * TypeScript definitions for `@sap-tutorials/cap-native` — native Rust guardrails
 * backed by `sap-cap-guardrails` (`sqlparser`, `spargebra`, `RegexSet` memory & similarity checks).
 */

export interface MemoryGuardrailOptions {
  /** Minimum permitted character length of a memory entry (defaults to `3`). */
  minLength?: number;
  /** Maximum permitted character length of a memory entry (defaults to `240`). */
  maxLength?: number;
  /** Whether to reject entries containing suspected credentials or secrets (defaults to `true`). */
  blockSecrets?: boolean;
  /** Whether to reject PII such as emails, phones, SAP user IDs, or internal hosts (defaults to `true`). */
  blockPii?: boolean;
  /** Whether to reject entries containing prompt-injection patterns (defaults to `true`). */
  blockPromptInjection?: boolean;
  /** Enable Shannon-entropy scanning for unprefixed secret tokens (defaults to `true`). */
  checkHighEntropy?: boolean;
  /** Enable Luhn payment-card detection (defaults to `true`). */
  checkPaymentCards?: boolean;
}

export interface GuardrailViolation {
  /** Violation category (`"length"`, `"secret"`, `"pii"`, or `"prompt_injection"`). */
  category: 'length' | 'secret' | 'pii' | 'prompt_injection' | string;
  /** Stable rule identifier (e.g. `"jwt_token"`, `"sap_user_id"`, `"prompt_injection_directive"`). */
  ruleId: string;
}

export interface MemoryGuardrailResult {
  /** `true` when the text passed all configured memory guardrails. */
  allowed: boolean;
  /** Stable rule IDs when `allowed` is `false`. */
  reasons: string[];
  /** Structured violation records with category and rule ID. */
  violations: GuardrailViolation[];
  /** Normalized/sanitized text after control and invisible Unicode `Cf` stripping. */
  normalized: string;
  /** Alias of `normalized`. */
  sanitized: string;
}

export interface SqlValidationOptions {
  /** Optional allowlist of permitted table or view identifiers (case-insensitive). */
  allowedTables?: string[];
  /** Override default blocked system schemas (`SYS`, `SYS_BIC`, `PUBLIC`, `INFORMATION_SCHEMA`, ...). */
  blockedSchemas?: string[];
  /** Maximum allowed `LIMIT` clause (defaults to `10000`; set `0` to disable cap). */
  maxLimit?: number;
  /** Permit subqueries (defaults to `true`). */
  allowSubqueries?: boolean;
}

export interface SqlValidationResult {
  /** `true` when the query AST passed read-only `SELECT` validation. */
  valid: boolean;
  /** Alias of `valid`. */
  allowed: boolean;
  /** Diagnostic error message when `valid` is `false`. */
  reason?: string;
  /** Uppercased table/view identifiers referenced outside locally defined CTEs. */
  tablesReferenced: string[];
  /** Whether the outer query declares a `LIMIT`/`TOP`/`FETCH FIRST` clause. */
  hasLimit: boolean;
}

export interface SparqlValidationOptions {
  /** Permit `SERVICE <...>` federation clauses (defaults to `false` to block SSRF). */
  allowServiceFederation?: boolean;
  /** Permit `ASK` queries in addition to `SELECT` (defaults to `true`). */
  allowAsk?: boolean;
  /** Permit `CONSTRUCT` queries in addition to `SELECT` (defaults to `true`). */
  allowConstruct?: boolean;
  /** Permit `DESCRIBE` queries in addition to `SELECT` (defaults to `true`). */
  allowDescribe?: boolean;
  /** Optional maximum allowed `LIMIT` clause. */
  maxLimit?: number;
}

export interface SparqlValidationResult {
  /** `true` when the SPARQL 1.1 AST passed read-only validation. */
  valid: boolean;
  /** Alias of `valid`. */
  allowed: boolean;
  /** Detected SPARQL query kind (`"SELECT"`, `"ASK"`, `"CONSTRUCT"`, `"DESCRIBE"`). */
  queryKind?: 'SELECT' | 'ASK' | 'CONSTRUCT' | 'DESCRIBE' | string;
  /** Diagnostic error message when `valid` is `false`. */
  reason?: string;
  /** Whether the query declares a `LIMIT` clause. */
  hasLimit: boolean;
  /** Whether a `SERVICE` federation clause appeared anywhere in the algebra tree. */
  hasServiceClause: boolean;
}

/**
 * Inspect text intended for persistent agent/user memory against secret-leakage,
 * PII, prompt-injection, and length guardrails.
 */
export function checkMemoryGuardrails(
  text: string,
  options?: MemoryGuardrailOptions
): MemoryGuardrailResult;

/**
 * Fold fullwidth ASCII lookalikes, strip ASCII control and Unicode `Cf` invisible
 * format characters, and collapse whitespace.
 */
export function sanitizeMemoryText(text: string): string;

/**
 * Compute a canonical lowercase SHA-256 hex digest of normalized memory tokens.
 */
export function computeMemoryHash(text: string): string;

/**
 * Compute normalized token-set Jaccard similarity in `[0.0, 1.0]` between two strings.
 */
export function jaccardSimilarity(a: string, b: string): number;

/**
 * Return `true` when `candidate` meets or exceeds `threshold` (default `0.85`)
 * Jaccard similarity against any entry in `existing`.
 */
export function isMemoryDuplicate(
  candidate: string,
  existing: string[],
  threshold?: number
): boolean;

/**
 * Parse and validate via `sqlparser` AST that `sql` is strictly a read-only `SELECT`
 * statement (rejecting DML, DDL, multi-statement injection, system schemas, and disallowed tables).
 */
export function validateSelectSql(
  sql: string,
  options?: SqlValidationOptions
): SqlValidationResult;

/**
 * Parse and validate via `spargebra` AST that `sparql` is strictly a read-only SPARQL 1.1
 * query (rejecting `INSERT`, `DELETE`, `LOAD`, `CLEAR`, `DROP`, `CREATE`, and `SERVICE` SSRF).
 */
export function validateReadonlySparql(
  sparql: string,
  options?: SparqlValidationOptions
): SparqlValidationResult;

export interface CoCompletionRecord {
  userId: string;
  slug: string;
}

export interface CoCompletionRow {
  sourceSlug: string;
  targetSlug: string;
  score: number;
}

export interface GraphEdge {
  source: string;
  target: string;
}

export interface PageRankOptions {
  damping?: number;
  maxIterations?: number;
  tolerance?: number;
}

export interface VertexRank {
  vertexKey: string;
  score: number;
}

export interface PageRankResult {
  scores: VertexRank[];
  iterations: number;
  converged: boolean;
}

export interface WccAssignment {
  vertexKey: string;
  componentId: string;
  componentSize: number;
}

export interface WccResult {
  components: WccAssignment[];
  componentCount: number;
}

export interface StepTextRecord {
  stepNumber: number;
  text: string;
  charCount: number;
}

export interface ExploreIriSegment {
  segment: string;
  type: string;
  short: string;
}

export interface ExploreGraphNode {
  id: string;
  type: string;
  slug: string;
  label: string;
}

export interface ExploreGraphEdge {
  s: string;
  p: string;
  o: string;
}

export interface ExploreGraphOutput {
  nodes: ExploreGraphNode[];
  edges: ExploreGraphEdge[];
  droppedBindings: number;
}

export interface NearDuplicatePair {
  i: number;
  j: number;
  similarity: number;
}

export interface ExploreBfsPath {
  vertices: ExploreGraphNode[];
  edges: ExploreGraphEdge[];
}

/** Off-heap symmetric co-completion pair aggregator with per-source top-N cap. */
export function aggregateCoCompletions(
  records: CoCompletionRecord[],
  topN?: number
): CoCompletionRow[];

/** Off-heap undirected fixed-point PageRank with mean dangling-node redistribution. */
export function computePagerank(
  vertices: string[],
  edges: GraphEdge[],
  options?: PageRankOptions
): PageRankResult;

/** Off-heap weakly connected components (iterative path-compression union-find). */
export function computeWcc(vertices: string[], edges: GraphEdge[]): WccResult;

/** Pure-Rust gzip + root-level `[data-step]` HTML step text extractor (Cheerio replacement). */
export function extractStepText(gzBuffer: Buffer, maxChunkChars?: number): StepTextRecord[];

/**
 * Stream-parse a W3C SPARQL 1.1 JSON results string off-heap into deduplicated explore-graph
 * nodes and edges without materializing an intermediate V8 JSON DOM.
 */
export function parseSparqlExploreGraph(
  sparqlJson: string,
  iriPrefix: string,
  iriSegments: ExploreIriSegment[]
): ExploreGraphOutput;

/**
 * Off-heap SIMD-friendly pairwise cosine similarity scan over a flat contiguous
 * `Float32Array` of `n` vectors of length `dim`.
 */
export function findNearDuplicates(
  flatVectors: Float32Array,
  dim: number,
  threshold: number
): NearDuplicatePair[];

/**
 * Off-heap bounded undirected BFS shortest-path over an explore graph using dense
 * `u32` adjacency arrays.
 */
export function findExploreBfsPath(
  nodes: ExploreGraphNode[],
  edges: ExploreGraphEdge[],
  fromId: string,
  toId: string,
  maxDepth?: number,
  skipTransitTypes?: string[]
): ExploreBfsPath | null;

export interface SqlRewriteOptions {
  /** Optional allowlist of permitted table or view identifiers (case-insensitive; local CTEs allowed). */
  allowedTables?: string[];
  /** Override default blocked system schemas (`SYS`, `SYS_BIC`, `PUBLIC`, `INFORMATION_SCHEMA`, ...). */
  blockedSchemas?: string[];
  /** Optional per-table column allowlist (`{ TableName: ['col1', 'col2'] }`). */
  allowedColumns?: Record<string, string[]>;
  /** Optional per-table column denylist (`{ TableName: ['secret_col'] }`). */
  disallowedColumns?: Record<string, string[]>;
  /** Optional case-insensitive allowlist of permitted scalar/aggregate/table functions. */
  allowedFunctions?: string[];
  /** Override default blocked HANA special registers (`SYSTEM_USER`, `CURRENT_USER`, `SESSION_USER`, ...). */
  blockedRegisters?: string[];
  /** Permit nested subqueries (defaults to `true`). */
  allowSubqueries?: boolean;
  /** Maximum allowed `LIMIT` (clamped in-place; defaults to `10000`; set `0` to disable). */
  maxLimit?: number;
  /** Default outer `LIMIT` injected when absent (set `0` to disable). */
  defaultLimit?: number;
  /** Maximum SQL character length (defaults to `16384`; set `0` to disable). */
  maxLength?: number;
}

export interface SqlRewriteResult {
  /** `true` when the query AST passed all validation policies. */
  valid: boolean;
  /** Alias of `valid`. */
  allowed: boolean;
  /** Diagnostic rejection message when `valid` is `false`. */
  reason?: string;
  /** Canonical SQL re-emitted directly from the validated `sqlparser` AST. */
  canonicalSql?: string;
  /** Deduplicated physical table/view identifiers referenced outside local CTEs. */
  tablesReferenced: string[];
  /** Top-level projected column names or aliases (empty for `SELECT *`). */
  selectedColumns: string[];
  /** Whether the rewritten outer query has a `LIMIT` / `FETCH FIRST` / `TOP` clause. */
  hasLimit: boolean;
  /** Effective numeric `LIMIT` applied to the outer query after clamping/injection. */
  appliedLimit?: number;
}

export interface SparqlRewriteOptions {
  /** Permit `SERVICE <...>` federation clauses (defaults to `false` to block SSRF). */
  allowServiceFederation?: boolean;
  /** Permit `ASK` queries (defaults to `true`). */
  allowAsk?: boolean;
  /** Permit `CONSTRUCT` queries (defaults to `true`). */
  allowConstruct?: boolean;
  /** Permit `DESCRIBE` queries (defaults to `false`). */
  allowDescribe?: boolean;
  /** Permit unbounded `*` / `+` transitive property paths (defaults to `false`). */
  allowUnboundedPaths?: boolean;
  /** Optional allowlist of named-graph IRIs permitted in `GRAPH`, `FROM`, and `FROM NAMED`. */
  allowedGraphs?: string[];
  /** Optional default graph IRIs injected as `FROM <iri>` / `FROM NAMED <iri>`. */
  defaultFromGraphs?: string[];
  /** Maximum total triple patterns across BGPs, paths, and nested patterns (defaults to `30`; `0` disables). */
  maxTriplePatterns?: number;
  /** Maximum `LIMIT` clamped/injected on root and nested subqueries (defaults to `100`; `0` disables). */
  maxLimit?: number;
  /** Maximum allowed `OFFSET` (defaults to `10000`; `0` disables). */
  maxOffset?: number;
  /** Maximum SPARQL input length (defaults to `16000`; `0` disables). */
  maxLength?: number;
}

export interface SparqlRewriteResult {
  /** `true` when the SPARQL 1.1 AST passed all validation policies. */
  valid: boolean;
  /** Alias of `valid`. */
  allowed: boolean;
  /** Detected SPARQL query kind (`"SELECT"`, `"ASK"`, `"CONSTRUCT"`, `"DESCRIBE"`). */
  queryKind?: 'SELECT' | 'ASK' | 'CONSTRUCT' | 'DESCRIBE' | string;
  /** Diagnostic rejection message when `valid` is `false`. */
  reason?: string;
  /** Machine-readable rejection code when `valid` is `false`. */
  errorCode?: string;
  /** Canonical SPARQL 1.1 query re-emitted directly from the validated `spargebra` AST. */
  rewrittenSparql?: string;
  /** Whether the rewritten top-level query specifies a `LIMIT` clause. */
  hasLimit: boolean;
  /** Original top-level `LIMIT` before clamping/injection, if present. */
  originalLimit?: number;
  /** Effective top-level `LIMIT` applied after clamping/injection, if any. */
  appliedLimit?: number;
  /** Total triple patterns counted across all BGPs, paths, and nested clauses. */
  triplePatternCount: number;
  /** Whether a `SERVICE` federation clause appeared anywhere in the algebra tree. */
  hasServiceClause: boolean;
}

export interface RdfTerm {
  termType: 'NamedNode' | 'BlankNode' | 'Literal' | string;
  value: string;
  language?: string;
  datatype?: string;
}

export interface RdfQuad {
  subject: RdfTerm;
  predicate: RdfTerm;
  object: RdfTerm;
  graph?: RdfTerm;
}

export interface RdfParseResult {
  quads: RdfQuad[];
  prefixes: Record<string, string>;
}

export interface RdfConvertResult {
  output: string;
  quadCount: number;
  prefixes: Record<string, string>;
}

export interface RssItem {
  title: string;
  link: string;
  publishedAt?: string;
  description?: string;
  author?: string;
  language?: string;
  guid?: string;
  categories: string[];
}

export interface SanitizeHtmlOptions {
  /** Permit raster `data:image/(png|jpeg|gif|webp)` URLs on `<img src>` (default: `false`; SVG always blocked). */
  allowDataUrls?: boolean;
  /** Optional override for allowlisted HTTPS iframe hostnames. */
  allowedIframeHostnames?: string[];
  /** Rewrite allowlisted `<iframe src="...">` to `data-src="..."` + `class="lazy-embed"` (default: `false`). */
  lazyEmbedIframes?: boolean;
}

/**
 * Validate and canonically rewrite a single read-only `SELECT` SQL query via `sqlparser` AST,
 * enforcing table/column/function allowlists, HANA special register blocks, and `LIMIT` clamping/injection.
 */
export function validateAndRewriteSelectSql(
  sql: string,
  options?: SqlRewriteOptions
): SqlRewriteResult;

/**
 * Validate and canonically rewrite a read-only SPARQL 1.1 query via `spargebra` AST,
 * enforcing graph allowlists, triple-pattern/path/offset/limit caps, and `FROM <iri>` injection.
 */
export function validateAndRewriteReadonlySparql(
  sparql: string,
  options?: SparqlRewriteOptions
): SparqlRewriteResult;

/**
 * Parse an RDF document (`'ttl'`, `'nt'`, `'jsonld'`, or `'owl'`) into deduplicated quads
 * and namespace prefixes (XXE-proof, pure-Rust).
 */
export function parseRdfQuads(input: string, format: string): RdfParseResult;

/**
 * Convert an RDF document between `'ttl'`, `'nt'`, `'jsonld'`, and `'owl'` (RDF/XML).
 */
export function convertRdfFormat(
  input: string,
  fromFormat: string,
  toFormat: string,
  prefixes?: Record<string, string>
): RdfConvertResult;

/**
 * Stream-parse RSS 2.0 `<item>` blocks via `quick-xml` (zero regex backtracking).
 */
export function parseRssXml(xml: string): RssItem[];

/**
 * Sanitize tutorial HTML/Markdown fragment via HTML5 allowlist parser (`ammonia`/`html5ever`),
 * preserving semantic tags, allowlisted HTTPS iframes, Hugo shortcodes, and author pseudo-tags.
 */
export function sanitizeTutorialHtml(
  html: string,
  options?: SanitizeHtmlOptions
): string;

/**
 * Strip dangerous subtrees (`<script>`, `<style>`, `<iframe>`, `<svg>`, `<math>`, etc.) and
 * all HTML tags via HTML5 parser, remove ASCII control chars, and encode residual angle brackets.
 */
export function stripHtmlToText(input: string): string;

// =============================================================================
// Secret Redactor (Item #4)
// =============================================================================

export interface SecretRedactionOptions {
  /** Preserve leading horizontal indentation per line (defaults to `true`). */
  preserveIndentation?: boolean;
  /** Enable Shannon-entropy redaction of unstructured high-entropy tokens (defaults to `false`). */
  redactHighEntropy?: boolean;
  /** Alias for `redactHighEntropy`. */
  checkHighEntropy?: boolean;
  /** Enable Luhn-validated payment-card redaction (defaults to `false`). */
  redactPaymentCards?: boolean;
  /** Alias for `redactPaymentCards`. */
  checkPaymentCards?: boolean;
}

export interface SecretRedactionRecord {
  /** Stable rule identifier (e.g. `"jwt_token"`, `"pem_or_ssh_key"`, `"internal_sap_host"`). */
  id: string;
  /** Human-readable rule label. */
  label: string;
  /** Number of matches redacted by this rule. */
  count: number;
}

export interface SecretRedactionResult {
  /** Normalized and redacted text. */
  text: string;
  /** Per-rule redaction counts (empty when nothing was redacted). */
  redactions: SecretRedactionRecord[];
}

/**
 * Normalize control/invisible Unicode chars and redact secrets, credentials, and internal
 * SAP corporate hosts using a single-pass linear-time `RegexSet` pre-filter.
 */
export function redactSecrets(
  text: string,
  options?: SecretRedactionOptions
): SecretRedactionResult;

// =============================================================================
// DNS-Pinning SSRF-Hardened Fetch (Item #5)
// =============================================================================

export interface SafeFetchOptions {
  /** Allowed URL protocols (defaults to `["https:"]`). */
  allowedProtocols?: string[];
  /** Optional case-insensitive hostname allowlist. */
  allowedHosts?: string[];
  /** Maximum number of `3xx` redirects to follow (defaults to `3`). */
  maxRedirects?: number;
  /** Per-hop request timeout in milliseconds (defaults to `10000`). */
  timeoutMs?: number;
  /** Maximum response body size in bytes (defaults to `10485760` = 10 MiB). */
  maxBodyBytes?: number;
  /** HTTP method (defaults to `"GET"`). */
  method?: string;
  /** Optional request headers. */
  headers?: Record<string, string>;
  /** Optional request body buffer. */
  body?: Buffer;
}

export interface SafeFetchResponse {
  /** HTTP status code. */
  status: number;
  /** Final URL after any validated redirects. */
  finalUrl: string;
  /** Lowercased response headers. */
  headers: Record<string, string>;
  /** Response body bytes. */
  body: Buffer;
}

/**
 * Return `true` when `host` is a literal private, loopback, link-local, CGNAT, ULA,
 * multicast, unspecified, documentation, reserved, or IPv4-mapped private IPv6 address.
 */
export function isPrivateIpAddress(host: string): boolean;

/**
 * Execute an SSRF-hardened, DNS-pinning outbound HTTP request with per-hop redirect validation
 * and bounded streaming body size.
 */
export function safeFetchUrl(
  url: string,
  options?: SafeFetchOptions
): Promise<SafeFetchResponse>;

// =============================================================================
// Pure-Rust Tutorial Step Slicer (Item #7)
// =============================================================================

export interface StepCodeBlock {
  language?: string;
  code: string;
}

export interface StepImage {
  src: string;
  alt?: string;
}

export interface StepOptionVariant {
  label: string;
  html: string;
  plainText: string;
}

export interface StepOptionGroup {
  group: string;
  variants: StepOptionVariant[];
}

export interface StepTroubleshootEntry {
  title?: string;
  text: string;
}

export interface SlicedTutorialStep {
  stepNumber: number;
  title: string;
  html: string;
  plainText: string;
  codeBlocks: StepCodeBlock[];
  images: StepImage[];
  optionGroups: StepOptionGroup[];
  troubleshootEntries: StepTroubleshootEntry[];
}

export interface SlicedTutorialResult {
  totalSteps: number;
  steps: SlicedTutorialStep[];
}

/**
 * Bounded-gunzip (25 MiB cap) and parse Hugo-rendered tutorial HTML via `scraper`/`html5ever`
 * into structured step HTML, plain text, code blocks, images, option groups, and troubleshoot entries.
 */
export function sliceTutorialSteps(gzBuffer: Buffer): SlicedTutorialResult;

// =============================================================================
// Graph Cycle Detector & Off-Heap CSV-ZIP / XLSX Exporters (Item #11)
// =============================================================================

export interface CycleEdge {
  id: string;
  source: string;
  target: string;
  predicate?: string;
  confidence: number;
}

export interface GraphCyclesResult {
  cycles: CycleEdge[][];
  weakestEdges: string[];
}

export interface CsvZipEntry {
  name?: string;
  fileName?: string;
  headers: string[];
  rows: string[][];
}

/**
 * Iterative dense-`u32` directed graph cycle detector with deterministic weakest-edge selection.
 */
export function findGraphCycles(edges: CycleEdge[]): GraphCyclesResult;

/**
 * Build an off-heap Deflate-compressed ZIP archive containing RFC-4180 CSV files.
 */
export function buildCsvZip(files: CsvZipEntry[]): Buffer;

/**
 * Build an off-heap Excel `.xlsx` analytics workbook with a bold header row.
 */
export function buildAnalyticsXlsx(
  sheetName: string,
  headers: string[],
  rows: string[][]
): Buffer;
