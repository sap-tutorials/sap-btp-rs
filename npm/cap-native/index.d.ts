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
