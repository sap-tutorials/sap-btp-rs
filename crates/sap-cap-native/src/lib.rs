//! Node.js N-API (`napi-rs`) native addon for `@sap-tutorials/cap-native`.
//!
//! Thin zero-`unsafe`-authored FFI bridge over [`sap_cap_guardrails`], exposing:
//! - [`check_memory_guardrails`] / [`sanitize_memory_text`] / [`compute_memory_hash`]
//! - [`jaccard_similarity`] / [`is_memory_duplicate`]
//! - [`validate_select_sql`] (`sqlparser` AST SELECT-only guard)
//! - [`validate_readonly_sparql`] (`spargebra` SPARQL 1.1 read-only & SSRF guard)
//! - [`aggregate_co_completions`] / [`compute_pagerank`] / [`compute_wcc`] / [`extract_step_text`]

use std::collections::HashSet;

use napi::bindgen_prelude::{Buffer, Float32Array};
use napi_derive::napi;
use sap_cap_guardrails::{
    DEFAULT_DUPLICATE_THRESHOLD, DEFAULT_EXPLORE_BFS_MAX_DEPTH, ExploreGraphEdge, ExploreGraphNode,
    ExploreIriSegment, GuardrailCategory, MemoryGuardConfig, PageRankConfig, SparqlGuardConfig,
    SparqlQueryKind, SqlGuardConfig, aggregate_co_completions as core_aggregate_co_completions,
    compute_memory_hash as core_compute_memory_hash, compute_pagerank as core_compute_pagerank,
    compute_wcc as core_compute_wcc, extract_step_text as core_extract_step_text,
    find_explore_bfs_path as core_find_explore_bfs_path,
    find_near_duplicates as core_find_near_duplicates, is_duplicate_of_any,
    jaccard_similarity as core_jaccard_similarity,
    parse_sparql_explore_graph as core_parse_sparql_explore_graph,
    sanitize_memory_text as core_sanitize_memory_text, validate_memory,
    validate_readonly_sparql as core_validate_readonly_sparql,
    validate_select_sql as core_validate_select_sql,
};

/// Options for [`check_memory_guardrails`].
#[napi(object)]
#[derive(Debug, Default)]
pub struct MemoryGuardrailOptions {
    /// Minimum permitted character length (defaults to `3`).
    pub min_length: Option<u32>,
    /// Maximum permitted character length (defaults to `240`).
    pub max_length: Option<u32>,
    /// Whether to reject suspected credentials or secrets (defaults to `true`).
    pub block_secrets: Option<bool>,
    /// Whether to reject PII such as emails, phone numbers, SAP user IDs, or internal hosts (defaults to `true`).
    pub block_pii: Option<bool>,
    /// Whether to reject prompt-injection directives and unsafe markup (defaults to `true`).
    pub block_prompt_injection: Option<bool>,
    /// Enable Shannon-entropy scanning for unprefixed high-entropy secret tokens (defaults to `true`).
    pub check_high_entropy: Option<bool>,
    /// Enable Luhn payment-card detection (defaults to `true`).
    pub check_payment_cards: Option<bool>,
}

/// A single guardrail violation entry returned by [`check_memory_guardrails`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct GuardrailViolationJs {
    /// Violation category (`"length"`, `"secret"`, `"pii"`, or `"prompt_injection"`).
    pub category: String,
    /// Stable rule identifier (e.g. `"jwt_token"`, `"sap_user_id"`, `"prompt_injection_directive"`).
    pub rule_id: String,
}

/// Result returned by [`check_memory_guardrails`].
#[napi(object)]
#[derive(Debug)]
pub struct MemoryGuardrailResult {
    /// `true` when the text passed all enabled guardrails.
    pub allowed: bool,
    /// Stable rule IDs for every violation (empty when `allowed` is `true`).
    pub reasons: Vec<String>,
    /// Structured violation records with category and rule ID.
    pub violations: Vec<GuardrailViolationJs>,
    /// Sanitized/normalized text after control and invisible Unicode `Cf` stripping.
    pub normalized: String,
    /// Alias of `normalized` for ergonomic compatibility.
    pub sanitized: String,
}

/// Options for [`validate_select_sql`].
#[napi(object)]
#[derive(Debug, Default)]
pub struct SqlValidationOptions {
    /// Optional case-insensitive allowlist of permitted table or view identifiers.
    pub allowed_tables: Option<Vec<String>>,
    /// Override the default blocked system schemas (`SYS`, `SYS_BIC`, `PUBLIC`, `INFORMATION_SCHEMA`, ...).
    pub blocked_schemas: Option<Vec<String>>,
    /// Optional maximum allowed `LIMIT` clause (defaults to `10_000`; set `0` to disable cap).
    pub max_limit: Option<u32>,
    /// Whether subqueries are allowed (defaults to `true`).
    pub allow_subqueries: Option<bool>,
}

/// Result returned by [`validate_select_sql`].
#[napi(object)]
#[derive(Debug)]
pub struct SqlValidationResult {
    /// `true` when the SQL AST passed read-only `SELECT` validation.
    pub valid: bool,
    /// Alias of `valid`.
    pub allowed: bool,
    /// Diagnostic rejection message when `valid` is `false`.
    pub reason: Option<String>,
    /// Uppercased table/view identifiers referenced outside locally defined CTEs.
    pub tables_referenced: Vec<String>,
    /// Whether the outer query declares a `LIMIT` / `TOP` / `FETCH FIRST` clause.
    pub has_limit: bool,
}

/// Options for [`validate_readonly_sparql`].
#[napi(object)]
#[derive(Debug, Default)]
pub struct SparqlValidationOptions {
    /// Permit `SERVICE <...>` federation clauses (defaults to `false` to prevent SSRF).
    pub allow_service_federation: Option<bool>,
    /// Permit `ASK` queries (defaults to `true`).
    pub allow_ask: Option<bool>,
    /// Permit `CONSTRUCT` queries (defaults to `true`).
    pub allow_construct: Option<bool>,
    /// Permit `DESCRIBE` queries (defaults to `true`).
    pub allow_describe: Option<bool>,
    /// Optional maximum allowed `LIMIT` value.
    pub max_limit: Option<u32>,
}

/// Result returned by [`validate_readonly_sparql`].
#[napi(object)]
#[derive(Debug)]
pub struct SparqlValidationResult {
    /// `true` when the SPARQL 1.1 AST passed read-only validation.
    pub valid: bool,
    /// Alias of `valid`.
    pub allowed: bool,
    /// Detected SPARQL query kind (`"SELECT"`, `"ASK"`, `"CONSTRUCT"`, `"DESCRIBE"`).
    pub query_kind: Option<String>,
    /// Diagnostic rejection message when `valid` is `false`.
    pub reason: Option<String>,
    /// Whether the query declares a `LIMIT` clause.
    pub has_limit: bool,
    /// Whether a `SERVICE` federation clause was found anywhere in the algebra tree.
    pub has_service_clause: bool,
}

fn category_label(cat: GuardrailCategory) -> &'static str {
    match cat {
        GuardrailCategory::Length => "length",
        GuardrailCategory::Secret => "secret",
        GuardrailCategory::Pii => "pii",
        GuardrailCategory::PromptInjection => "prompt_injection",
    }
}

fn sparql_kind_label(kind: SparqlQueryKind) -> &'static str {
    match kind {
        SparqlQueryKind::Select => "SELECT",
        SparqlQueryKind::Ask => "ASK",
        SparqlQueryKind::Construct => "CONSTRUCT",
        SparqlQueryKind::Describe => "DESCRIBE",
    }
}

/// Inspect text intended for persistent agent/user memory against secret, PII,
/// prompt-injection, and length guardrails.
#[napi]
pub fn check_memory_guardrails(
    text: String,
    options: Option<MemoryGuardrailOptions>,
) -> MemoryGuardrailResult {
    let opts = options.unwrap_or_default();
    let mut cfg = MemoryGuardConfig::default();
    if let Some(min) = opts.min_length {
        cfg.min_length = min as usize;
    }
    if let Some(max) = opts.max_length {
        cfg.max_length = max as usize;
    }
    let block_secrets = opts.block_secrets.unwrap_or(true);
    let block_pii = opts.block_pii.unwrap_or(true);
    let block_injection = opts.block_prompt_injection.unwrap_or(true);
    cfg.check_high_entropy = opts.check_high_entropy.unwrap_or(block_secrets);
    cfg.check_payment_cards = opts.check_payment_cards.unwrap_or(block_pii);

    let verdict = validate_memory(&text, &cfg);
    let filtered: Vec<GuardrailViolationJs> = verdict
        .violations
        .into_iter()
        .filter(|v| match v.category {
            GuardrailCategory::Length => true,
            GuardrailCategory::Secret => block_secrets,
            GuardrailCategory::Pii => block_pii,
            GuardrailCategory::PromptInjection => block_injection,
        })
        .map(|v| GuardrailViolationJs {
            category: category_label(v.category).to_string(),
            rule_id: v.rule_id.to_string(),
        })
        .collect();

    let allowed = filtered.is_empty();
    let reasons = filtered.iter().map(|v| v.rule_id.clone()).collect();
    let sanitized = verdict.normalized.clone();

    MemoryGuardrailResult {
        allowed,
        reasons,
        violations: filtered,
        normalized: verdict.normalized,
        sanitized,
    }
}

/// Sanitize text by folding fullwidth ASCII lookalikes, stripping ASCII control & Unicode `Cf`
/// invisible format characters, and collapsing whitespace.
#[napi]
pub fn sanitize_memory_text(text: String) -> String {
    core_sanitize_memory_text(&text)
}

/// Compute a canonical lowercase SHA-256 hex digest of normalized memory tokens.
#[napi]
pub fn compute_memory_hash(text: String) -> String {
    core_compute_memory_hash(&text)
}

/// Compute normalized token-set Jaccard similarity in `[0.0, 1.0]` between two strings.
#[napi]
pub fn jaccard_similarity(a: String, b: String) -> f64 {
    core_jaccard_similarity(&a, &b)
}

/// Return `true` when `candidate` meets or exceeds `threshold` (default `0.85`) Jaccard
/// similarity against any entry in `existing`.
#[napi]
pub fn is_memory_duplicate(
    candidate: String,
    existing: Vec<String>,
    threshold: Option<f64>,
) -> bool {
    is_duplicate_of_any(
        &candidate,
        &existing,
        threshold.unwrap_or(DEFAULT_DUPLICATE_THRESHOLD),
    )
}

/// Parse and validate via `sqlparser` AST that `sql` is strictly a single read-only `SELECT`
/// query (rejecting DML, DDL, multi-statement injection, system schemas, and disallowed tables).
#[napi]
pub fn validate_select_sql(
    sql: String,
    options: Option<SqlValidationOptions>,
) -> SqlValidationResult {
    let opts = options.unwrap_or_default();
    let mut cfg = SqlGuardConfig::default();

    if let Some(tables) = opts.allowed_tables {
        cfg = cfg.with_allowed_tables(tables);
    }
    if let Some(schemas) = opts.blocked_schemas {
        cfg.blocked_schemas = schemas
            .into_iter()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect::<HashSet<_>>();
    }
    if let Some(limit) = opts.max_limit {
        cfg.max_limit = if limit == 0 {
            None
        } else {
            Some(u64::from(limit))
        };
    }
    if let Some(allow_sub) = opts.allow_subqueries {
        cfg.allow_subqueries = allow_sub;
    }

    let res = core_validate_select_sql(&sql, &cfg);
    SqlValidationResult {
        valid: res.allowed,
        allowed: res.allowed,
        reason: res.reason,
        tables_referenced: res.tables_referenced,
        has_limit: res.has_limit,
    }
}

/// Parse and validate via `spargebra` AST that `sparql` is strictly a read-only SPARQL 1.1
/// query (rejecting all Update operations and blocking `SERVICE` federation SSRF by default).
#[napi]
pub fn validate_readonly_sparql(
    sparql: String,
    options: Option<SparqlValidationOptions>,
) -> SparqlValidationResult {
    let opts = options.unwrap_or_default();
    let mut cfg = SparqlGuardConfig::default();

    if let Some(allow_service) = opts.allow_service_federation {
        cfg.allow_service_federation = allow_service;
    }
    if let Some(allow_construct) = opts.allow_construct {
        cfg.allow_construct = allow_construct;
    }
    if let Some(allow_describe) = opts.allow_describe {
        cfg.allow_describe = allow_describe;
    }
    if let Some(max_limit) = opts.max_limit {
        cfg.max_limit = Some(max_limit as usize);
    }

    let mut res = core_validate_readonly_sparql(&sparql, &cfg);
    if opts.allow_ask == Some(false) && res.query_kind == Some(SparqlQueryKind::Ask) {
        res.allowed = false;
        res.reason = Some("ASK queries are disabled by configuration".to_string());
    }

    SparqlValidationResult {
        valid: res.allowed,
        allowed: res.allowed,
        query_kind: res.query_kind.map(|k| sparql_kind_label(k).to_string()),
        reason: res.reason,
        has_limit: res.has_limit,
        has_service_clause: res.has_service_clause,
    }
}

/// Input completion record for [`aggregate_co_completions`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct CoCompletionRecordJs {
    /// User identifier.
    pub user_id: String,
    /// Completed tutorial slug.
    pub slug: String,
}

/// Aggregated directed co-completion edge returned by [`aggregate_co_completions`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct CoCompletionRowJs {
    /// Source tutorial slug.
    pub source_slug: String,
    /// Co-completed neighbor tutorial slug.
    pub target_slug: String,
    /// Number of distinct users who completed both tutorials.
    pub score: u32,
}

/// Undirected graph edge input for [`compute_pagerank`] and [`compute_wcc`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct GraphEdgeJs {
    /// Source vertex key.
    pub source: String,
    /// Target vertex key.
    pub target: String,
}

/// Optional tuning parameters for [`compute_pagerank`].
#[napi(object)]
#[derive(Debug, Default, Clone)]
pub struct PageRankOptionsJs {
    /// Damping factor `alpha` (defaults to `0.85`).
    pub damping: Option<f64>,
    /// Maximum number of power-iteration rounds (defaults to `100`).
    pub max_iterations: Option<u32>,
    /// L1-norm convergence tolerance (defaults to `1e-6`).
    pub tolerance: Option<f64>,
}

/// Per-vertex PageRank score entry returned by [`compute_pagerank`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct VertexRankJs {
    /// Vertex key matching the input `vertices` array.
    pub vertex_key: String,
    /// Computed PageRank score in `[0.0, 1.0]`.
    pub score: f64,
}

/// Result returned by [`compute_pagerank`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct PageRankResultJs {
    /// Per-vertex scores in input vertex order.
    pub scores: Vec<VertexRankJs>,
    /// Number of iterations executed.
    pub iterations: u32,
    /// Whether the L1 delta fell below `tolerance`.
    pub converged: bool,
}

/// Per-vertex weakly-connected component assignment returned by [`compute_wcc`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct WccAssignmentJs {
    /// Vertex key matching the input `vertices` array.
    pub vertex_key: String,
    /// Union-find root vertex key for this component.
    pub component_id: String,
    /// Number of vertices in this component.
    pub component_size: u32,
}

/// Result returned by [`compute_wcc`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct WccResultJs {
    /// Per-vertex component assignments in input vertex order.
    pub components: Vec<WccAssignmentJs>,
    /// Total number of distinct weakly-connected components.
    pub component_count: u32,
}

/// Extracted plain-text step chunk returned by [`extract_step_text`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct StepTextRecordJs {
    /// Positive 1-based step number from `data-step="<N>"`.
    pub step_number: u32,
    /// Normalized, entity-decoded, sentence-truncated step text.
    pub text: String,
    /// Character count of `text`.
    pub char_count: u32,
}

/// IRI tail-segment mapping rule passed to [`parse_sparql_explore_graph`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct ExploreIriSegmentJs {
    /// Tail segment immediately following `iriPrefix` (e.g. `"tutorial/"`).
    pub segment: String,
    /// Canonical entity type (e.g. `"tutorial"`).
    #[napi(js_name = "type")]
    pub entity_type: String,
    /// Short node-ID prefix (e.g. `"t"`).
    #[napi(js_name = "short")]
    pub short_prefix: String,
}

/// Deduplicated graph node returned by [`parse_sparql_explore_graph`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct ExploreGraphNodeJs {
    /// Compact `"<short>:<slug>"` node identifier.
    pub id: String,
    /// Canonical entity type.
    #[napi(js_name = "type")]
    pub entity_type: String,
    /// Entity slug extracted from the IRI.
    pub slug: String,
    /// Resolved display label (falling back to `slug`).
    pub label: String,
}

/// Deduplicated directed edge returned by [`parse_sparql_explore_graph`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct ExploreGraphEdgeJs {
    /// Subject node ID.
    pub s: String,
    /// Short predicate name.
    pub p: String,
    /// Object node ID.
    pub o: String,
}

/// Result returned by [`parse_sparql_explore_graph`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct ExploreGraphOutputJs {
    /// Deduplicated graph nodes in first-seen order.
    pub nodes: Vec<ExploreGraphNodeJs>,
    /// Deduplicated directed edges in first-seen order.
    pub edges: Vec<ExploreGraphEdgeJs>,
    /// Count of non-empty SPARQL bindings whose subject or object IRI did not match any segment.
    pub dropped_bindings: u32,
}

/// Pairwise near-duplicate vector index pair returned by [`find_near_duplicates`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct NearDuplicatePairJs {
    /// Index of the first vector (`0 <= i < j < n`).
    pub i: u32,
    /// Index of the second vector.
    pub j: u32,
    /// Cosine similarity in `[-1.0, 1.0]`.
    pub similarity: f64,
}

/// Connected shortest path returned by [`find_explore_bfs_path`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct ExploreBfsPathJs {
    /// Ordered vertices from `fromId` to `toId` inclusive.
    pub vertices: Vec<ExploreGraphNodeJs>,
    /// Ordered connecting edges between consecutive vertices.
    pub edges: Vec<ExploreGraphEdgeJs>,
}

/// Aggregate tutorial co-completion pairs off-heap using dense `u32` IDs and flat `u64` pair keys.
#[napi]
pub fn aggregate_co_completions(
    records: Vec<CoCompletionRecordJs>,
    top_n: Option<u32>,
) -> Vec<CoCompletionRowJs> {
    let tuples: Vec<(String, String)> = records.into_iter().map(|r| (r.user_id, r.slug)).collect();
    let limit = top_n.map_or(0, |n| n as usize);
    core_aggregate_co_completions(&tuples, limit)
        .into_iter()
        .map(|row| CoCompletionRowJs {
            source_slug: row.source_slug,
            target_slug: row.target_slug,
            score: row.score,
        })
        .collect()
}

/// Compute undirected PageRank with dangling-node mass redistribution and L1 convergence check.
#[napi]
pub fn compute_pagerank(
    vertices: Vec<String>,
    edges: Vec<GraphEdgeJs>,
    options: Option<PageRankOptionsJs>,
) -> PageRankResultJs {
    let opts = options.unwrap_or_default();
    let mut cfg = PageRankConfig::default();
    if let Some(damping) = opts.damping {
        cfg.damping = damping;
    }
    if let Some(max_iterations) = opts.max_iterations {
        cfg.max_iterations = max_iterations;
    }
    if let Some(tolerance) = opts.tolerance {
        cfg.tolerance = tolerance;
    }

    let edge_tuples: Vec<(String, String)> =
        edges.into_iter().map(|e| (e.source, e.target)).collect();
    let out = core_compute_pagerank(&vertices, &edge_tuples, cfg);
    PageRankResultJs {
        scores: out
            .scores
            .into_iter()
            .map(|s| VertexRankJs {
                vertex_key: s.vertex_key,
                score: s.score,
            })
            .collect(),
        iterations: out.iterations,
        converged: out.converged,
    }
}

/// Compute weakly-connected components via iterative path-compression union-find by rank.
#[napi]
pub fn compute_wcc(vertices: Vec<String>, edges: Vec<GraphEdgeJs>) -> WccResultJs {
    let edge_tuples: Vec<(String, String)> =
        edges.into_iter().map(|e| (e.source, e.target)).collect();
    let out = core_compute_wcc(&vertices, &edge_tuples);
    WccResultJs {
        components: out
            .components
            .into_iter()
            .map(|c| WccAssignmentJs {
                vertex_key: c.vertex_key,
                component_id: c.component_id,
                component_size: c.component_size,
            })
            .collect(),
        component_count: out.component_count,
    }
}

/// Decompress gzipped tutorial HTML and extract plain text from root-level `[data-step]` containers.
#[napi]
pub fn extract_step_text(gz_buffer: Buffer, max_chunk_chars: Option<u32>) -> Vec<StepTextRecordJs> {
    let limit = max_chunk_chars.map_or(0, |n| n as usize);
    core_extract_step_text(gz_buffer.as_ref(), limit)
        .into_iter()
        .map(|rec| StepTextRecordJs {
            step_number: rec.step_number,
            text: rec.text,
            char_count: rec.char_count,
        })
        .collect()
}

/// Stream-parse a W3C SPARQL 1.1 JSON results string off-heap into deduplicated explore-graph
/// nodes and edges without materializing a V8 JSON DOM.
#[napi]
pub fn parse_sparql_explore_graph(
    sparql_json: String,
    iri_prefix: String,
    iri_segments: Vec<ExploreIriSegmentJs>,
) -> ExploreGraphOutputJs {
    let segments: Vec<ExploreIriSegment> = iri_segments
        .into_iter()
        .map(|s| ExploreIriSegment {
            segment: s.segment,
            entity_type: s.entity_type,
            short_prefix: s.short_prefix,
        })
        .collect();

    let out = core_parse_sparql_explore_graph(&sparql_json, &iri_prefix, &segments);
    ExploreGraphOutputJs {
        nodes: out
            .nodes
            .into_iter()
            .map(|n| ExploreGraphNodeJs {
                id: n.id,
                entity_type: n.entity_type,
                slug: n.slug,
                label: n.label,
            })
            .collect(),
        edges: out
            .edges
            .into_iter()
            .map(|e| ExploreGraphEdgeJs {
                s: e.s,
                p: e.p,
                o: e.o,
            })
            .collect(),
        dropped_bindings: out.dropped_bindings,
    }
}

/// Off-heap SIMD-friendly pairwise cosine similarity scan over a flat contiguous `Float32Array`
/// of `n` vectors of length `dim`.
#[napi]
pub fn find_near_duplicates(
    flat_vectors: Float32Array,
    dim: u32,
    threshold: f64,
) -> Vec<NearDuplicatePairJs> {
    core_find_near_duplicates(flat_vectors.as_ref(), dim as usize, threshold)
        .into_iter()
        .map(|p| NearDuplicatePairJs {
            i: p.i,
            j: p.j,
            similarity: p.similarity,
        })
        .collect()
}

/// Off-heap bounded undirected BFS shortest-path over an explore graph using dense `u32` adjacency.
#[napi]
pub fn find_explore_bfs_path(
    nodes: Vec<ExploreGraphNodeJs>,
    edges: Vec<ExploreGraphEdgeJs>,
    from_id: String,
    to_id: String,
    max_depth: Option<u32>,
    skip_transit_types: Option<Vec<String>>,
) -> Option<ExploreBfsPathJs> {
    let core_nodes: Vec<ExploreGraphNode> = nodes
        .into_iter()
        .map(|n| ExploreGraphNode {
            id: n.id,
            entity_type: n.entity_type,
            slug: n.slug,
            label: n.label,
        })
        .collect();
    let core_edges: Vec<ExploreGraphEdge> = edges
        .into_iter()
        .map(|e| ExploreGraphEdge {
            s: e.s,
            p: e.p,
            o: e.o,
        })
        .collect();
    let skip_owned =
        skip_transit_types.unwrap_or_else(|| vec!["tag".to_string(), "category".to_string()]);
    let skip_refs: Vec<&str> = skip_owned.iter().map(String::as_str).collect();
    let depth = max_depth.map_or(DEFAULT_EXPLORE_BFS_MAX_DEPTH, |d| d as usize);

    core_find_explore_bfs_path(
        &core_nodes,
        &core_edges,
        &from_id,
        &to_id,
        depth,
        &skip_refs,
    )
    .map(|path| ExploreBfsPathJs {
        vertices: path
            .vertices
            .into_iter()
            .map(|n| ExploreGraphNodeJs {
                id: n.id,
                entity_type: n.entity_type,
                slug: n.slug,
                label: n.label,
            })
            .collect(),
        edges: path
            .edges
            .into_iter()
            .map(|e| ExploreGraphEdgeJs {
                s: e.s,
                p: e.p,
                o: e.o,
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_guardrails_bridge_blocks_secrets_and_allows_clean_text() {
        let ok =
            check_memory_guardrails("Prefers CAP Node.js on SAP BTP Cloud Foundry".into(), None);
        assert!(ok.allowed);
        assert!(ok.reasons.is_empty());

        let jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "signature1234567890"
        );
        let bad = check_memory_guardrails(jwt, None);
        assert!(!bad.allowed);
        assert!(bad.reasons.contains(&"jwt_token".to_string()));
    }

    #[test]
    fn sql_and_sparql_bridges_enforce_readonly_ast() {
        let sql_ok = validate_select_sql(
            "SELECT slug, title FROM Tutorials LIMIT 10".into(),
            Some(SqlValidationOptions {
                allowed_tables: Some(vec!["Tutorials".into()]),
                ..SqlValidationOptions::default()
            }),
        );
        assert!(sql_ok.valid);
        assert_eq!(sql_ok.tables_referenced, vec!["Tutorials"]);

        let sql_bad = validate_select_sql("SELECT * FROM SYS.USERS".into(), None);
        assert!(!sql_bad.valid);

        let sparql_ok =
            validate_readonly_sparql("SELECT ?s WHERE { ?s ?p ?o } LIMIT 5".into(), None);
        assert!(sparql_ok.valid);
        assert_eq!(sparql_ok.query_kind.as_deref(), Some("SELECT"));

        let sparql_bad = validate_readonly_sparql(
            "SELECT ?s WHERE { OPTIONAL { SERVICE <http://169.254.169.254/> { ?s ?p ?o } } }"
                .into(),
            None,
        );
        assert!(!sparql_bad.valid);
        assert!(sparql_bad.has_service_clause);
    }

    #[test]
    fn compute_bridges_round_trip() {
        let co = aggregate_co_completions(
            vec![
                CoCompletionRecordJs {
                    user_id: "u1".into(),
                    slug: "a".into(),
                },
                CoCompletionRecordJs {
                    user_id: "u1".into(),
                    slug: "b".into(),
                },
            ],
            Some(10),
        );
        assert_eq!(co.len(), 2);
        assert_eq!(co[0].source_slug, "a");
        assert_eq!(co[0].target_slug, "b");
        assert_eq!(co[0].score, 1);

        let pr = compute_pagerank(
            vec!["hub".into(), "s1".into(), "s2".into()],
            vec![
                GraphEdgeJs {
                    source: "hub".into(),
                    target: "s1".into(),
                },
                GraphEdgeJs {
                    source: "hub".into(),
                    target: "s2".into(),
                },
            ],
            None,
        );
        assert!(pr.converged);
        assert!(pr.scores[0].score > pr.scores[1].score);

        let wcc = compute_wcc(
            vec!["a".into(), "b".into(), "c".into()],
            vec![GraphEdgeJs {
                source: "a".into(),
                target: "b".into(),
            }],
        );
        assert_eq!(wcc.component_count, 2);
        assert_eq!(wcc.components[0].component_size, 2);
        assert_eq!(wcc.components[2].component_size, 1);

        let explore_json = r#"{"results":{"bindings":[{"s":{"type":"uri","value":"https://developers.sap.com/kg/tutorial/cap-1"},"p":{"type":"uri","value":"https://developers.sap.com/kg/teaches"},"o":{"type":"uri","value":"https://developers.sap.com/kg/concept/cds"},"sTitle":{"type":"literal","value":"CAP 1"}}]}}"#;
        let explore = parse_sparql_explore_graph(
            explore_json.into(),
            "https://developers.sap.com/kg/".into(),
            vec![
                ExploreIriSegmentJs {
                    segment: "tutorial/".into(),
                    entity_type: "tutorial".into(),
                    short_prefix: "t".into(),
                },
                ExploreIriSegmentJs {
                    segment: "concept/".into(),
                    entity_type: "concept".into(),
                    short_prefix: "c".into(),
                },
            ],
        );
        assert_eq!(explore.dropped_bindings, 0);
        assert_eq!(explore.nodes.len(), 2);
        assert_eq!(explore.nodes[0].label, "CAP 1");
        assert_eq!(explore.edges.len(), 1);
        assert_eq!(explore.edges[0].p, "teaches");
    }
}
