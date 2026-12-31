//! Node.js N-API (`napi-rs`) native addon for `@sap-tutorials/cap-native`.
//!
//! Thin zero-`unsafe`-authored FFI bridge over [`sap_cap_guardrails`], exposing:
//! - [`check_memory_guardrails`] / [`sanitize_memory_text`] / [`compute_memory_hash`]
//! - [`jaccard_similarity`] / [`is_memory_duplicate`]
//! - [`validate_select_sql`] (`sqlparser` AST SELECT-only guard)
//! - [`validate_readonly_sparql`] (`spargebra` SPARQL 1.1 read-only & SSRF guard)
//! - [`aggregate_co_completions`] / [`compute_pagerank`] / [`compute_wcc`] / [`extract_step_text`]

use std::collections::{BTreeMap, HashMap, HashSet};

use napi::Error as NapiError;
use napi::Result as NapiResult;
use napi::bindgen_prelude::{Buffer, Float32Array};
use napi_derive::napi;
use sap_cap_guardrails::{
    CsvZipEntry, CycleEdge, DEFAULT_DUPLICATE_THRESHOLD, DEFAULT_EXPLORE_BFS_MAX_DEPTH,
    ExploreGraphEdge, ExploreGraphNode, ExploreIriSegment, GuardrailCategory, MemoryGuardConfig,
    PageRankConfig, SafeFetchOptions, SanitizeHtmlOptions, SecretRedactionOptions,
    SparqlGuardConfig, SparqlQueryKind, SparqlRewriteOptions, SqlGuardConfig, SqlRewriteOptions,
    aggregate_co_completions as core_aggregate_co_completions,
    build_analytics_xlsx as core_build_analytics_xlsx, build_csv_zip as core_build_csv_zip,
    compute_memory_hash as core_compute_memory_hash, compute_pagerank as core_compute_pagerank,
    compute_wcc as core_compute_wcc, convert_rdf_format as core_convert_rdf_format,
    extract_step_text as core_extract_step_text,
    find_explore_bfs_path as core_find_explore_bfs_path,
    find_graph_cycles as core_find_graph_cycles, find_near_duplicates as core_find_near_duplicates,
    is_duplicate_of_any, is_private_ip_address as core_is_private_ip_address,
    jaccard_similarity as core_jaccard_similarity, parse_rdf_quads as core_parse_rdf_quads,
    parse_rss_xml as core_parse_rss_xml,
    parse_sparql_explore_graph as core_parse_sparql_explore_graph,
    redact_secrets as core_redact_secrets, safe_fetch_url as core_safe_fetch_url,
    sanitize_memory_text as core_sanitize_memory_text,
    sanitize_tutorial_html as core_sanitize_tutorial_html,
    slice_tutorial_steps as core_slice_tutorial_steps,
    strip_html_to_text as core_strip_html_to_text,
    validate_and_rewrite_readonly_sparql as core_validate_and_rewrite_readonly_sparql,
    validate_and_rewrite_select_sql as core_validate_and_rewrite_select_sql, validate_memory,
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

/// Options for [`validate_and_rewrite_select_sql`].
#[napi(object)]
#[derive(Debug, Default)]
pub struct SqlRewriteOptionsJs {
    /// Optional case-insensitive table allowlist (in-scope local CTEs are allowed automatically).
    pub allowed_tables: Option<Vec<String>>,
    /// Override default blocked system schemas (`SYS`, `SYS_BIC`, `PUBLIC`, `INFORMATION_SCHEMA`, ...).
    pub blocked_schemas: Option<Vec<String>>,
    /// Optional per-table column allowlist (`{ TableName: ['col1', 'col2'] }`).
    pub allowed_columns: Option<HashMap<String, Vec<String>>>,
    /// Optional per-table column denylist (`{ TableName: ['secret_col'] }`).
    pub disallowed_columns: Option<HashMap<String, Vec<String>>>,
    /// Optional case-insensitive scalar/aggregate/table function allowlist.
    pub allowed_functions: Option<Vec<String>>,
    /// Override default blocked HANA special registers (`SYSTEM_USER`, `CURRENT_USER`, ...).
    pub blocked_registers: Option<Vec<String>>,
    /// Permit nested subqueries (defaults to `true`).
    pub allow_subqueries: Option<bool>,
    /// Maximum allowed `LIMIT` (defaults to `10_000`; set `0` to disable cap).
    pub max_limit: Option<u32>,
    /// Default outer `LIMIT` injected when absent (`0` disables default injection).
    pub default_limit: Option<u32>,
    /// Maximum SQL character length (defaults to `16_384`; set `0` to disable).
    pub max_length: Option<u32>,
}

/// Result returned by [`validate_and_rewrite_select_sql`].
#[napi(object)]
#[derive(Debug)]
pub struct SqlRewriteResultJs {
    /// `true` when the query AST passed all validation policies.
    pub valid: bool,
    /// Alias of `valid`.
    pub allowed: bool,
    /// Diagnostic rejection message when `valid` is `false`.
    pub reason: Option<String>,
    /// Canonical SQL re-emitted directly from the validated `sqlparser` AST.
    pub canonical_sql: Option<String>,
    /// Deduplicated physical tables referenced outside locally defined CTEs.
    pub tables_referenced: Vec<String>,
    /// Projected column names or aliases on the outer query (empty for `SELECT *`).
    pub selected_columns: Vec<String>,
    /// Whether the rewritten outer query has a `LIMIT` / `FETCH FIRST` / `TOP` clause.
    pub has_limit: bool,
    /// Effective numeric `LIMIT` applied to the outer query after clamping/injection.
    pub applied_limit: Option<u32>,
}

/// Validate and canonically rewrite a single read-only `SELECT` SQL query via `sqlparser` AST.
#[napi]
pub fn validate_and_rewrite_select_sql(
    sql: String,
    options: Option<SqlRewriteOptionsJs>,
) -> SqlRewriteResultJs {
    let opts = options.unwrap_or_default();
    let mut core_opts = SqlRewriteOptions::default();

    if let Some(tables) = opts.allowed_tables {
        core_opts.allowed_tables = Some(tables);
    }
    if let Some(schemas) = opts.blocked_schemas {
        core_opts.blocked_schemas = Some(schemas);
    }
    if let Some(cols) = opts.allowed_columns {
        core_opts.allowed_columns = Some(cols);
    }
    if let Some(cols) = opts.disallowed_columns {
        core_opts.disallowed_columns = Some(cols);
    }
    if let Some(fns) = opts.allowed_functions {
        core_opts.allowed_functions = Some(fns);
    }
    if let Some(regs) = opts.blocked_registers {
        core_opts.blocked_registers = Some(regs);
    }
    if let Some(allow_sub) = opts.allow_subqueries {
        core_opts.allow_subqueries = allow_sub;
    }
    if let Some(limit) = opts.max_limit {
        core_opts.max_limit = if limit == 0 {
            None
        } else {
            Some(u64::from(limit))
        };
    }
    if let Some(def_limit) = opts.default_limit {
        core_opts.default_limit = if def_limit == 0 {
            None
        } else {
            Some(u64::from(def_limit))
        };
    }
    if let Some(max_len) = opts.max_length {
        core_opts.max_length = if max_len == 0 {
            None
        } else {
            Some(max_len as usize)
        };
    }

    let res = core_validate_and_rewrite_select_sql(&sql, &core_opts);
    SqlRewriteResultJs {
        valid: res.allowed,
        allowed: res.allowed,
        reason: res.reason,
        canonical_sql: res.canonical_sql,
        tables_referenced: res.tables_referenced,
        selected_columns: res.selected_columns,
        has_limit: res.has_limit,
        applied_limit: res.applied_limit.and_then(|v| u32::try_from(v).ok()),
    }
}

/// Options for [`validate_and_rewrite_readonly_sparql`].
#[napi(object)]
#[derive(Debug, Default)]
pub struct SparqlRewriteOptionsJs {
    /// Permit `SERVICE <...>` federation clauses (defaults to `false`).
    pub allow_service_federation: Option<bool>,
    /// Permit `ASK` queries (defaults to `true`).
    pub allow_ask: Option<bool>,
    /// Permit `CONSTRUCT` queries (defaults to `true`).
    pub allow_construct: Option<bool>,
    /// Permit `DESCRIBE` queries (defaults to `false`).
    pub allow_describe: Option<bool>,
    /// Permit unbounded `*` / `+` property paths (defaults to `false`).
    pub allow_unbounded_paths: Option<bool>,
    /// Optional allowlist of named-graph IRIs permitted in `GRAPH`, `FROM`, and `FROM NAMED`.
    pub allowed_graphs: Option<Vec<String>>,
    /// Optional default graph IRIs injected as `FROM <iri>` / `FROM NAMED <iri>`.
    pub default_from_graphs: Option<Vec<String>>,
    /// Maximum triple patterns counted across the entire query (defaults to `30`; `0` disables).
    pub max_triple_patterns: Option<u32>,
    /// Maximum `LIMIT` clamped/injected on root & nested subqueries (defaults to `100`; `0` disables).
    pub max_limit: Option<u32>,
    /// Maximum allowed `OFFSET` (defaults to `10_000`; `0` disables).
    pub max_offset: Option<u32>,
    /// Maximum SPARQL character length (defaults to `16_000`; `0` disables).
    pub max_length: Option<u32>,
}

/// Result returned by [`validate_and_rewrite_readonly_sparql`].
#[napi(object)]
#[derive(Debug)]
pub struct SparqlRewriteResultJs {
    /// `true` when the SPARQL 1.1 AST passed all validation policies.
    pub valid: bool,
    /// Alias of `valid`.
    pub allowed: bool,
    /// Detected SPARQL query kind (`"SELECT"`, `"ASK"`, `"CONSTRUCT"`, `"DESCRIBE"`).
    pub query_kind: Option<String>,
    /// Diagnostic rejection message when `valid` is `false`.
    pub reason: Option<String>,
    /// Machine-readable error code when `valid` is `false`.
    pub error_code: Option<String>,
    /// Canonical SPARQL 1.1 query re-emitted directly from the validated `spargebra` AST.
    pub rewritten_sparql: Option<String>,
    /// Whether the rewritten top-level query has a `LIMIT` clause.
    pub has_limit: bool,
    /// Original top-level `LIMIT` before clamping/injection, if present.
    pub original_limit: Option<u32>,
    /// Effective top-level `LIMIT` applied after clamping/injection, if any.
    pub applied_limit: Option<u32>,
    /// Total triple patterns counted across all BGPs, paths, and nested clauses.
    pub triple_pattern_count: u32,
    /// Whether any `SERVICE` clause appeared anywhere in the algebra tree.
    pub has_service_clause: bool,
}

/// Validate and canonically rewrite a read-only SPARQL 1.1 query via `spargebra` AST.
#[napi]
pub fn validate_and_rewrite_readonly_sparql(
    sparql: String,
    options: Option<SparqlRewriteOptionsJs>,
) -> SparqlRewriteResultJs {
    let opts = options.unwrap_or_default();
    let mut core_opts = SparqlRewriteOptions::default();

    if let Some(v) = opts.allow_service_federation {
        core_opts.allow_service_federation = v;
    }
    if let Some(v) = opts.allow_ask {
        core_opts.allow_ask = v;
    }
    if let Some(v) = opts.allow_construct {
        core_opts.allow_construct = v;
    }
    if let Some(v) = opts.allow_describe {
        core_opts.allow_describe = v;
    }
    if let Some(v) = opts.allow_unbounded_paths {
        core_opts.allow_unbounded_paths = v;
    }
    if let Some(graphs) = opts.allowed_graphs {
        core_opts.allowed_graphs = Some(graphs);
    }
    if let Some(from_graphs) = opts.default_from_graphs {
        core_opts.default_from_graphs = Some(from_graphs);
    }
    if let Some(max_tp) = opts.max_triple_patterns {
        core_opts.max_triple_patterns = if max_tp == 0 {
            None
        } else {
            Some(max_tp as usize)
        };
    }
    if let Some(max_lim) = opts.max_limit {
        core_opts.max_limit = if max_lim == 0 {
            None
        } else {
            Some(max_lim as usize)
        };
    }
    if let Some(max_off) = opts.max_offset {
        core_opts.max_offset = if max_off == 0 {
            None
        } else {
            Some(max_off as usize)
        };
    }
    if let Some(max_len) = opts.max_length {
        core_opts.max_length = if max_len == 0 {
            None
        } else {
            Some(max_len as usize)
        };
    }

    let res = core_validate_and_rewrite_readonly_sparql(&sparql, &core_opts);
    SparqlRewriteResultJs {
        valid: res.allowed,
        allowed: res.allowed,
        query_kind: res.query_kind.map(|k| sparql_kind_label(k).to_string()),
        reason: res.reason,
        error_code: res.error_code,
        rewritten_sparql: res.rewritten_sparql,
        has_limit: res.has_limit,
        original_limit: res.original_limit.and_then(|v| u32::try_from(v).ok()),
        applied_limit: res.applied_limit.and_then(|v| u32::try_from(v).ok()),
        triple_pattern_count: u32::try_from(res.triple_pattern_count).unwrap_or(u32::MAX),
        has_service_clause: res.has_service_clause,
    }
}

/// A single RDF term returned by [`parse_rdf_quads`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct RdfTermJs {
    /// `"NamedNode"`, `"BlankNode"`, or `"Literal"`.
    pub term_type: String,
    /// IRI string, blank node identifier, or literal lexical value.
    pub value: String,
    /// Optional BCP-47 language tag (for language-tagged literals).
    pub language: Option<String>,
    /// Optional datatype IRI (for literals).
    pub datatype: Option<String>,
}

/// A single RDF quad/triple returned by [`parse_rdf_quads`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct RdfQuadJs {
    /// Subject term.
    pub subject: RdfTermJs,
    /// Predicate term.
    pub predicate: RdfTermJs,
    /// Object term.
    pub object: RdfTermJs,
    /// Optional named graph term.
    pub graph: Option<RdfTermJs>,
}

/// Result returned by [`parse_rdf_quads`].
#[napi(object)]
#[derive(Debug)]
pub struct RdfParseResultJs {
    /// Deduplicated, deterministically sorted RDF quads.
    pub quads: Vec<RdfQuadJs>,
    /// Namespace prefix map extracted from the input merged with default prefixes.
    pub prefixes: HashMap<String, String>,
}

/// Result returned by [`convert_rdf_format`].
#[napi(object)]
#[derive(Debug)]
pub struct RdfConvertResultJs {
    /// Serialized RDF document in the target format.
    pub output: String,
    /// Number of deduplicated quads serialized.
    pub quad_count: u32,
    /// Effective namespace prefix map used during serialization.
    pub prefixes: HashMap<String, String>,
}

fn map_rdf_term(t: sap_cap_guardrails::RdfTerm) -> RdfTermJs {
    RdfTermJs {
        term_type: t.term_type,
        value: t.value,
        language: t.language,
        datatype: t.datatype,
    }
}

/// Parse an RDF document (`'ttl'`, `'nt'`, `'jsonld'`, or `'owl'`) into deduplicated quads
/// and namespace prefixes (XXE-proof, pure-Rust).
#[napi]
pub fn parse_rdf_quads(input: String, format: String) -> NapiResult<RdfParseResultJs> {
    let res = core_parse_rdf_quads(&input, &format).map_err(NapiError::from_reason)?;
    Ok(RdfParseResultJs {
        quads: res
            .quads
            .into_iter()
            .map(|q| RdfQuadJs {
                subject: map_rdf_term(q.subject),
                predicate: map_rdf_term(q.predicate),
                object: map_rdf_term(q.object),
                graph: q.graph.map(map_rdf_term),
            })
            .collect(),
        prefixes: res.prefixes.into_iter().collect(),
    })
}

/// Convert an RDF document between `'ttl'`, `'nt'`, `'jsonld'`, and `'owl'` (RDF/XML).
#[napi]
pub fn convert_rdf_format(
    input: String,
    from_format: String,
    to_format: String,
    prefixes: Option<HashMap<String, String>>,
) -> NapiResult<RdfConvertResultJs> {
    let btree_prefixes: Option<BTreeMap<String, String>> =
        prefixes.map(|m| m.into_iter().collect());
    let res = core_convert_rdf_format(&input, &from_format, &to_format, btree_prefixes.as_ref())
        .map_err(NapiError::from_reason)?;
    Ok(RdfConvertResultJs {
        output: res.output,
        quad_count: u32::try_from(res.quad_count).unwrap_or(u32::MAX),
        prefixes: res.prefixes.into_iter().collect(),
    })
}

/// Parsed RSS `<item>` record returned by [`parse_rss_xml`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct RssItemJs {
    /// Required item title.
    pub title: String,
    /// Required item link URL.
    pub link: String,
    /// UTC ISO-8601 publication timestamp parsed from `<pubDate>`, if valid.
    pub published_at: Option<String>,
    /// Optional item description.
    pub description: Option<String>,
    /// Optional author (`<dc:creator>` wins over `<author>`).
    pub author: Option<String>,
    /// Lowercased item `<language>`, falling back to channel-level `<language>`.
    pub language: Option<String>,
    /// Optional `<guid>` identifier.
    pub guid: Option<String>,
    /// Zero or more `<category>` tags.
    pub categories: Vec<String>,
}

/// Stream-parse RSS 2.0 `<item>` blocks via `quick-xml` (zero regex backtracking).
#[napi]
pub fn parse_rss_xml(xml: String) -> Vec<RssItemJs> {
    core_parse_rss_xml(&xml)
        .into_iter()
        .map(|item| RssItemJs {
            title: item.title,
            link: item.link,
            published_at: item.published_at,
            description: item.description,
            author: item.author,
            language: item.language,
            guid: item.guid,
            categories: item.categories,
        })
        .collect()
}

/// Options for [`sanitize_tutorial_html`].
#[napi(object)]
#[derive(Debug, Default)]
pub struct SanitizeHtmlOptionsJs {
    /// Permit raster `data:image/(png|jpeg|gif|webp)` URLs on `<img src>` (default: `false`).
    pub allow_data_urls: Option<bool>,
    /// Optional override for allowlisted HTTPS iframe hostnames.
    pub allowed_iframe_hostnames: Option<Vec<String>>,
    /// Rewrite allowlisted `<iframe src="...">` to `data-src="..."` + `class="lazy-embed"` (default: `false`).
    pub lazy_embed_iframes: Option<bool>,
}

/// Sanitize tutorial HTML/Markdown fragment via HTML5 allowlist parser (`ammonia`/`html5ever`).
#[napi]
pub fn sanitize_tutorial_html(html: String, options: Option<SanitizeHtmlOptionsJs>) -> String {
    let opts = options.unwrap_or_default();
    let core_opts = SanitizeHtmlOptions {
        allow_data_urls: opts.allow_data_urls.unwrap_or(false),
        allowed_iframe_hostnames: opts.allowed_iframe_hostnames,
        lazy_embed_iframes: opts.lazy_embed_iframes.unwrap_or(false),
    };
    core_sanitize_tutorial_html(&html, &core_opts)
}

/// Strip dangerous subtrees (`<script>`, `<style>`, `<iframe>`, `<svg>`, `<math>`, etc.) and
/// all HTML tags via HTML5 parser, remove ASCII control chars, and encode residual angle brackets.
#[napi]
pub fn strip_html_to_text(input: String) -> String {
    core_strip_html_to_text(&input)
}

// =============================================================================
// Secret Redactor (Item #4)
// =============================================================================

/// Options for [`redact_secrets`].
#[napi(object)]
#[derive(Debug, Default, Clone)]
pub struct SecretRedactionOptionsJs {
    /// Preserve leading horizontal indentation per line (defaults to `true`).
    pub preserve_indentation: Option<bool>,
    /// Enable Shannon-entropy redaction of unstructured high-entropy tokens (defaults to `false`).
    pub redact_high_entropy: Option<bool>,
    /// Alias for `redact_high_entropy` matching `MemoryGuardrailOptions`.
    pub check_high_entropy: Option<bool>,
    /// Enable Luhn-validated payment-card redaction (defaults to `false`).
    pub redact_payment_cards: Option<bool>,
    /// Alias for `redact_payment_cards` matching `MemoryGuardrailOptions`.
    pub check_payment_cards: Option<bool>,
}

/// Per-rule redaction summary returned by [`redact_secrets`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct SecretRedactionRecordJs {
    /// Stable rule identifier.
    pub id: String,
    /// Human-readable rule label.
    pub label: String,
    /// Number of matches redacted by this rule.
    pub count: u32,
}

/// Output returned by [`redact_secrets`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct SecretRedactionResultJs {
    /// Normalized and redacted text.
    pub text: String,
    /// Per-rule redaction counts.
    pub redactions: Vec<SecretRedactionRecordJs>,
}

/// Normalize control/invisible Unicode chars and redact secrets, credentials, and internal
/// SAP corporate hosts using a single-pass linear-time `RegexSet` pre-filter.
#[napi]
pub fn redact_secrets(
    text: String,
    options: Option<SecretRedactionOptionsJs>,
) -> SecretRedactionResultJs {
    let opts = options.unwrap_or_default();
    let mut cfg = SecretRedactionOptions::default();
    if let Some(preserve) = opts.preserve_indentation {
        cfg.preserve_indentation = preserve;
    }
    if let Some(high_entropy) = opts.redact_high_entropy.or(opts.check_high_entropy) {
        cfg.redact_high_entropy = high_entropy;
    }
    if let Some(cards) = opts.redact_payment_cards.or(opts.check_payment_cards) {
        cfg.redact_payment_cards = cards;
    }

    let res = core_redact_secrets(&text, &cfg);
    SecretRedactionResultJs {
        text: res.text,
        redactions: res
            .redactions
            .into_iter()
            .map(|r| SecretRedactionRecordJs {
                id: r.id,
                label: r.label,
                count: r.count,
            })
            .collect(),
    }
}

// =============================================================================
// DNS-Pinning SSRF-Hardened Fetch (Item #5)
// =============================================================================

/// Options for [`safe_fetch_url`].
#[napi(object)]
#[derive(Default)]
pub struct SafeFetchOptionsJs {
    /// Allowed URL protocols (defaults to `["https:"]`).
    pub allowed_protocols: Option<Vec<String>>,
    /// Optional case-insensitive hostname allowlist.
    pub allowed_hosts: Option<Vec<String>>,
    /// Maximum number of `3xx` redirects to follow (defaults to `3`).
    pub max_redirects: Option<u32>,
    /// Per-hop request timeout in milliseconds (defaults to `10000`).
    pub timeout_ms: Option<u32>,
    /// Maximum response body size in bytes (defaults to `10485760` = 10 MiB).
    pub max_body_bytes: Option<u32>,
    /// HTTP method (defaults to `"GET"`).
    pub method: Option<String>,
    /// Optional request headers.
    pub headers: Option<HashMap<String, String>>,
    /// Optional request body buffer.
    pub body: Option<Buffer>,
}

/// Response returned by [`safe_fetch_url`].
#[napi(object)]
pub struct SafeFetchResponseJs {
    /// HTTP status code.
    pub status: u32,
    /// Final URL after any validated redirects.
    pub final_url: String,
    /// Lowercased response headers.
    pub headers: HashMap<String, String>,
    /// Response body bytes.
    pub body: Buffer,
}

/// Return `true` when `host` is a literal private, loopback, link-local, CGNAT, ULA,
/// multicast, unspecified, documentation, reserved, or IPv4-mapped private IPv6 address.
#[napi]
pub fn is_private_ip_address(host: String) -> bool {
    core_is_private_ip_address(&host)
}

/// Execute an SSRF-hardened, DNS-pinning outbound HTTP request with per-hop redirect validation
/// and bounded streaming body size.
#[napi]
pub async fn safe_fetch_url(
    url: String,
    options: Option<SafeFetchOptionsJs>,
) -> napi::Result<SafeFetchResponseJs> {
    let mut cfg = SafeFetchOptions::default();
    if let Some(opts) = options {
        if let Some(protocols) = opts.allowed_protocols {
            cfg.allowed_protocols = protocols;
        }
        if let Some(hosts) = opts.allowed_hosts {
            cfg.allowed_hosts = Some(hosts);
        }
        if let Some(max_redirects) = opts.max_redirects {
            cfg.max_redirects = max_redirects;
        }
        if let Some(timeout_ms) = opts.timeout_ms {
            cfg.timeout_ms = u64::from(timeout_ms);
        }
        if let Some(max_body_bytes) = opts.max_body_bytes {
            cfg.max_body_bytes = max_body_bytes as usize;
        }
        if let Some(method) = opts.method {
            cfg.method = method;
        }
        if let Some(headers) = opts.headers {
            cfg.headers = headers.into_iter().collect();
        }
        if let Some(body) = opts.body {
            cfg.body = Some(body.to_vec());
        }
    }

    let res = core_safe_fetch_url(&url, &cfg)
        .await
        .map_err(|e| napi::Error::from_reason(format!("[{}] {e}", e.code())))?;

    Ok(SafeFetchResponseJs {
        status: u32::from(res.status),
        final_url: res.final_url,
        headers: res.headers.into_iter().collect(),
        body: Buffer::from(res.body),
    })
}

// =============================================================================
// Pure-Rust Tutorial Step Slicer (Item #7)
// =============================================================================

/// A `<pre><code>` block extracted from a tutorial step.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct StepCodeBlockJs {
    pub language: Option<String>,
    pub code: String,
}

/// An `<img>` element extracted from a tutorial step.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct StepImageJs {
    pub src: String,
    pub alt: Option<String>,
}

/// A single variant inside an option/tab group.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct StepOptionVariantJs {
    pub label: String,
    pub html: String,
    pub plain_text: String,
}

/// An option/tab group inside a tutorial step.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct StepOptionGroupJs {
    pub group: String,
    pub variants: Vec<StepOptionVariantJs>,
}

/// A troubleshooting entry extracted from a tutorial step.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct StepTroubleshootEntryJs {
    pub title: Option<String>,
    pub text: String,
}

/// Structured representation of one sliced tutorial step.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct SlicedTutorialStepJs {
    pub step_number: u32,
    pub title: String,
    pub html: String,
    pub plain_text: String,
    pub code_blocks: Vec<StepCodeBlockJs>,
    pub images: Vec<StepImageJs>,
    pub option_groups: Vec<StepOptionGroupJs>,
    pub troubleshoot_entries: Vec<StepTroubleshootEntryJs>,
}

/// Complete sliced tutorial output returned by [`slice_tutorial_steps`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct SlicedTutorialResultJs {
    pub total_steps: u32,
    pub steps: Vec<SlicedTutorialStepJs>,
}

/// Bounded-gunzip (25 MiB cap) and parse Hugo-rendered tutorial HTML via `scraper`/`html5ever`
/// into structured per-step records.
#[napi]
pub fn slice_tutorial_steps(gz_buffer: Buffer) -> napi::Result<SlicedTutorialResultJs> {
    let res = core_slice_tutorial_steps(gz_buffer.as_ref()).map_err(napi::Error::from_reason)?;
    Ok(SlicedTutorialResultJs {
        total_steps: res.total_steps,
        steps: res
            .steps
            .into_iter()
            .map(|s| SlicedTutorialStepJs {
                step_number: s.step_number,
                title: s.title,
                html: s.html,
                plain_text: s.plain_text,
                code_blocks: s
                    .code_blocks
                    .into_iter()
                    .map(|c| StepCodeBlockJs {
                        language: c.language,
                        code: c.code,
                    })
                    .collect(),
                images: s
                    .images
                    .into_iter()
                    .map(|img| StepImageJs {
                        src: img.src,
                        alt: img.alt,
                    })
                    .collect(),
                option_groups: s
                    .option_groups
                    .into_iter()
                    .map(|g| StepOptionGroupJs {
                        group: g.group,
                        variants: g
                            .variants
                            .into_iter()
                            .map(|v| StepOptionVariantJs {
                                label: v.label,
                                html: v.html,
                                plain_text: v.plain_text,
                            })
                            .collect(),
                    })
                    .collect(),
                troubleshoot_entries: s
                    .troubleshoot_entries
                    .into_iter()
                    .map(|t| StepTroubleshootEntryJs {
                        title: t.title,
                        text: t.text,
                    })
                    .collect(),
            })
            .collect(),
    })
}

// =============================================================================
// Graph Cycle Detector & Off-Heap CSV-ZIP / XLSX Exporters (Item #11)
// =============================================================================

/// Directed edge input/output for [`find_graph_cycles`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct CycleEdgeJs {
    pub id: String,
    pub source: String,
    pub target: String,
    pub predicate: Option<String>,
    pub confidence: f64,
}

/// Output returned by [`find_graph_cycles`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct GraphCyclesResultJs {
    pub cycles: Vec<Vec<CycleEdgeJs>>,
    pub weakest_edges: Vec<String>,
}

/// A CSV file entry passed to [`build_csv_zip`].
#[napi(object)]
#[derive(Debug, Clone)]
pub struct CsvZipEntryJs {
    /// Entry filename inside the ZIP archive (alias: `fileName`).
    pub name: Option<String>,
    /// Alias for `name`.
    pub file_name: Option<String>,
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

/// Iterative dense-`u32` directed graph cycle detector with deterministic weakest-edge selection.
#[napi]
pub fn find_graph_cycles(edges: Vec<CycleEdgeJs>) -> GraphCyclesResultJs {
    let core_edges: Vec<CycleEdge> = edges
        .into_iter()
        .map(|e| CycleEdge {
            id: e.id,
            source: e.source,
            target: e.target,
            predicate: e.predicate,
            confidence: e.confidence,
        })
        .collect();

    let out = core_find_graph_cycles(&core_edges);
    GraphCyclesResultJs {
        cycles: out
            .cycles
            .into_iter()
            .map(|cycle| {
                cycle
                    .into_iter()
                    .map(|e| CycleEdgeJs {
                        id: e.id,
                        source: e.source,
                        target: e.target,
                        predicate: e.predicate,
                        confidence: e.confidence,
                    })
                    .collect()
            })
            .collect(),
        weakest_edges: out.weakest_edges,
    }
}

/// Build an off-heap Deflate-compressed ZIP archive containing RFC-4180 CSV files.
#[napi]
pub fn build_csv_zip(files: Vec<CsvZipEntryJs>) -> napi::Result<Buffer> {
    let mut core_files: Vec<CsvZipEntry> = Vec::with_capacity(files.len());
    for f in files {
        let file_name = f
            .name
            .or(f.file_name)
            .ok_or_else(|| napi::Error::from_reason("CsvZipEntry requires 'name' or 'fileName'"))?;
        core_files.push(CsvZipEntry {
            file_name,
            headers: f.headers,
            rows: f.rows,
        });
    }
    let bytes = core_build_csv_zip(&core_files).map_err(napi::Error::from_reason)?;
    Ok(Buffer::from(bytes))
}

/// Build an off-heap Excel `.xlsx` analytics workbook with a bold header row.
#[napi]
pub fn build_analytics_xlsx(
    sheet_name: String,
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
) -> napi::Result<Buffer> {
    let bytes = core_build_analytics_xlsx(&sheet_name, &headers, &rows)
        .map_err(napi::Error::from_reason)?;
    Ok(Buffer::from(bytes))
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

    #[test]
    fn rewrite_and_parser_bridges_round_trip() {
        // SQL rewriter bridge
        let mut allowed_cols = HashMap::new();
        allowed_cols.insert("Tutorials".to_string(), vec!["slug".to_string()]);
        let sql_res = validate_and_rewrite_select_sql(
            "SELECT slug FROM Tutorials LIMIT 999".into(),
            Some(SqlRewriteOptionsJs {
                allowed_tables: Some(vec!["Tutorials".into()]),
                allowed_columns: Some(allowed_cols),
                max_limit: Some(50),
                ..SqlRewriteOptionsJs::default()
            }),
        );
        assert!(sql_res.valid);
        assert_eq!(sql_res.applied_limit, Some(50));
        assert!(
            sql_res
                .canonical_sql
                .as_deref()
                .is_some_and(|s| s.contains("LIMIT 50"))
        );

        let sql_reg =
            validate_and_rewrite_select_sql("SELECT SYSTEM_USER FROM Tutorials".into(), None);
        assert!(!sql_reg.valid);

        // SPARQL rewriter bridge
        let g = "https://developers.sap.com/kg/ontology/core".to_string();
        let sparql_res = validate_and_rewrite_readonly_sparql(
            "SELECT ?s WHERE { ?s <http://example.org/p> ?o }".into(),
            Some(SparqlRewriteOptionsJs {
                allowed_graphs: Some(vec![g.clone()]),
                default_from_graphs: Some(vec![g.clone()]),
                max_limit: Some(25),
                ..SparqlRewriteOptionsJs::default()
            }),
        );
        assert!(sparql_res.valid);
        assert_eq!(sparql_res.applied_limit, Some(25));
        assert!(
            sparql_res
                .rewritten_sparql
                .as_deref()
                .is_some_and(|s| s.contains(&format!("FROM <{g}>")) && s.contains("LIMIT 25"))
        );

        // RDF core bridge (N-API Result wrapper is exercised in Node via npm/cap-native/test/cap-native.test.mjs)
        let ttl = "@prefix ex: <https://example.org/> .\nex:a ex:b \"hello\"@en .";
        let parsed = core_parse_rdf_quads(ttl, "ttl").expect("parse ttl");
        assert_eq!(parsed.quads.len(), 1);
        let conv =
            core_convert_rdf_format(ttl, "ttl", "jsonld", None).expect("convert ttl->jsonld");
        assert_eq!(conv.quad_count, 1);
        assert!(conv.output.contains("\"@graph\""));

        // RSS bridge
        let rss = r#"<rss><channel><language>en</language><item><title>Hi</title><link>https://example.org/1</link><category>CAP</category></item></channel></rss>"#;
        let items = parse_rss_xml(rss.into());
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].language.as_deref(), Some("en"));
        assert_eq!(items[0].categories, vec!["CAP"]);

        // HTML sanitizer & plain-text stripper bridges
        let clean_html = sanitize_tutorial_html(
            "<p>Ok</p><script>alert(1)</script>{{< tut-ui \"Go\" >}}".into(),
            None,
        );
        assert!(clean_html.contains("<p>Ok</p>"));
        assert!(!clean_html.contains("alert(1)"));
        assert!(clean_html.contains(r#"{{< tut-ui "Go" >}}"#));

        let plain = strip_html_to_text("<b>Hello</b><script>bad()</script>".into());
        assert_eq!(plain, "Hello");
    }

    #[test]
    fn secret_redactor_and_private_ip_and_cycles_bridges_work() {
        let redacted = redact_secrets(
            "host build.wdf.sap.corp password=mySecretValue123".into(),
            None,
        );
        assert_eq!(
            redacted.text,
            "host {{SAP_SYSTEM_HOST}} password=[REDACTED_SECRET]"
        );
        assert_eq!(redacted.redactions.len(), 2);

        assert!(is_private_ip_address("169.254.169.254".into()));
        assert!(is_private_ip_address("::ffff:7f00:1".into()));
        assert!(!is_private_ip_address("1.1.1.1".into()));
        assert!(!is_private_ip_address("developers.sap.com".into()));

        let cycles = find_graph_cycles(vec![
            CycleEdgeJs {
                id: "e1".into(),
                source: "a".into(),
                target: "b".into(),
                predicate: Some("requires".into()),
                confidence: 0.9,
            },
            CycleEdgeJs {
                id: "e2".into(),
                source: "b".into(),
                target: "a".into(),
                predicate: Some("requires".into()),
                confidence: 0.3,
            },
        ]);
        assert_eq!(cycles.cycles.len(), 1);
        assert_eq!(cycles.weakest_edges, vec!["e2"]);
    }
}
