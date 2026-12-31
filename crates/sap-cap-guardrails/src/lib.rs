//! Enterprise security guardrails for SAP CAP, BTP, and AI runtimes.
//!
//! `sap-cap-guardrails` provides three pure-Rust, zero-I/O, synchronous guardrail engines
//! designed for reuse across Rust services, Axum/Tower edge proxies, and Node.js (`napi-rs`)
//! bindings:
//!
//! - [`memory`]: Linear-time (`RegexSet`) secret, PII, and stored prompt-injection scanning,
//!   invisible Unicode control/format stripping, canonical tokenization, SHA-256 hashing, and
//!   Jaccard duplicate detection.
//! - [`sql`]: Real SQL AST `SELECT`-only validation backed by `sqlparser`, with scope-aware
//!   CTE resolution, SAP HANA / system schema blocking, case-insensitive table allowlisting,
//!   locking/`SELECT ... INTO`/DML-CTE rejection, and `LIMIT` cap enforcement.
//! - [`sparql`]: Real SPARQL 1.1 read-only AST validation backed by `spargebra`, rejecting
//!   all SPARQL Update statements and recursively blocking `SERVICE` federation clauses
//!   (including inside `OPTIONAL`, `UNION`, `MINUS`, `GRAPH`, subqueries, and `FILTER EXISTS`)
//!   to prevent SSRF attacks.
//! - [`compute`]: Off-heap compute engines and pure-Rust HTML step text extraction
//!   (co-completion pair aggregation, undirected PageRank, weakly-connected components, and
//!   root-level `[data-step]` HTML extraction).

pub mod compute;
pub mod cycles;
pub mod exports;
pub mod memory;
pub mod safe_fetch;
pub mod secret_redact;
pub mod sparql;
pub mod sql;
pub mod step_slicer;

pub use compute::{
    CoCompletionRow, DEFAULT_CO_COMPLETION_TOP_N, DEFAULT_EXPLORE_BFS_MAX_DEPTH,
    DEFAULT_MAX_CHUNK_CHARS, DEFAULT_PAGERANK_DAMPING, DEFAULT_PAGERANK_MAX_ITERATIONS,
    DEFAULT_PAGERANK_TOLERANCE, ExploreBfsPath, ExploreGraphEdge, ExploreGraphNode,
    ExploreGraphOutput, ExploreIriSegment, NearDuplicatePair, PageRankConfig, PageRankOutput,
    StepTextRecord, VertexRank, WccAssignment, WccOutput, aggregate_co_completions,
    compute_pagerank, compute_wcc, extract_step_text, find_explore_bfs_path, find_near_duplicates,
    parse_sparql_explore_graph,
};
pub use cycles::{CycleEdge, GraphCyclesResult, find_graph_cycles};
pub use exports::{CsvZipEntry, build_analytics_xlsx, build_csv_zip, escape_csv_field};

pub use memory::{
    DEFAULT_DUPLICATE_THRESHOLD, DEFAULT_MAX_LENGTH, DEFAULT_MIN_LENGTH, GuardrailCategory,
    GuardrailVerdict, GuardrailViolation, MemoryGuardConfig, compute_memory_hash, is_duplicate,
    is_duplicate_of_any, jaccard_similarity, normalize_memory_tokens, sanitize_memory_text,
    validate_memory, validate_memory_default,
};
pub use safe_fetch::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_REDIRECTS, DEFAULT_TIMEOUT_MS, SafeFetchError,
    SafeFetchOptions, SafeFetchResponse, is_private_ip, is_private_ip_address, is_private_ipv4,
    is_private_ipv6, safe_fetch_url,
};
pub use secret_redact::{
    SecretRedactionOptions, SecretRedactionRecord, SecretRedactionResult, redact_secrets,
};
pub use sparql::{SparqlGuardConfig, SparqlGuardResult, SparqlQueryKind, validate_readonly_sparql};
pub use sql::{SqlGuardConfig, SqlGuardResult, default_blocked_schemas, validate_select_sql};
pub use step_slicer::{
    MAX_DECOMPRESSED_HTML_BYTES, SlicedTutorialResult, SlicedTutorialStep, StepCodeBlock,
    StepImage, StepOptionGroup, StepOptionVariant, StepTroubleshootEntry, slice_tutorial_steps,
};
