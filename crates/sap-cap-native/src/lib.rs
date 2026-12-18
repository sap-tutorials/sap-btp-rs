//! Node.js N-API (`napi-rs`) native addon for `@sap-tutorials/cap-native`.
//!
//! Thin zero-`unsafe`-authored FFI bridge over [`sap_cap_guardrails`], exposing:
//! - [`check_memory_guardrails`] / [`sanitize_memory_text`] / [`compute_memory_hash`]
//! - [`jaccard_similarity`] / [`is_memory_duplicate`]
//! - [`validate_select_sql`] (`sqlparser` AST SELECT-only guard)
//! - [`validate_readonly_sparql`] (`spargebra` SPARQL 1.1 read-only & SSRF guard)

use std::collections::HashSet;

use napi_derive::napi;
use sap_cap_guardrails::{
    DEFAULT_DUPLICATE_THRESHOLD, GuardrailCategory, MemoryGuardConfig, SparqlGuardConfig,
    SparqlQueryKind, SqlGuardConfig, compute_memory_hash as core_compute_memory_hash,
    is_duplicate_of_any, jaccard_similarity as core_jaccard_similarity,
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
}
