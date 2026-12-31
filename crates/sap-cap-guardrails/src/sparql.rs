//! SPARQL 1.1 read-only AST validator backed by [`spargebra`].
//!
//! Built for SAP HANA Knowledge Graph / Ontology Studio scratchpads and AI tool endpoints:
//!
//! - Parses queries via [`spargebra::SparqlParser::parse_query`], automatically rejecting
//!   every SPARQL 1.1 Update operation (`INSERT DATA`, `DELETE WHERE`, `LOAD`, `CLEAR`,
//!   `DROP`, `CREATE`, `COPY`, `MOVE`, `ADD`).
//! - Recursively walks the parsed [`spargebra::algebra::GraphPattern`] algebra tree —
//!   including inside `OPTIONAL` (`LeftJoin`), `UNION`, `MINUS`, `GRAPH`, subqueries, and
//!   `FILTER (NOT) EXISTS` expressions — to detect and block `SERVICE <...>` federated
//!   query clauses (SSRF defense).
//! - Optionally gates `DESCRIBE` / `CONSTRUCT` forms and caps `LIMIT`.

use std::collections::HashSet;

use oxrdf::NamedNode;
use serde::{Deserialize, Serialize};
use spargebra::algebra::{
    AggregateExpression, Expression, GraphPattern, OrderExpression, PropertyPathExpression,
    QueryDataset,
};
use spargebra::term::NamedNodePattern;
use spargebra::{Query, SparqlParser};

/// The read-only SPARQL 1.1 query form detected by [`validate_readonly_sparql`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SparqlQueryKind {
    /// `SELECT ...`
    Select,
    /// `ASK ...`
    Ask,
    /// `CONSTRUCT ...`
    Construct,
    /// `DESCRIBE ...`
    Describe,
}

/// Configuration for [`validate_readonly_sparql`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparqlGuardConfig {
    /// Allow `SERVICE <endpoint> { ... }` federated query clauses (default: `false` to block
    /// SSRF attacks against internal/cloud-metadata endpoints).
    pub allow_service_federation: bool,
    /// Allow `DESCRIBE` queries (default: `true`).
    pub allow_describe: bool,
    /// Allow `CONSTRUCT` queries (default: `true`).
    pub allow_construct: bool,
    /// Optional upper bound on the top-level `LIMIT` value (default: `None`).
    pub max_limit: Option<usize>,
}

impl Default for SparqlGuardConfig {
    fn default() -> Self {
        Self {
            allow_service_federation: false,
            allow_describe: true,
            allow_construct: true,
            max_limit: None,
        }
    }
}

impl SparqlGuardConfig {
    /// Allow or block `SERVICE` federation clauses.
    #[must_use]
    pub fn with_allow_service_federation(mut self, allow: bool) -> Self {
        self.allow_service_federation = allow;
        self
    }

    /// Allow or block `DESCRIBE` queries.
    #[must_use]
    pub fn with_allow_describe(mut self, allow: bool) -> Self {
        self.allow_describe = allow;
        self
    }

    /// Allow or block `CONSTRUCT` queries.
    #[must_use]
    pub fn with_allow_construct(mut self, allow: bool) -> Self {
        self.allow_construct = allow;
        self
    }

    /// Set or clear the maximum allowed top-level `LIMIT`.
    #[must_use]
    pub fn with_max_limit(mut self, max_limit: Option<usize>) -> Self {
        self.max_limit = max_limit;
        self
    }
}

/// Structured result returned by [`validate_readonly_sparql`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparqlGuardResult {
    /// `true` iff the SPARQL query parsed as read-only and satisfied all policy checks.
    pub allowed: bool,
    /// Detected read-only query form when parsing succeeded.
    pub query_kind: Option<SparqlQueryKind>,
    /// Human-readable rejection reason when `allowed == false`.
    pub reason: Option<String>,
    /// `true` iff the top-level query specifies a `LIMIT` clause.
    pub has_limit: bool,
    /// `true` iff any `SERVICE` federation clause appears anywhere in the algebra tree.
    pub has_service_clause: bool,
}

/// Validate that `query` is a read-only SPARQL 1.1 query complying with `config`.
#[must_use]
pub fn validate_readonly_sparql(query: &str, config: &SparqlGuardConfig) -> SparqlGuardResult {
    if query.trim().is_empty() {
        return SparqlGuardResult {
            allowed: false,
            query_kind: None,
            reason: Some("SPARQL query is empty".to_string()),
            has_limit: false,
            has_service_clause: false,
        };
    }

    let parsed = match SparqlParser::new().parse_query(query) {
        Ok(q) => q,
        Err(err) => {
            let reason = if SparqlParser::new().parse_update(query).is_ok() {
                "SPARQL update statements are not allowed; only read-only queries are permitted"
                    .to_string()
            } else {
                format!("Invalid or non-read-only SPARQL query: {err}")
            };
            return SparqlGuardResult {
                allowed: false,
                query_kind: None,
                reason: Some(reason),
                has_limit: false,
                has_service_clause: false,
            };
        }
    };

    let (query_kind, pattern) = match &parsed {
        Query::Select { pattern, .. } => (SparqlQueryKind::Select, pattern),
        Query::Ask { pattern, .. } => (SparqlQueryKind::Ask, pattern),
        Query::Construct { pattern, .. } => (SparqlQueryKind::Construct, pattern),
        Query::Describe { pattern, .. } => (SparqlQueryKind::Describe, pattern),
    };

    let top_limit = extract_top_level_limit(pattern);
    let has_limit = top_limit.is_some();
    let has_service_clause = pattern_contains_service(pattern);

    if query_kind == SparqlQueryKind::Describe && !config.allow_describe {
        return SparqlGuardResult {
            allowed: false,
            query_kind: Some(query_kind),
            reason: Some("SPARQL DESCRIBE queries are not allowed by configuration".to_string()),
            has_limit,
            has_service_clause,
        };
    }

    if query_kind == SparqlQueryKind::Construct && !config.allow_construct {
        return SparqlGuardResult {
            allowed: false,
            query_kind: Some(query_kind),
            reason: Some("SPARQL CONSTRUCT queries are not allowed by configuration".to_string()),
            has_limit,
            has_service_clause,
        };
    }

    if has_service_clause && !config.allow_service_federation {
        return SparqlGuardResult {
            allowed: false,
            query_kind: Some(query_kind),
            reason: Some(
                "SPARQL SERVICE federation clauses are blocked to prevent SSRF".to_string(),
            ),
            has_limit,
            has_service_clause,
        };
    }

    if let (Some(max_limit), Some(limit)) = (config.max_limit, top_limit)
        && limit > max_limit
    {
        return SparqlGuardResult {
            allowed: false,
            query_kind: Some(query_kind),
            reason: Some(format!(
                "SPARQL LIMIT {limit} exceeds maximum allowed limit of {max_limit}"
            )),
            has_limit,
            has_service_clause,
        };
    }

    SparqlGuardResult {
        allowed: true,
        query_kind: Some(query_kind),
        reason: None,
        has_limit,
        has_service_clause,
    }
}

fn extract_top_level_limit(pattern: &GraphPattern) -> Option<usize> {
    match pattern {
        GraphPattern::Slice {
            inner,
            length: Some(len),
            ..
        } => {
            let _ = inner;
            Some(*len)
        }
        GraphPattern::Slice {
            inner,
            length: None,
            ..
        }
        | GraphPattern::Distinct { inner }
        | GraphPattern::Reduced { inner }
        | GraphPattern::Project { inner, .. }
        | GraphPattern::OrderBy { inner, .. } => extract_top_level_limit(inner),
        _ => None,
    }
}

fn pattern_contains_service(pattern: &GraphPattern) -> bool {
    match pattern {
        GraphPattern::Service { .. } => true,
        GraphPattern::Bgp { .. } | GraphPattern::Path { .. } | GraphPattern::Values { .. } => false,
        GraphPattern::Join { left, right }
        | GraphPattern::Union { left, right }
        | GraphPattern::Minus { left, right } => {
            pattern_contains_service(left) || pattern_contains_service(right)
        }
        GraphPattern::LeftJoin {
            left,
            right,
            expression,
        } => {
            pattern_contains_service(left)
                || pattern_contains_service(right)
                || expression.as_ref().is_some_and(expression_contains_service)
        }
        GraphPattern::Filter { expr, inner } => {
            expression_contains_service(expr) || pattern_contains_service(inner)
        }
        GraphPattern::Graph { inner, .. }
        | GraphPattern::Project { inner, .. }
        | GraphPattern::Distinct { inner }
        | GraphPattern::Reduced { inner }
        | GraphPattern::Slice { inner, .. } => pattern_contains_service(inner),
        GraphPattern::Extend {
            inner, expression, ..
        } => pattern_contains_service(inner) || expression_contains_service(expression),
        GraphPattern::OrderBy { inner, expression } => {
            pattern_contains_service(inner)
                || expression.iter().any(|ord| match ord {
                    OrderExpression::Asc(e) | OrderExpression::Desc(e) => {
                        expression_contains_service(e)
                    }
                })
        }
        GraphPattern::Group {
            inner, aggregates, ..
        } => {
            pattern_contains_service(inner)
                || aggregates.iter().any(|(_, agg)| match agg {
                    AggregateExpression::CountSolutions { .. } => false,
                    AggregateExpression::FunctionCall { expr, .. } => {
                        expression_contains_service(expr)
                    }
                })
        }
    }
}

fn expression_contains_service(expr: &Expression) -> bool {
    match expr {
        Expression::Exists(pattern) => pattern_contains_service(pattern),
        Expression::NamedNode(_)
        | Expression::Literal(_)
        | Expression::Variable(_)
        | Expression::Bound(_) => false,
        Expression::Or(a, b)
        | Expression::And(a, b)
        | Expression::Equal(a, b)
        | Expression::SameTerm(a, b)
        | Expression::Greater(a, b)
        | Expression::GreaterOrEqual(a, b)
        | Expression::Less(a, b)
        | Expression::LessOrEqual(a, b)
        | Expression::Add(a, b)
        | Expression::Subtract(a, b)
        | Expression::Multiply(a, b)
        | Expression::Divide(a, b) => {
            expression_contains_service(a) || expression_contains_service(b)
        }
        Expression::UnaryPlus(inner) | Expression::UnaryMinus(inner) | Expression::Not(inner) => {
            expression_contains_service(inner)
        }
        Expression::In(lhs, list) => {
            expression_contains_service(lhs) || list.iter().any(expression_contains_service)
        }
        Expression::If(cond, then_expr, else_expr) => {
            expression_contains_service(cond)
                || expression_contains_service(then_expr)
                || expression_contains_service(else_expr)
        }
        Expression::Coalesce(args) | Expression::FunctionCall(_, args) => {
            args.iter().any(expression_contains_service)
        }
    }
}

/// Default maximum public SPARQL query character length (matching `sparql-guard.js`).
pub const DEFAULT_MAX_SPARQL_CHARS: usize = 16_000;
/// Default maximum public SPARQL `LIMIT` (matching `sparql-guard.js`).
pub const DEFAULT_MAX_SPARQL_LIMIT: usize = 100;
/// Default maximum public SPARQL `OFFSET` (matching `sparql-guard.js`).
pub const DEFAULT_MAX_SPARQL_OFFSET: usize = 10_000;
/// Default maximum public SPARQL triple patterns (matching `sparql-guard.js`).
pub const DEFAULT_MAX_TRIPLE_PATTERNS: usize = 30;

/// Configuration for [`validate_and_rewrite_readonly_sparql`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparqlRewriteOptions {
    /// Permit `SERVICE <endpoint> { ... }` federation clauses (default: `false` to block SSRF).
    pub allow_service_federation: bool,
    /// Permit `ASK` queries (default: `true`).
    pub allow_ask: bool,
    /// Permit `CONSTRUCT` queries (default: `true`).
    pub allow_construct: bool,
    /// Permit `DESCRIBE` queries (default: `false`, matching public Ontology Studio guard).
    pub allow_describe: bool,
    /// Permit unbounded transitive property path operators (`*` / `+`) (default: `false`).
    pub allow_unbounded_paths: bool,
    /// Optional allowlist of named-graph IRIs permitted in `GRAPH <iri>`, `FROM <iri>`, and
    /// `FROM NAMED <iri>`. Wildcard `GRAPH ?var` is always rejected.
    pub allowed_graphs: Option<Vec<String>>,
    /// Optional list of default graph IRIs injected as `FROM <iri>` (and `FROM NAMED <iri>`)
    /// into the rewritten query's dataset.
    pub default_from_graphs: Option<Vec<String>>,
    /// Optional cap on total triple patterns counted across all BGPs, paths, subqueries,
    /// `OPTIONAL`, `UNION`, `MINUS`, `GRAPH`, and `EXISTS` (default: `Some(30)`).
    pub max_triple_patterns: Option<usize>,
    /// Optional upper bound on `LIMIT` — existing limits above `max_limit` are clamped and
    /// missing limits on non-`ASK` root and nested `SELECT` subqueries are injected
    /// (default: `Some(100)`).
    pub max_limit: Option<usize>,
    /// Optional upper bound on `OFFSET` across root and nested subqueries (default: `Some(10_000)`).
    pub max_offset: Option<usize>,
    /// Optional maximum SPARQL input byte length (default: `Some(16_000)`).
    pub max_length: Option<usize>,
}

impl Default for SparqlRewriteOptions {
    fn default() -> Self {
        Self {
            allow_service_federation: false,
            allow_ask: true,
            allow_construct: true,
            allow_describe: false,
            allow_unbounded_paths: false,
            allowed_graphs: None,
            default_from_graphs: None,
            max_triple_patterns: Some(DEFAULT_MAX_TRIPLE_PATTERNS),
            max_limit: Some(DEFAULT_MAX_SPARQL_LIMIT),
            max_offset: Some(DEFAULT_MAX_SPARQL_OFFSET),
            max_length: Some(DEFAULT_MAX_SPARQL_CHARS),
        }
    }
}

/// Structured result returned by [`validate_and_rewrite_readonly_sparql`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparqlRewriteResult {
    /// `true` iff the SPARQL query parsed as read-only and satisfied all policy checks.
    pub allowed: bool,
    /// Detected read-only query form when parsing succeeded.
    pub query_kind: Option<SparqlQueryKind>,
    /// Human-readable rejection reason when `allowed == false`.
    pub reason: Option<String>,
    /// Stable machine-readable error code when `allowed == false` (matching `sparql-guard.js`).
    pub error_code: Option<String>,
    /// Canonical SPARQL 1.1 query re-emitted directly from the validated and rewritten
    /// `spargebra` AST. Always `None` when `allowed == false`.
    pub rewritten_sparql: Option<String>,
    /// `true` iff the resulting top-level query specifies a `LIMIT` clause.
    pub has_limit: bool,
    /// Original top-level `LIMIT` before clamping/injection, if present.
    pub original_limit: Option<usize>,
    /// Effective top-level `LIMIT` applied after clamping/injection, if any.
    pub applied_limit: Option<usize>,
    /// Total triple patterns counted across all BGPs, property paths, and nested patterns.
    pub triple_pattern_count: usize,
    /// `true` iff any `SERVICE` federation clause appears anywhere in the algebra tree.
    pub has_service_clause: bool,
}

impl SparqlRewriteResult {
    fn reject(
        query_kind: Option<SparqlQueryKind>,
        reason: impl Into<String>,
        code: &'static str,
        has_service_clause: bool,
        triple_pattern_count: usize,
    ) -> Self {
        Self {
            allowed: false,
            query_kind,
            reason: Some(reason.into()),
            error_code: Some(code.to_string()),
            rewritten_sparql: None,
            has_limit: false,
            original_limit: None,
            applied_limit: None,
            triple_pattern_count,
            has_service_clause,
        }
    }
}

struct SparqlCheckCtx<'a> {
    allow_service_federation: bool,
    allow_unbounded_paths: bool,
    allowed_graphs: Option<&'a HashSet<String>>,
    max_triple_patterns: Option<usize>,
    triple_count: usize,
}

impl SparqlCheckCtx<'_> {
    fn add_triples(&mut self, n: usize) -> Result<(), (String, &'static str)> {
        self.triple_count = self.triple_count.saturating_add(n);
        if let Some(max) = self.max_triple_patterns
            && self.triple_count > max
        {
            return Err((
                format!(
                    "SPARQL query exceeds maximum of {max} triple patterns (found {})",
                    self.triple_count
                ),
                "SPARQL_TOO_MANY_TRIPLE_PATTERNS",
            ));
        }
        Ok(())
    }
}

fn check_property_path(
    path: &PropertyPathExpression,
    allow_unbounded_paths: bool,
) -> Result<usize, (String, &'static str)> {
    match path {
        PropertyPathExpression::NamedNode(_) | PropertyPathExpression::NegatedPropertySet(_) => {
            Ok(1)
        }
        PropertyPathExpression::Reverse(inner) | PropertyPathExpression::ZeroOrOne(inner) => {
            check_property_path(inner, allow_unbounded_paths)
        }
        PropertyPathExpression::ZeroOrMore(inner) => {
            if !allow_unbounded_paths {
                return Err((
                    "Unbounded transitive property path operator '*' is not permitted".to_string(),
                    "SPARQL_UNBOUNDED_PATH_FORBIDDEN",
                ));
            }
            check_property_path(inner, allow_unbounded_paths)
        }
        PropertyPathExpression::OneOrMore(inner) => {
            if !allow_unbounded_paths {
                return Err((
                    "Unbounded transitive property path operator '+' is not permitted".to_string(),
                    "SPARQL_UNBOUNDED_PATH_FORBIDDEN",
                ));
            }
            check_property_path(inner, allow_unbounded_paths)
        }
        PropertyPathExpression::Sequence(a, b) | PropertyPathExpression::Alternative(a, b) => {
            let ca = check_property_path(a, allow_unbounded_paths)?;
            let cb = check_property_path(b, allow_unbounded_paths)?;
            Ok(ca.saturating_add(cb))
        }
    }
}

fn check_pattern_policies(
    pattern: &GraphPattern,
    ctx: &mut SparqlCheckCtx<'_>,
) -> Result<(), (String, &'static str)> {
    match pattern {
        GraphPattern::Service { inner, .. } => {
            if !ctx.allow_service_federation {
                return Err((
                    "SPARQL SERVICE federation clauses are blocked to prevent SSRF".to_string(),
                    "SPARQL_SERVICE_FORBIDDEN",
                ));
            }
            check_pattern_policies(inner, ctx)
        }
        GraphPattern::Bgp { patterns } => ctx.add_triples(patterns.len()),
        GraphPattern::Path { path, .. } => {
            let cost = check_property_path(path, ctx.allow_unbounded_paths)?;
            ctx.add_triples(cost)
        }
        GraphPattern::Values { .. } => Ok(()),
        GraphPattern::Join { left, right }
        | GraphPattern::Union { left, right }
        | GraphPattern::Minus { left, right } => {
            check_pattern_policies(left, ctx)?;
            check_pattern_policies(right, ctx)
        }
        GraphPattern::LeftJoin {
            left,
            right,
            expression,
        } => {
            check_pattern_policies(left, ctx)?;
            check_pattern_policies(right, ctx)?;
            if let Some(expr) = expression {
                check_expr_policies(expr, ctx)?;
            }
            Ok(())
        }
        GraphPattern::Filter { expr, inner } => {
            check_pattern_policies(inner, ctx)?;
            check_expr_policies(expr, ctx)
        }
        GraphPattern::Graph { name, inner } => {
            match name {
                NamedNodePattern::Variable(_) => {
                    return Err((
                        "Wildcard GRAPH ?var queries are not permitted".to_string(),
                        "SPARQL_GRAPH_WILDCARD_FORBIDDEN",
                    ));
                }
                NamedNodePattern::NamedNode(nn) => {
                    if let Some(allowed) = ctx.allowed_graphs
                        && !allowed.contains(nn.as_str())
                    {
                        return Err((
                            format!(
                                "Named graph <{}> is outside the allowed graphs scope",
                                nn.as_str()
                            ),
                            "SPARQL_GRAPH_OUT_OF_SCOPE",
                        ));
                    }
                }
            }
            check_pattern_policies(inner, ctx)
        }
        GraphPattern::Extend {
            inner, expression, ..
        } => {
            check_pattern_policies(inner, ctx)?;
            check_expr_policies(expression, ctx)
        }
        GraphPattern::OrderBy { inner, expression } => {
            check_pattern_policies(inner, ctx)?;
            for ord in expression {
                match ord {
                    OrderExpression::Asc(e) | OrderExpression::Desc(e) => {
                        check_expr_policies(e, ctx)?;
                    }
                }
            }
            Ok(())
        }
        GraphPattern::Group {
            inner, aggregates, ..
        } => {
            check_pattern_policies(inner, ctx)?;
            for (_, agg) in aggregates {
                if let AggregateExpression::FunctionCall { expr, .. } = agg {
                    check_expr_policies(expr, ctx)?;
                }
            }
            Ok(())
        }
        GraphPattern::Project { inner, .. }
        | GraphPattern::Distinct { inner }
        | GraphPattern::Reduced { inner }
        | GraphPattern::Slice { inner, .. } => check_pattern_policies(inner, ctx),
    }
}

fn check_expr_policies(
    expr: &Expression,
    ctx: &mut SparqlCheckCtx<'_>,
) -> Result<(), (String, &'static str)> {
    match expr {
        Expression::Exists(pattern) => check_pattern_policies(pattern, ctx),
        Expression::NamedNode(_)
        | Expression::Literal(_)
        | Expression::Variable(_)
        | Expression::Bound(_) => Ok(()),
        Expression::Or(a, b)
        | Expression::And(a, b)
        | Expression::Equal(a, b)
        | Expression::SameTerm(a, b)
        | Expression::Greater(a, b)
        | Expression::GreaterOrEqual(a, b)
        | Expression::Less(a, b)
        | Expression::LessOrEqual(a, b)
        | Expression::Add(a, b)
        | Expression::Subtract(a, b)
        | Expression::Multiply(a, b)
        | Expression::Divide(a, b) => {
            check_expr_policies(a, ctx)?;
            check_expr_policies(b, ctx)
        }
        Expression::UnaryPlus(inner) | Expression::UnaryMinus(inner) | Expression::Not(inner) => {
            check_expr_policies(inner, ctx)
        }
        Expression::In(lhs, list) => {
            check_expr_policies(lhs, ctx)?;
            for item in list {
                check_expr_policies(item, ctx)?;
            }
            Ok(())
        }
        Expression::If(cond, then_expr, else_expr) => {
            check_expr_policies(cond, ctx)?;
            check_expr_policies(then_expr, ctx)?;
            check_expr_policies(else_expr, ctx)
        }
        Expression::Coalesce(args) | Expression::FunctionCall(_, args) => {
            for arg in args {
                check_expr_policies(arg, ctx)?;
            }
            Ok(())
        }
    }
}

fn is_modifier_node(pattern: &GraphPattern) -> bool {
    matches!(
        pattern,
        GraphPattern::Slice { .. }
            | GraphPattern::Distinct { .. }
            | GraphPattern::Reduced { .. }
            | GraphPattern::Project { .. }
            | GraphPattern::OrderBy { .. }
    )
}

/// Walks a single query/subquery's top modifier chain (`Slice`, `Distinct`, `Reduced`,
/// `Project`, `OrderBy`), validating `OFFSET`, clamping any existing `LIMIT`, recursing
/// into the body below the modifier chain, and injecting a wrapping `Slice` when no
/// `Slice` was present and `inject_limit` is `Some(cap)`.
fn rewrite_query_scope(
    pattern: &mut GraphPattern,
    is_ask_root: bool,
    max_limit: Option<usize>,
    max_offset: Option<usize>,
) -> Result<(), (String, &'static str)> {
    let mut found_slice = false;
    rewrite_modifier_chain(pattern, max_limit, max_offset, &mut found_slice)?;

    if !found_slice
        && !is_ask_root
        && let Some(cap) = max_limit
    {
        let placeholder = GraphPattern::Bgp {
            patterns: Vec::new(),
        };
        let original = std::mem::replace(pattern, placeholder);
        *pattern = GraphPattern::Slice {
            inner: Box::new(original),
            start: 0,
            length: Some(cap),
        };
    }

    Ok(())
}

fn rewrite_modifier_chain(
    pattern: &mut GraphPattern,
    max_limit: Option<usize>,
    max_offset: Option<usize>,
    found_slice: &mut bool,
) -> Result<(), (String, &'static str)> {
    match pattern {
        GraphPattern::Slice {
            inner,
            start,
            length,
        } => {
            *found_slice = true;
            if let Some(max_off) = max_offset
                && *start > max_off
            {
                return Err((
                    format!("SPARQL OFFSET {start} exceeds maximum allowed offset of {max_off}"),
                    "SPARQL_OFFSET_TOO_LARGE",
                ));
            }
            if let Some(cap) = max_limit {
                match length {
                    Some(len) if *len > cap => *len = cap,
                    Some(_) => {}
                    None => *length = Some(cap),
                }
            }
            rewrite_modifier_chain(inner, max_limit, max_offset, found_slice)
        }
        GraphPattern::Distinct { inner }
        | GraphPattern::Reduced { inner }
        | GraphPattern::Project { inner, .. } => {
            rewrite_modifier_chain(inner, max_limit, max_offset, found_slice)
        }
        GraphPattern::OrderBy { inner, expression } => {
            for ord in expression {
                match ord {
                    OrderExpression::Asc(e) | OrderExpression::Desc(e) => {
                        rewrite_expr_subqueries(e, max_limit, max_offset)?;
                    }
                }
            }
            rewrite_modifier_chain(inner, max_limit, max_offset, found_slice)
        }
        body => rewrite_body_patterns(body, max_limit, max_offset),
    }
}

fn rewrite_body_patterns(
    pattern: &mut GraphPattern,
    max_limit: Option<usize>,
    max_offset: Option<usize>,
) -> Result<(), (String, &'static str)> {
    if is_modifier_node(pattern) {
        // Nested SELECT subquery! Apply full limit clamping/injection + offset validation.
        return rewrite_query_scope(pattern, false, max_limit, max_offset);
    }

    match pattern {
        GraphPattern::Bgp { .. } | GraphPattern::Path { .. } | GraphPattern::Values { .. } => {
            Ok(())
        }
        GraphPattern::Join { left, right }
        | GraphPattern::Union { left, right }
        | GraphPattern::Minus { left, right } => {
            rewrite_body_patterns(left, max_limit, max_offset)?;
            rewrite_body_patterns(right, max_limit, max_offset)
        }
        GraphPattern::LeftJoin {
            left,
            right,
            expression,
        } => {
            rewrite_body_patterns(left, max_limit, max_offset)?;
            rewrite_body_patterns(right, max_limit, max_offset)?;
            if let Some(expr) = expression {
                rewrite_expr_subqueries(expr, max_limit, max_offset)?;
            }
            Ok(())
        }
        GraphPattern::Filter { expr, inner } => {
            rewrite_body_patterns(inner, max_limit, max_offset)?;
            rewrite_expr_subqueries(expr, max_limit, max_offset)
        }
        GraphPattern::Graph { inner, .. } | GraphPattern::Service { inner, .. } => {
            rewrite_body_patterns(inner, max_limit, max_offset)
        }
        GraphPattern::Extend {
            inner, expression, ..
        } => {
            rewrite_body_patterns(inner, max_limit, max_offset)?;
            rewrite_expr_subqueries(expression, max_limit, max_offset)
        }
        GraphPattern::Group {
            inner, aggregates, ..
        } => {
            rewrite_body_patterns(inner, max_limit, max_offset)?;
            for (_, agg) in aggregates {
                if let AggregateExpression::FunctionCall { expr, .. } = agg {
                    rewrite_expr_subqueries(expr, max_limit, max_offset)?;
                }
            }
            Ok(())
        }
        // Covered by is_modifier_node above
        GraphPattern::Slice { .. }
        | GraphPattern::Distinct { .. }
        | GraphPattern::Reduced { .. }
        | GraphPattern::Project { .. }
        | GraphPattern::OrderBy { .. } => unreachable!(),
    }
}

fn rewrite_expr_subqueries(
    expr: &mut Expression,
    max_limit: Option<usize>,
    max_offset: Option<usize>,
) -> Result<(), (String, &'static str)> {
    match expr {
        Expression::Exists(pattern) => rewrite_body_patterns(pattern, max_limit, max_offset),
        Expression::NamedNode(_)
        | Expression::Literal(_)
        | Expression::Variable(_)
        | Expression::Bound(_) => Ok(()),
        Expression::Or(a, b)
        | Expression::And(a, b)
        | Expression::Equal(a, b)
        | Expression::SameTerm(a, b)
        | Expression::Greater(a, b)
        | Expression::GreaterOrEqual(a, b)
        | Expression::Less(a, b)
        | Expression::LessOrEqual(a, b)
        | Expression::Add(a, b)
        | Expression::Subtract(a, b)
        | Expression::Multiply(a, b)
        | Expression::Divide(a, b) => {
            rewrite_expr_subqueries(a, max_limit, max_offset)?;
            rewrite_expr_subqueries(b, max_limit, max_offset)
        }
        Expression::UnaryPlus(inner) | Expression::UnaryMinus(inner) | Expression::Not(inner) => {
            rewrite_expr_subqueries(inner, max_limit, max_offset)
        }
        Expression::In(lhs, list) => {
            rewrite_expr_subqueries(lhs, max_limit, max_offset)?;
            for item in list {
                rewrite_expr_subqueries(item, max_limit, max_offset)?;
            }
            Ok(())
        }
        Expression::If(cond, then_expr, else_expr) => {
            rewrite_expr_subqueries(cond, max_limit, max_offset)?;
            rewrite_expr_subqueries(then_expr, max_limit, max_offset)?;
            rewrite_expr_subqueries(else_expr, max_limit, max_offset)
        }
        Expression::Coalesce(args) | Expression::FunctionCall(_, args) => {
            for arg in args {
                rewrite_expr_subqueries(arg, max_limit, max_offset)?;
            }
            Ok(())
        }
    }
}

/// Validate and canonically rewrite a read-only SPARQL 1.1 query according to `opts`.
///
/// Mirrors `packages/ontology/sparql-guard.js` with full AST parity:
/// - Rejects SPARQL Update operations and disallowed query forms.
/// - Blocks `SERVICE` federation clauses unless `allow_service_federation` is true.
/// - Rejects wildcard `GRAPH ?var` and any `GRAPH <iri>`, `FROM <iri>`, or `FROM NAMED <iri>`
///   outside `allowed_graphs`.
/// - Enforces `max_triple_patterns` across BGPs, property paths, subqueries, `OPTIONAL`,
///   `UNION`, `MINUS`, `GRAPH`, and `EXISTS`.
/// - Rejects unbounded `*` / `+` property paths when `allow_unbounded_paths` is false.
/// - Validates `max_offset` and clamps/injects `max_limit` on both root and nested subqueries.
/// - Injects `default_from_graphs` (`FROM <iri>` / `FROM NAMED <iri>`) and re-emits canonical
///   `rewritten_sparql` directly from the validated `spargebra` AST.
#[must_use]
pub fn validate_and_rewrite_readonly_sparql(
    sparql: &str,
    opts: &SparqlRewriteOptions,
) -> SparqlRewriteResult {
    if sparql.trim().is_empty() {
        return SparqlRewriteResult::reject(
            None,
            "SPARQL query is empty",
            "SPARQL_EMPTY",
            false,
            0,
        );
    }
    if let Some(max_len) = opts.max_length
        && sparql.len() > max_len
    {
        return SparqlRewriteResult::reject(
            None,
            format!("SPARQL query exceeds maximum length of {max_len} characters"),
            "SPARQL_TOO_LONG",
            false,
            0,
        );
    }

    let mut parsed = match SparqlParser::new().parse_query(sparql) {
        Ok(q) => q,
        Err(err) => {
            let (reason, code) = if SparqlParser::new().parse_update(sparql).is_ok() {
                (
                    "SPARQL UPDATE / mutation operations are not permitted".to_string(),
                    "SPARQL_UPDATE_FORBIDDEN",
                )
            } else {
                (format!("SPARQL syntax error: {err}"), "SPARQL_SYNTAX_ERROR")
            };
            return SparqlRewriteResult::reject(None, reason, code, false, 0);
        }
    };

    let (query_kind, dataset, pattern) = match &mut parsed {
        Query::Select {
            dataset, pattern, ..
        } => (SparqlQueryKind::Select, dataset, pattern),
        Query::Ask {
            dataset, pattern, ..
        } => (SparqlQueryKind::Ask, dataset, pattern),
        Query::Construct {
            dataset, pattern, ..
        } => (SparqlQueryKind::Construct, dataset, pattern),
        Query::Describe {
            dataset, pattern, ..
        } => (SparqlQueryKind::Describe, dataset, pattern),
    };

    let has_service_clause = pattern_contains_service(pattern);
    let original_limit = extract_top_level_limit(pattern);

    match query_kind {
        SparqlQueryKind::Select => {}
        SparqlQueryKind::Ask if !opts.allow_ask => {
            return SparqlRewriteResult::reject(
                Some(query_kind),
                "SPARQL ASK queries are not permitted by configuration",
                "SPARQL_QUERY_TYPE_FORBIDDEN",
                has_service_clause,
                0,
            );
        }
        SparqlQueryKind::Construct if !opts.allow_construct => {
            return SparqlRewriteResult::reject(
                Some(query_kind),
                "SPARQL CONSTRUCT queries are not permitted by configuration",
                "SPARQL_QUERY_TYPE_FORBIDDEN",
                has_service_clause,
                0,
            );
        }
        SparqlQueryKind::Describe if !opts.allow_describe => {
            return SparqlRewriteResult::reject(
                Some(query_kind),
                "SPARQL DESCRIBE queries are not permitted by configuration",
                "SPARQL_QUERY_TYPE_FORBIDDEN",
                has_service_clause,
                0,
            );
        }
        _ => {}
    }

    let allowed_graphs_set: Option<HashSet<String>> = opts
        .allowed_graphs
        .as_ref()
        .map(|v| v.iter().cloned().collect());

    // Validate any user-supplied FROM / FROM NAMED dataset clauses against allowed_graphs.
    if let (Some(allowed), Some(ds)) = (&allowed_graphs_set, dataset.as_ref()) {
        for g in &ds.default {
            if !allowed.contains(g.as_str()) {
                return SparqlRewriteResult::reject(
                    Some(query_kind),
                    format!(
                        "FROM graph <{}> is outside the allowed graphs scope",
                        g.as_str()
                    ),
                    "SPARQL_FROM_OUT_OF_SCOPE",
                    has_service_clause,
                    0,
                );
            }
        }
        if let Some(named) = &ds.named {
            for g in named {
                if !allowed.contains(g.as_str()) {
                    return SparqlRewriteResult::reject(
                        Some(query_kind),
                        format!(
                            "FROM NAMED graph <{}> is outside the allowed graphs scope",
                            g.as_str()
                        ),
                        "SPARQL_FROM_OUT_OF_SCOPE",
                        has_service_clause,
                        0,
                    );
                }
            }
        }
    }

    // Walk full algebra tree: SERVICE, GRAPH ?var / GRAPH <iri>, unbounded paths, triple count.
    let mut check_ctx = SparqlCheckCtx {
        allow_service_federation: opts.allow_service_federation,
        allow_unbounded_paths: opts.allow_unbounded_paths,
        allowed_graphs: allowed_graphs_set.as_ref(),
        max_triple_patterns: opts.max_triple_patterns,
        triple_count: 0,
    };
    if let Err((reason, code)) = check_pattern_policies(pattern, &mut check_ctx) {
        return SparqlRewriteResult::reject(
            Some(query_kind),
            reason,
            code,
            has_service_clause,
            check_ctx.triple_count,
        );
    }

    // Validate OFFSET and clamp/inject LIMIT on root and nested subqueries.
    let is_ask_root = query_kind == SparqlQueryKind::Ask;
    if let Err((reason, code)) =
        rewrite_query_scope(pattern, is_ask_root, opts.max_limit, opts.max_offset)
    {
        return SparqlRewriteResult::reject(
            Some(query_kind),
            reason,
            code,
            has_service_clause,
            check_ctx.triple_count,
        );
    }

    // Inject default_from_graphs when configured.
    if let Some(default_graphs) = &opts.default_from_graphs
        && !default_graphs.is_empty()
    {
        let mut nodes = Vec::with_capacity(default_graphs.len());
        for iri in default_graphs {
            match NamedNode::new(iri.as_str()) {
                Ok(nn) => nodes.push(nn),
                Err(err) => {
                    return SparqlRewriteResult::reject(
                        Some(query_kind),
                        format!("Invalid default FROM graph IRI '{iri}': {err}"),
                        "SPARQL_INVALID_WORKSPACE_GRAPH",
                        has_service_clause,
                        check_ctx.triple_count,
                    );
                }
            }
        }
        *dataset = Some(QueryDataset {
            default: nodes.clone(),
            named: Some(nodes),
        });
    }

    let applied_limit = extract_top_level_limit(pattern);
    let has_limit = applied_limit.is_some();
    let rewritten_sparql = parsed.to_string();

    SparqlRewriteResult {
        allowed: true,
        query_kind: Some(query_kind),
        reason: None,
        error_code: None,
        rewritten_sparql: Some(rewritten_sparql),
        has_limit,
        original_limit,
        applied_limit,
        triple_pattern_count: check_ctx.triple_count,
        has_service_clause,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_valid_select_ask_construct_and_describe() {
        let cfg = SparqlGuardConfig::default();

        let select = validate_readonly_sparql(
            "PREFIX rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#>
             SELECT ?s ?type WHERE { ?s rdf:type ?type } LIMIT 50",
            &cfg,
        );
        assert!(select.allowed, "expected SELECT to pass: {select:?}");
        assert_eq!(select.query_kind, Some(SparqlQueryKind::Select));
        assert!(select.has_limit);
        assert!(!select.has_service_clause);

        let ask = validate_readonly_sparql(
            "ASK WHERE { <http://example.org/sap> <http://example.org/rel> ?o }",
            &cfg,
        );
        assert!(ask.allowed);
        assert_eq!(ask.query_kind, Some(SparqlQueryKind::Ask));
        assert!(!ask.has_limit);

        let construct = validate_readonly_sparql(
            "CONSTRUCT { ?s <http://example.org/p> ?o } WHERE { ?s <http://example.org/p> ?o }",
            &cfg,
        );
        assert!(construct.allowed);
        assert_eq!(construct.query_kind, Some(SparqlQueryKind::Construct));

        let describe =
            validate_readonly_sparql("DESCRIBE <http://example.org/ontology#Concept>", &cfg);
        assert!(describe.allowed);
        assert_eq!(describe.query_kind, Some(SparqlQueryKind::Describe));
    }

    #[test]
    fn rejects_all_sparql_update_operations() {
        let cfg = SparqlGuardConfig::default();

        for update in [
            "INSERT DATA { <http://example.org/s> <http://example.org/p> \"evil\" }",
            "DELETE WHERE { ?s ?p ?o }",
            "DROP ALL",
            "CLEAR DEFAULT",
            "LOAD <http://169.254.169.254/latest/meta-data/>",
            "CREATE GRAPH <http://example.org/g>",
            "COPY DEFAULT TO <http://example.org/g>",
            "MOVE DEFAULT TO <http://example.org/g>",
            "ADD DEFAULT TO <http://example.org/g>",
        ] {
            let res = validate_readonly_sparql(update, &cfg);
            assert!(!res.allowed, "expected update rejection for: {update}");
            assert!(res.query_kind.is_none());
            assert!(
                res.reason
                    .as_deref()
                    .is_some_and(|r| r.contains("update statements are not allowed")),
                "unexpected reason for {update}: {:?}",
                res.reason
            );
        }
    }

    #[test]
    fn blocks_nested_service_federation_ssrf_by_default() {
        let cfg = SparqlGuardConfig::default();

        let nested_optional = validate_readonly_sparql(
            "SELECT ?s ?p ?o WHERE {
                ?s ?p ?o .
                OPTIONAL {
                    SERVICE <http://169.254.169.254/> { ?s ?p ?o }
                }
            }",
            &cfg,
        );
        assert!(!nested_optional.allowed);
        assert!(nested_optional.has_service_clause);
        assert_eq!(nested_optional.query_kind, Some(SparqlQueryKind::Select));
        assert!(
            nested_optional
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("SSRF"))
        );

        // Also catch SERVICE hidden inside FILTER EXISTS!
        let filter_exists = validate_readonly_sparql(
            "SELECT ?s WHERE {
                ?s <http://example.org/p> ?o .
                FILTER EXISTS {
                    SERVICE SILENT <http://169.254.169.254/latest/meta-data/> { ?s ?p ?o }
                }
            }",
            &cfg,
        );
        assert!(!filter_exists.allowed);
        assert!(filter_exists.has_service_clause);

        // Explicitly allowing federation permits the same query.
        let federated_cfg = cfg.with_allow_service_federation(true);
        let allowed = validate_readonly_sparql(
            "SELECT ?s ?p ?o WHERE {
                ?s ?p ?o .
                OPTIONAL {
                    SERVICE <http://169.254.169.254/> { ?s ?p ?o }
                }
            }",
            &federated_cfg,
        );
        assert!(allowed.allowed);
        assert!(allowed.has_service_clause);
    }

    #[test]
    fn enforces_query_kind_toggles_and_max_limit() {
        let cfg = SparqlGuardConfig::default()
            .with_allow_describe(false)
            .with_allow_construct(false)
            .with_max_limit(Some(100));

        assert!(!validate_readonly_sparql("DESCRIBE <http://example.org/x>", &cfg).allowed);
        assert!(
            !validate_readonly_sparql("CONSTRUCT { ?s ?p ?o } WHERE { ?s ?p ?o }", &cfg).allowed
        );
        assert!(validate_readonly_sparql("SELECT ?s WHERE { ?s ?p ?o } LIMIT 100", &cfg).allowed);

        let over = validate_readonly_sparql("SELECT ?s WHERE { ?s ?p ?o } LIMIT 101", &cfg);
        assert!(!over.allowed);
        assert!(over.has_limit);
        assert!(
            over.reason
                .as_deref()
                .is_some_and(|r| r.contains("exceeds maximum"))
        );
    }

    #[test]
    fn blocks_service_inside_union_minus_graph_and_subquery() {
        let cfg = SparqlGuardConfig::default();

        for query in [
            "SELECT ?s WHERE { { ?s ?p ?o } UNION { SERVICE <http://internal/> { ?s ?p ?o } } }",
            "SELECT ?s WHERE { ?s ?p ?o MINUS { SERVICE <http://internal/> { ?s ?p ?o } } }",
            "SELECT ?s WHERE { GRAPH <http://example.org/g> { SERVICE <http://internal/> { ?s ?p ?o } } }",
            "SELECT ?s WHERE { { SELECT ?s WHERE { SERVICE <http://internal/> { ?s ?p ?o } } } }",
        ] {
            let res = validate_readonly_sparql(query, &cfg);
            assert!(!res.allowed, "expected SERVICE block for: {query}");
            assert!(res.has_service_clause);
        }
    }

    #[test]
    fn rewrite_injects_default_from_graphs_and_clamps_root_and_subquery_limits() {
        let tbox = "https://developers.sap.com/kg/ontology/core";
        let abox = "https://developers.sap.com/kg/tutorials-v3";
        let opts = SparqlRewriteOptions {
            allowed_graphs: Some(vec![tbox.to_string(), abox.to_string()]),
            default_from_graphs: Some(vec![tbox.to_string(), abox.to_string()]),
            max_limit: Some(50),
            ..SparqlRewriteOptions::default()
        };

        // Missing LIMIT on root and nested subquery -> both get LIMIT 50, FROM injected
        let res = validate_and_rewrite_readonly_sparql(
            "SELECT ?s WHERE { { SELECT ?s WHERE { ?s <http://example.org/p> ?o } } ?s <http://example.org/q> ?v }",
            &opts,
        );
        assert!(res.allowed, "expected valid query to pass: {res:?}");
        assert_eq!(res.applied_limit, Some(50));
        assert_eq!(res.original_limit, None);
        assert_eq!(res.triple_pattern_count, 2);
        let rewritten = res.rewritten_sparql.as_deref().unwrap();
        assert!(
            rewritten.contains(&format!("FROM <{tbox}>")),
            "missing FROM tbox: {rewritten}"
        );
        assert!(
            rewritten.contains(&format!("FROM <{abox}>")),
            "missing FROM abox: {rewritten}"
        );
        // Must re-parse cleanly as valid SPARQL 1.1!
        let reparsed = SparqlParser::new().parse_query(rewritten);
        assert!(
            reparsed.is_ok(),
            "rewritten SPARQL failed to re-parse: {rewritten}"
        );
        // Count occurrences of "LIMIT 50" (both root and subquery capped)
        assert_eq!(
            rewritten.matches("LIMIT 50").count(),
            2,
            "expected both root and subquery to have LIMIT 50: {rewritten}"
        );

        // Excessive LIMIT 500 -> clamped to 50
        let clamped = validate_and_rewrite_readonly_sparql(
            "SELECT ?s WHERE { ?s <http://example.org/p> ?o } LIMIT 500",
            &opts,
        );
        assert!(clamped.allowed, "{clamped:?}");
        assert_eq!(clamped.original_limit, Some(500));
        assert_eq!(clamped.applied_limit, Some(50));
        let clamped_str = clamped.rewritten_sparql.as_deref().unwrap();
        assert!(clamped_str.contains("LIMIT 50"));
        assert!(!clamped_str.contains("LIMIT 500"));
    }

    #[test]
    fn rewrite_blocks_graph_wildcards_out_of_scope_graphs_and_from_clauses() {
        let tbox = "https://developers.sap.com/kg/ontology/core";
        let opts = SparqlRewriteOptions {
            allowed_graphs: Some(vec![tbox.to_string()]),
            ..SparqlRewriteOptions::default()
        };

        // GRAPH ?g wildcard blocked
        let wildcard = validate_and_rewrite_readonly_sparql(
            "SELECT ?s ?g WHERE { GRAPH ?g { ?s <http://example.org/p> ?o } }",
            &opts,
        );
        assert!(!wildcard.allowed);
        assert_eq!(
            wildcard.error_code.as_deref(),
            Some("SPARQL_GRAPH_WILDCARD_FORBIDDEN")
        );

        // Out-of-scope GRAPH <iri> blocked
        let bad_graph = validate_and_rewrite_readonly_sparql(
            "SELECT ?s WHERE { GRAPH <https://evil.example/secret> { ?s <http://example.org/p> ?o } }",
            &opts,
        );
        assert!(!bad_graph.allowed);
        assert_eq!(
            bad_graph.error_code.as_deref(),
            Some("SPARQL_GRAPH_OUT_OF_SCOPE")
        );

        // Out-of-scope FROM <iri> blocked
        let bad_from = validate_and_rewrite_readonly_sparql(
            "SELECT ?s FROM <https://evil.example/secret> WHERE { ?s <http://example.org/p> ?o }",
            &opts,
        );
        assert!(!bad_from.allowed);
        assert_eq!(
            bad_from.error_code.as_deref(),
            Some("SPARQL_FROM_OUT_OF_SCOPE")
        );

        // Out-of-scope FROM NAMED <iri> blocked
        let bad_from_named = validate_and_rewrite_readonly_sparql(
            "SELECT ?s FROM NAMED <https://evil.example/secret> WHERE { ?s <http://example.org/p> ?o }",
            &opts,
        );
        assert!(!bad_from_named.allowed);
        assert_eq!(
            bad_from_named.error_code.as_deref(),
            Some("SPARQL_FROM_OUT_OF_SCOPE")
        );

        // In-scope GRAPH <tbox> allowed
        let ok_graph = validate_and_rewrite_readonly_sparql(
            &format!("SELECT ?s WHERE {{ GRAPH <{tbox}> {{ ?s <http://example.org/p> ?o }} }}"),
            &opts,
        );
        assert!(ok_graph.allowed, "in-scope GRAPH should pass: {ok_graph:?}");
    }

    #[test]
    fn rewrite_enforces_unbounded_paths_triple_limit_offset_and_describe() {
        let opts = SparqlRewriteOptions {
            max_triple_patterns: Some(3),
            max_offset: Some(100),
            allow_unbounded_paths: false,
            allow_describe: false,
            ..SparqlRewriteOptions::default()
        };

        // DESCRIBE rejected by default
        let desc = validate_and_rewrite_readonly_sparql("DESCRIBE <http://example.org/a>", &opts);
        assert!(!desc.allowed);
        assert_eq!(
            desc.error_code.as_deref(),
            Some("SPARQL_QUERY_TYPE_FORBIDDEN")
        );

        // Unbounded * and + paths rejected
        for q in [
            "SELECT ?s ?o WHERE { ?s <http://example.org/subClassOf>* ?o }",
            "SELECT ?s ?o WHERE { ?s <http://example.org/subClassOf>+ ?o }",
            "SELECT ?s ?o WHERE { ?s <http://example.org/a> / <http://example.org/b>+ ?o }",
        ] {
            let r = validate_and_rewrite_readonly_sparql(q, &opts);
            assert!(!r.allowed, "expected unbounded path rejection: {q}");
            assert_eq!(
                r.error_code.as_deref(),
                Some("SPARQL_UNBOUNDED_PATH_FORBIDDEN")
            );
        }

        // Bounded path sequence (2 steps) allowed within max_triple_patterns = 3
        let bounded = validate_and_rewrite_readonly_sparql(
            "SELECT ?s ?o WHERE { ?s <http://example.org/a> / <http://example.org/b> ?o }",
            &opts,
        );
        assert!(bounded.allowed, "{bounded:?}");
        assert_eq!(bounded.triple_pattern_count, 2);

        // >3 triple patterns across BGP + OPTIONAL + UNION + EXISTS rejected
        let too_many = validate_and_rewrite_readonly_sparql(
            "SELECT ?s WHERE { \
                ?s <http://example.org/p1> ?a . \
                OPTIONAL { ?s <http://example.org/p2> ?b } \
                FILTER EXISTS { ?s <http://example.org/p3> ?c . ?c <http://example.org/p4> ?d } \
             }",
            &opts,
        );
        assert!(!too_many.allowed);
        assert_eq!(
            too_many.error_code.as_deref(),
            Some("SPARQL_TOO_MANY_TRIPLE_PATTERNS")
        );

        // OFFSET > max_offset rejected
        let big_offset = validate_and_rewrite_readonly_sparql(
            "SELECT ?s WHERE { ?s <http://example.org/p> ?o } OFFSET 101 LIMIT 10",
            &opts,
        );
        assert!(!big_offset.allowed);
        assert_eq!(
            big_offset.error_code.as_deref(),
            Some("SPARQL_OFFSET_TOO_LARGE")
        );

        // ASK passes without injecting LIMIT on root
        let ask = validate_and_rewrite_readonly_sparql(
            "ASK WHERE { ?s <http://example.org/p> ?o }",
            &opts,
        );
        assert!(ask.allowed, "{ask:?}");
        assert_eq!(ask.query_kind, Some(SparqlQueryKind::Ask));
        assert!(!ask.has_limit);
    }
}
