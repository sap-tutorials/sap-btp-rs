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

use serde::{Deserialize, Serialize};
use spargebra::algebra::{AggregateExpression, Expression, GraphPattern, OrderExpression};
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
}
