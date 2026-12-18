//! SQL `SELECT`-only AST validator backed by [`sqlparser`].
//!
//! Replaces brittle regex-based SQL checks with a real SQL AST parser and scope-aware
//! visitor:
//!
//! - Rejects empty input and multi-statement payloads (`SELECT 1; DROP TABLE x`).
//! - Rejects any non-[`Statement::Query`] node (`INSERT`, `UPDATE`, `DELETE`, `DROP`,
//!   `ALTER`, `CREATE`, `GRANT`, `CALL`, `COPY`, `MERGE`, `TRUNCATE`, etc.).
//! - Rejects data-modifying CTEs (`WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d`).
//! - Rejects `SELECT ... INTO ...` and row-locking clauses (`FOR UPDATE`, `FOR SHARE`).
//! - Walks all CTEs (scope-aware so a CTE alias cannot mask a forbidden table in another
//!   scope), `FROM`, `JOIN`, subqueries (including inside `WHERE`/`SELECT`/`HAVING`/`ON`/
//!   `ORDER BY`), and `UNION`/`INTERSECT`/`EXCEPT` branches to enforce `blocked_schemas`
//!   and `allowed_tables`.

use std::collections::HashSet;
use std::ops::ControlFlow;

use serde::{Deserialize, Serialize};
use sqlparser::ast::{
    Expr, Fetch, LimitClause, ObjectName, ObjectNamePart, Query, Select, SetExpr, Statement,
    TableFactor, TableWithJoins, Top, TopQuantity, Value, ValueWithSpan, Visit, Visitor,
};
use sqlparser::dialect::GenericDialect;
use sqlparser::parser::Parser;

/// Default SAP HANA and ANSI system schemas blocked by [`SqlGuardConfig::default`].
#[must_use]
pub fn default_blocked_schemas() -> HashSet<String> {
    [
        "SYS",
        "SYS_BIC",
        "SYS_BI",
        "PUBLIC",
        "_SYS_REPO",
        "_SYS_SECURITY",
        "INFORMATION_SCHEMA",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect()
}

/// Configuration for [`validate_select_sql`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlGuardConfig {
    /// Optional case-insensitive table allowlist.
    ///
    /// When `Some`, every physical table referenced anywhere in `FROM`, `JOIN`, subqueries,
    /// or CTEs must appear in this set (unqualified `TABLE` or schema-qualified
    /// `SCHEMA.TABLE`). In-scope CTE aliases defined in the same query are permitted
    /// automatically without being listed here.
    pub allowed_tables: Option<HashSet<String>>,
    /// Case-insensitive set of blocked schema/qualifier names (default:
    /// [`default_blocked_schemas`]).
    pub blocked_schemas: HashSet<String>,
    /// Optional upper bound on numeric `LIMIT` / `FETCH FIRST` / `TOP` clauses (default:
    /// `Some(10_000)`).
    pub max_limit: Option<u64>,
    /// Whether nested subqueries (`FROM (SELECT ...)`, `WHERE x IN (SELECT ...)`, etc.) are
    /// allowed (default: `true`).
    pub allow_subqueries: bool,
}

impl Default for SqlGuardConfig {
    fn default() -> Self {
        Self {
            allowed_tables: None,
            blocked_schemas: default_blocked_schemas(),
            max_limit: Some(10_000),
            allow_subqueries: true,
        }
    }
}

impl SqlGuardConfig {
    /// Restrict queries to a case-insensitive allowlist of table names.
    #[must_use]
    pub fn with_allowed_tables<I, S>(mut self, tables: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_tables = Some(tables.into_iter().map(Into::into).collect());
        self
    }

    /// Replace the blocked schema set.
    #[must_use]
    pub fn with_blocked_schemas<I, S>(mut self, schemas: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.blocked_schemas = schemas.into_iter().map(Into::into).collect();
        self
    }

    /// Set or clear the maximum allowed `LIMIT` value.
    #[must_use]
    pub fn with_max_limit(mut self, max_limit: Option<u64>) -> Self {
        self.max_limit = max_limit;
        self
    }

    /// Enable or disable subqueries.
    #[must_use]
    pub fn with_allow_subqueries(mut self, allow_subqueries: bool) -> Self {
        self.allow_subqueries = allow_subqueries;
        self
    }
}

/// Structured result returned by [`validate_select_sql`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlGuardResult {
    /// `true` iff the SQL passed all AST and policy checks.
    pub allowed: bool,
    /// Human-readable rejection reason when `allowed == false`.
    pub reason: Option<String>,
    /// Deduplicated physical tables referenced anywhere in the query.
    pub tables_referenced: Vec<String>,
    /// `true` iff the top-level query specifies a `LIMIT`, `FETCH FIRST`, or `TOP` clause.
    pub has_limit: bool,
}

impl SqlGuardResult {
    fn reject(reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            reason: Some(reason.into()),
            tables_referenced: Vec::new(),
            has_limit: false,
        }
    }
}

struct ValidationCtx {
    allowed_tables_upper: Option<HashSet<String>>,
    blocked_schemas_upper: HashSet<String>,
    max_limit: Option<u64>,
    allow_subqueries: bool,
    tables_referenced: Vec<String>,
    tables_seen: HashSet<String>,
    has_limit: bool,
}

impl ValidationCtx {
    fn from_config(config: &SqlGuardConfig) -> Self {
        let allowed_tables_upper = config.allowed_tables.as_ref().map(|set| {
            set.iter()
                .map(|t| t.trim().to_ascii_uppercase())
                .collect::<HashSet<_>>()
        });
        let blocked_schemas_upper = config
            .blocked_schemas
            .iter()
            .map(|s| s.trim().to_ascii_uppercase())
            .collect();

        Self {
            allowed_tables_upper,
            blocked_schemas_upper,
            max_limit: config.max_limit,
            allow_subqueries: config.allow_subqueries,
            tables_referenced: Vec::new(),
            tables_seen: HashSet::new(),
            has_limit: false,
        }
    }

    fn record_table(&mut self, display_name: String) {
        let key = display_name.to_ascii_uppercase();
        if self.tables_seen.insert(key) {
            self.tables_referenced.push(display_name);
        }
    }

    fn check_table_parts(
        &mut self,
        parts: &[String],
        in_scope_ctes: &HashSet<String>,
    ) -> Result<(), String> {
        if parts.is_empty() {
            return Err("Table reference cannot be empty".to_string());
        }

        if parts.len() == 1 {
            let table = &parts[0];
            let table_upper = table.to_ascii_uppercase();
            if in_scope_ctes.contains(&table_upper) {
                return Ok(());
            }
            if let Some(allowed) = &self.allowed_tables_upper
                && !allowed.contains(&table_upper)
            {
                return Err(format!("Table '{table}' is not in the allowed tables list"));
            }
            self.record_table(table.clone());
            return Ok(());
        }

        // Schema- or catalog-qualified table reference: never resolved as a CTE.
        for qualifier in &parts[..parts.len() - 1] {
            let qual_upper = qualifier.to_ascii_uppercase();
            if self.blocked_schemas_upper.contains(&qual_upper) {
                return Err(format!(
                    "Access to blocked schema '{qualifier}' is not allowed"
                ));
            }
        }

        let qualified = parts.join(".");
        let qualified_upper = qualified.to_ascii_uppercase();
        if let Some(allowed) = &self.allowed_tables_upper
            && !allowed.contains(&qualified_upper)
        {
            return Err(format!(
                "Table '{qualified}' is not in the allowed tables list"
            ));
        }

        self.record_table(qualified);
        Ok(())
    }

    fn check_object_name(
        &mut self,
        name: &ObjectName,
        in_scope_ctes: &HashSet<String>,
    ) -> Result<(), String> {
        let mut parts = Vec::with_capacity(name.0.len());
        for part in &name.0 {
            match part {
                ObjectNamePart::Identifier(ident) => parts.push(ident.value.clone()),
                ObjectNamePart::Function(_) => {
                    return Err(format!(
                        "Dynamic function table name '{name}' is not allowed"
                    ));
                }
            }
        }
        self.check_table_parts(&parts, in_scope_ctes)
    }

    fn check_limit_value(&mut self, value: Option<u64>, is_root: bool) -> Result<(), String> {
        if is_root {
            self.has_limit = true;
        }
        if let Some(max_limit) = self.max_limit {
            match value {
                Some(n) if n <= max_limit => {}
                Some(n) => {
                    return Err(format!(
                        "Query LIMIT {n} exceeds maximum allowed limit of {max_limit}"
                    ));
                }
                None => {
                    return Err(format!(
                        "Non-literal or unbounded LIMIT is not allowed when max_limit ({max_limit}) is configured"
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Validate that `sql` is a single, read-only `SELECT` query complying with `config`.
#[must_use]
pub fn validate_select_sql(sql: &str, config: &SqlGuardConfig) -> SqlGuardResult {
    if sql.trim().is_empty() {
        return SqlGuardResult::reject("SQL input is empty");
    }

    let dialect = GenericDialect {};
    let statements = match Parser::parse_sql(&dialect, sql) {
        Ok(stmts) => stmts,
        Err(err) => return SqlGuardResult::reject(format!("SQL parse error: {err}")),
    };

    if statements.is_empty() {
        return SqlGuardResult::reject("SQL input contains no statements");
    }
    if statements.len() > 1 {
        return SqlGuardResult::reject(format!(
            "Only a single SQL statement is allowed; found {} statements",
            statements.len()
        ));
    }

    let query = match &statements[0] {
        Statement::Query(query) => query,
        other => {
            return SqlGuardResult::reject(format!(
                "Only read-only SELECT queries are allowed; found disallowed statement: {}",
                statement_kind_label(other)
            ));
        }
    };

    let mut ctx = ValidationCtx::from_config(config);
    let root_ctes = HashSet::new();

    match validate_query(query, &mut ctx, &root_ctes, true, false) {
        Ok(()) => SqlGuardResult {
            allowed: true,
            reason: None,
            tables_referenced: ctx.tables_referenced,
            has_limit: ctx.has_limit,
        },
        Err(reason) => SqlGuardResult {
            allowed: false,
            reason: Some(reason),
            tables_referenced: ctx.tables_referenced,
            has_limit: ctx.has_limit,
        },
    }
}

fn statement_kind_label(stmt: &Statement) -> &'static str {
    match stmt {
        Statement::Insert(_) => "INSERT",
        Statement::Update(_) => "UPDATE",
        Statement::Delete(_) => "DELETE",
        Statement::Drop { .. } => "DROP",
        Statement::AlterTable(_) | Statement::AlterIndex { .. } | Statement::AlterView { .. } => {
            "ALTER"
        }
        Statement::CreateTable(_)
        | Statement::CreateView(_)
        | Statement::CreateIndex(_)
        | Statement::CreateSchema { .. }
        | Statement::CreateFunction(_)
        | Statement::CreateProcedure { .. } => "CREATE",
        Statement::Grant(_) => "GRANT",
        Statement::Revoke(_) => "REVOKE",
        Statement::Call(_) => "CALL",
        Statement::Copy { .. } => "COPY",
        Statement::Merge(_) => "MERGE",
        Statement::Truncate(_) => "TRUNCATE",
        Statement::Execute { .. } => "EXECUTE",
        _ => "non-SELECT statement",
    }
}

fn validate_query(
    query: &Query,
    ctx: &mut ValidationCtx,
    in_scope_ctes: &HashSet<String>,
    is_root: bool,
    is_subquery: bool,
) -> Result<(), String> {
    if is_subquery && !ctx.allow_subqueries {
        return Err("Subqueries are not allowed by SQL guardrail configuration".to_string());
    }

    if !query.locks.is_empty() {
        return Err(
            "Row-locking clauses (FOR UPDATE / FOR SHARE) are not allowed in read-only mode"
                .to_string(),
        );
    }

    let mut body_ctes = in_scope_ctes.clone();
    if let Some(with) = &query.with {
        for (idx, cte) in with.cte_tables.iter().enumerate() {
            let mut cte_scope = in_scope_ctes.clone();
            for prev in &with.cte_tables[..idx] {
                cte_scope.insert(prev.alias.name.value.to_ascii_uppercase());
            }
            let own_name = cte.alias.name.value.to_ascii_uppercase();
            if with.recursive {
                cte_scope.insert(own_name.clone());
            }
            validate_query(&cte.query, ctx, &cte_scope, false, false)?;
            body_ctes.insert(own_name);
        }
    }

    validate_set_expr(&query.body, ctx, &body_ctes, is_root)?;

    if let Some(order_by) = &query.order_by {
        validate_subqueries_in(order_by, ctx, &body_ctes)?;
    }

    if let Some(limit_clause) = &query.limit_clause {
        validate_subqueries_in(limit_clause, ctx, &body_ctes)?;
        match limit_clause {
            LimitClause::LimitOffset {
                limit: Some(limit_expr),
                ..
            } => {
                ctx.check_limit_value(extract_u64_literal(limit_expr), is_root)?;
            }
            LimitClause::LimitOffset { limit: None, .. } => {}
            LimitClause::OffsetCommaLimit { limit, .. } => {
                ctx.check_limit_value(extract_u64_literal(limit), is_root)?;
            }
        }
    }

    if let Some(fetch) = &query.fetch {
        validate_fetch(fetch, ctx, &body_ctes, is_root)?;
    }

    Ok(())
}

fn validate_fetch(
    fetch: &Fetch,
    ctx: &mut ValidationCtx,
    in_scope_ctes: &HashSet<String>,
    is_root: bool,
) -> Result<(), String> {
    validate_subqueries_in(fetch, ctx, in_scope_ctes)?;
    if let Some(quantity) = &fetch.quantity {
        ctx.check_limit_value(extract_u64_literal(quantity), is_root)?;
    }
    Ok(())
}

fn validate_top(
    top: &Top,
    ctx: &mut ValidationCtx,
    in_scope_ctes: &HashSet<String>,
    is_root: bool,
) -> Result<(), String> {
    validate_subqueries_in(top, ctx, in_scope_ctes)?;
    if let Some(quantity) = &top.quantity {
        let value = match quantity {
            TopQuantity::Constant(n) => Some(*n),
            TopQuantity::Expr(expr) => extract_u64_literal(expr),
        };
        ctx.check_limit_value(value, is_root)?;
    }
    Ok(())
}

fn validate_set_expr(
    set_expr: &SetExpr,
    ctx: &mut ValidationCtx,
    in_scope_ctes: &HashSet<String>,
    is_root: bool,
) -> Result<(), String> {
    match set_expr {
        SetExpr::Select(select) => validate_select(select, ctx, in_scope_ctes, is_root),
        SetExpr::Query(inner) => validate_query(inner, ctx, in_scope_ctes, is_root, false),
        SetExpr::SetOperation { left, right, .. } => {
            validate_set_expr(left, ctx, in_scope_ctes, false)?;
            validate_set_expr(right, ctx, in_scope_ctes, false)
        }
        SetExpr::Values(values) => validate_subqueries_in(values, ctx, in_scope_ctes),
        SetExpr::Table(table) => {
            let mut parts = Vec::new();
            if let Some(schema) = &table.schema_name {
                parts.push(schema.value.clone());
            }
            if let Some(name) = &table.table_name {
                parts.push(name.value.clone());
            }
            ctx.check_table_parts(&parts, in_scope_ctes)
        }
        SetExpr::Insert(_) | SetExpr::Update(_) | SetExpr::Delete(_) | SetExpr::Merge(_) => {
            Err("Data-modifying statements inside CTEs or query bodies are not allowed".to_string())
        }
    }
}

fn validate_select(
    select: &Select,
    ctx: &mut ValidationCtx,
    in_scope_ctes: &HashSet<String>,
    is_root: bool,
) -> Result<(), String> {
    if select.into.is_some() {
        return Err("SELECT ... INTO is not allowed in read-only mode".to_string());
    }

    if let Some(top) = &select.top {
        validate_top(top, ctx, in_scope_ctes, is_root)?;
    }

    for twj in &select.from {
        validate_table_with_joins(twj, ctx, in_scope_ctes)?;
    }

    // Scan every expression-bearing clause of the SELECT for nested subqueries.
    validate_subqueries_in(&select.projection, ctx, in_scope_ctes)?;
    validate_subqueries_in(&select.selection, ctx, in_scope_ctes)?;
    validate_subqueries_in(&select.prewhere, ctx, in_scope_ctes)?;
    validate_subqueries_in(&select.group_by, ctx, in_scope_ctes)?;
    validate_subqueries_in(&select.having, ctx, in_scope_ctes)?;
    validate_subqueries_in(&select.qualify, ctx, in_scope_ctes)?;
    validate_subqueries_in(&select.cluster_by, ctx, in_scope_ctes)?;
    validate_subqueries_in(&select.distribute_by, ctx, in_scope_ctes)?;
    validate_subqueries_in(&select.sort_by, ctx, in_scope_ctes)?;
    validate_subqueries_in(&select.connect_by, ctx, in_scope_ctes)?;
    validate_subqueries_in(&select.lateral_views, ctx, in_scope_ctes)?;
    validate_subqueries_in(&select.named_window, ctx, in_scope_ctes)?;

    Ok(())
}

fn validate_table_with_joins(
    twj: &TableWithJoins,
    ctx: &mut ValidationCtx,
    in_scope_ctes: &HashSet<String>,
) -> Result<(), String> {
    validate_table_factor(&twj.relation, ctx, in_scope_ctes)?;
    for join in &twj.joins {
        validate_table_factor(&join.relation, ctx, in_scope_ctes)?;
        validate_subqueries_in(&join.join_operator, ctx, in_scope_ctes)?;
    }
    Ok(())
}

fn validate_table_factor(
    factor: &TableFactor,
    ctx: &mut ValidationCtx,
    in_scope_ctes: &HashSet<String>,
) -> Result<(), String> {
    match factor {
        TableFactor::Table {
            name,
            args,
            with_hints,
            ..
        } => {
            ctx.check_object_name(name, in_scope_ctes)?;
            validate_subqueries_in(args, ctx, in_scope_ctes)?;
            validate_subqueries_in(with_hints, ctx, in_scope_ctes)?;
            Ok(())
        }
        TableFactor::Derived { subquery, .. } => {
            validate_query(subquery, ctx, in_scope_ctes, false, true)
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => validate_table_with_joins(table_with_joins, ctx, in_scope_ctes),
        TableFactor::Pivot {
            table,
            aggregate_functions,
            value_column,
            default_on_null,
            ..
        } => {
            validate_table_factor(table, ctx, in_scope_ctes)?;
            validate_subqueries_in(aggregate_functions, ctx, in_scope_ctes)?;
            validate_subqueries_in(value_column, ctx, in_scope_ctes)?;
            validate_subqueries_in(default_on_null, ctx, in_scope_ctes)
        }
        TableFactor::Unpivot {
            table,
            value,
            columns,
            ..
        } => {
            validate_table_factor(table, ctx, in_scope_ctes)?;
            validate_subqueries_in(value, ctx, in_scope_ctes)?;
            validate_subqueries_in(columns, ctx, in_scope_ctes)
        }
        TableFactor::MatchRecognize {
            table,
            partition_by,
            order_by,
            measures,
            symbols,
            ..
        } => {
            validate_table_factor(table, ctx, in_scope_ctes)?;
            validate_subqueries_in(partition_by, ctx, in_scope_ctes)?;
            validate_subqueries_in(order_by, ctx, in_scope_ctes)?;
            validate_subqueries_in(measures, ctx, in_scope_ctes)?;
            validate_subqueries_in(symbols, ctx, in_scope_ctes)
        }
        TableFactor::SemanticView {
            name,
            dimensions,
            metrics,
            facts,
            where_clause,
            ..
        } => {
            ctx.check_object_name(name, in_scope_ctes)?;
            validate_subqueries_in(dimensions, ctx, in_scope_ctes)?;
            validate_subqueries_in(metrics, ctx, in_scope_ctes)?;
            validate_subqueries_in(facts, ctx, in_scope_ctes)?;
            validate_subqueries_in(where_clause, ctx, in_scope_ctes)
        }
        TableFactor::Function { name, args, .. } => {
            // Check any schema qualifier against blocked_schemas and inspect argument subqueries.
            if name.0.len() >= 2 {
                for part in &name.0[..name.0.len() - 1] {
                    if let Some(ident) = part.as_ident()
                        && ctx
                            .blocked_schemas_upper
                            .contains(&ident.value.to_ascii_uppercase())
                    {
                        return Err(format!(
                            "Access to blocked schema '{}' is not allowed",
                            ident.value
                        ));
                    }
                }
            }
            validate_subqueries_in(args, ctx, in_scope_ctes)
        }
        TableFactor::TableFunction { expr, .. } => validate_subqueries_in(expr, ctx, in_scope_ctes),
        TableFactor::UNNEST { array_exprs, .. } => {
            validate_subqueries_in(array_exprs, ctx, in_scope_ctes)
        }
        TableFactor::JsonTable { json_expr, .. } | TableFactor::OpenJsonTable { json_expr, .. } => {
            validate_subqueries_in(json_expr, ctx, in_scope_ctes)
        }
        TableFactor::UnpivotExpr { expression, .. } => {
            validate_subqueries_in(expression, ctx, in_scope_ctes)
        }
        TableFactor::XmlTable {
            row_expression,
            passing,
            ..
        } => {
            validate_subqueries_in(row_expression, ctx, in_scope_ctes)?;
            validate_subqueries_in(passing, ctx, in_scope_ctes)
        }
    }
}

/// Visits an AST subtree to locate direct child [`Query`] nodes (expression subqueries) and
/// delegates each one to [`validate_query`] with the enclosing CTE scope.
struct DirectSubqueryValidator<'a> {
    depth: usize,
    ctx: &'a mut ValidationCtx,
    in_scope_ctes: &'a HashSet<String>,
}

impl Visitor for DirectSubqueryValidator<'_> {
    type Break = String;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        let should_validate = self.depth == 0;
        self.depth += 1;
        if should_validate
            && let Err(reason) = validate_query(query, self.ctx, self.in_scope_ctes, false, true)
        {
            return ControlFlow::Break(reason);
        }
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth = self.depth.saturating_sub(1);
        ControlFlow::Continue(())
    }
}

fn validate_subqueries_in<T: Visit>(
    node: &T,
    ctx: &mut ValidationCtx,
    in_scope_ctes: &HashSet<String>,
) -> Result<(), String> {
    let mut visitor = DirectSubqueryValidator {
        depth: 0,
        ctx,
        in_scope_ctes,
    };
    match node.visit(&mut visitor) {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(reason) => Err(reason),
    }
}

fn extract_u64_literal(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Value(ValueWithSpan {
            value: Value::Number(raw, _),
            ..
        }) => raw.parse::<u64>().ok(),
        Expr::Nested(inner) => extract_u64_literal(inner),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_valid_select_with_cte_join_group_by_and_limit() {
        let cfg = SqlGuardConfig::default().with_allowed_tables(["tutorials", "completions"]);
        let sql = r#"
            WITH active_tutorials AS (
                SELECT id, slug FROM tutorials WHERE status = 'PUBLISHED'
            )
            SELECT t.slug, COUNT(c.user_id) AS completions
            FROM active_tutorials t
            INNER JOIN completions c ON c.tutorial_id = t.id
            GROUP BY t.slug
            ORDER BY completions DESC
            LIMIT 100
        "#;

        let res = validate_select_sql(sql, &cfg);
        assert!(res.allowed, "expected valid SELECT to pass: {res:?}");
        assert!(res.reason.is_none());
        assert!(res.has_limit);
        assert_eq!(res.tables_referenced, vec!["tutorials", "completions"]);
    }

    #[test]
    fn rejects_empty_and_multi_statement_sql() {
        let cfg = SqlGuardConfig::default();

        let empty = validate_select_sql("   ", &cfg);
        assert!(!empty.allowed);

        let multi = validate_select_sql("SELECT 1; DELETE FROM users", &cfg);
        assert!(!multi.allowed);
        assert!(
            multi
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("single SQL statement")),
            "unexpected reason: {:?}",
            multi.reason
        );
    }

    #[test]
    fn rejects_non_select_statements() {
        let cfg = SqlGuardConfig::default();

        for sql in [
            "DROP TABLE tutorials",
            "INSERT INTO tutorials (id) VALUES (1)",
            "UPDATE tutorials SET slug = 'x'",
            "DELETE FROM tutorials WHERE id = 1",
            "ALTER TABLE tutorials ADD COLUMN foo INT",
            "CREATE TABLE evil (id INT)",
            "GRANT SELECT ON tutorials TO PUBLIC",
            "CALL SYS.PROC_TEST()",
            "TRUNCATE TABLE tutorials",
        ] {
            let res = validate_select_sql(sql, &cfg);
            assert!(!res.allowed, "expected rejection for: {sql}");
        }
    }

    #[test]
    fn rejects_blocked_system_schemas_case_insensitively() {
        let cfg = SqlGuardConfig::default();

        for sql in [
            "SELECT * FROM SYS.USERS",
            r#"SELECT * FROM "sys"."m_connections""#,
            "SELECT * FROM _SYS_SECURITY.CREDENTIALS",
            "SELECT * FROM INFORMATION_SCHEMA.TABLES",
        ] {
            let res = validate_select_sql(sql, &cfg);
            assert!(!res.allowed, "expected schema block for: {sql}");
            assert!(
                res.reason
                    .as_deref()
                    .is_some_and(|r| r.contains("blocked schema")),
                "unexpected reason for {sql}: {:?}",
                res.reason
            );
        }
    }

    #[test]
    fn enforces_table_allowlist_including_subqueries_and_ctes() {
        let cfg = SqlGuardConfig::default().with_allowed_tables(["TUTORIALS"]);

        let ok = validate_select_sql("SELECT id FROM tutorials", &cfg);
        assert!(ok.allowed);
        assert!(!ok.has_limit);

        let blocked = validate_select_sql("SELECT * FROM secret_table", &cfg);
        assert!(!blocked.allowed);
        assert!(
            blocked
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("not in the allowed tables list"))
        );

        let subq_blocked = validate_select_sql(
            "SELECT id FROM tutorials WHERE id IN (SELECT id FROM secret_table)",
            &cfg,
        );
        assert!(!subq_blocked.allowed);

        // Non-recursive CTE named after a forbidden table must NOT mask a read of the real table inside its own body.
        let cte_shadow_attack = validate_select_sql(
            "WITH secret_table AS (SELECT * FROM secret_table) SELECT * FROM secret_table",
            &cfg,
        );
        assert!(!cte_shadow_attack.allowed);
    }

    #[test]
    fn rejects_select_into_and_for_update() {
        let cfg = SqlGuardConfig::default();

        let into = validate_select_sql("SELECT * INTO backup FROM t", &cfg);
        assert!(!into.allowed);
        assert!(
            into.reason
                .as_deref()
                .is_some_and(|r| r.contains("SELECT ... INTO"))
        );

        let for_update = validate_select_sql("SELECT * FROM t FOR UPDATE", &cfg);
        assert!(!for_update.allowed);
        assert!(
            for_update
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("Row-locking"))
        );
    }

    #[test]
    fn enforces_max_limit_and_allow_subqueries() {
        let cfg = SqlGuardConfig::default()
            .with_max_limit(Some(500))
            .with_allow_subqueries(false);

        assert!(validate_select_sql("SELECT * FROM t LIMIT 500", &cfg).allowed);

        let over_limit = validate_select_sql("SELECT * FROM t LIMIT 501", &cfg);
        assert!(!over_limit.allowed);
        assert!(
            over_limit
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("exceeds maximum"))
        );

        let subq = validate_select_sql("SELECT * FROM (SELECT 1) sub", &cfg);
        assert!(!subq.allowed);
        assert!(
            subq.reason
                .as_deref()
                .is_some_and(|r| r.contains("Subqueries are not allowed"))
        );
    }

    #[test]
    fn rejects_data_modifying_cte() {
        let cfg = SqlGuardConfig::default();
        let res = validate_select_sql(
            "WITH deleted AS (DELETE FROM users RETURNING id) SELECT * FROM deleted",
            &cfg,
        );
        assert!(!res.allowed);
    }

    #[test]
    fn checks_union_branches_and_recursive_ctes() {
        let cfg = SqlGuardConfig::default().with_allowed_tables(["tutorials", "missions"]);

        let union_ok = validate_select_sql(
            "SELECT slug FROM tutorials UNION ALL SELECT slug FROM missions",
            &cfg,
        );
        assert!(union_ok.allowed);
        assert_eq!(union_ok.tables_referenced, vec!["tutorials", "missions"]);

        let union_blocked = validate_select_sql(
            "SELECT slug FROM tutorials UNION SELECT password FROM secret_users",
            &cfg,
        );
        assert!(!union_blocked.allowed);

        let recursive_ok = validate_select_sql(
            "WITH RECURSIVE tree AS (
                SELECT id, parent_id FROM tutorials WHERE parent_id IS NULL
                UNION ALL
                SELECT t.id, t.parent_id FROM tutorials t JOIN tree tr ON t.parent_id = tr.id
            ) SELECT * FROM tree",
            &cfg,
        );
        assert!(
            recursive_ok.allowed,
            "recursive CTE failed: {recursive_ok:?}"
        );
    }
}
