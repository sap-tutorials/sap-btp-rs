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

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use serde::{Deserialize, Serialize};
use sqlparser::ast::{
    Expr, Fetch, FunctionArguments, LimitClause, ObjectName, ObjectNamePart, Query, Select,
    SelectItem, SelectItemQualifiedWildcardKind, SetExpr, Statement, TableFactor, TableWithJoins,
    Top, TopQuantity, Value, ValueWithSpan, Visit, VisitMut, Visitor, VisitorMut,
};
use sqlparser::dialect::GenericDialect;
use sqlparser::parser::Parser;
use sqlparser::tokenizer::Span;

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

/// Default SAP HANA special registers and session-context pseudocolumns blocked by
/// [`SqlRewriteOptions::default`].
///
/// Mirrors `DENIED_BARE_IDENTIFIERS` in `tutorials-ims`'s `analytics-sql-validator.cjs` (#906)
/// so bare identifiers like `SELECT SYSTEM_USER FROM Users` or niladic registers like
/// `SELECT CURRENT_USER FROM Users` cannot bypass the function allowlist.
#[must_use]
pub fn default_blocked_registers() -> HashSet<String> {
    [
        "SYSTEM_USER",
        "SESSION_USER",
        "CURRENT_USER",
        "CURRENT_SCHEMA",
        "CURRENT_CLIENT",
        "CURRENT_UTCDATE",
        "CURRENT_UTCTIME",
        "CURRENT_UTCTIMESTAMP",
        "CURRENT_CONNECTION",
        "CURRENT_OBJECT_SCHEMA",
        "CURRENT_SITE_ID",
        "CURRENT_MVCC_SNAPSHOT_TIMESTAMP",
        "CURRENT_TRANSACTION_ISOLATION_LEVEL",
        "CURRENT_UPDATE_STATEMENT_SEQUENCE",
        "SYSUUID",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect()
}

/// Canonical HANA analytics scalar/aggregate function allowlist matching
/// `ALLOWED_FUNCTIONS` in `tutorials-ims`'s `analytics-sql-validator.cjs`.
#[must_use]
pub fn default_allowed_functions() -> HashSet<String> {
    [
        "COUNT",
        "SUM",
        "AVG",
        "MIN",
        "MAX",
        "YEAR",
        "MONTH",
        "DAY",
        "HOUR",
        "MINUTE",
        "SECOND",
        "ADD_DAYS",
        "ADD_MONTHS",
        "ADD_YEARS",
        "CURRENT_DATE",
        "CURRENT_TIMESTAMP",
        "NOW",
        "TO_DATE",
        "TO_VARCHAR",
        "TO_CHAR",
        "TO_NVARCHAR",
        "TO_INTEGER",
        "TO_BIGINT",
        "CAST",
        "COALESCE",
        "NULLIF",
        "IFNULL",
        "UPPER",
        "LOWER",
        "TRIM",
        "LENGTH",
        "SUBSTRING",
        "SUBSTR",
        "CONCAT",
        "REPLACE",
        "EXISTS",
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

fn u64_literal_expr(n: u64) -> Expr {
    Expr::Value(ValueWithSpan {
        value: Value::Number(n.to_string(), false),
        span: Span::empty(),
    })
}

/// Default maximum SQL input byte length for [`SqlRewriteOptions`].
pub const DEFAULT_MAX_SQL_LENGTH: usize = 16_384;

/// Configuration for [`validate_and_rewrite_select_sql`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlRewriteOptions {
    /// Optional case-insensitive table allowlist. In-scope local CTE aliases are permitted
    /// automatically without being listed here.
    pub allowed_tables: Option<Vec<String>>,
    /// Optional override for blocked system schemas (defaults to [`default_blocked_schemas`]).
    pub blocked_schemas: Option<Vec<String>>,
    /// Optional per-table column allowlist (`table_name -> [col1, col2, ...]`, case-insensitive).
    /// When a table appears in this map, `SELECT *` / `alias.*` on that table is rejected and
    /// any referenced column must belong to its allowed list.
    pub allowed_columns: Option<HashMap<String, Vec<String>>>,
    /// Optional per-table column denylist (`table_name -> [col1, ...]`, case-insensitive).
    /// Mirrors `disallowedColumnsByTable` (#3615) in `analytics-sql-validator.cjs`.
    pub disallowed_columns: Option<HashMap<String, Vec<String>>>,
    /// Optional case-insensitive function allowlist. When `Some`, every scalar/aggregate/table
    /// function call anywhere in the AST (including subqueries, `CASE`, `HAVING`, `ORDER BY`,
    /// `CAST`/`SUBSTRING`/`TRIM`) must appear in this list.
    pub allowed_functions: Option<Vec<String>>,
    /// Optional override for blocked HANA special registers / session-context bare identifiers
    /// (defaults to [`default_blocked_registers`]; pass `Some(vec![])` to disable).
    pub blocked_registers: Option<Vec<String>>,
    /// Whether nested subqueries are permitted (default: `true`).
    pub allow_subqueries: bool,
    /// Optional maximum allowed `LIMIT` value (default: `Some(10_000)`).
    /// Existing `LIMIT` / `FETCH FIRST` / `TOP` clauses exceeding `max_limit` are clamped
    /// down to `max_limit` in the rewritten AST.
    pub max_limit: Option<u64>,
    /// Optional default `LIMIT` injected on the outer query when no `LIMIT`/`FETCH`/`TOP` is
    /// present (default: `None`; if `None` and `max_limit` is `Some`, `max_limit` is injected).
    pub default_limit: Option<u64>,
    /// Optional maximum SQL character/byte length (default: `Some(16_384)`).
    pub max_length: Option<usize>,
}

impl Default for SqlRewriteOptions {
    fn default() -> Self {
        Self {
            allowed_tables: None,
            blocked_schemas: None,
            allowed_columns: None,
            disallowed_columns: None,
            allowed_functions: None,
            blocked_registers: None,
            allow_subqueries: true,
            max_limit: Some(10_000),
            default_limit: None,
            max_length: Some(DEFAULT_MAX_SQL_LENGTH),
        }
    }
}

/// Structured result returned by [`validate_and_rewrite_select_sql`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlRewriteResult {
    /// `true` iff the SQL passed all AST and policy checks.
    pub allowed: bool,
    /// Human-readable rejection reason when `allowed == false`.
    pub reason: Option<String>,
    /// Canonical SQL re-emitted directly from the validated and rewritten `sqlparser` AST.
    /// Always `None` when `allowed == false`; never echoes raw untrusted input.
    pub canonical_sql: Option<String>,
    /// Deduplicated physical tables referenced anywhere in the query.
    pub tables_referenced: Vec<String>,
    /// Top-level projected column names or aliases (empty for `SELECT *`).
    pub selected_columns: Vec<String>,
    /// `true` iff the resulting outer query carries a `LIMIT` / `FETCH FIRST` / `TOP` clause.
    pub has_limit: bool,
    /// Effective numeric `LIMIT` applied to the outer query after clamping/injection, if any.
    pub applied_limit: Option<u64>,
}

impl SqlRewriteResult {
    fn reject(reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            reason: Some(reason.into()),
            canonical_sql: None,
            tables_referenced: Vec::new(),
            selected_columns: Vec::new(),
            has_limit: false,
            applied_limit: None,
        }
    }
}

fn check_no_backslash_in_single_quotes(sql: &str) -> Result<(), String> {
    let bytes = sql.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'\'' || ch == b'"' || ch == b'`' {
            let q = ch;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && q == b'\'' {
                    return Err(
                        "Backslash escapes in SQL string literals are not allowed".to_string()
                    );
                }
                if bytes[i] == q {
                    if i + 1 < bytes.len() && bytes[i + 1] == q {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    Ok(())
}

fn normalize_col_map(
    raw: &Option<HashMap<String, Vec<String>>>,
) -> Option<HashMap<String, HashSet<String>>> {
    let map = raw.as_ref()?;
    let mut out = HashMap::new();
    for (tbl, cols) in map {
        let t_key = tbl.trim().to_ascii_uppercase();
        if t_key.is_empty() {
            continue;
        }
        let col_set: HashSet<String> = cols
            .iter()
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| !c.is_empty())
            .collect();
        if !col_set.is_empty() {
            out.insert(t_key, col_set);
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn object_name_upper(name: &ObjectName) -> String {
    name.0
        .iter()
        .filter_map(|p| p.as_ident().map(|i| i.value.to_ascii_uppercase()))
        .collect::<Vec<_>>()
        .join(".")
}

struct ExprPolicyVisitor<'a> {
    allowed_functions: Option<&'a HashSet<String>>,
    blocked_registers: &'a HashSet<String>,
}

impl ExprPolicyVisitor<'_> {
    fn check_function_name(&self, upper_name: &str) -> Result<(), String> {
        if let Some(allowed) = self.allowed_functions
            && !allowed.contains(upper_name)
        {
            return Err(format!(
                "Function '{upper_name}' is not in the allowed functions list"
            ));
        }
        Ok(())
    }
}

impl Visitor for ExprPolicyVisitor<'_> {
    type Break = String;

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        match expr {
            Expr::Identifier(ident) => {
                let upper = ident.value.to_ascii_uppercase();
                if self.blocked_registers.contains(&upper) {
                    return ControlFlow::Break(format!(
                        "Identifier '{}' is a blocked special register and not allowed as a bare column reference",
                        ident.value
                    ));
                }
            }
            Expr::Function(func) => {
                let fn_upper = object_name_upper(&func.name);
                if self.blocked_registers.contains(&fn_upper) {
                    let allowed_explicit_call = matches!(func.args, FunctionArguments::List(_))
                        && self
                            .allowed_functions
                            .is_some_and(|allowed| allowed.contains(&fn_upper));
                    if !allowed_explicit_call {
                        return ControlFlow::Break(format!(
                            "Identifier '{fn_upper}' is a blocked special register"
                        ));
                    }
                }
                if let Err(reason) = self.check_function_name(&fn_upper) {
                    return ControlFlow::Break(reason);
                }
            }
            Expr::Cast { .. } => {
                if let Err(reason) = self.check_function_name("CAST") {
                    return ControlFlow::Break(reason);
                }
            }
            Expr::Convert { .. } => {
                if let Err(reason) = self.check_function_name("CONVERT") {
                    return ControlFlow::Break(reason);
                }
            }
            Expr::Substring { .. } => {
                if let Err(reason) = self.check_function_name("SUBSTRING") {
                    return ControlFlow::Break(reason);
                }
            }
            Expr::Trim { .. } => {
                if let Err(reason) = self.check_function_name("TRIM") {
                    return ControlFlow::Break(reason);
                }
            }
            Expr::Extract { .. } => {
                if let Err(reason) = self.check_function_name("EXTRACT") {
                    return ControlFlow::Break(reason);
                }
            }
            Expr::Position { .. } => {
                if let Err(reason) = self.check_function_name("POSITION") {
                    return ControlFlow::Break(reason);
                }
            }
            Expr::Overlay { .. } => {
                if let Err(reason) = self.check_function_name("OVERLAY") {
                    return ControlFlow::Break(reason);
                }
            }
            Expr::Ceil { .. } => {
                if let Err(reason) = self.check_function_name("CEIL") {
                    return ControlFlow::Break(reason);
                }
            }
            Expr::Floor { .. } => {
                if let Err(reason) = self.check_function_name("FLOOR") {
                    return ControlFlow::Break(reason);
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, table_factor: &TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Function { name, .. } = table_factor {
            let fn_upper = object_name_upper(name);
            if self.blocked_registers.contains(&fn_upper) {
                return ControlFlow::Break(format!(
                    "Identifier '{fn_upper}' is a blocked special register"
                ));
            }
            if let Err(reason) = self.check_function_name(&fn_upper) {
                return ControlFlow::Break(reason);
            }
        }
        ControlFlow::Continue(())
    }
}

#[derive(Debug, Clone)]
struct ColumnSource {
    raw_name: String,
    bare_table_upper: Option<String>,
    allowed: Option<HashSet<String>>,
    disallowed: Option<HashSet<String>>,
    is_restricted: bool,
}

fn extract_query_output_columns(query: &Query) -> Option<HashSet<String>> {
    match query.body.as_ref() {
        SetExpr::Select(select) => extract_select_output_columns(select),
        SetExpr::Query(inner) => extract_query_output_columns(inner),
        SetExpr::SetOperation { left, .. } => match left.as_ref() {
            SetExpr::Select(select) => extract_select_output_columns(select),
            SetExpr::Query(inner) => extract_query_output_columns(inner),
            _ => None,
        },
        _ => None,
    }
}

fn extract_select_output_columns(select: &Select) -> Option<HashSet<String>> {
    let mut cols = HashSet::new();
    for item in &select.projection {
        match item {
            SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(_, _) => return None,
            SelectItem::ExprWithAlias { alias, .. } => {
                cols.insert(alias.value.to_ascii_uppercase());
            }
            SelectItem::ExprWithAliases { aliases, .. } => {
                for alias in aliases {
                    cols.insert(alias.value.to_ascii_uppercase());
                }
            }
            SelectItem::UnnamedExpr(expr) => match expr {
                Expr::Identifier(id) => {
                    cols.insert(id.value.to_ascii_uppercase());
                }
                Expr::CompoundIdentifier(ids) => {
                    if let Some(last) = ids.last() {
                        cols.insert(last.value.to_ascii_uppercase());
                    }
                }
                _ => {}
            },
        }
    }
    Some(cols)
}

fn extract_selected_columns(query: &Query) -> Vec<String> {
    let select = match query.body.as_ref() {
        SetExpr::Select(s) => s,
        SetExpr::Query(inner) => return extract_selected_columns(inner),
        SetExpr::SetOperation { left, .. } => match left.as_ref() {
            SetExpr::Select(s) => s,
            SetExpr::Query(inner) => return extract_selected_columns(inner),
            _ => return Vec::new(),
        },
        _ => return Vec::new(),
    };
    if select.projection.len() == 1 && matches!(select.projection[0], SelectItem::Wildcard(_)) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for item in &select.projection {
        match item {
            SelectItem::ExprWithAlias { alias, .. } => out.push(alias.value.clone()),
            SelectItem::UnnamedExpr(Expr::Identifier(id)) => out.push(id.value.clone()),
            SelectItem::UnnamedExpr(Expr::CompoundIdentifier(ids)) => {
                if let Some(last) = ids.last() {
                    out.push(last.value.clone());
                }
            }
            _ => {}
        }
    }
    out
}

struct ColumnPolicyCtx<'a> {
    allowed_map: Option<&'a HashMap<String, HashSet<String>>>,
    disallowed_map: Option<&'a HashMap<String, HashSet<String>>>,
}

fn collect_sources_from_factor(
    factor: &TableFactor,
    policy: &ColumnPolicyCtx<'_>,
    in_scope_ctes: &HashSet<String>,
    cte_cols: &HashMap<String, Option<HashSet<String>>>,
    own_sources: &mut Vec<ColumnSource>,
    visible_aliases: &mut HashMap<String, ColumnSource>,
) {
    match factor {
        TableFactor::Table { name, alias, .. } => {
            let parts: Vec<String> = name
                .0
                .iter()
                .filter_map(|p| p.as_ident().map(|i| i.value.clone()))
                .collect();
            if parts.is_empty() {
                return;
            }
            let raw_name = parts.join(".");
            let full_upper = raw_name.to_ascii_uppercase();
            let bare_upper = parts.last().unwrap().to_ascii_uppercase();
            let alias_upper = alias
                .as_ref()
                .map(|a| a.name.value.to_ascii_uppercase())
                .unwrap_or_else(|| bare_upper.clone());

            let source = if parts.len() == 1 && in_scope_ctes.contains(&bare_upper) {
                let derived_cols = cte_cols.get(&bare_upper).cloned().flatten();
                ColumnSource {
                    raw_name,
                    bare_table_upper: Some(bare_upper.clone()),
                    allowed: derived_cols,
                    disallowed: None,
                    is_restricted: false,
                }
            } else {
                let allowed = policy
                    .allowed_map
                    .and_then(|m| m.get(&full_upper).or_else(|| m.get(&bare_upper)))
                    .cloned();
                let disallowed = policy
                    .disallowed_map
                    .and_then(|m| m.get(&full_upper).or_else(|| m.get(&bare_upper)))
                    .cloned();
                let is_restricted = allowed.is_some() || disallowed.is_some();
                ColumnSource {
                    raw_name,
                    bare_table_upper: Some(bare_upper.clone()),
                    allowed,
                    disallowed,
                    is_restricted,
                }
            };

            own_sources.push(source.clone());
            visible_aliases.insert(alias_upper, source.clone());
            if alias.is_none() {
                visible_aliases.insert(bare_upper, source);
            }
        }
        TableFactor::Derived {
            subquery, alias, ..
        } => {
            let alias_upper = alias.as_ref().map(|a| a.name.value.to_ascii_uppercase());
            let source = ColumnSource {
                raw_name: alias
                    .as_ref()
                    .map_or_else(|| "<subquery>".to_string(), |a| a.name.value.clone()),
                bare_table_upper: None,
                allowed: extract_query_output_columns(subquery),
                disallowed: None,
                is_restricted: false,
            };
            own_sources.push(source.clone());
            if let Some(a) = alias_upper {
                visible_aliases.insert(a, source);
            }
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            collect_sources_from_twj(
                table_with_joins,
                policy,
                in_scope_ctes,
                cte_cols,
                own_sources,
                visible_aliases,
            );
        }
        TableFactor::Pivot { table, .. }
        | TableFactor::Unpivot { table, .. }
        | TableFactor::MatchRecognize { table, .. } => {
            collect_sources_from_factor(
                table,
                policy,
                in_scope_ctes,
                cte_cols,
                own_sources,
                visible_aliases,
            );
        }
        _ => {}
    }
}

fn collect_sources_from_twj(
    twj: &TableWithJoins,
    policy: &ColumnPolicyCtx<'_>,
    in_scope_ctes: &HashSet<String>,
    cte_cols: &HashMap<String, Option<HashSet<String>>>,
    own_sources: &mut Vec<ColumnSource>,
    visible_aliases: &mut HashMap<String, ColumnSource>,
) {
    collect_sources_from_factor(
        &twj.relation,
        policy,
        in_scope_ctes,
        cte_cols,
        own_sources,
        visible_aliases,
    );
    for join in &twj.joins {
        collect_sources_from_factor(
            &join.relation,
            policy,
            in_scope_ctes,
            cte_cols,
            own_sources,
            visible_aliases,
        );
    }
}

fn validate_columns_in_query(
    query: &Query,
    policy: &ColumnPolicyCtx<'_>,
    in_scope_ctes: &HashSet<String>,
    outer_sources: &[ColumnSource],
    outer_aliases: &HashMap<String, ColumnSource>,
    cte_cols: &HashMap<String, Option<HashSet<String>>>,
) -> Result<(), String> {
    let mut body_ctes = in_scope_ctes.clone();
    let mut local_cte_cols = cte_cols.clone();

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
            validate_columns_in_query(
                &cte.query,
                policy,
                &cte_scope,
                outer_sources,
                outer_aliases,
                &local_cte_cols,
            )?;
            let derived = if !cte.alias.columns.is_empty() {
                Some(
                    cte.alias
                        .columns
                        .iter()
                        .map(|c| c.name.value.to_ascii_uppercase())
                        .collect(),
                )
            } else {
                extract_query_output_columns(&cte.query)
            };
            local_cte_cols.insert(own_name.clone(), derived);
            body_ctes.insert(own_name);
        }
    }

    let (body_own_sources, body_aliases, body_select_aliases) = validate_columns_in_set_expr(
        &query.body,
        policy,
        &body_ctes,
        outer_sources,
        outer_aliases,
        &local_cte_cols,
    )?;

    if let Some(order_by) = &query.order_by {
        let mut combined_sources = body_own_sources;
        combined_sources.extend(outer_sources.iter().cloned());
        validate_columns_in_node(
            order_by,
            policy,
            &body_ctes,
            &combined_sources,
            outer_sources,
            &body_aliases,
            &body_select_aliases,
            &local_cte_cols,
            true,
        )?;
    }

    Ok(())
}

type SetExprColScope = (
    Vec<ColumnSource>,
    HashMap<String, ColumnSource>,
    HashSet<String>,
);

fn validate_columns_in_set_expr(
    set_expr: &SetExpr,
    policy: &ColumnPolicyCtx<'_>,
    in_scope_ctes: &HashSet<String>,
    outer_sources: &[ColumnSource],
    outer_aliases: &HashMap<String, ColumnSource>,
    cte_cols: &HashMap<String, Option<HashSet<String>>>,
) -> Result<SetExprColScope, String> {
    match set_expr {
        SetExpr::Select(select) => validate_columns_in_select(
            select,
            policy,
            in_scope_ctes,
            outer_sources,
            outer_aliases,
            cte_cols,
        ),
        SetExpr::Query(inner) => {
            validate_columns_in_query(
                inner,
                policy,
                in_scope_ctes,
                outer_sources,
                outer_aliases,
                cte_cols,
            )?;
            Ok((Vec::new(), outer_aliases.clone(), HashSet::new()))
        }
        SetExpr::SetOperation { left, right, .. } => {
            let left_scope = validate_columns_in_set_expr(
                left,
                policy,
                in_scope_ctes,
                outer_sources,
                outer_aliases,
                cte_cols,
            )?;
            validate_columns_in_set_expr(
                right,
                policy,
                in_scope_ctes,
                outer_sources,
                outer_aliases,
                cte_cols,
            )?;
            Ok(left_scope)
        }
        _ => Ok((Vec::new(), outer_aliases.clone(), HashSet::new())),
    }
}

fn validate_columns_in_select(
    select: &Select,
    policy: &ColumnPolicyCtx<'_>,
    in_scope_ctes: &HashSet<String>,
    outer_sources: &[ColumnSource],
    outer_aliases: &HashMap<String, ColumnSource>,
    cte_cols: &HashMap<String, Option<HashSet<String>>>,
) -> Result<SetExprColScope, String> {
    let mut own_sources = Vec::new();
    let mut visible_aliases = outer_aliases.clone();
    for twj in &select.from {
        collect_sources_from_twj(
            twj,
            policy,
            in_scope_ctes,
            cte_cols,
            &mut own_sources,
            &mut visible_aliases,
        );
    }

    // Check wildcards in projection against restricted tables.
    for item in &select.projection {
        match item {
            SelectItem::Wildcard(_) => {
                if let Some(restricted) = own_sources.iter().find(|s| s.is_restricted) {
                    return Err(format!(
                        "SELECT * is not allowed on column-restricted table '{}'",
                        restricted.raw_name
                    ));
                }
            }
            SelectItem::QualifiedWildcard(kind, _) => {
                if let SelectItemQualifiedWildcardKind::ObjectName(obj_name) = kind
                    && let Some(last) = obj_name.0.last().and_then(|p| p.as_ident())
                {
                    let q_upper = last.value.to_ascii_uppercase();
                    let target = visible_aliases.get(&q_upper).or_else(|| {
                        own_sources
                            .iter()
                            .find(|s| s.bare_table_upper.as_deref() == Some(q_upper.as_str()))
                    });
                    if let Some(t) = target
                        && t.is_restricted
                    {
                        return Err(format!(
                            "SELECT * is not allowed on column-restricted table '{}'",
                            t.raw_name
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    let mut select_aliases = HashSet::new();
    for item in &select.projection {
        if let SelectItem::ExprWithAlias { alias, .. } = item {
            select_aliases.insert(alias.value.to_ascii_uppercase());
        }
    }

    // Validate derived tables and JOIN ON expressions inside FROM.
    for twj in &select.from {
        validate_columns_in_twj(
            twj,
            policy,
            in_scope_ctes,
            &own_sources,
            outer_sources,
            &visible_aliases,
            &select_aliases,
            cte_cols,
        )?;
    }

    // Validate all expression clauses of this SELECT.
    validate_columns_in_node(
        &select.projection,
        policy,
        in_scope_ctes,
        &own_sources,
        outer_sources,
        &visible_aliases,
        &select_aliases,
        cte_cols,
        false,
    )?;
    validate_columns_in_node(
        &select.selection,
        policy,
        in_scope_ctes,
        &own_sources,
        outer_sources,
        &visible_aliases,
        &select_aliases,
        cte_cols,
        false,
    )?;
    validate_columns_in_node(
        &select.prewhere,
        policy,
        in_scope_ctes,
        &own_sources,
        outer_sources,
        &visible_aliases,
        &select_aliases,
        cte_cols,
        false,
    )?;
    validate_columns_in_node(
        &select.group_by,
        policy,
        in_scope_ctes,
        &own_sources,
        outer_sources,
        &visible_aliases,
        &select_aliases,
        cte_cols,
        true,
    )?;
    validate_columns_in_node(
        &select.having,
        policy,
        in_scope_ctes,
        &own_sources,
        outer_sources,
        &visible_aliases,
        &select_aliases,
        cte_cols,
        true,
    )?;
    validate_columns_in_node(
        &select.qualify,
        policy,
        in_scope_ctes,
        &own_sources,
        outer_sources,
        &visible_aliases,
        &select_aliases,
        cte_cols,
        true,
    )?;

    Ok((own_sources, visible_aliases, select_aliases))
}

#[allow(clippy::too_many_arguments)]
fn validate_columns_in_twj(
    twj: &TableWithJoins,
    policy: &ColumnPolicyCtx<'_>,
    in_scope_ctes: &HashSet<String>,
    own_sources: &[ColumnSource],
    outer_sources: &[ColumnSource],
    visible_aliases: &HashMap<String, ColumnSource>,
    select_aliases: &HashSet<String>,
    cte_cols: &HashMap<String, Option<HashSet<String>>>,
) -> Result<(), String> {
    validate_columns_in_factor(
        &twj.relation,
        policy,
        in_scope_ctes,
        own_sources,
        outer_sources,
        visible_aliases,
        select_aliases,
        cte_cols,
    )?;
    for join in &twj.joins {
        validate_columns_in_factor(
            &join.relation,
            policy,
            in_scope_ctes,
            own_sources,
            outer_sources,
            visible_aliases,
            select_aliases,
            cte_cols,
        )?;
        validate_columns_in_node(
            &join.join_operator,
            policy,
            in_scope_ctes,
            own_sources,
            outer_sources,
            visible_aliases,
            select_aliases,
            cte_cols,
            false,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_columns_in_factor(
    factor: &TableFactor,
    policy: &ColumnPolicyCtx<'_>,
    in_scope_ctes: &HashSet<String>,
    own_sources: &[ColumnSource],
    outer_sources: &[ColumnSource],
    visible_aliases: &HashMap<String, ColumnSource>,
    select_aliases: &HashSet<String>,
    cte_cols: &HashMap<String, Option<HashSet<String>>>,
) -> Result<(), String> {
    match factor {
        TableFactor::Derived { subquery, .. } => validate_columns_in_query(
            subquery,
            policy,
            in_scope_ctes,
            outer_sources,
            visible_aliases,
            cte_cols,
        ),
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => validate_columns_in_twj(
            table_with_joins,
            policy,
            in_scope_ctes,
            own_sources,
            outer_sources,
            visible_aliases,
            select_aliases,
            cte_cols,
        ),
        _ => Ok(()),
    }
}

struct ColumnExprVisitor<'a> {
    depth: usize,
    policy: &'a ColumnPolicyCtx<'a>,
    in_scope_ctes: &'a HashSet<String>,
    own_sources: &'a [ColumnSource],
    outer_sources: &'a [ColumnSource],
    visible_aliases: &'a HashMap<String, ColumnSource>,
    select_aliases: &'a HashSet<String>,
    cte_cols: &'a HashMap<String, Option<HashSet<String>>>,
    allow_select_aliases: bool,
}

impl ColumnExprVisitor<'_> {
    fn check_qualified_col(&self, qual_raw: &str, col_raw: &str) -> Result<(), String> {
        let q_upper = qual_raw.to_ascii_uppercase();
        let col_upper = col_raw.to_ascii_uppercase();
        let target = self
            .visible_aliases
            .get(&q_upper)
            .or_else(|| {
                self.own_sources
                    .iter()
                    .find(|s| s.bare_table_upper.as_deref() == Some(q_upper.as_str()))
            })
            .or_else(|| {
                self.outer_sources
                    .iter()
                    .find(|s| s.bare_table_upper.as_deref() == Some(q_upper.as_str()))
            });
        if let Some(t) = target {
            if let Some(disallowed) = &t.disallowed
                && disallowed.contains(&col_upper)
            {
                return Err(format!(
                    "Column '{col_raw}' is not exposed on table '{}'",
                    t.raw_name
                ));
            }
            if let Some(allowed) = &t.allowed
                && t.is_restricted
                && !allowed.contains(&col_upper)
            {
                return Err(format!(
                    "Column '{col_raw}' is not in the allowed columns list for table '{}'",
                    t.raw_name
                ));
            }
        }
        Ok(())
    }

    fn check_bare_col(&self, col_raw: &str) -> Result<(), String> {
        let col_upper = col_raw.to_ascii_uppercase();
        if self.allow_select_aliases && self.select_aliases.contains(&col_upper) {
            return Ok(());
        }

        // 1. Check explicit per-table disallowed columns.
        if let Some(hit) = self.own_sources.iter().find(|s| {
            s.disallowed
                .as_ref()
                .is_some_and(|d| d.contains(&col_upper))
        }) {
            return Err(format!(
                "Column '{col_raw}' is not exposed on table '{}'",
                hit.raw_name
            ));
        }

        let shadowed_by_own = self
            .own_sources
            .iter()
            .any(|s| s.allowed.as_ref().is_some_and(|a| a.contains(&col_upper)));
        if !shadowed_by_own
            && let Some(hit) = self.outer_sources.iter().find(|s| {
                s.disallowed
                    .as_ref()
                    .is_some_and(|d| d.contains(&col_upper))
            })
        {
            return Err(format!(
                "Column '{col_raw}' is not exposed on table '{}'",
                hit.raw_name
            ));
        }

        // 2. Check per-table allowed columns.
        let any_own_restricted_allow = self
            .own_sources
            .iter()
            .any(|s| s.is_restricted && s.allowed.is_some());
        if any_own_restricted_allow {
            let all_own_known = self.own_sources.iter().all(|s| s.allowed.is_some());
            if all_own_known && !shadowed_by_own {
                // Might be a correlated reference to an outer source.
                let matched_outer = self
                    .outer_sources
                    .iter()
                    .any(|s| s.allowed.as_ref().is_none_or(|a| a.contains(&col_upper)));
                if self.outer_sources.is_empty() || !matched_outer {
                    let tbl_name = self
                        .own_sources
                        .iter()
                        .find(|s| s.is_restricted && s.allowed.is_some())
                        .map_or("query", |s| s.raw_name.as_str());
                    return Err(format!(
                        "Column '{col_raw}' is not in the allowed columns list for table '{tbl_name}'"
                    ));
                }
            }
        }

        Ok(())
    }
}

impl Visitor for ColumnExprVisitor<'_> {
    type Break = String;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        let should_validate = self.depth == 0;
        self.depth += 1;
        if should_validate {
            let mut combined_outer = self.own_sources.to_vec();
            combined_outer.extend(self.outer_sources.iter().cloned());
            if let Err(reason) = validate_columns_in_query(
                query,
                self.policy,
                self.in_scope_ctes,
                &combined_outer,
                self.visible_aliases,
                self.cte_cols,
            ) {
                return ControlFlow::Break(reason);
            }
        }
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth = self.depth.saturating_sub(1);
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        if self.depth > 0 {
            return ControlFlow::Continue(());
        }
        match expr {
            Expr::Identifier(ident) => {
                if let Err(reason) = self.check_bare_col(&ident.value) {
                    return ControlFlow::Break(reason);
                }
            }
            Expr::CompoundIdentifier(idents) if idents.len() >= 2 => {
                let qual = &idents[idents.len() - 2].value;
                let col = &idents[idents.len() - 1].value;
                if let Err(reason) = self.check_qualified_col(qual, col) {
                    return ControlFlow::Break(reason);
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_columns_in_node<T: Visit>(
    node: &T,
    policy: &ColumnPolicyCtx<'_>,
    in_scope_ctes: &HashSet<String>,
    own_sources: &[ColumnSource],
    outer_sources: &[ColumnSource],
    visible_aliases: &HashMap<String, ColumnSource>,
    select_aliases: &HashSet<String>,
    cte_cols: &HashMap<String, Option<HashSet<String>>>,
    allow_select_aliases: bool,
) -> Result<(), String> {
    let mut visitor = ColumnExprVisitor {
        depth: 0,
        policy,
        in_scope_ctes,
        own_sources,
        outer_sources,
        visible_aliases,
        select_aliases,
        cte_cols,
        allow_select_aliases,
    };
    match node.visit(&mut visitor) {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(reason) => Err(reason),
    }
}

/// Clamps any numeric `LIMIT` / `FETCH FIRST` / `TOP` across all queries in the AST to
/// `max_limit`, and rejects non-literal/unbounded limits when `max_limit` is configured.
struct LimitClamper {
    max_limit: u64,
}

impl VisitorMut for LimitClamper {
    type Break = String;

    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        if let Some(limit_clause) = &mut query.limit_clause {
            match limit_clause {
                LimitClause::LimitOffset {
                    limit: Some(limit_expr),
                    ..
                } => match extract_u64_literal(limit_expr) {
                    Some(n) if n > self.max_limit => {
                        *limit_expr = u64_literal_expr(self.max_limit);
                    }
                    Some(_) => {}
                    None => {
                        return ControlFlow::Break(format!(
                            "Non-literal or unbounded LIMIT is not allowed when max_limit ({}) is configured",
                            self.max_limit
                        ));
                    }
                },
                LimitClause::LimitOffset { limit: None, .. } => {}
                LimitClause::OffsetCommaLimit { limit, .. } => match extract_u64_literal(limit) {
                    Some(n) if n > self.max_limit => {
                        *limit = u64_literal_expr(self.max_limit);
                    }
                    Some(_) => {}
                    None => {
                        return ControlFlow::Break(format!(
                            "Non-literal or unbounded LIMIT is not allowed when max_limit ({}) is configured",
                            self.max_limit
                        ));
                    }
                },
            }
        }
        if let Some(fetch) = &mut query.fetch
            && let Some(qty) = &mut fetch.quantity
        {
            match extract_u64_literal(qty) {
                Some(n) if n > self.max_limit => {
                    *qty = u64_literal_expr(self.max_limit);
                }
                Some(_) => {}
                None => {
                    return ControlFlow::Break(format!(
                        "Non-literal or unbounded FETCH quantity is not allowed when max_limit ({}) is configured",
                        self.max_limit
                    ));
                }
            }
        }
        if let SetExpr::Select(select) = query.body.as_mut()
            && let Some(top) = &mut select.top
            && let Some(qty) = &mut top.quantity
        {
            let val = match qty {
                TopQuantity::Constant(n) => Some(*n),
                TopQuantity::Expr(expr) => extract_u64_literal(expr),
            };
            match val {
                Some(n) if n > self.max_limit => {
                    *qty = TopQuantity::Constant(self.max_limit);
                }
                Some(_) => {}
                None => {
                    return ControlFlow::Break(format!(
                        "Non-literal or unbounded TOP quantity is not allowed when max_limit ({}) is configured",
                        self.max_limit
                    ));
                }
            }
        }
        ControlFlow::Continue(())
    }
}

fn read_outer_limit(query: &Query) -> Option<u64> {
    if let Some(limit_clause) = &query.limit_clause {
        match limit_clause {
            LimitClause::LimitOffset {
                limit: Some(expr), ..
            } => return extract_u64_literal(expr),
            LimitClause::OffsetCommaLimit { limit, .. } => return extract_u64_literal(limit),
            LimitClause::LimitOffset { limit: None, .. } => {}
        }
    }
    if let Some(fetch) = &query.fetch
        && let Some(qty) = &fetch.quantity
    {
        return extract_u64_literal(qty);
    }
    if let SetExpr::Select(select) = query.body.as_ref()
        && let Some(top) = &select.top
        && let Some(qty) = &top.quantity
    {
        return match qty {
            TopQuantity::Constant(n) => Some(*n),
            TopQuantity::Expr(expr) => extract_u64_literal(expr),
        };
    }
    None
}

fn has_outer_limit_clause(query: &Query) -> bool {
    let has_limit_clause = matches!(
        &query.limit_clause,
        Some(LimitClause::LimitOffset { limit: Some(_), .. })
            | Some(LimitClause::OffsetCommaLimit { .. })
    );
    let has_fetch = query.fetch.as_ref().is_some_and(|f| f.quantity.is_some());
    let has_top = matches!(
        query.body.as_ref(),
        SetExpr::Select(select) if select.top.as_ref().is_some_and(|t| t.quantity.is_some())
    );
    has_limit_clause || has_fetch || has_top
}

/// Validate and canonically rewrite a single read-only `SELECT` SQL query according to `opts`.
///
/// Enforces:
/// - Single `SELECT` statement (no DML/DDL/`SELECT ... INTO`/locking/comments/backslash escapes).
/// - Scope-aware table allowlist (local CTEs permitted) and blocked system schemas.
/// - Optional per-table column allowlist (`allowed_columns`) and denylist (`disallowed_columns`),
///   including blocking `SELECT *` / `alias.*` on column-restricted tables.
/// - Optional full-AST function allowlist (`allowed_functions`), walking subqueries, `CASE`,
///   `HAVING`, `ORDER BY`, and SQL syntax functions (`CAST`, `SUBSTRING`, `TRIM`, etc.).
/// - Blocked HANA special registers (`blocked_registers`, defaulting to
///   [`default_blocked_registers`]), catching both bare identifiers (`SYSTEM_USER`) and
///   niladic function syntax (`CURRENT_USER`, `SESSION_USER`).
/// - Subquery toggle (`allow_subqueries`).
/// - `max_limit` / `default_limit` clamping and outer `LIMIT` injection.
/// - Re-emits `canonical_sql` directly from the validated `sqlparser` AST (never raw input).
#[must_use]
pub fn validate_and_rewrite_select_sql(sql: &str, opts: &SqlRewriteOptions) -> SqlRewriteResult {
    if sql.trim().is_empty() {
        return SqlRewriteResult::reject("SQL input is empty");
    }
    if let Some(max_len) = opts.max_length
        && sql.len() > max_len
    {
        return SqlRewriteResult::reject(format!(
            "SQL length {} exceeds maximum allowed length of {max_len}",
            sql.len()
        ));
    }
    if sql.contains("--") || sql.contains("/*") {
        return SqlRewriteResult::reject("SQL comments are not allowed");
    }
    if let Err(reason) = check_no_backslash_in_single_quotes(sql) {
        return SqlRewriteResult::reject(reason);
    }

    let dialect = GenericDialect {};
    let mut statements = match Parser::parse_sql(&dialect, sql) {
        Ok(stmts) => stmts,
        Err(err) => return SqlRewriteResult::reject(format!("SQL parse error: {err}")),
    };

    if statements.is_empty() {
        return SqlRewriteResult::reject("SQL input contains no statements");
    }
    if statements.len() > 1 {
        return SqlRewriteResult::reject(format!(
            "Only a single SQL statement is allowed; found {} statements",
            statements.len()
        ));
    }

    let mut query = match statements.pop().expect("len == 1") {
        Statement::Query(query) => query,
        other => {
            return SqlRewriteResult::reject(format!(
                "Only read-only SELECT queries are allowed; found disallowed statement: {}",
                statement_kind_label(&other)
            ));
        }
    };

    // Build base structural validation config (disable hard rejection on max_limit here
    // because validate_and_rewrite_select_sql CLAMPS numeric limits to max_limit instead).
    let blocked_schemas: HashSet<String> = match &opts.blocked_schemas {
        Some(list) => list
            .iter()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect(),
        None => default_blocked_schemas(),
    };
    let guard_cfg = SqlGuardConfig {
        allowed_tables: opts
            .allowed_tables
            .as_ref()
            .map(|v| v.iter().cloned().collect()),
        blocked_schemas,
        max_limit: None,
        allow_subqueries: opts.allow_subqueries,
    };

    let mut ctx = ValidationCtx::from_config(&guard_cfg);
    let root_ctes = HashSet::new();
    if let Err(reason) = validate_query(&query, &mut ctx, &root_ctes, true, false) {
        return SqlRewriteResult {
            allowed: false,
            reason: Some(reason),
            canonical_sql: None,
            tables_referenced: ctx.tables_referenced,
            selected_columns: Vec::new(),
            has_limit: ctx.has_limit,
            applied_limit: None,
        };
    }

    // Walk full AST expressions for blocked special registers & function allowlist.
    let allowed_functions_upper: Option<HashSet<String>> =
        opts.allowed_functions.as_ref().map(|v| {
            v.iter()
                .map(|f| f.trim().to_ascii_uppercase())
                .filter(|f| !f.is_empty())
                .collect()
        });
    let blocked_registers_upper: HashSet<String> = match &opts.blocked_registers {
        Some(list) => list
            .iter()
            .map(|r| r.trim().to_ascii_uppercase())
            .filter(|r| !r.is_empty())
            .collect(),
        None => default_blocked_registers(),
    };
    let mut expr_visitor = ExprPolicyVisitor {
        allowed_functions: allowed_functions_upper.as_ref(),
        blocked_registers: &blocked_registers_upper,
    };
    if let ControlFlow::Break(reason) = query.visit(&mut expr_visitor) {
        return SqlRewriteResult {
            allowed: false,
            reason: Some(reason),
            canonical_sql: None,
            tables_referenced: ctx.tables_referenced,
            selected_columns: Vec::new(),
            has_limit: ctx.has_limit,
            applied_limit: None,
        };
    }

    // Enforce per-table column allowlist / denylist if configured.
    let allowed_col_map = normalize_col_map(&opts.allowed_columns);
    let disallowed_col_map = normalize_col_map(&opts.disallowed_columns);
    if allowed_col_map.is_some() || disallowed_col_map.is_some() {
        let col_policy = ColumnPolicyCtx {
            allowed_map: allowed_col_map.as_ref(),
            disallowed_map: disallowed_col_map.as_ref(),
        };
        if let Err(reason) = validate_columns_in_query(
            &query,
            &col_policy,
            &HashSet::new(),
            &[],
            &HashMap::new(),
            &HashMap::new(),
        ) {
            return SqlRewriteResult {
                allowed: false,
                reason: Some(reason),
                canonical_sql: None,
                tables_referenced: ctx.tables_referenced,
                selected_columns: Vec::new(),
                has_limit: ctx.has_limit,
                applied_limit: None,
            };
        }
    }

    // Clamp existing limits across the AST to max_limit (rejecting non-literal limits).
    if let Some(max_limit) = opts.max_limit {
        let mut clamper = LimitClamper { max_limit };
        if let ControlFlow::Break(reason) = VisitMut::visit(&mut query, &mut clamper) {
            return SqlRewriteResult {
                allowed: false,
                reason: Some(reason),
                canonical_sql: None,
                tables_referenced: ctx.tables_referenced,
                selected_columns: Vec::new(),
                has_limit: ctx.has_limit,
                applied_limit: None,
            };
        }
    }

    // Inject outer LIMIT when absent and default_limit or max_limit is configured.
    if !has_outer_limit_clause(&query) {
        let inject = match (opts.default_limit, opts.max_limit) {
            (Some(def), Some(max)) => Some(def.min(max)),
            (Some(def), None) => Some(def),
            (None, Some(max)) => Some(max),
            (None, None) => None,
        };
        if let Some(limit_val) = inject {
            match &mut query.limit_clause {
                Some(LimitClause::LimitOffset { limit, .. }) => {
                    *limit = Some(u64_literal_expr(limit_val));
                }
                _ => {
                    query.limit_clause = Some(LimitClause::LimitOffset {
                        limit: Some(u64_literal_expr(limit_val)),
                        offset: None,
                        limit_by: Vec::new(),
                    });
                }
            }
        }
    }

    let selected_columns = extract_selected_columns(&query);
    let has_limit = has_outer_limit_clause(&query);
    let applied_limit = read_outer_limit(&query);
    let canonical_sql = Statement::Query(query).to_string();

    SqlRewriteResult {
        allowed: true,
        reason: None,
        canonical_sql: Some(canonical_sql),
        tables_referenced: ctx.tables_referenced,
        selected_columns,
        has_limit,
        applied_limit,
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

    #[test]
    fn rewrite_rejects_comments_and_backslash_escapes() {
        let opts = SqlRewriteOptions::default();

        let line_comment = validate_and_rewrite_select_sql("SELECT id FROM t -- evil", &opts);
        assert!(!line_comment.allowed);
        assert!(line_comment.canonical_sql.is_none());
        assert!(
            line_comment
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("comments"))
        );

        let block_comment = validate_and_rewrite_select_sql("SELECT /* evil */ id FROM t", &opts);
        assert!(!block_comment.allowed);

        let backslash =
            validate_and_rewrite_select_sql(r"SELECT id FROM t WHERE name = 'a\'b'", &opts);
        assert!(!backslash.allowed);
        assert!(
            backslash
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("Backslash"))
        );
    }

    #[test]
    fn rewrite_enforces_function_allowlist_across_entire_ast() {
        let opts = SqlRewriteOptions {
            allowed_tables: Some(vec!["tutorials".into(), "completions".into()]),
            allowed_functions: Some(default_allowed_functions().into_iter().collect()),
            ..SqlRewriteOptions::default()
        };

        let ok = validate_and_rewrite_select_sql(
            "SELECT UPPER(slug) AS s, COUNT(*) AS cnt, CAST(id AS VARCHAR) AS id_str \
             FROM tutorials \
             WHERE SUBSTRING(slug, 1, 3) = 'cap' \
             GROUP BY slug, id \
             HAVING COUNT(*) > 0 \
             ORDER BY LOWER(slug)",
            &opts,
        );
        assert!(ok.allowed, "expected valid functions to pass: {ok:?}");
        assert!(ok.canonical_sql.is_some());
        assert_eq!(ok.selected_columns, vec!["s", "cnt", "id_str"]);

        // Disallowed function in projection
        let bad_proj =
            validate_and_rewrite_select_sql("SELECT os_command('id') FROM tutorials", &opts);
        assert!(!bad_proj.allowed);
        assert!(bad_proj.canonical_sql.is_none());
        assert!(
            bad_proj
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("OS_COMMAND"))
        );

        // Disallowed function hidden inside CASE / HAVING / ORDER BY / subquery
        for bad_sql in [
            "SELECT CASE WHEN evil_fn(id) = 1 THEN 'a' ELSE 'b' END FROM tutorials",
            "SELECT slug FROM tutorials GROUP BY slug HAVING evil_agg(slug) > 1",
            "SELECT slug FROM tutorials ORDER BY evil_order(slug)",
            "SELECT slug FROM tutorials WHERE id IN (SELECT sleep(5) FROM completions)",
        ] {
            let res = validate_and_rewrite_select_sql(bad_sql, &opts);
            assert!(
                !res.allowed,
                "expected disallowed function rejection for: {bad_sql}"
            );
            assert!(res.canonical_sql.is_none());
        }
    }

    #[test]
    fn rewrite_blocks_hana_special_registers_as_bare_identifiers_and_functions() {
        let opts = SqlRewriteOptions {
            allowed_tables: Some(vec!["Users".into()]),
            allowed_functions: Some(default_allowed_functions().into_iter().collect()),
            ..SqlRewriteOptions::default()
        };

        for sql in [
            "SELECT SYSTEM_USER FROM Users",
            r#"SELECT "SYSTEM_USER" FROM Users"#,
            "SELECT CURRENT_USER FROM Users",
            "SELECT SESSION_USER FROM Users",
            "SELECT CURRENT_SCHEMA FROM Users",
            "SELECT SYSUUID FROM Users",
            "SELECT id FROM Users WHERE name = SYSTEM_USER",
            "SELECT id FROM Users WHERE id IN (SELECT CURRENT_CONNECTION FROM Users)",
        ] {
            let res = validate_and_rewrite_select_sql(sql, &opts);
            assert!(!res.allowed, "expected register block for: {sql}");
            assert!(res.canonical_sql.is_none());
            assert!(
                res.reason
                    .as_deref()
                    .is_some_and(|r| r.contains("blocked special register")),
                "unexpected reason for {sql}: {:?}",
                res.reason
            );
        }

        // Calling CURRENT_DATE() as an explicit allowlisted function is permitted
        let date_ok =
            validate_and_rewrite_select_sql("SELECT CURRENT_DATE() AS d FROM Users", &opts);
        assert!(date_ok.allowed, "CURRENT_DATE() should pass: {date_ok:?}");
    }

    #[test]
    fn rewrite_enforces_per_table_column_allowlist_and_blocks_select_star() {
        let mut allowed_cols = HashMap::new();
        allowed_cols.insert(
            "Users".to_string(),
            vec!["id".to_string(), "country".to_string()],
        );
        let opts = SqlRewriteOptions {
            allowed_tables: Some(vec!["Users".into(), "Completions".into()]),
            allowed_columns: Some(allowed_cols),
            ..SqlRewriteOptions::default()
        };

        let ok = validate_and_rewrite_select_sql(
            "SELECT u.id, u.country, COUNT(*) AS cnt FROM Users u GROUP BY u.id, u.country ORDER BY cnt DESC",
            &opts,
        );
        assert!(ok.allowed, "allowed columns + COUNT(*) should pass: {ok:?}");

        let star_blocked = validate_and_rewrite_select_sql("SELECT * FROM Users", &opts);
        assert!(!star_blocked.allowed);
        assert!(
            star_blocked
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("SELECT *"))
        );

        let qual_star_blocked = validate_and_rewrite_select_sql("SELECT u.* FROM Users u", &opts);
        assert!(!qual_star_blocked.allowed);

        let bare_secret = validate_and_rewrite_select_sql("SELECT email FROM Users", &opts);
        assert!(!bare_secret.allowed);
        assert!(
            bare_secret
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("email"))
        );

        let qual_secret = validate_and_rewrite_select_sql(
            "SELECT u.id FROM Users u WHERE u.email = 'a@b'",
            &opts,
        );
        assert!(!qual_secret.allowed);
    }

    #[test]
    fn rewrite_clamps_excessive_limit_and_injects_default_limit() {
        let opts = SqlRewriteOptions {
            allowed_tables: Some(vec!["tutorials".into()]),
            max_limit: Some(500),
            default_limit: Some(100),
            ..SqlRewriteOptions::default()
        };

        // Absent LIMIT -> injects default_limit (100)
        let injected = validate_and_rewrite_select_sql("SELECT slug FROM tutorials", &opts);
        assert!(injected.allowed, "{injected:?}");
        assert!(injected.has_limit);
        assert_eq!(injected.applied_limit, Some(100));
        let sql_str = injected.canonical_sql.as_deref().unwrap();
        assert!(
            sql_str.contains("LIMIT 100"),
            "expected injected LIMIT 100 in: {sql_str}"
        );

        // Excessive LIMIT 9999 -> clamped to max_limit (500)
        let clamped =
            validate_and_rewrite_select_sql("SELECT slug FROM tutorials LIMIT 9999", &opts);
        assert!(clamped.allowed, "{clamped:?}");
        assert_eq!(clamped.applied_limit, Some(500));
        let clamped_sql = clamped.canonical_sql.as_deref().unwrap();
        assert!(
            clamped_sql.contains("LIMIT 500"),
            "expected clamped LIMIT 500 in: {clamped_sql}"
        );
        assert!(!clamped_sql.contains("9999"));

        // Existing LIMIT below cap -> preserved
        let kept = validate_and_rewrite_select_sql("SELECT slug FROM tutorials LIMIT 25", &opts);
        assert!(kept.allowed);
        assert_eq!(kept.applied_limit, Some(25));

        // OFFSET without LIMIT -> LIMIT injected cleanly alongside OFFSET
        let with_offset =
            validate_and_rewrite_select_sql("SELECT slug FROM tutorials OFFSET 10", &opts);
        assert!(with_offset.allowed, "{with_offset:?}");
        assert_eq!(with_offset.applied_limit, Some(100));
        let off_sql = with_offset.canonical_sql.as_deref().unwrap();
        assert!(off_sql.contains("LIMIT 100") && off_sql.contains("OFFSET 10"));
    }
}
