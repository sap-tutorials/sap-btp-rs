//! Pluggable [`BlobStore`] trait, SAP HANA [`HanaBlobStore`] implementation,
//! [`InMemoryBlobStore`] for tests/benchmarks, and strict SQL identifier validation.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use sap_hdbhelper_pool::HanaPool;
use sap_hdbhelper_pool::hdbconnect_async::{HdbValue, Row};

use crate::config::BlobRouteConfig;
use crate::error::{CapEdgeError, Result};

/// Maximum length allowed for a single SAP HANA SQL identifier.
pub const MAX_SQL_IDENTIFIER_LEN: usize = 128;

/// Boxed future returned by [`BlobStore::fetch`].
pub type BlobFuture<'a> = Pin<Box<dyn Future<Output = Result<BlobLookup>> + Send + 'a>>;

/// Result of a [`BlobStore::fetch`] lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobLookup {
    /// BLOB found and eligible for public edge serving and off-heap caching.
    Hit(StoredBlob),
    /// No BLOB row found in primary (or fallback) table; fall through to CAP `cds-serve`.
    Miss,
    /// Row exists, but its visibility value matches `bypass_visibility_values`
    /// (e.g. `ROLE_GATED`); MUST NOT be cached publicly and MUST forward directly to CAP.
    BypassToUpstream,
}

/// A BLOB entry loaded from a [`BlobStore`] and stored in the off-heap coherence cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlob {
    /// Raw payload bytes (gzip-compressed when `is_gzipped` is `true`).
    pub bytes: Bytes,
    /// Stable content hash used for strong `ETag` and `If-None-Match` (`304`) checks.
    pub content_hash: String,
    /// MIME media type (e.g. `"text/html"`, `"application/json"`).
    pub mime_type: String,
    /// Whether `bytes` are already gzip-compressed.
    pub is_gzipped: bool,
    /// Origin label surfaced via `X-Content-Source` on DB cache misses (e.g. `"rust-edge-db"`).
    pub source_label: &'static str,
}

/// Pluggable asynchronous storage backend for CAP edge BLOB fast-path routes.
pub trait BlobStore: Send + Sync {
    /// Fetch a BLOB for `route` and canonical `key`.
    ///
    /// Returning [`BlobLookup::Miss`] signals a soft miss so the edge falls through cleanly
    /// to CAP `cds-serve` (for custom 404 pages, slug-rename redirects, or SSR).
    /// Returning [`BlobLookup::BypassToUpstream`] signals restricted / role-gated content that
    /// must never enter the public edge cache and must be forwarded directly to CAP `cds-serve`.
    fn fetch<'a>(&'a self, route: &'a BlobRouteConfig, key: &'a str) -> BlobFuture<'a>;
}

/// Validate a single SQL column or unqualified identifier against strict allowlist rules.
///
/// Permits only `^[A-Za-z_][A-Za-z0-9_]{0,127}$` — rejecting whitespace, quotes, semicolons,
/// comments, wildcards, and SQL injection payloads.
pub fn validate_sql_identifier(kind: &'static str, ident: &str) -> Result<()> {
    if ident.is_empty() || ident.len() > MAX_SQL_IDENTIFIER_LEN {
        return Err(CapEdgeError::InvalidSqlIdentifier {
            kind,
            value: ident.to_string(),
        });
    }

    let mut bytes = ident.bytes();
    let Some(first) = bytes.next() else {
        return Err(CapEdgeError::InvalidSqlIdentifier {
            kind,
            value: ident.to_string(),
        });
    };

    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(CapEdgeError::InvalidSqlIdentifier {
            kind,
            value: ident.to_string(),
        });
    }

    if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(CapEdgeError::InvalidSqlIdentifier {
            kind,
            value: ident.to_string(),
        });
    }

    Ok(())
}

/// Validate a table identifier, permitting either `"TABLE"` or `"SCHEMA.TABLE"`.
pub fn validate_table_identifier(kind: &'static str, table: &str) -> Result<()> {
    if table.is_empty() {
        return Err(CapEdgeError::InvalidSqlIdentifier {
            kind,
            value: table.to_string(),
        });
    }

    let parts: Vec<&str> = table.split('.').collect();
    if parts.is_empty() || parts.len() > 2 {
        return Err(CapEdgeError::InvalidSqlIdentifier {
            kind,
            value: table.to_string(),
        });
    }

    for part in parts {
        validate_sql_identifier(kind, part)?;
    }

    Ok(())
}

/// Validate and double-quote a single SQL identifier (with defense-in-depth `"` escaping).
pub fn quote_sql_identifier(kind: &'static str, ident: &str) -> Result<String> {
    validate_sql_identifier(kind, ident)?;
    Ok(format!("\"{}\"", ident.replace('"', "\"\"")))
}

/// Validate and double-quote a table identifier (`"TABLE"` or `"SCHEMA"."TABLE"`).
pub fn quote_table_identifier(kind: &'static str, table: &str) -> Result<String> {
    validate_table_identifier(kind, table)?;
    let quoted = table
        .split('.')
        .map(|part| format!("\"{}\"", part.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(".");
    Ok(quoted)
}

/// SAP HANA [`BlobStore`] wrapping [`sap_hdbhelper_pool::HanaPool`].
///
/// Uses a single-roundtrip `SELECT TOP 1` query (with an optional single-roundtrip
/// `LEFT JOIN` against `visibility_table` when configured) and materializes the
/// async BLOB stream directly into `Bytes` without intermediate JSON conversion.
///
/// Supports seamless primary `table` → optional `fallback_table` resolution.
#[derive(Clone)]
pub struct HanaBlobStore {
    pool: HanaPool,
}

impl HanaBlobStore {
    /// Wrap an existing [`HanaPool`].
    #[must_use]
    pub fn new(pool: HanaPool) -> Self {
        Self { pool }
    }

    /// Borrow the underlying [`HanaPool`].
    #[must_use]
    pub fn pool(&self) -> &HanaPool {
        &self.pool
    }

    /// Build the single-roundtrip HANA SQL query for fetching a BLOB (with optional visibility `LEFT JOIN`).
    pub(crate) fn build_fetch_sql(
        table: &str,
        route: &BlobRouteConfig,
        key: &str,
        order_by_column: Option<&str>,
    ) -> Result<String> {
        let q_table = quote_table_identifier("table", table)?;
        let q_key = quote_sql_identifier("key_column", &route.key_column)?;
        let q_hash = quote_sql_identifier("hash_column", &route.hash_column)?;
        let q_mime = quote_sql_identifier("mime_column", &route.mime_column)?;
        let q_blob = quote_sql_identifier("blob_column", &route.blob_column)?;

        if key.contains('\0') {
            return Err(CapEdgeError::InvalidSqlIdentifier {
                kind: "key",
                value: key.to_string(),
            });
        }
        let escaped_key = key.replace('\'', "''");

        let manifest_join = match order_by_column {
            Some(col) => match route.effective_fallback_manifest_table(table) {
                Some(manifest_table) => {
                    let q_order = quote_sql_identifier("fallback_version_column", col)?;
                    let q_manifest =
                        quote_table_identifier("fallback_manifest_table", &manifest_table)?;
                    let q_m_ver = quote_sql_identifier(
                        "fallback_manifest_version_column",
                        &route.fallback_manifest_version_column,
                    )?;
                    let q_m_status = quote_sql_identifier(
                        "fallback_manifest_status_column",
                        &route.fallback_manifest_status_column,
                    )?;
                    if route.fallback_manifest_active_value.contains('\0') {
                        return Err(CapEdgeError::InvalidSqlIdentifier {
                            kind: "fallback_manifest_active_value",
                            value: route.fallback_manifest_active_value.clone(),
                        });
                    }
                    let escaped_active = route.fallback_manifest_active_value.replace('\'', "''");
                    Some(format!(
                        " INNER JOIN {q_manifest} AS m ON m.{q_m_ver} = c.{q_order} AND m.{q_m_status} = '{escaped_active}'"
                    ))
                }
                None => None,
            },
            None => None,
        };

        if let Some(vis_table) = &route.visibility_table {
            let q_vis_table = quote_table_identifier("visibility_table", vis_table)?;
            let q_vis_key =
                quote_sql_identifier("visibility_key_column", &route.visibility_key_column)?;
            let q_vis_col = quote_sql_identifier("visibility_column", &route.visibility_column)?;
            let status_select = match &route.status_column {
                Some(status_col) => {
                    let q_status = quote_sql_identifier("status_column", status_col)?;
                    format!(", v.{q_status}")
                }
                None => String::new(),
            };
            let order_clause = match order_by_column {
                Some(col) => {
                    let q_order = quote_sql_identifier("fallback_version_column", col)?;
                    format!(" ORDER BY c.{q_order} DESC")
                }
                None => String::new(),
            };
            let m_join = manifest_join.as_deref().unwrap_or("");
            return Ok(format!(
                "SELECT TOP 1 c.{q_hash}, c.{q_mime}, c.{q_blob}, v.{q_vis_col}{status_select} \
                 FROM {q_table} AS c{m_join} \
                 LEFT JOIN {q_vis_table} AS v ON v.{q_vis_key} = c.{q_key} \
                 WHERE c.{q_key} = '{escaped_key}'{order_clause}"
            ));
        }

        if let Some(m_join) = manifest_join {
            let order_clause = match order_by_column {
                Some(col) => {
                    let q_order = quote_sql_identifier("fallback_version_column", col)?;
                    format!(" ORDER BY c.{q_order} DESC")
                }
                None => String::new(),
            };
            return Ok(format!(
                "SELECT TOP 1 c.{q_hash}, c.{q_mime}, c.{q_blob} \
                 FROM {q_table} AS c{m_join} \
                 WHERE c.{q_key} = '{escaped_key}'{order_clause}"
            ));
        }

        let order_clause = match order_by_column {
            Some(col) => {
                let q_order = quote_sql_identifier("fallback_version_column", col)?;
                format!(" ORDER BY {q_order} DESC")
            }
            None => String::new(),
        };

        Ok(format!(
            "SELECT TOP 1 {q_hash}, {q_mime}, {q_blob} FROM {q_table} WHERE {q_key} = '{escaped_key}'{order_clause}"
        ))
    }

    async fn fetch_from_table(
        conn: &sap_hdbhelper_pool::PooledHana,
        table: &str,
        route: &BlobRouteConfig,
        key: &str,
        order_by_column: Option<&str>,
    ) -> Result<BlobLookup> {
        let expect_visibility = route.visibility_table.is_some();
        let sql = Self::build_fetch_sql(table, route, key, order_by_column)?;

        // Single-roundtrip fetch: retrieves contentHash, mimeType, the gzipped BLOB, and
        // (when configured) the visibility column in ONE HANA network roundtrip.
        let mut rs = conn
            .connection()
            .query(&sql)
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?;

        let Some(row) = rs
            .next_row()
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?
        else {
            return Ok(BlobLookup::Miss);
        };

        let extracted = extract_combined_row(row, route, expect_visibility).await?;
        drop(rs);

        match extracted {
            ExtractedRow::BypassToUpstream => Ok(BlobLookup::BypassToUpstream),
            ExtractedRow::Blob {
                content_hash,
                mime_type,
                bytes: Some(bytes),
            } => Ok(BlobLookup::Hit(StoredBlob {
                bytes: Bytes::from(bytes),
                content_hash,
                mime_type,
                is_gzipped: route.stored_gzip,
                source_label: "rust-edge-db",
            })),
            ExtractedRow::Blob { bytes: None, .. } => {
                tracing::warn!(
                    table,
                    key,
                    "HANA BLOB column was NULL or empty; treating as soft miss"
                );
                Ok(BlobLookup::Miss)
            }
        }
    }
}

impl BlobStore for HanaBlobStore {
    fn fetch<'a>(&'a self, route: &'a BlobRouteConfig, key: &'a str) -> BlobFuture<'a> {
        Box::pin(async move {
            route.validate_identifiers()?;
            let conn = self.pool.get().await?;

            match Self::fetch_from_table(&conn, &route.table, route, key, None).await? {
                BlobLookup::Hit(blob) => return Ok(BlobLookup::Hit(blob)),
                BlobLookup::BypassToUpstream => return Ok(BlobLookup::BypassToUpstream),
                BlobLookup::Miss => {}
            }

            if let Some(fallback_table) = &route.fallback_table {
                return Self::fetch_from_table(
                    &conn,
                    fallback_table,
                    route,
                    key,
                    route.fallback_version_column.as_deref(),
                )
                .await;
            }

            Ok(BlobLookup::Miss)
        })
    }
}

enum ExtractedRow {
    BypassToUpstream,
    Blob {
        content_hash: String,
        mime_type: String,
        bytes: Option<Vec<u8>>,
    },
}

async fn extract_combined_row(
    row: Row,
    route: &BlobRouteConfig,
    expect_visibility: bool,
) -> Result<ExtractedRow> {
    let mut iter = row.into_iter();
    let hash_val = iter
        .next()
        .ok_or_else(|| CapEdgeError::Database("BLOB query returned fewer than 3 columns".into()))?;
    let mime_val = iter
        .next()
        .ok_or_else(|| CapEdgeError::Database("BLOB query returned fewer than 3 columns".into()))?;
    let blob_val = iter
        .next()
        .ok_or_else(|| CapEdgeError::Database("BLOB query returned fewer than 3 columns".into()))?;

    if expect_visibility {
        let vis_val = iter.next().ok_or_else(|| {
            CapEdgeError::Database(
                "visibility-guarded BLOB query returned fewer than 4 columns".into(),
            )
        })?;
        let visibility = hdb_value_to_string(vis_val).await?;
        if route.should_bypass_visibility(visibility.as_deref()) {
            return Ok(ExtractedRow::BypassToUpstream);
        }
        if route.status_column.is_some() {
            let status_val = iter.next().ok_or_else(|| {
                CapEdgeError::Database(
                    "status-guarded BLOB query returned fewer than 5 columns".into(),
                )
            })?;
            let status = hdb_value_to_string(status_val).await?;
            if route.should_bypass_status(status.as_deref()) {
                return Ok(ExtractedRow::BypassToUpstream);
            }
        }
    }

    let content_hash = hdb_value_to_string(hash_val).await?.unwrap_or_default();
    let mime_type = hdb_value_to_string(mime_val)
        .await?
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let bytes = hdb_value_to_blob(blob_val).await?;

    Ok(ExtractedRow::Blob {
        content_hash,
        mime_type,
        bytes,
    })
}

async fn hdb_value_to_blob(val: HdbValue<'_>) -> Result<Option<Vec<u8>>> {
    let bytes = match val {
        HdbValue::NULL => return Ok(None),
        HdbValue::ASYNC_BLOB(blob) => blob
            .into_bytes()
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?,
        HdbValue::BINARY(bytes) | HdbValue::DBSTRING(bytes) => bytes,
        HdbValue::STRING(s) => s.into_bytes(),
        HdbValue::STR(s) => s.as_bytes().to_vec(),
        HdbValue::ASYNC_CLOB(clob) => clob
            .into_string()
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?
            .into_bytes(),
        HdbValue::ASYNC_NCLOB(nclob) => nclob
            .into_string()
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?
            .into_bytes(),
        other => {
            return Err(CapEdgeError::Database(format!(
                "unexpected HANA BLOB column type: {other:?}"
            )));
        }
    };

    if bytes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(bytes))
    }
}

pub(crate) async fn hdb_value_to_string(val: HdbValue<'_>) -> Result<Option<String>> {
    match val {
        HdbValue::NULL => Ok(None),
        HdbValue::STRING(s) => Ok(Some(s)),
        HdbValue::STR(s) => Ok(Some(s.to_string())),
        HdbValue::DBSTRING(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        HdbValue::ASYNC_CLOB(clob) => clob
            .into_string()
            .await
            .map(Some)
            .map_err(|e| CapEdgeError::Database(e.to_string())),
        HdbValue::ASYNC_NCLOB(nclob) => nclob
            .into_string()
            .await
            .map(Some)
            .map_err(|e| CapEdgeError::Database(e.to_string())),
        other => Ok(Some(format!("{other}"))),
    }
}

#[derive(Debug, Clone)]
struct InMemoryEntry {
    blob: StoredBlob,
    visibility: Option<String>,
    status: Option<String>,
}

/// Thread-safe in-memory [`BlobStore`] keyed by `(table, key)`.
///
/// Ideal for deterministic offline unit tests, local previews, and benchmarks without SAP HANA.
type VersionedEntryMap = HashMap<(String, String), Vec<(i64, InMemoryEntry)>>;

#[derive(Debug, Default, Clone)]
pub struct InMemoryBlobStore {
    entries: Arc<RwLock<HashMap<(String, String), InMemoryEntry>>>,
    versioned_entries: Arc<RwLock<VersionedEntryMap>>,
    manifest_statuses: Arc<RwLock<HashMap<(String, i64), String>>>,
}

impl InMemoryBlobStore {
    /// Create an empty [`InMemoryBlobStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a [`StoredBlob`] into the specified `table` under `key` (unrestricted visibility).
    pub fn insert(&self, table: impl Into<String>, key: impl Into<String>, blob: StoredBlob) {
        if let Ok(mut guard) = self.entries.write() {
            guard.insert(
                (table.into(), key.into()),
                InMemoryEntry {
                    blob,
                    visibility: None,
                    status: None,
                },
            );
        }
    }

    /// Insert a versioned [`StoredBlob`] into a snapshot `table` (such as `ContentFiles`) under `(key, version)`.
    pub fn insert_versioned(
        &self,
        table: impl Into<String>,
        key: impl Into<String>,
        version: i64,
        blob: StoredBlob,
    ) {
        self.insert_versioned_with_metadata(table, key, version, blob, None, None);
    }

    /// Insert a versioned [`StoredBlob`] into a snapshot `table` with optional visibility/status metadata.
    pub fn insert_versioned_with_metadata(
        &self,
        table: impl Into<String>,
        key: impl Into<String>,
        version: i64,
        blob: StoredBlob,
        visibility: Option<String>,
        status: Option<String>,
    ) {
        if let Ok(mut guard) = self.versioned_entries.write() {
            let list = guard.entry((table.into(), key.into())).or_default();
            list.retain(|(v, _)| *v != version);
            list.push((
                version,
                InMemoryEntry {
                    blob,
                    visibility,
                    status,
                },
            ));
        }
    }

    /// Seed a `ContentManifest` lifecycle status (`"ACTIVE"`, `"PUBLISHING"`, `"FAILED"`, `"SUPERSEDED"`)
    /// for `(manifest_table, version)`.
    pub fn set_manifest_status(
        &self,
        manifest_table: impl Into<String>,
        version: i64,
        status: impl Into<String>,
    ) {
        if let Ok(mut guard) = self.manifest_statuses.write() {
            guard.insert((manifest_table.into(), version), status.into());
        }
    }

    /// Insert a [`StoredBlob`] into `table` under `key` along with a visibility metadata value
    /// (e.g. `"ROLE_GATED"`, `"PUBLIC"`) evaluated when `route.visibility_table` is configured.
    pub fn insert_with_visibility(
        &self,
        table: impl Into<String>,
        key: impl Into<String>,
        blob: StoredBlob,
        visibility: impl Into<String>,
    ) {
        self.insert_with_metadata(table, key, blob, Some(visibility.into()), None);
    }

    /// Insert a [`StoredBlob`] into `table` under `key` along with optional visibility and
    /// lifecycle status metadata (e.g. `status = Some("INACTIVE")`).
    pub fn insert_with_metadata(
        &self,
        table: impl Into<String>,
        key: impl Into<String>,
        blob: StoredBlob,
        visibility: Option<String>,
        status: Option<String>,
    ) {
        if let Ok(mut guard) = self.entries.write() {
            guard.insert(
                (table.into(), key.into()),
                InMemoryEntry {
                    blob,
                    visibility,
                    status,
                },
            );
        }
    }

    /// Remove a BLOB entry from `table`.
    pub fn remove(&self, table: &str, key: &str) -> Option<StoredBlob> {
        self.entries
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(&(table.to_string(), key.to_string())))
            .map(|entry| entry.blob)
    }

    /// Return the total number of stored entries across all tables.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Return `true` when no entries are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl BlobStore for InMemoryBlobStore {
    fn fetch<'a>(&'a self, route: &'a BlobRouteConfig, key: &'a str) -> BlobFuture<'a> {
        Box::pin(async move {
            route.validate_identifiers()?;
            let guard = self
                .entries
                .read()
                .map_err(|_| CapEdgeError::Database("in-memory blob store lock poisoned".into()))?;

            if let Some(entry) = guard.get(&(route.table.clone(), key.to_string())) {
                if route.visibility_table.is_some()
                    && (route.should_bypass_visibility(entry.visibility.as_deref())
                        || route.should_bypass_status(entry.status.as_deref()))
                {
                    return Ok(BlobLookup::BypassToUpstream);
                }
                return Ok(BlobLookup::Hit(entry.blob.clone()));
            }

            if let Some(fallback) = &route.fallback_table {
                let ver_guard = self.versioned_entries.read().map_err(|_| {
                    CapEdgeError::Database("in-memory versioned blob store lock poisoned".into())
                })?;
                if let Some(versions) = ver_guard.get(&(fallback.clone(), key.to_string())) {
                    let manifest_guard = self.manifest_statuses.read().map_err(|_| {
                        CapEdgeError::Database("in-memory manifest lock poisoned".into())
                    })?;
                    let required_manifest = route
                        .fallback_version_column
                        .as_ref()
                        .and_then(|_| route.effective_fallback_manifest_table(fallback));

                    let best = versions
                        .iter()
                        .filter(|(version, _)| match &required_manifest {
                            Some(m_table) => manifest_guard
                                .get(&(m_table.clone(), *version))
                                .is_some_and(|st| {
                                    st.eq_ignore_ascii_case(&route.fallback_manifest_active_value)
                                }),
                            None => true,
                        })
                        .max_by_key(|(version, _)| *version);

                    let Some((_, entry)) = best else {
                        return Ok(BlobLookup::Miss);
                    };
                    if route.visibility_table.is_some()
                        && (route.should_bypass_visibility(entry.visibility.as_deref())
                            || route.should_bypass_status(entry.status.as_deref()))
                    {
                        return Ok(BlobLookup::BypassToUpstream);
                    }
                    return Ok(BlobLookup::Hit(entry.blob.clone()));
                }

                if let Some(entry) = guard.get(&(fallback.clone(), key.to_string())) {
                    if route.visibility_table.is_some()
                        && (route.should_bypass_visibility(entry.visibility.as_deref())
                            || route.should_bypass_status(entry.status.as_deref()))
                    {
                        return Ok(BlobLookup::BypassToUpstream);
                    }
                    return Ok(BlobLookup::Hit(entry.blob.clone()));
                }
            }

            Ok(BlobLookup::Miss)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_hana_identifiers() {
        assert_eq!(
            quote_sql_identifier("key_column", "SLUG").unwrap(),
            "\"SLUG\""
        );
        assert_eq!(
            quote_table_identifier("table", "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT").unwrap(),
            "\"COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT\""
        );
        assert_eq!(
            quote_table_identifier("table", "TUTORIALS_SCHEMA.CONTENT_CURRENT").unwrap(),
            "\"TUTORIALS_SCHEMA\".\"CONTENT_CURRENT\""
        );
    }

    #[test]
    fn rejects_injected_sql_identifiers() {
        let bad_inputs = [
            "",
            "123_STARTS_WITH_DIGIT",
            "USERS; DROP TABLE CONTENT--",
            "CONTENT\" OR \"1\"=\"1",
            "COL NAME",
            "A.B.C",
            "TABLE\nDROP",
            "SCHEMA.",
            ".TABLE",
            "CONTENT/*",
            "SLUG' OR '1'='1",
        ];

        for bad in bad_inputs {
            assert!(
                validate_sql_identifier("column", bad).is_err(),
                "expected column validator to reject {bad:?}"
            );
            assert!(
                validate_table_identifier("table", bad).is_err(),
                "expected table validator to reject {bad:?}"
            );
        }

        // Column names must never accept schema dots.
        assert!(validate_sql_identifier("column", "SCHEMA.COL").is_err());

        // Overlong identifiers (>128 chars) must be rejected.
        let too_long = "A".repeat(MAX_SQL_IDENTIFIER_LEN + 1);
        assert!(validate_sql_identifier("column", &too_long).is_err());
    }

    #[test]
    fn builds_single_roundtrip_left_join_sql_for_visibility_table() {
        let mut route = BlobRouteConfig::new(
            "/content/tutorials/",
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
        );
        route.visibility_table = Some("COM_SAP_DEVELOPERS_IMS_TUTORIALS".to_string());

        let sql = HanaBlobStore::build_fetch_sql(
            "COM_SAP_DEVELOPERS_IMS_CONTENTFILES",
            &route,
            "cap-intro",
            Some("VERSION"),
        )
        .unwrap();

        assert_eq!(
            sql,
            "SELECT TOP 1 c.\"CONTENTHASH\", c.\"MIMETYPE\", c.\"CONTENT\", v.\"VISIBILITY\" \
             FROM \"COM_SAP_DEVELOPERS_IMS_CONTENTFILES\" AS c \
             INNER JOIN \"COM_SAP_DEVELOPERS_IMS_CONTENTMANIFEST\" AS m ON m.\"VERSION\" = c.\"VERSION\" AND m.\"STATUS\" = 'ACTIVE' \
             LEFT JOIN \"COM_SAP_DEVELOPERS_IMS_TUTORIALS\" AS v ON v.\"SLUG\" = c.\"SLUG\" \
             WHERE c.\"SLUG\" = 'cap-intro' ORDER BY c.\"VERSION\" DESC"
        );

        // Non-visibility fallback routes (pages, concepts, topics) ALSO join ContentManifest!
        let mut page_route =
            BlobRouteConfig::new("/content/pages/", "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT");
        page_route.fallback_table = Some("COM_SAP_DEVELOPERS_IMS_CONTENTFILES".to_string());
        page_route.fallback_version_column = Some("VERSION".to_string());
        let page_sql = HanaBlobStore::build_fetch_sql(
            "COM_SAP_DEVELOPERS_IMS_CONTENTFILES",
            &page_route,
            "page-index",
            Some("VERSION"),
        )
        .unwrap();
        assert_eq!(
            page_sql,
            "SELECT TOP 1 c.\"CONTENTHASH\", c.\"MIMETYPE\", c.\"CONTENT\" \
             FROM \"COM_SAP_DEVELOPERS_IMS_CONTENTFILES\" AS c \
             INNER JOIN \"COM_SAP_DEVELOPERS_IMS_CONTENTMANIFEST\" AS m ON m.\"VERSION\" = c.\"VERSION\" AND m.\"STATUS\" = 'ACTIVE' \
             WHERE c.\"SLUG\" = 'page-index' ORDER BY c.\"VERSION\" DESC"
        );
    }

    #[tokio::test]
    async fn fallback_never_serves_publishing_or_failed_manifest_versions() {
        let store = InMemoryBlobStore::new();
        let mut route = BlobRouteConfig::new(
            "/content/tutorials/",
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
        );
        route.fallback_table = Some("COM_SAP_DEVELOPERS_IMS_CONTENTFILES".to_string());
        route.fallback_version_column = Some("VERSION".to_string());

        // Existing slug: v1 ACTIVE, v2 PUBLISHING, v3 FAILED -> must serve v1!
        store.set_manifest_status("COM_SAP_DEVELOPERS_IMS_CONTENTMANIFEST", 1, "ACTIVE");
        store.set_manifest_status("COM_SAP_DEVELOPERS_IMS_CONTENTMANIFEST", 2, "PUBLISHING");
        store.set_manifest_status("COM_SAP_DEVELOPERS_IMS_CONTENTMANIFEST", 3, "FAILED");

        for (ver, body) in [
            (1, b"v1-active".as_slice()),
            (2, b"v2-staged"),
            (3, b"v3-failed"),
        ] {
            store.insert_versioned(
                "COM_SAP_DEVELOPERS_IMS_CONTENTFILES",
                "existing-slug",
                ver,
                StoredBlob {
                    bytes: Bytes::copy_from_slice(body),
                    content_hash: format!("h{ver}"),
                    mime_type: "text/html".into(),
                    is_gzipped: false,
                    source_label: "rust-edge-db",
                },
            );
        }

        // Brand-new slug without ContentCurrent row: ONLY exists in v2 PUBLISHING and v3 FAILED -> MUST MISS!
        for (ver, body) in [(2, b"new-staged".as_slice()), (3, b"new-aborted")] {
            store.insert_versioned(
                "COM_SAP_DEVELOPERS_IMS_CONTENTFILES",
                "brand-new-slug",
                ver,
                StoredBlob {
                    bytes: Bytes::copy_from_slice(body),
                    content_hash: format!("nh{ver}"),
                    mime_type: "text/html".into(),
                    is_gzipped: false,
                    source_label: "rust-edge-db",
                },
            );
        }

        let BlobLookup::Hit(hit) = store.fetch(&route, "existing-slug").await.unwrap() else {
            panic!("expected Hit from ACTIVE v1");
        };
        assert_eq!(hit.bytes, Bytes::from_static(b"v1-active"));

        assert_eq!(
            store.fetch(&route, "brand-new-slug").await.unwrap(),
            BlobLookup::Miss,
            "staged/failed new slug without ContentCurrent row must NEVER be served"
        );
    }

    #[tokio::test]
    async fn in_memory_store_resolves_primary_then_fallback_table() {
        let store = InMemoryBlobStore::new();
        let mut route = BlobRouteConfig::new("/content/tutorials/", "PRIMARY_TBL");
        route.fallback_table = Some("FALLBACK_TBL".to_string());

        store.insert(
            "PRIMARY_TBL",
            "primary-slug",
            StoredBlob {
                bytes: Bytes::from_static(b"primary"),
                content_hash: "h1".into(),
                mime_type: "text/html".into(),
                is_gzipped: false,
                source_label: "rust-edge-db",
            },
        );
        store.insert(
            "FALLBACK_TBL",
            "fallback-slug",
            StoredBlob {
                bytes: Bytes::from_static(b"fallback"),
                content_hash: "h2".into(),
                mime_type: "text/html".into(),
                is_gzipped: false,
                source_label: "rust-edge-db",
            },
        );

        let BlobLookup::Hit(p) = store.fetch(&route, "primary-slug").await.unwrap() else {
            panic!("expected Hit for primary-slug");
        };
        assert_eq!(p.bytes, Bytes::from_static(b"primary"));

        let BlobLookup::Hit(f) = store.fetch(&route, "fallback-slug").await.unwrap() else {
            panic!("expected Hit for fallback-slug");
        };
        assert_eq!(f.bytes, Bytes::from_static(b"fallback"));

        assert_eq!(
            store.fetch(&route, "missing-slug").await.unwrap(),
            BlobLookup::Miss
        );
    }

    #[tokio::test]
    async fn in_memory_store_enforces_visibility_bypass_when_configured() {
        let store = InMemoryBlobStore::new();
        let mut route = BlobRouteConfig::new("/content/tutorials/", "PRIMARY_TBL");
        route.visibility_table = Some("TUTORIALS_META".to_string());

        store.insert_with_visibility(
            "PRIMARY_TBL",
            "gated-slug",
            StoredBlob {
                bytes: Bytes::from_static(b"secret"),
                content_hash: "hg".into(),
                mime_type: "text/html".into(),
                is_gzipped: false,
                source_label: "rust-edge-db",
            },
            "role_gated",
        );
        store.insert_with_visibility(
            "PRIMARY_TBL",
            "public-slug",
            StoredBlob {
                bytes: Bytes::from_static(b"public"),
                content_hash: "hp".into(),
                mime_type: "text/html".into(),
                is_gzipped: false,
                source_label: "rust-edge-db",
            },
            "PUBLIC",
        );

        assert_eq!(
            store.fetch(&route, "gated-slug").await.unwrap(),
            BlobLookup::BypassToUpstream
        );
        assert!(matches!(
            store.fetch(&route, "public-slug").await.unwrap(),
            BlobLookup::Hit(_)
        ));
    }

    #[test]
    fn builds_single_roundtrip_left_join_sql_with_visibility_and_status_column() {
        let mut route = BlobRouteConfig::new(
            "/content/tutorials/",
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
        );
        route.visibility_table = Some("COM_SAP_DEVELOPERS_IMS_TUTORIALS".to_string());
        route.status_column = Some("STATUS".to_string());

        let sql = HanaBlobStore::build_fetch_sql(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            &route,
            "cap-intro",
            None,
        )
        .unwrap();

        assert_eq!(
            sql,
            "SELECT TOP 1 c.\"CONTENTHASH\", c.\"MIMETYPE\", c.\"CONTENT\", v.\"VISIBILITY\", v.\"STATUS\" \
             FROM \"COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT\" AS c \
             LEFT JOIN \"COM_SAP_DEVELOPERS_IMS_TUTORIALS\" AS v ON v.\"SLUG\" = c.\"SLUG\" \
             WHERE c.\"SLUG\" = 'cap-intro'"
        );
    }

    #[tokio::test]
    async fn in_memory_store_enforces_inactive_status_bypass_when_configured() {
        let store = InMemoryBlobStore::new();
        let mut route = BlobRouteConfig::new("/content/tutorials/", "PRIMARY_TBL");
        route.visibility_table = Some("TUTORIALS_META".to_string());
        route.status_column = Some("STATUS".to_string());

        store.insert_with_metadata(
            "PRIMARY_TBL",
            "deleted-slug",
            StoredBlob {
                bytes: Bytes::from_static(b"stale-html"),
                content_hash: "hd".into(),
                mime_type: "text/html".into(),
                is_gzipped: false,
                source_label: "rust-edge-db",
            },
            Some("PUBLIC".into()),
            Some("INACTIVE".into()),
        );
        store.insert_with_metadata(
            "PRIMARY_TBL",
            "active-slug",
            StoredBlob {
                bytes: Bytes::from_static(b"active-html"),
                content_hash: "ha".into(),
                mime_type: "text/html".into(),
                is_gzipped: false,
                source_label: "rust-edge-db",
            },
            Some("PUBLIC".into()),
            Some("ACTIVE".into()),
        );

        assert_eq!(
            store.fetch(&route, "deleted-slug").await.unwrap(),
            BlobLookup::BypassToUpstream
        );
        assert!(matches!(
            store.fetch(&route, "active-slug").await.unwrap(),
            BlobLookup::Hit(_)
        ));
    }
}
