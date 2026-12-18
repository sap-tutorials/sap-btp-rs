//! Pluggable [`BlobStore`] trait, SAP HANA [`HanaBlobStore`] implementation,
//! [`InMemoryBlobStore`] for tests/benchmarks, and strict SQL identifier validation.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use sap_hdbhelper_pool::HanaPool;
use sap_hdbhelper_pool::hdbhelper::hdbconnect::HdbValue;
use sap_hdbhelper_pool::hdbhelper::hdbconnect_async::Row;

use crate::config::BlobRouteConfig;
use crate::error::{CapEdgeError, Result};

/// Maximum length allowed for a single SAP HANA SQL identifier.
pub const MAX_SQL_IDENTIFIER_LEN: usize = 128;

/// Boxed future returned by [`BlobStore::fetch`].
pub type BlobFuture<'a> = Pin<Box<dyn Future<Output = Result<Option<StoredBlob>>> + Send + 'a>>;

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
    /// Returning `Ok(None)` signals a soft miss so the edge falls through cleanly
    /// to CAP `cds-serve` (for custom 404 pages, slug-rename redirects, or SSR).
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
/// Implements the two-query HANA LOB-locator pattern:
/// 1. Reads metadata (`hash_column`, `mime_column`) without touching the LOB column.
/// 2. Reads the `blob_column` in a separate `SELECT TOP 1` statement and materializes the
///    async BLOB stream directly into `Bytes` without intermediate JSON conversion.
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

    async fn fetch_from_table(
        conn: &sap_hdbhelper_pool::PooledHana,
        table: &str,
        route: &BlobRouteConfig,
        key: &str,
        order_by_column: Option<&str>,
    ) -> Result<Option<StoredBlob>> {
        let q_table = quote_table_identifier("table", table)?;
        let q_key = quote_sql_identifier("key_column", &route.key_column)?;
        let q_hash = quote_sql_identifier("hash_column", &route.hash_column)?;
        let q_mime = quote_sql_identifier("mime_column", &route.mime_column)?;
        let q_blob = quote_sql_identifier("blob_column", &route.blob_column)?;

        let order_clause = match order_by_column {
            Some(col) => {
                let q_order = quote_sql_identifier("fallback_version_column", col)?;
                format!(" ORDER BY {q_order} DESC")
            }
            None => String::new(),
        };

        // Query 1: Metadata only (no LOB locator open on this statement).
        let meta_sql = format!(
            "SELECT TOP 1 {q_hash}, {q_mime} FROM {q_table} WHERE {q_key} = ?{order_clause}"
        );
        let mut meta_stmt = conn
            .connection()
            .prepare(&meta_sql)
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?;
        let mut meta_rs = meta_stmt
            .execute(&(key,))
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?
            .into_result_set()
            .map_err(|e| CapEdgeError::Database(e.to_string()))?;

        let Some(meta_row) = meta_rs
            .next_row()
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?
        else {
            return Ok(None);
        };

        let (content_hash, mime_type) = extract_metadata_row(meta_row).await?;
        drop(meta_rs);
        drop(meta_stmt);

        // Query 2: BLOB read separately to prevent HANA LOB-locator expiration across statements.
        let blob_sql =
            format!("SELECT TOP 1 {q_blob} FROM {q_table} WHERE {q_key} = ?{order_clause}");
        let mut blob_stmt = conn
            .connection()
            .prepare(&blob_sql)
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?;
        let mut blob_rs = blob_stmt
            .execute(&(key,))
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?
            .into_result_set()
            .map_err(|e| CapEdgeError::Database(e.to_string()))?;

        let Some(blob_row) = blob_rs
            .next_row()
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?
        else {
            // Soft miss if a concurrent overwrite raced between metadata and BLOB read.
            tracing::warn!(
                table,
                key,
                "HANA metadata row found but BLOB row disappeared between reads; treating as miss"
            );
            return Ok(None);
        };

        let Some(bytes) = extract_blob_row(blob_row).await? else {
            tracing::warn!(
                table,
                key,
                "HANA BLOB column was NULL or empty; treating as soft miss"
            );
            return Ok(None);
        };

        Ok(Some(StoredBlob {
            bytes: Bytes::from(bytes),
            content_hash,
            mime_type,
            is_gzipped: route.stored_gzip,
            source_label: "rust-edge-db",
        }))
    }
}

impl BlobStore for HanaBlobStore {
    fn fetch<'a>(&'a self, route: &'a BlobRouteConfig, key: &'a str) -> BlobFuture<'a> {
        Box::pin(async move {
            route.validate_identifiers()?;
            let conn = self.pool.get().await?;

            if let Some(blob) =
                Self::fetch_from_table(&conn, &route.table, route, key, None).await?
            {
                return Ok(Some(blob));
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

            Ok(None)
        })
    }
}

async fn extract_metadata_row(row: Row) -> Result<(String, String)> {
    let mut iter = row.into_iter();
    let hash_val = iter.next().ok_or_else(|| {
        CapEdgeError::Database("metadata query returned fewer than 2 columns".into())
    })?;
    let mime_val = iter.next().ok_or_else(|| {
        CapEdgeError::Database("metadata query returned fewer than 2 columns".into())
    })?;

    let content_hash = hdb_value_to_string(hash_val).await?.unwrap_or_default();
    let mime_type = hdb_value_to_string(mime_val)
        .await?
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "application/octet-stream".to_string());

    Ok((content_hash, mime_type))
}

async fn extract_blob_row(row: Row) -> Result<Option<Vec<u8>>> {
    let Some(val) = row.into_iter().next() else {
        return Ok(None);
    };

    let bytes = match val {
        HdbValue::NULL => return Ok(None),
        HdbValue::ASYNC_BLOB(blob) => blob
            .into_bytes()
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?,
        HdbValue::SYNC_BLOB(blob) => blob
            .into_bytes()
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

async fn hdb_value_to_string(val: HdbValue<'_>) -> Result<Option<String>> {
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
        HdbValue::SYNC_CLOB(clob) => clob
            .into_string()
            .map(Some)
            .map_err(|e| CapEdgeError::Database(e.to_string())),
        HdbValue::SYNC_NCLOB(nclob) => nclob
            .into_string()
            .map(Some)
            .map_err(|e| CapEdgeError::Database(e.to_string())),
        other => Ok(Some(format!("{other}"))),
    }
}

/// Thread-safe in-memory [`BlobStore`] keyed by `(table, key)`.
///
/// Ideal for deterministic offline unit tests, local previews, and benchmarks without SAP HANA.
#[derive(Debug, Default, Clone)]
pub struct InMemoryBlobStore {
    entries: Arc<RwLock<HashMap<(String, String), StoredBlob>>>,
}

impl InMemoryBlobStore {
    /// Create an empty [`InMemoryBlobStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a [`StoredBlob`] into the specified `table` under `key`.
    pub fn insert(&self, table: impl Into<String>, key: impl Into<String>, blob: StoredBlob) {
        if let Ok(mut guard) = self.entries.write() {
            guard.insert((table.into(), key.into()), blob);
        }
    }

    /// Remove a BLOB entry from `table`.
    pub fn remove(&self, table: &str, key: &str) -> Option<StoredBlob> {
        self.entries
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(&(table.to_string(), key.to_string())))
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

            if let Some(blob) = guard.get(&(route.table.clone(), key.to_string())) {
                return Ok(Some(blob.clone()));
            }

            if let Some(fallback) = &route.fallback_table
                && let Some(blob) = guard.get(&(fallback.clone(), key.to_string()))
            {
                return Ok(Some(blob.clone()));
            }

            Ok(None)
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

        let p = store.fetch(&route, "primary-slug").await.unwrap().unwrap();
        assert_eq!(p.bytes, Bytes::from_static(b"primary"));

        let f = store.fetch(&route, "fallback-slug").await.unwrap().unwrap();
        assert_eq!(f.bytes, Bytes::from_static(b"fallback"));

        assert!(store.fetch(&route, "missing-slug").await.unwrap().is_none());
    }
}
