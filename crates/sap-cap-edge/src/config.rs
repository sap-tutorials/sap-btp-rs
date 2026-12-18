//! Declarative configuration for `sap-cap-edge` (loadable from `cap-edge.toml`).

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::blob_store::{validate_sql_identifier, validate_table_identifier};
use crate::error::{CapEdgeError, Result};

/// Default off-heap BLOB cache capacity (64 MiB).
pub const DEFAULT_CACHE_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Default BLOB cache TTL backstop (5 minutes).
pub const DEFAULT_CACHE_TTL_SECS: u64 = 300;

/// Default concurrent HANA BLOB read ceiling before load shedding with `503`.
pub const DEFAULT_MAX_CONCURRENT_DB_READS: usize = 32;

/// Default `Retry-After` seconds header returned on load-shed `503` responses.
pub const DEFAULT_LOAD_SHED_RETRY_AFTER_SECS: u64 = 5;

/// Default HTTP `Cache-Control` header for served BLOB routes.
pub const DEFAULT_CACHE_CONTROL: &str = "public, max-age=300, stale-while-revalidate=3600";

/// Top-level declarative configuration for the CAP data-plane edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapEdgeConfig {
    /// Declarative HANA BLOB fast-path routes.
    #[serde(default)]
    pub blob_routes: Vec<BlobRouteConfig>,

    /// Maximum weighted byte capacity of the off-heap compressed BLOB cache (default 64 MiB).
    #[serde(default = "default_cache_max_bytes")]
    pub cache_max_bytes: u64,

    /// Maximum cache entry TTL in seconds (default 300s — 5 min coherence backstop).
    #[serde(default = "default_cache_ttl_secs")]
    pub cache_ttl_secs: u64,

    /// Maximum concurrent DB reads on cache misses before pre-V8 load shedding returns `503` (default 32).
    #[serde(default = "default_max_concurrent_db_reads")]
    pub max_concurrent_db_reads: usize,

    /// `Retry-After` hint in seconds returned on load-shed `503` responses (default 5).
    #[serde(default = "default_load_shed_retry_after_secs")]
    pub load_shed_retry_after_secs: u64,

    /// Pre-V8 per-IP rate limit rules applied before proxying to Node.js / CAP.
    #[serde(default)]
    pub rate_limits: Vec<RateLimitRule>,
}

impl Default for CapEdgeConfig {
    fn default() -> Self {
        Self {
            blob_routes: Vec::new(),
            cache_max_bytes: DEFAULT_CACHE_MAX_BYTES,
            cache_ttl_secs: DEFAULT_CACHE_TTL_SECS,
            max_concurrent_db_reads: DEFAULT_MAX_CONCURRENT_DB_READS,
            load_shed_retry_after_secs: DEFAULT_LOAD_SHED_RETRY_AFTER_SECS,
            rate_limits: Vec::new(),
        }
    }
}

impl CapEdgeConfig {
    /// Parse and validate a [`CapEdgeConfig`] from a TOML string.
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load, parse, and validate a [`CapEdgeConfig`] from a TOML file (e.g. `cap-edge.toml`).
    pub fn from_toml_file(path: impl AsRef<Path>) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Validate all routes, SQL identifiers, concurrency limits, and rate-limit rules.
    pub fn validate(&self) -> Result<()> {
        if self.max_concurrent_db_reads == 0 {
            return Err(CapEdgeError::Config(
                "max_concurrent_db_reads must be greater than 0".into(),
            ));
        }

        for route in &self.blob_routes {
            route.validate()?;
        }

        for rule in &self.rate_limits {
            rule.validate()?;
        }

        Ok(())
    }
}

/// Configuration for a single HANA-backed BLOB fast-path route.
///
/// Works with any CAP application serving static or pre-rendered BLOBs from HANA tables
/// (with optional versioned snapshot fallback tables).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRouteConfig {
    /// Incoming HTTP path prefix (e.g. `"/content/tutorials/"` or `"/content/pages/"`).
    pub path_prefix: String,

    /// Primary mutable HANA table name (e.g. `"COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT"`).
    pub table: String,

    /// Optional fallback snapshot HANA table (e.g. `"COM_SAP_DEVELOPERS_IMS_CONTENTFILES"`).
    #[serde(default)]
    pub fallback_table: Option<String>,

    /// Optional version/ordering column on `fallback_table` (e.g. `"VERSION"`).
    /// When set, fallback queries order by this column descending to pick the latest snapshot.
    #[serde(default)]
    pub fallback_version_column: Option<String>,

    /// Lookup key column name (default `"SLUG"`).
    #[serde(default = "default_key_column")]
    pub key_column: String,

    /// BLOB payload column name (default `"CONTENT"`).
    #[serde(default = "default_blob_column")]
    pub blob_column: String,

    /// Content hash / ETag column name (default `"CONTENTHASH"`).
    #[serde(default = "default_hash_column")]
    pub hash_column: String,

    /// MIME type column name (default `"MIMETYPE"`).
    #[serde(default = "default_mime_column")]
    pub mime_column: String,

    /// Indicates whether the HANA BLOB is stored gzip-compressed (default `true`).
    #[serde(default = "default_true")]
    pub stored_gzip: bool,

    /// When `true`, keys containing ASCII uppercase characters return `301 Moved Permanently`
    /// redirecting to the lowercase canonical path (default `true`).
    #[serde(default = "default_true")]
    pub lowercase_canonical_redirect: bool,

    /// Key prefixes that bypass the Rust BLOB fast-path and fall through directly to CAP `cds-serve`
    /// (e.g. `["group-", "mission-"]` for SSR routes).
    #[serde(default)]
    pub passthrough_prefixes: Vec<String>,

    /// `Cache-Control` response header value
    /// (default `"public, max-age=300, stale-while-revalidate=3600"`).
    #[serde(default = "default_cache_control")]
    pub cache_control: String,
}

impl BlobRouteConfig {
    /// Construct a new [`BlobRouteConfig`] with sensible defaults for column names,
    /// gzip storage, canonical redirect, and cache control.
    #[must_use]
    pub fn new(path_prefix: impl Into<String>, table: impl Into<String>) -> Self {
        Self {
            path_prefix: path_prefix.into(),
            table: table.into(),
            fallback_table: None,
            fallback_version_column: None,
            key_column: default_key_column(),
            blob_column: default_blob_column(),
            hash_column: default_hash_column(),
            mime_column: default_mime_column(),
            stored_gzip: true,
            lowercase_canonical_redirect: true,
            passthrough_prefixes: Vec::new(),
            cache_control: default_cache_control(),
        }
    }

    /// Validate path prefix and all SQL table/column identifiers on this route.
    pub fn validate(&self) -> Result<()> {
        if !self.path_prefix.starts_with('/') || self.path_prefix.len() < 2 {
            return Err(CapEdgeError::Config(format!(
                "blob route path_prefix must start with '/' and be non-root: {:?}",
                self.path_prefix
            )));
        }
        self.validate_identifiers()
    }

    /// Validate all SQL table and column identifiers against injection.
    pub fn validate_identifiers(&self) -> Result<()> {
        validate_table_identifier("table", &self.table)?;
        if let Some(fallback) = &self.fallback_table {
            validate_table_identifier("fallback_table", fallback)?;
        }
        if let Some(version_col) = &self.fallback_version_column {
            validate_sql_identifier("fallback_version_column", version_col)?;
        }
        validate_sql_identifier("key_column", &self.key_column)?;
        validate_sql_identifier("blob_column", &self.blob_column)?;
        validate_sql_identifier("hash_column", &self.hash_column)?;
        validate_sql_identifier("mime_column", &self.mime_column)?;
        Ok(())
    }

    /// Return the path prefix normalized to always end with `'/'`.
    #[must_use]
    pub fn normalized_prefix(&self) -> String {
        if self.path_prefix.ends_with('/') {
            self.path_prefix.clone()
        } else {
            format!("{}/", self.path_prefix)
        }
    }

    /// Match a request URI path against this route and extract the BLOB lookup key.
    ///
    /// Returns `None` if the path does not match `path_prefix`, has an empty key,
    /// or contains unsafe path traversal/control characters.
    #[must_use]
    pub fn match_key<'a>(&self, path: &'a str) -> Option<&'a str> {
        let rest = if self.path_prefix.ends_with('/') {
            path.strip_prefix(&self.path_prefix)?
        } else {
            let after = path.strip_prefix(&self.path_prefix)?;
            after.strip_prefix('/')?
        };

        let key = rest.trim_end_matches('/');
        if key.is_empty() || key.contains("..") || key.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return None;
        }
        Some(key)
    }

    /// Return `true` if `key` matches any configured [`Self::passthrough_prefixes`].
    #[must_use]
    pub fn is_passthrough(&self, key: &str) -> bool {
        if self.passthrough_prefixes.is_empty() {
            return false;
        }
        let lower = key.to_ascii_lowercase();
        self.passthrough_prefixes.iter().any(|prefix| {
            key.starts_with(prefix) || lower.starts_with(&prefix.to_ascii_lowercase())
        })
    }
}

/// Per-IP pre-V8 rate limit rule matching a URL path prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitRule {
    /// Path prefix to protect (e.g. `"/odata/v4/"`, `"/api/"`, or `"/"`).
    pub path_prefix: String,

    /// Sustained request allowance per client IP per minute.
    pub requests_per_minute: u32,

    /// Maximum burst size per client IP (defaults to `requests_per_minute` when `0` or omitted).
    #[serde(default)]
    pub burst: u32,
}

impl RateLimitRule {
    /// Construct a new [`RateLimitRule`].
    #[must_use]
    pub fn new(path_prefix: impl Into<String>, requests_per_minute: u32, burst: u32) -> Self {
        Self {
            path_prefix: path_prefix.into(),
            requests_per_minute,
            burst,
        }
    }

    /// Return the effective burst allowance (`burst` if non-zero, else `requests_per_minute`).
    #[must_use]
    pub fn effective_burst(&self) -> u32 {
        if self.burst == 0 {
            self.requests_per_minute
        } else {
            self.burst
        }
    }

    /// Validate that the prefix and quota values are well-formed.
    pub fn validate(&self) -> Result<()> {
        if !self.path_prefix.starts_with('/') {
            return Err(CapEdgeError::Config(format!(
                "rate_limit path_prefix must start with '/': {:?}",
                self.path_prefix
            )));
        }
        if self.requests_per_minute == 0 {
            return Err(CapEdgeError::Config(format!(
                "rate_limit requests_per_minute must be > 0 for {:?}",
                self.path_prefix
            )));
        }
        Ok(())
    }
}

const fn default_cache_max_bytes() -> u64 {
    DEFAULT_CACHE_MAX_BYTES
}

const fn default_cache_ttl_secs() -> u64 {
    DEFAULT_CACHE_TTL_SECS
}

const fn default_max_concurrent_db_reads() -> usize {
    DEFAULT_MAX_CONCURRENT_DB_READS
}

const fn default_load_shed_retry_after_secs() -> u64 {
    DEFAULT_LOAD_SHED_RETRY_AFTER_SECS
}

fn default_key_column() -> String {
    "SLUG".to_string()
}

fn default_blob_column() -> String {
    "CONTENT".to_string()
}

fn default_hash_column() -> String {
    "CONTENTHASH".to_string()
}

fn default_mime_column() -> String {
    "MIMETYPE".to_string()
}

const fn default_true() -> bool {
    true
}

fn default_cache_control() -> String {
    DEFAULT_CACHE_CONTROL.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_cap_edge_toml_with_defaults() {
        let toml = r#"
cache_max_bytes = 33554432
cache_ttl_secs = 180
max_concurrent_db_reads = 16

[[blob_routes]]
path_prefix = "/content/tutorials/"
table = "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT"
fallback_table = "COM_SAP_DEVELOPERS_IMS_CONTENTFILES"
passthrough_prefixes = ["group-", "mission-"]

[[rate_limits]]
path_prefix = "/odata/v4/"
requests_per_minute = 120
burst = 20
"#;
        let cfg = CapEdgeConfig::from_toml_str(toml).expect("valid config");
        assert_eq!(cfg.cache_max_bytes, 33_554_432);
        assert_eq!(cfg.cache_ttl_secs, 180);
        assert_eq!(cfg.max_concurrent_db_reads, 16);
        assert_eq!(cfg.blob_routes.len(), 1);
        let route = &cfg.blob_routes[0];
        assert_eq!(route.key_column, "SLUG");
        assert_eq!(route.blob_column, "CONTENT");
        assert_eq!(route.hash_column, "CONTENTHASH");
        assert_eq!(route.mime_column, "MIMETYPE");
        assert!(route.stored_gzip);
        assert!(route.lowercase_canonical_redirect);
        assert_eq!(route.cache_control, DEFAULT_CACHE_CONTROL);
        assert_eq!(
            route.match_key("/content/tutorials/cap-intro"),
            Some("cap-intro")
        );
        assert_eq!(
            route.match_key("/content/tutorials/cap-intro/"),
            Some("cap-intro")
        );
        assert!(route.is_passthrough("group-cap"));
        assert!(route.is_passthrough("Mission-btp"));
        assert!(!route.is_passthrough("cap-intro"));
        assert_eq!(cfg.rate_limits.len(), 1);
        assert_eq!(cfg.rate_limits[0].effective_burst(), 20);
    }

    #[test]
    fn rejects_sql_injection_in_toml_identifiers() {
        let bad_toml = r#"
[[blob_routes]]
path_prefix = "/content/tutorials/"
table = "CONTENT; DROP TABLE USERS--"
"#;
        let err = CapEdgeConfig::from_toml_str(bad_toml).unwrap_err();
        assert!(matches!(err, CapEdgeError::InvalidSqlIdentifier { .. }));
    }
}
