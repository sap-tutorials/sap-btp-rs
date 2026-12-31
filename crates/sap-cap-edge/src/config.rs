//! Declarative configuration for `sap-cap-edge` (loadable from `cap-edge.toml`).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use http::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};

use crate::blob_store::{validate_sql_identifier, validate_table_identifier};
use crate::error::{CapEdgeError, Result};
use crate::graphql_guard::GraphqlGuardConfig;
use crate::json_waf::JsonWafConfig;
use crate::media_access::MediaAccessConfig;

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

/// Default HANA table used by CAP `cds-caching` (`store: "cds"`) for cross-instance coherence.
pub const DEFAULT_COHERENCE_TABLE: &str = "CDS_CACHING_CACHE";

/// Default key column on the coherence HANA table.
pub const DEFAULT_COHERENCE_KEY_COLUMN: &str = "ID";

/// Default value column on the coherence HANA table.
pub const DEFAULT_COHERENCE_VALUE_COLUMN: &str = "VALUE";

/// Default generation token key (matches `GEN_KEY` in `tutorials-ims` `content-cache-coherence.js`).
pub const DEFAULT_COHERENCE_GENERATION_KEY: &str = "content-cache-generation";

/// Default polling interval in seconds for the HANA generation poller.
pub const DEFAULT_COHERENCE_POLL_INTERVAL_SECS: u64 = 5;

/// Default HTTP webhook path for explicit cache invalidation.
pub const DEFAULT_INVALIDATE_ENDPOINT: &str = "/_edge/invalidate";

/// Default off-heap proxy response cache capacity (64 MiB).
pub const DEFAULT_PROXY_CACHE_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Default per-rule proxy response cache TTL in seconds (60 seconds).
pub const DEFAULT_PROXY_CACHE_TTL_SECS: u64 = 60;

/// Default maximum single upstream response body size eligible for proxy caching (16 MiB).
pub const DEFAULT_PROXY_CACHE_MAX_ENTRY_BYTES: usize = 16 * 1024 * 1024;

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

    /// Cross-instance cache-generation coherence (HANA poller + `POST /_edge/invalidate` webhook).
    #[serde(default)]
    pub coherence: CoherenceConfig,

    /// Optional native Rust `/content/media-access` public media authorization fast-path.
    #[serde(default)]
    pub media_access: Option<MediaAccessConfig>,

    /// Declarative off-heap response cache rules for read-only public CAP upstream routes.
    #[serde(default)]
    pub proxy_cache: Vec<ProxyCacheRule>,

    /// Maximum weighted byte capacity of the off-heap proxy response cache (default 64 MiB).
    #[serde(default = "default_proxy_cache_max_bytes")]
    pub proxy_cache_max_bytes: u64,

    /// Optional ordered list of IP/CIDR allowlists per proxy hop (socket peer first, then
    /// `X-Forwarded-For` right-to-left), matching `TRUSTED_PROXY_CHAIN` in `tutorials-ims`.
    /// When omitted, `TRUSTED_PROXY_CHAIN` is read from the environment; if unset/empty,
    /// rate limiting safely falls back to the TCP socket peer without trusting `X-Forwarded-For`.
    #[serde(default)]
    pub trusted_proxy_chain: Option<Vec<Vec<String>>>,

    /// Optional pre-V8 streaming JSON-shape WAF (`[json_waf]`, default disabled).
    #[serde(default)]
    pub json_waf: JsonWafConfig,

    /// Optional pre-V8 GraphQL depth, complexity, and introspection guard
    /// (`[graphql_guard]`, default disabled).
    #[serde(default)]
    pub graphql_guard: GraphqlGuardConfig,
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
            coherence: CoherenceConfig::default(),
            media_access: None,
            proxy_cache: Vec::new(),
            proxy_cache_max_bytes: DEFAULT_PROXY_CACHE_MAX_BYTES,
            trusted_proxy_chain: None,
            json_waf: JsonWafConfig::default(),
            graphql_guard: GraphqlGuardConfig::default(),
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

    /// Validate all routes, SQL identifiers, concurrency limits, coherence settings, and rate-limit rules.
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

        self.coherence.validate()?;

        if let Some(ma) = &self.media_access {
            ma.validate()?;
        }

        for rule in &self.proxy_cache {
            rule.validate()?;
        }

        self.json_waf.validate()?;
        self.graphql_guard.validate()?;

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
    /// When set, fallback queries order by this column descending and filter against an
    /// `ACTIVE` manifest row so staged (`PUBLISHING`) or aborted (`FAILED`) versions are never served.
    #[serde(default)]
    pub fallback_version_column: Option<String>,

    /// Optional manifest table joined on versioned fallback queries
    /// (e.g. `"COM_SAP_DEVELOPERS_IMS_CONTENTMANIFEST"`).
    /// When omitted and `fallback_table` ends with `CONTENTFILES` (case-insensitive),
    /// defaults automatically to the sibling `...CONTENTMANIFEST` table.
    #[serde(default)]
    pub fallback_manifest_table: Option<String>,

    /// Version column on `fallback_manifest_table` (default `"VERSION"`).
    #[serde(default = "default_manifest_version_column")]
    pub fallback_manifest_version_column: String,

    /// Status column on `fallback_manifest_table` (default `"STATUS"`).
    #[serde(default = "default_manifest_status_column")]
    pub fallback_manifest_status_column: String,

    /// Required active status value on `fallback_manifest_table` (default `"ACTIVE"`).
    #[serde(default = "default_manifest_active_value")]
    pub fallback_manifest_active_value: String,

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

    /// Key suffixes (case-insensitive) that bypass the Rust BLOB fast-path and fall through
    /// directly to CAP `cds-serve` (e.g. `[".md", "/provenance", "/skill"]`).
    #[serde(default)]
    pub passthrough_suffixes: Vec<String>,

    /// Explicit `Accept` media types (case-insensitive, e.g. `["text/markdown"]`) that bypass
    /// the Rust BLOB fast-path and forward to CAP `cds-serve` for content negotiation when
    /// requested with quality `q > 0`. Wildcard ranges (`*/*`, `text/*`) do not trigger bypass.
    #[serde(default)]
    pub passthrough_accept_types: Vec<String>,

    /// `Cache-Control` response header value
    /// (default `"public, max-age=300, stale-while-revalidate=3600"`).
    #[serde(default = "default_cache_control")]
    pub cache_control: String,

    /// Optional extra HTTP response headers appended to `200 OK` and `304 Not Modified` responses.
    /// Values may include the `{key}` placeholder, which is replaced with the canonical lookup key
    /// (e.g. `Link = "</tutorials/{key}.md>; rel=\"alternate\"; type=\"text/markdown\""`).
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,

    /// Optional HANA visibility metadata table joined in a single roundtrip to guard
    /// restricted / role-gated content (e.g. `"COM_SAP_DEVELOPERS_IMS_TUTORIALS"`).
    #[serde(default)]
    pub visibility_table: Option<String>,

    /// Join key column on `visibility_table` matched against `key_column` (default `"SLUG"`).
    #[serde(default = "default_visibility_key_column")]
    pub visibility_key_column: String,

    /// Visibility status column on `visibility_table` (default `"VISIBILITY"`).
    #[serde(default = "default_visibility_column")]
    pub visibility_column: String,

    /// Visibility values (matched case-insensitively) that bypass the public edge cache
    /// and forward directly to CAP `cds-serve` (default `["ROLE_GATED"]`).
    #[serde(default = "default_bypass_visibility_values")]
    pub bypass_visibility_values: Vec<String>,

    /// Optional lifecycle status column on `visibility_table` (e.g. `"STATUS"`), fetched in the
    /// same single-roundtrip `LEFT JOIN` to bypass soft-deleted / inactive rows.
    #[serde(default)]
    pub status_column: Option<String>,

    /// Status values on `status_column` (matched case-insensitively) that bypass the public edge
    /// cache and forward directly to CAP `cds-serve` (default `["INACTIVE"]`).
    #[serde(default = "default_bypass_status_values")]
    pub bypass_status_values: Vec<String>,

    /// Exact allow-list mapping canonicalized relative routes (e.g. `"/" => "page-index"`,
    /// `"/browse/" => "page-browse"`, `"/sitemap.xml" => "page-sitemap.xml"`) to HANA lookup keys.
    /// When non-empty, only routes present in this map hit the HANA BLOB fast-path; all other
    /// paths under `path_prefix` return `None` from [`Self::match_key`] and pass through to CAP.
    #[serde(default)]
    pub key_map: HashMap<String, String>,

    /// Optional static prefix prepended to the extracted slug before querying HANA
    /// (e.g. `"concept-"` for `/content/concepts/<slug>` -> `concept-<slug>` or
    /// `"topic-"` for `/content/topics/<slug>` -> `topic-<slug>`). Ignored when `key_map` is used.
    #[serde(default)]
    pub key_prefix: Option<String>,

    /// Optional authoritative `Content-Type` overrides keyed by resolved storage key
    /// (e.g. `"page-sitemap-xml" => "application/xml; charset=utf-8"`). When an entry matches
    /// the resolved BLOB storage key, it takes precedence over the database `MIMETYPE` column
    /// on both HANA fetches and off-heap `moka` cache hits.
    #[serde(default)]
    pub mime_map: HashMap<String, String>,

    /// When `true` (default), a HANA BLOB miss forwards the request cleanly to CAP `cds-serve`
    /// (preserving CAP's baked page-fallback snapshots, styled 404s, and slug-rename redirects).
    /// When `false`, a HANA BLOB miss returns `404 Not Found` directly from the Rust edge.
    #[serde(default = "default_true")]
    pub passthrough_on_miss: bool,
}

impl BlobRouteConfig {
    /// Construct a new [`BlobRouteConfig`] with sensible defaults for column names,
    /// gzip storage, canonical redirect, visibility guard, and cache control.
    #[must_use]
    pub fn new(path_prefix: impl Into<String>, table: impl Into<String>) -> Self {
        Self {
            path_prefix: path_prefix.into(),
            table: table.into(),
            fallback_table: None,
            fallback_version_column: None,
            fallback_manifest_table: None,
            fallback_manifest_version_column: default_manifest_version_column(),
            fallback_manifest_status_column: default_manifest_status_column(),
            fallback_manifest_active_value: default_manifest_active_value(),
            key_column: default_key_column(),
            blob_column: default_blob_column(),
            hash_column: default_hash_column(),
            mime_column: default_mime_column(),
            stored_gzip: true,
            lowercase_canonical_redirect: true,
            passthrough_prefixes: Vec::new(),
            passthrough_suffixes: Vec::new(),
            passthrough_accept_types: Vec::new(),
            cache_control: default_cache_control(),
            response_headers: BTreeMap::new(),
            visibility_table: None,
            visibility_key_column: default_visibility_key_column(),
            visibility_column: default_visibility_column(),
            bypass_visibility_values: default_bypass_visibility_values(),
            status_column: None,
            bypass_status_values: default_bypass_status_values(),
            key_map: HashMap::new(),
            key_prefix: None,
            mime_map: HashMap::new(),
            passthrough_on_miss: true,
        }
    }

    /// Validate path prefix, response header templates, key_map entries, and all SQL table/column identifiers on this route.
    pub fn validate(&self) -> Result<()> {
        if !self.path_prefix.starts_with('/')
            || self.path_prefix.len() < 2
            || self.path_prefix.trim_end_matches('/').is_empty()
        {
            return Err(CapEdgeError::Config(format!(
                "blob route path_prefix must start with '/' and be non-root: {:?}",
                self.path_prefix
            )));
        }
        for (name, value) in &self.response_headers {
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                CapEdgeError::Config(format!("invalid response_headers header name: {name:?}"))
            })?;
            if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                return Err(CapEdgeError::Config(format!(
                    "response_headers value for {name:?} contains forbidden control characters"
                )));
            }
        }
        for (route_key, slug) in &self.key_map {
            if route_key.trim().is_empty()
                || slug.trim().is_empty()
                || slug.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(CapEdgeError::Config(format!(
                    "invalid key_map entry ({route_key:?} => {slug:?}): route and slug must be non-empty and free of control characters"
                )));
            }
        }
        if let Some(prefix) = &self.key_prefix
            && prefix.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(CapEdgeError::Config(format!(
                "blob route key_prefix contains forbidden control characters: {prefix:?}"
            )));
        }
        for (storage_key, mime) in &self.mime_map {
            let trimmed_mime = mime.trim();
            if storage_key.trim().is_empty()
                || storage_key.bytes().any(|b| b < 0x20 || b == 0x7f)
                || trimmed_mime.is_empty()
                || trimmed_mime
                    .bytes()
                    .any(|b| b == b'\r' || b == b'\n' || b == 0)
                || HeaderValue::from_str(trimmed_mime).is_err()
            {
                return Err(CapEdgeError::Config(format!(
                    "invalid mime_map entry ({storage_key:?} => {mime:?}): key and MIME header value must be non-empty and valid"
                )));
            }
        }
        self.validate_identifiers()
    }

    /// Resolve an authoritative `Content-Type` override from [`Self::mime_map`] for `lookup_key`,
    /// taking precedence over the database `MIMETYPE` column when present.
    #[must_use]
    pub fn resolve_mime_override(&self, lookup_key: &str) -> Option<&str> {
        if self.mime_map.is_empty() {
            return None;
        }
        if let Some(val) = self.mime_map.get(lookup_key) {
            return Some(val.as_str());
        }
        if lookup_key.bytes().any(|b| b.is_ascii_uppercase()) {
            let lower = lookup_key.to_ascii_lowercase();
            if let Some(val) = self.mime_map.get(&lower) {
                return Some(val.as_str());
            }
        }
        None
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
        if let Some(manifest_table) = &self.fallback_manifest_table {
            validate_table_identifier("fallback_manifest_table", manifest_table)?;
        }
        validate_sql_identifier(
            "fallback_manifest_version_column",
            &self.fallback_manifest_version_column,
        )?;
        validate_sql_identifier(
            "fallback_manifest_status_column",
            &self.fallback_manifest_status_column,
        )?;
        if self.fallback_manifest_active_value.trim().is_empty()
            || self
                .fallback_manifest_active_value
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(CapEdgeError::Config(
                "fallback_manifest_active_value must be non-empty and free of control characters"
                    .into(),
            ));
        }
        validate_sql_identifier("key_column", &self.key_column)?;
        validate_sql_identifier("blob_column", &self.blob_column)?;
        validate_sql_identifier("hash_column", &self.hash_column)?;
        validate_sql_identifier("mime_column", &self.mime_column)?;
        if let Some(vis_table) = &self.visibility_table {
            validate_table_identifier("visibility_table", vis_table)?;
        }
        validate_sql_identifier("visibility_key_column", &self.visibility_key_column)?;
        validate_sql_identifier("visibility_column", &self.visibility_column)?;
        if let Some(status_col) = &self.status_column {
            validate_sql_identifier("status_column", status_col)?;
        }
        Ok(())
    }

    /// Resolve the effective manifest table to `INNER JOIN` on versioned fallback queries.
    ///
    /// Returns explicit `fallback_manifest_table` when configured, or automatically derives
    /// the sibling `...CONTENTMANIFEST` / `...ContentManifest` table whenever `query_table`
    /// ends with `CONTENTFILES` (case-insensitive).
    #[must_use]
    pub fn effective_fallback_manifest_table(&self, query_table: &str) -> Option<String> {
        if let Some(explicit) = self
            .fallback_manifest_table
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(explicit.to_string());
        }
        let trimmed = query_table.trim();
        if let Some(prefix) = trimmed.strip_suffix("CONTENTFILES") {
            return Some(format!("{prefix}CONTENTMANIFEST"));
        }
        if let Some(prefix) = trimmed.strip_suffix("ContentFiles") {
            return Some(format!("{prefix}ContentManifest"));
        }
        if trimmed.to_ascii_lowercase().ends_with("contentfiles") {
            let prefix = &trimmed[..trimmed.len() - "contentfiles".len()];
            return Some(format!("{prefix}CONTENTMANIFEST"));
        }
        None
    }

    /// Return `true` if `visibility` matches (case-insensitively) any configured
    /// [`Self::bypass_visibility_values`] entry.
    #[must_use]
    pub fn should_bypass_visibility(&self, visibility: Option<&str>) -> bool {
        let Some(vis) = visibility.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        self.bypass_visibility_values
            .iter()
            .any(|blocked| blocked.trim().eq_ignore_ascii_case(vis))
    }

    /// Return `true` if `status` matches (case-insensitively) any configured
    /// [`Self::bypass_status_values`] entry (evaluated when [`Self::status_column`] is set).
    #[must_use]
    pub fn should_bypass_status(&self, status: Option<&str>) -> bool {
        if self.status_column.is_none() {
            return false;
        }
        let Some(st) = status.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        self.bypass_status_values
            .iter()
            .any(|blocked| blocked.trim().eq_ignore_ascii_case(st))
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
    /// - When [`Self::key_map`] is empty, extracts the direct slug after `path_prefix`.
    /// - When [`Self::key_map`] is non-empty, strips `path_prefix` (matching both bare
    ///   `/prefix` and `/prefix/...`), rejects `..`, `\`, and control characters, canonicalizes
    ///   the relative route identically to `packages/core/page-key-map.js#canonicalizeRoute`,
    ///   and returns the mapped HANA lookup key only when present in `key_map`.
    ///
    /// Returns `None` if the path does not match `path_prefix`, is not allow-listed in
    /// `key_map`, has an empty key, or contains unsafe path traversal/control characters.
    #[must_use]
    pub fn match_key<'a>(&'a self, path: &'a str) -> Option<&'a str> {
        if !self.key_map.is_empty() {
            let base_prefix = self.path_prefix.trim_end_matches('/');
            let after = path.strip_prefix(base_prefix)?;
            let canonical = if after.is_empty() {
                "/".to_string()
            } else if after.starts_with('/') {
                canonicalize_route(after)?
            } else if after.starts_with('?') || after.starts_with('#') {
                if after.contains("..")
                    || after.contains('\\')
                    || after.bytes().any(|b| b < 0x20 || b == 0x7f)
                {
                    return None;
                }
                "/".to_string()
            } else {
                return None;
            };
            return self.key_map.get(&canonical).map(String::as_str);
        }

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

    /// Return `true` if `key` matches any configured [`Self::passthrough_prefixes`] or
    /// [`Self::passthrough_suffixes`].
    #[must_use]
    pub fn is_passthrough(&self, key: &str) -> bool {
        if self.passthrough_prefixes.is_empty() && self.passthrough_suffixes.is_empty() {
            return false;
        }
        let lower = key.to_ascii_lowercase();
        let prefix_hit = self.passthrough_prefixes.iter().any(|prefix| {
            !prefix.is_empty()
                && (key.starts_with(prefix) || lower.starts_with(&prefix.to_ascii_lowercase()))
        });
        if prefix_hit {
            return true;
        }
        self.passthrough_suffixes.iter().any(|suffix| {
            !suffix.is_empty()
                && (key.ends_with(suffix) || lower.ends_with(&suffix.to_ascii_lowercase()))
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

/// Declarative off-heap response cache rule (`[[proxy_cache]]`) for read-only public
/// CAP upstream `GET`/`HEAD` routes (e.g. `/content/nav`, `/api/ChatConfig`, `/api/alerts`,
/// `/build/*`, `/graph/explore-data`, `/graph/neighborhood(`, `/content/image-source`).
///
/// Only `200 OK` responses without `Set-Cookie` and without `Cache-Control: private` or
/// `no-store` are eligible for caching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyCacheRule {
    /// Incoming URL path prefix (or exact path when `exact = true`), starting with `'/'`.
    pub path_prefix: String,

    /// When `true`, matches only the exact path (ignoring a single trailing slash); when `false`,
    /// matches any path starting with `path_prefix`.
    #[serde(default)]
    pub exact: bool,

    /// Cache entry time-to-live in seconds (default `60`).
    #[serde(default = "default_proxy_cache_ttl_secs")]
    pub ttl_secs: u64,

    /// Include the raw URI query string in the cache key (default `true`).
    #[serde(default = "default_true")]
    pub include_query: bool,

    /// Bypass cache and proxy directly to CAP when an `Authorization` header is present (default `true`).
    #[serde(default = "default_true")]
    pub bypass_when_authenticated: bool,

    /// Bypass cache and proxy directly to CAP when a `Cookie` header is present (default `false`).
    #[serde(default)]
    pub bypass_on_cookie: bool,

    /// Tie cache entries to the active coherence generation so `bump_generation()` /
    /// `POST /_edge/invalidate` / HANA coherence poller flushes them immediately (default `true`).
    #[serde(default = "default_true")]
    pub coherence_invalidated: bool,

    /// Gzip-compress eligible text/JSON/XML responses once off-heap when the upstream response
    /// arrived uncompressed (default `true`). Set `false` for already-compressed binary routes
    /// such as `image/*`.
    #[serde(default = "default_true")]
    pub compress: bool,

    /// Maximum upstream response body size in bytes eligible for caching (default 16 MiB).
    #[serde(default = "default_proxy_cache_max_entry_bytes")]
    pub max_entry_bytes: usize,
}

impl ProxyCacheRule {
    /// Construct a new [`ProxyCacheRule`] with safe defaults.
    #[must_use]
    pub fn new(path_prefix: impl Into<String>, ttl_secs: u64) -> Self {
        Self {
            path_prefix: path_prefix.into(),
            exact: false,
            ttl_secs,
            include_query: true,
            bypass_when_authenticated: true,
            bypass_on_cookie: false,
            coherence_invalidated: true,
            compress: true,
            max_entry_bytes: DEFAULT_PROXY_CACHE_MAX_ENTRY_BYTES,
        }
    }

    /// Return `true` if `path` matches this rule.
    #[must_use]
    pub fn matches_path(&self, path: &str) -> bool {
        if self.exact {
            let p = path.trim_end_matches('/');
            let target = self.path_prefix.trim_end_matches('/');
            if target.is_empty() {
                path == "/"
            } else {
                p == target
            }
        } else {
            path.starts_with(&self.path_prefix)
        }
    }

    /// Validate path prefix, TTL, and entry size ceiling.
    pub fn validate(&self) -> Result<()> {
        if !self.path_prefix.starts_with('/') {
            return Err(CapEdgeError::Config(format!(
                "proxy_cache path_prefix must start with '/': {:?}",
                self.path_prefix
            )));
        }
        if self.ttl_secs == 0 {
            return Err(CapEdgeError::Config(format!(
                "proxy_cache ttl_secs must be > 0 for {:?}",
                self.path_prefix
            )));
        }
        if self.max_entry_bytes == 0 {
            return Err(CapEdgeError::Config(format!(
                "proxy_cache max_entry_bytes must be > 0 for {:?}",
                self.path_prefix
            )));
        }
        Ok(())
    }
}

/// Cross-instance cache-generation coherence configuration (`[coherence]`).
///
/// Mirrors `tutorials-ims` `content-cache-coherence.js` (`#1621`): polls a shared
/// generation token stored in HANA (by CAP `cds-caching`) and/or exposes an authenticated
/// or loopback-restricted `POST /_edge/invalidate` webhook for instant cache flushes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoherenceConfig {
    /// Enable the background HANA generation poller (default `false`).
    #[serde(default)]
    pub enabled: bool,

    /// Shared HANA table holding the generation token (default `"CDS_CACHING_CACHE"`).
    #[serde(default = "default_coherence_table")]
    pub table: String,

    /// Key column on `table` (default `"ID"`).
    #[serde(default = "default_coherence_key_column")]
    pub key_column: String,

    /// Value column on `table` (default `"VALUE"`).
    #[serde(default = "default_coherence_value_column")]
    pub value_column: String,

    /// Row key storing the generation token (default `"content-cache-generation"`).
    #[serde(default = "default_coherence_generation_key")]
    pub generation_key: String,

    /// Polling interval in seconds when `enabled` is `true` (default `5`).
    #[serde(default = "default_coherence_poll_interval_secs")]
    pub poll_interval_secs: u64,

    /// Optional HTTP `POST` endpoint path for explicit invalidation
    /// (default `Some("/_edge/invalidate")`). Set to `""` or `None` to disable.
    #[serde(default = "default_invalidate_endpoint")]
    pub invalidate_endpoint: Option<String>,

    /// Optional environment variable name holding a shared bearer token for
    /// `POST /_edge/invalidate`. When unset (or empty), the endpoint is restricted
    /// to direct loopback (`127.0.0.1` / `::1`) callers only.
    #[serde(default)]
    pub invalidate_token_env: Option<String>,
}

impl Default for CoherenceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            table: default_coherence_table(),
            key_column: default_coherence_key_column(),
            value_column: default_coherence_value_column(),
            generation_key: default_coherence_generation_key(),
            poll_interval_secs: default_coherence_poll_interval_secs(),
            invalidate_endpoint: default_invalidate_endpoint(),
            invalidate_token_env: None,
        }
    }
}

impl CoherenceConfig {
    /// Validate SQL identifiers, generation key, polling interval, and webhook path.
    pub fn validate(&self) -> Result<()> {
        self.validate_identifiers()?;
        if self.generation_key.trim().is_empty() || self.generation_key.contains('\0') {
            return Err(CapEdgeError::Config(
                "coherence.generation_key must be non-empty and free of NUL bytes".into(),
            ));
        }
        if self.poll_interval_secs == 0 {
            return Err(CapEdgeError::Config(
                "coherence.poll_interval_secs must be greater than 0".into(),
            ));
        }
        if let Some(ep) = &self.invalidate_endpoint {
            let trimmed = ep.trim();
            if !trimmed.is_empty() && (!trimmed.starts_with('/') || trimmed.len() < 2) {
                return Err(CapEdgeError::Config(format!(
                    "coherence.invalidate_endpoint must start with '/' and be non-root: {ep:?}"
                )));
            }
        }
        Ok(())
    }

    /// Validate all SQL table and column identifiers on this coherence configuration.
    pub fn validate_identifiers(&self) -> Result<()> {
        validate_table_identifier("coherence.table", &self.table)?;
        validate_sql_identifier("coherence.key_column", &self.key_column)?;
        validate_sql_identifier("coherence.value_column", &self.value_column)?;
        Ok(())
    }

    /// Return the normalized webhook path if enabled, or `None` when disabled/empty.
    #[must_use]
    pub fn normalized_invalidate_endpoint(&self) -> Option<&str> {
        self.invalidate_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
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

fn default_manifest_version_column() -> String {
    "VERSION".to_string()
}

fn default_manifest_status_column() -> String {
    "STATUS".to_string()
}

fn default_manifest_active_value() -> String {
    "ACTIVE".to_string()
}

const fn default_true() -> bool {
    true
}

fn default_cache_control() -> String {
    DEFAULT_CACHE_CONTROL.to_string()
}

fn default_visibility_key_column() -> String {
    "SLUG".to_string()
}

fn default_visibility_column() -> String {
    "VISIBILITY".to_string()
}

fn default_bypass_visibility_values() -> Vec<String> {
    vec!["ROLE_GATED".to_string()]
}

fn default_bypass_status_values() -> Vec<String> {
    vec!["INACTIVE".to_string()]
}

fn default_coherence_table() -> String {
    DEFAULT_COHERENCE_TABLE.to_string()
}

fn default_coherence_key_column() -> String {
    DEFAULT_COHERENCE_KEY_COLUMN.to_string()
}

fn default_coherence_value_column() -> String {
    DEFAULT_COHERENCE_VALUE_COLUMN.to_string()
}

fn default_coherence_generation_key() -> String {
    DEFAULT_COHERENCE_GENERATION_KEY.to_string()
}

const fn default_coherence_poll_interval_secs() -> u64 {
    DEFAULT_COHERENCE_POLL_INTERVAL_SECS
}

fn default_invalidate_endpoint() -> Option<String> {
    Some(DEFAULT_INVALIDATE_ENDPOINT.to_string())
}

const fn default_proxy_cache_max_bytes() -> u64 {
    DEFAULT_PROXY_CACHE_MAX_BYTES
}

const fn default_proxy_cache_ttl_secs() -> u64 {
    DEFAULT_PROXY_CACHE_TTL_SECS
}

const fn default_proxy_cache_max_entry_bytes() -> usize {
    DEFAULT_PROXY_CACHE_MAX_ENTRY_BYTES
}

/// Canonicalize a relative route identically to `packages/core/page-key-map.js#canonicalizeRoute`:
/// reject `..`, `\`, and ASCII control characters; strip `?query` and `#fragment`;
/// lowercase ASCII; ensure a leading `/`; and for extensionless routes (not ending in
/// `\.[a-z0-9]+`) ensure a trailing `/`.
fn canonicalize_route(input: &str) -> Option<String> {
    if input.is_empty()
        || input.contains("..")
        || input.contains('\\')
        || input.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let stripped = input
        .split('?')
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("");
    let mut canonical = stripped.to_ascii_lowercase();
    if !canonical.starts_with('/') {
        canonical.insert(0, '/');
    }
    if !has_ascii_extension(&canonical) && !canonical.ends_with('/') {
        canonical.push('/');
    }
    Some(canonical)
}

/// Return `true` when `lower_path` ends with `\.[a-z0-9]+` (matching JS `/\.[a-z0-9]+$/`).
fn has_ascii_extension(lower_path: &str) -> bool {
    let Some((_, ext)) = lower_path.rsplit_once('.') else {
        return false;
    };
    !ext.is_empty()
        && ext
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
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
        assert_eq!(route.visibility_table, None);
        assert_eq!(route.visibility_key_column, "SLUG");
        assert_eq!(route.visibility_column, "VISIBILITY");
        assert_eq!(route.bypass_visibility_values, vec!["ROLE_GATED"]);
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
        assert!(!cfg.coherence.enabled);
        assert_eq!(cfg.coherence.table, DEFAULT_COHERENCE_TABLE);
        assert_eq!(cfg.coherence.key_column, DEFAULT_COHERENCE_KEY_COLUMN);
        assert_eq!(cfg.coherence.value_column, DEFAULT_COHERENCE_VALUE_COLUMN);
        assert_eq!(
            cfg.coherence.generation_key,
            DEFAULT_COHERENCE_GENERATION_KEY
        );
        assert_eq!(
            cfg.coherence.poll_interval_secs,
            DEFAULT_COHERENCE_POLL_INTERVAL_SECS
        );
        assert_eq!(
            cfg.coherence.normalized_invalidate_endpoint(),
            Some(DEFAULT_INVALIDATE_ENDPOINT)
        );
    }

    #[test]
    fn parses_visibility_guard_and_coherence_toml() {
        let toml = r#"
[[blob_routes]]
path_prefix = "/content/tutorials/"
table = "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT"
visibility_table = "COM_SAP_DEVELOPERS_IMS_TUTORIALS"
visibility_key_column = "SLUG"
visibility_column = "VISIBILITY"
bypass_visibility_values = ["ROLE_GATED", "INTERNAL"]

[coherence]
enabled = true
table = "MY_SCHEMA.CDS_CACHING_CACHE"
key_column = "ID"
value_column = "VALUE"
generation_key = "content-cache-generation"
poll_interval_secs = 3
invalidate_endpoint = "/_edge/invalidate"
invalidate_token_env = "EDGE_INVALIDATE_TOKEN"
"#;
        let cfg = CapEdgeConfig::from_toml_str(toml).expect("valid config");
        let route = &cfg.blob_routes[0];
        assert_eq!(
            route.visibility_table.as_deref(),
            Some("COM_SAP_DEVELOPERS_IMS_TUTORIALS")
        );
        assert!(route.should_bypass_visibility(Some("ROLE_GATED")));
        assert!(route.should_bypass_visibility(Some("role_gated")));
        assert!(route.should_bypass_visibility(Some("internal")));
        assert!(!route.should_bypass_visibility(Some("PUBLIC")));
        assert!(!route.should_bypass_visibility(None));

        assert!(cfg.coherence.enabled);
        assert_eq!(cfg.coherence.table, "MY_SCHEMA.CDS_CACHING_CACHE");
        assert_eq!(cfg.coherence.poll_interval_secs, 3);
        assert_eq!(
            cfg.coherence.invalidate_token_env.as_deref(),
            Some("EDGE_INVALIDATE_TOKEN")
        );
    }

    #[test]
    fn rejects_sql_injection_in_toml_identifiers() {
        let bad_cases = [
            r#"
[[blob_routes]]
path_prefix = "/content/tutorials/"
table = "CONTENT; DROP TABLE USERS--"
"#,
            r#"
[[blob_routes]]
path_prefix = "/content/tutorials/"
table = "CONTENT_CURRENT"
visibility_table = "TUTORIALS; DROP TABLE USERS--"
"#,
            r#"
[[blob_routes]]
path_prefix = "/content/tutorials/"
table = "CONTENT_CURRENT"
visibility_table = "TUTORIALS"
visibility_key_column = "SLUG OR 1=1"
"#,
            r#"
[[blob_routes]]
path_prefix = "/content/tutorials/"
table = "CONTENT_CURRENT"
visibility_table = "TUTORIALS"
visibility_column = "VISIBILITY\"--"
"#,
            r#"
[coherence]
enabled = true
table = "CDS_CACHING_CACHE; DELETE FROM USERS"
"#,
            r#"
[coherence]
enabled = true
key_column = "ID; --"
"#,
            r#"
[coherence]
enabled = true
value_column = "VALUE' OR '1'='1"
"#,
        ];

        for bad_toml in bad_cases {
            let err = CapEdgeConfig::from_toml_str(bad_toml).unwrap_err();
            assert!(
                matches!(err, CapEdgeError::InvalidSqlIdentifier { .. }),
                "expected InvalidSqlIdentifier for:\n{bad_toml}\ngot: {err:?}"
            );
        }
    }

    #[test]
    fn key_map_allow_list_canonicalizes_and_rejects_unmapped_or_unsafe_paths() {
        let toml = r#"
[[blob_routes]]
path_prefix = "/content/pages/"
table = "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT"
passthrough_on_miss = true

[blob_routes.key_map]
"/" = "page-index"
"/browse/" = "page-browse"
"/teched/schedule/" = "page-teched-schedule"
"/sitemap.xml" = "page-sitemap.xml"
"/llms-full.txt" = "page-llms-full.txt"
"#;
        let cfg = CapEdgeConfig::from_toml_str(toml).expect("valid key_map config");
        let route = &cfg.blob_routes[0];
        assert!(route.passthrough_on_miss);

        // Bare prefix (no trailing slash) and prefix with trailing slash both resolve to "/" -> "page-index".
        assert_eq!(route.match_key("/content/pages"), Some("page-index"));
        assert_eq!(route.match_key("/content/pages/"), Some("page-index"));
        assert_eq!(
            route.match_key("/content/pages?ref=nav"),
            Some("page-index")
        );

        // Case-insensitive + optional trailing slash canonicalization for extensionless routes.
        assert_eq!(
            route.match_key("/content/pages/browse"),
            Some("page-browse")
        );
        assert_eq!(
            route.match_key("/content/pages/browse/"),
            Some("page-browse")
        );
        assert_eq!(
            route.match_key("/content/pages/BROWSE"),
            Some("page-browse")
        );
        assert_eq!(
            route.match_key("/content/pages/BROWSE?tab=all#top"),
            Some("page-browse")
        );
        assert_eq!(
            route.match_key("/content/pages/TechEd/Schedule"),
            Some("page-teched-schedule")
        );

        // Extension routes stay without trailing slash.
        assert_eq!(
            route.match_key("/content/pages/sitemap.xml"),
            Some("page-sitemap.xml")
        );
        assert_eq!(
            route.match_key("/content/pages/SITEMAP.XML"),
            Some("page-sitemap.xml")
        );
        assert_eq!(
            route.match_key("/content/pages/llms-full.txt"),
            Some("page-llms-full.txt")
        );

        // Unmapped routes (including index.html & sibling prefixes) return None so they pass through to CAP.
        assert_eq!(route.match_key("/content/pages/browse/index.html"), None);
        assert_eq!(route.match_key("/content/pages/unknown"), None);
        assert_eq!(route.match_key("/content/pages-other/browse"), None);
        assert_eq!(route.match_key("/content/tutorials/cap-intro"), None);

        // Traversal, backslashes, and control chars are rejected outright.
        assert_eq!(route.match_key("/content/pages/../secret"), None);
        assert_eq!(route.match_key("/content/pages/browse\\..\\"), None);
        assert_eq!(route.match_key("/content/pages/foo\\bar"), None);
        assert_eq!(route.match_key("/content/pages/browse\x00"), None);
        assert_eq!(route.match_key("/content/pages/browse\x1f"), None);
        assert_eq!(route.match_key("/content/pages/browse\x7f"), None);
        assert_eq!(route.match_key("/content/pages?q=.."), None);

        // Also works identically when path_prefix omits the trailing slash.
        let mut no_slash_route = route.clone();
        no_slash_route.path_prefix = "/content/pages".to_string();
        assert_eq!(
            no_slash_route.match_key("/content/pages"),
            Some("page-index")
        );
        assert_eq!(
            no_slash_route.match_key("/content/pages/"),
            Some("page-index")
        );
        assert_eq!(
            no_slash_route.match_key("/content/pages/BROWSE"),
            Some("page-browse")
        );
        assert_eq!(
            no_slash_route.match_key("/content/pages/sitemap.xml"),
            Some("page-sitemap.xml")
        );
        assert_eq!(no_slash_route.match_key("/content/pages-other"), None);
    }

    #[test]
    fn parses_passthrough_on_miss_explicit_false_and_default_true() {
        let toml = r#"
[[blob_routes]]
path_prefix = "/content/pages"
table = "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT"

[[blob_routes]]
path_prefix = "/content/strict/"
table = "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT"
passthrough_on_miss = false
"#;
        let cfg = CapEdgeConfig::from_toml_str(toml).expect("valid config");
        assert!(cfg.blob_routes[0].passthrough_on_miss);
        assert!(!cfg.blob_routes[1].passthrough_on_miss);
    }

    #[test]
    fn parses_json_waf_graphql_guard_and_blob_mime_map_toml() {
        let toml = r#"
[json_waf]
enabled = true
path_prefixes = ["/mcp", "/a2a", "/chat/stream"]
max_body_bytes = 65536
max_depth = 12
max_keys = 250
max_array_len = 200

[graphql_guard]
enabled = true
public_paths = ["/graphql/public"]
auth_paths = ["/graphql"]
max_body_bytes = 65536
max_depth = 10
max_complexity = 500
block_introspection_on_public = true

[[blob_routes]]
path_prefix = "/content/pages/"
table = "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT"

[blob_routes.key_map]
"/sitemap.xml" = "page-sitemap-xml"
"/index.xml" = "page-index-xml"
"/llms.txt" = "page-llms-txt"
"/llms-full.txt" = "page-llms-full-txt"

[blob_routes.mime_map]
"page-sitemap-xml" = "application/xml; charset=utf-8"
"page-index-xml" = "application/rss+xml; charset=utf-8"
"page-llms-txt" = "text/plain; charset=utf-8"
"page-llms-full-txt" = "text/markdown; charset=utf-8"
"#;
        let cfg = CapEdgeConfig::from_toml_str(toml).expect("valid config");

        assert!(cfg.json_waf.enabled);
        assert_eq!(
            cfg.json_waf.path_prefixes,
            vec!["/mcp", "/a2a", "/chat/stream"]
        );
        assert_eq!(cfg.json_waf.max_body_bytes, 65_536);
        assert_eq!(cfg.json_waf.max_depth, 12);
        assert_eq!(cfg.json_waf.max_keys, 250);
        assert_eq!(cfg.json_waf.max_array_len, 200);

        assert!(cfg.graphql_guard.enabled);
        assert_eq!(cfg.graphql_guard.public_paths, vec!["/graphql/public"]);
        assert_eq!(cfg.graphql_guard.auth_paths, vec!["/graphql"]);
        assert_eq!(cfg.graphql_guard.max_body_bytes, 65_536);
        assert_eq!(cfg.graphql_guard.max_depth, 10);
        assert_eq!(cfg.graphql_guard.max_complexity, 500);
        assert!(cfg.graphql_guard.block_introspection_on_public);

        let route = &cfg.blob_routes[0];
        assert_eq!(
            route.resolve_mime_override("page-sitemap-xml"),
            Some("application/xml; charset=utf-8")
        );
        assert_eq!(
            route.resolve_mime_override("page-index-xml"),
            Some("application/rss+xml; charset=utf-8")
        );
        assert_eq!(
            route.resolve_mime_override("page-llms-txt"),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(
            route.resolve_mime_override("page-llms-full-txt"),
            Some("text/markdown; charset=utf-8")
        );
        assert_eq!(route.resolve_mime_override("page-browse"), None);
    }

    #[test]
    fn defaults_disable_json_waf_and_graphql_guard_and_reject_invalid_configs() {
        let minimal = CapEdgeConfig::from_toml_str("").expect("empty toml uses defaults");
        assert!(!minimal.json_waf.enabled);
        assert_eq!(minimal.json_waf.max_body_bytes, 262_144);
        assert_eq!(minimal.json_waf.max_depth, 16);
        assert_eq!(minimal.json_waf.max_keys, 500);
        assert_eq!(minimal.json_waf.max_array_len, 500);
        assert!(!minimal.graphql_guard.enabled);
        assert_eq!(minimal.graphql_guard.max_body_bytes, 131_072);
        assert_eq!(minimal.graphql_guard.max_depth, 15);
        assert_eq!(minimal.graphql_guard.max_complexity, 1_000);
        assert!(!minimal.graphql_guard.block_introspection_on_public);

        // Invalid mime_map control character / CRLF injection must be rejected.
        let bad_mime = r#"
[[blob_routes]]
path_prefix = "/content/pages/"
table = "CONTENTCURRENT"
[blob_routes.mime_map]
"page-sitemap-xml" = "application/xml\r\nX-Injected: evil"
"#;
        assert!(CapEdgeConfig::from_toml_str(bad_mime).is_err());

        // Invalid json_waf prefix (missing leading '/') must be rejected.
        let bad_waf = r#"
[json_waf]
enabled = true
path_prefixes = ["mcp"]
"#;
        assert!(CapEdgeConfig::from_toml_str(bad_waf).is_err());

        // Invalid graphql_guard zero depth must be rejected.
        let bad_gql = r#"
[graphql_guard]
enabled = true
max_depth = 0
"#;
        assert!(CapEdgeConfig::from_toml_str(bad_gql).is_err());
    }
}
