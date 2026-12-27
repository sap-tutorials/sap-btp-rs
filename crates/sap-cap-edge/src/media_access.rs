//! Native Rust `/content/media-access` public media authorization fast-path.
//!
//! Offloads pre-cache public media policy checks (`GET /content/media-access?u=<url>`)
//! directly from CAP Node.js to SAP HANA + an off-heap coherence-invalidated `moka` cache
//! so pages with dozens of screenshots authorize in `< 1 ms` without saturating V8.
//!
//! Implements 100% parity with `tutorials-ims/packages/content/media-policy.cjs` and
//! `packages/content/media-access.js` (anonymous public branch).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use http::StatusCode;
use sap_hdbhelper_pool::HanaPool;
use sap_hdbhelper_pool::hdbconnect_async::HdbValue;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::blob_store::{quote_table_identifier, validate_table_identifier};
use crate::error::{CapEdgeError, Result};

/// Default HTTP path intercepted for native public media authorization.
pub const DEFAULT_MEDIA_ACCESS_PATH: &str = "/content/media-access";

/// Default TTL for cached public media-access decisions (30 seconds).
/// Also immediately invalidated on `CapEdge::bump_generation()` / `POST /_edge/invalidate`.
pub const DEFAULT_MEDIA_ACCESS_CACHE_TTL_SECS: u64 = 30;

/// Default maximum cached URL entries in the media-access `moka` cache.
pub const DEFAULT_MEDIA_ACCESS_CACHE_MAX_ENTRIES: u64 = 16_384;

/// Maximum public stored media payload size in bytes (25 MiB, matching `media-resource-budget.js`).
pub const MAX_PUBLIC_MEDIA_BYTES: u64 = 25 * 1024 * 1024;

/// Maximum accepted raw `u` query parameter length (matches `media-policy.cjs`).
const MAX_MEDIA_URL_LEN: usize = 1024;

/// Allowed image file extensions for `kind = "image"` (matches `media-policy.cjs`).
const ALLOWED_IMAGE_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "webp", "gif", "avif", "svg", "ico", "bmp",
];

/// Declarative configuration for the native `/content/media-access` fast-path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaAccessConfig {
    /// Enable native Rust handling of `GET <path>?u=<url>` (default `false`).
    #[serde(default)]
    pub enabled: bool,

    /// Exact HTTP path to intercept (default `"/content/media-access"`).
    #[serde(default = "default_media_access_path")]
    pub path: String,

    /// HANA table storing `TutorialImages` rows (`SOURCEURL`, `SLUG`, `CHANNEL`).
    pub images_table: String,

    /// HANA table storing `Tutorials` rows (`SLUG`, `STATUS`, `VISIBILITY`).
    pub tutorials_table: String,

    /// HANA table storing `RepoCatalog` rows (`SLUG`, `OWNER`, `REPO`, `BRANCH`).
    pub repo_catalog_table: String,

    /// Maximum TTL in seconds for cached decisions (default `30`).
    #[serde(default = "default_media_access_cache_ttl_secs")]
    pub cache_ttl_secs: u64,

    /// Maximum number of URL entries retained in the off-heap `moka` cache (default `16384`).
    #[serde(default = "default_media_access_cache_max_entries")]
    pub cache_max_entries: u64,
}

fn default_media_access_path() -> String {
    DEFAULT_MEDIA_ACCESS_PATH.to_string()
}

const fn default_media_access_cache_ttl_secs() -> u64 {
    DEFAULT_MEDIA_ACCESS_CACHE_TTL_SECS
}

const fn default_media_access_cache_max_entries() -> u64 {
    DEFAULT_MEDIA_ACCESS_CACHE_MAX_ENTRIES
}

impl MediaAccessConfig {
    /// Validate SQL table identifiers, path syntax, and cache bounds.
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let path = self.path.trim();
        if path.is_empty() || !path.starts_with('/') {
            return Err(CapEdgeError::Config(
                "media_access.path must start with '/'".to_string(),
            ));
        }
        validate_table_identifier("media_access.images_table", &self.images_table)?;
        validate_table_identifier("media_access.tutorials_table", &self.tutorials_table)?;
        validate_table_identifier("media_access.repo_catalog_table", &self.repo_catalog_table)?;
        if self.cache_max_entries == 0 {
            return Err(CapEdgeError::Config(
                "media_access.cache_max_entries must be greater than zero".to_string(),
            ));
        }
        Ok(())
    }

    /// Return the normalized intercept path (trimmed, without trailing slash except root).
    #[must_use]
    pub fn normalized_path(&self) -> &str {
        let trimmed = self.path.trim();
        if trimmed.len() > 1 {
            trimmed.trim_end_matches('/')
        } else {
            trimmed
        }
    }
}

/// Parsed and validated GitHub raw image URL (100% parity with `parseMediaUrl` in `media-policy.cjs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMediaUrl {
    /// Canonical normalized URL string.
    pub url: String,
    /// GitHub organization/owner (`parts[0]`).
    pub owner: String,
    /// GitHub repository name (`parts[1]`).
    pub repo: String,
    /// Git branch/ref (`parts[2]`).
    pub git_ref: String,
    /// Tutorial slug when path matches `tutorials/<slug>/...` (`parts[3] == "tutorials" && parts.len() > 5`).
    pub slug: Option<String>,
    /// True when `repo` ends with `"-contribution"` (case-insensitive).
    pub qa: bool,
}

/// Parse and validate a raw image URL with exact parity to `packages/content/media-policy.cjs`.
#[must_use]
pub fn parse_media_url(value: &str) -> Option<ParsedMediaUrl> {
    if value.is_empty() || value.len() > MAX_MEDIA_URL_LEN {
        return None;
    }
    let url = Url::parse(value).ok()?;
    if url.scheme() != "https"
        || url.host_str() != Some("raw.githubusercontent.com")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }

    let raw_path = url.path().strip_prefix('/')?;
    let mut parts: Vec<String> = Vec::new();
    for seg in raw_path.split('/') {
        let decoded = percent_decode_utf8(seg)?;
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded
                .chars()
                .any(|c| matches!(c, '\\' | '/' | '%') || (c as u32) <= 0x1f)
        {
            return None;
        }
        parts.push(decoded);
    }

    if parts.len() < 4 {
        return None;
    }

    let filename = parts.last()?;
    let ext = filename.rsplit_once('.')?.1.to_ascii_lowercase();
    if !ALLOWED_IMAGE_EXTENSIONS.contains(&ext.as_str()) {
        return None;
    }

    let owner = parts[0].clone();
    let repo = parts[1].clone();
    let git_ref = parts[2].clone();
    let slug = if parts[3] == "tutorials" && parts.len() > 5 {
        Some(parts[4].clone())
    } else {
        None
    };
    let qa = repo.to_ascii_lowercase().ends_with("-contribution");

    Some(ParsedMediaUrl {
        url: url.to_string(),
        owner,
        repo,
        git_ref,
        slug,
        qa,
    })
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = from_hex(bytes[i + 1])?;
            let lo = from_hex(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

const fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Persisted `TutorialImages` metadata row returned by [`MediaAccessStore`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageMetaRow {
    pub exists: bool,
    pub slug: Option<String>,
    pub channel: Option<String>,
    pub byte_size: Option<i64>,
}

/// Persisted `Tutorials` row subset returned by [`MediaAccessStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TutorialMetaRow {
    pub status: Option<String>,
    pub visibility: Option<String>,
}

/// Persisted `RepoCatalog` row subset returned by [`MediaAccessStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoCatalogRow {
    pub owner: Option<String>,
    pub repo: Option<String>,
    pub branch: Option<String>,
}

/// Snapshot of DB facts needed to evaluate public media access for a single URL.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MediaAccessFacts {
    pub image: ImageMetaRow,
    pub tutorial: Option<TutorialMetaRow>,
    pub associated_visibility: Option<String>,
    pub catalog: Option<RepoCatalogRow>,
}

/// JSON response payload emitted by `GET /content/media-access?u=<url>` (matches `srv/server.js`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaAccessResponseBody {
    pub allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_channel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_channel: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub may_persist: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cacheable: Option<bool>,
}

/// Evaluated HTTP status + JSON body cached off-heap in `moka`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaAccessDecision {
    pub status: StatusCode,
    pub body: MediaAccessResponseBody,
}

impl MediaAccessDecision {
    /// Reject invalid URL (`404 {"allowed":false}`).
    #[must_use]
    pub fn not_found() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            body: MediaAccessResponseBody {
                allowed: false,
                private_channel: None,
                fallback_channel: None,
                may_persist: None,
                cacheable: None,
            },
        }
    }

    /// Reject oversized stored media (`413 {"allowed":false}`).
    #[must_use]
    pub fn payload_too_large() -> Self {
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            body: MediaAccessResponseBody {
                allowed: false,
                private_channel: None,
                fallback_channel: None,
                may_persist: None,
                cacheable: None,
            },
        }
    }

    /// Reject private channel URL (`403 {"allowed":false,"privateChannel":...}`).
    #[must_use]
    pub fn private_redirect(channel: &str) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            body: MediaAccessResponseBody {
                allowed: false,
                private_channel: Some(channel.to_string()),
                fallback_channel: None,
                may_persist: None,
                cacheable: None,
            },
        }
    }
}

fn matches_catalog(source: &ParsedMediaUrl, catalog: Option<&RepoCatalogRow>) -> bool {
    let Some(cat) = catalog else {
        return false;
    };
    let Some(cat_repo) = cat.repo.as_deref().filter(|s| !s.is_empty()) else {
        return false;
    };
    let cat_owner = cat
        .owner
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("sap-tutorials");
    source.owner.eq_ignore_ascii_case(cat_owner)
        && source.repo.eq_ignore_ascii_case(cat_repo)
        && cat.branch.as_deref() == Some(source.git_ref.as_str())
}

/// Pure public media-access policy evaluator (100% parity with `packages/content/media-access.js`).
#[must_use]
pub fn evaluate_public_media_access(
    source: &ParsedMediaUrl,
    facts: &MediaAccessFacts,
) -> MediaAccessDecision {
    if source.qa {
        return MediaAccessDecision::private_redirect("qa");
    }
    if facts
        .tutorial
        .as_ref()
        .and_then(|t| t.visibility.as_deref())
        == Some("ROLE_GATED")
    {
        return MediaAccessDecision::private_redirect("prerelease");
    }

    let catalog_matches = matches_catalog(source, facts.catalog.as_ref());

    let published = facts.tutorial.as_ref().is_some_and(|t| {
        t.status.as_deref() == Some("ACTIVE")
            && matches!(
                t.visibility.as_deref().unwrap_or("LISTED"),
                "LISTED" | "UNLISTED"
            )
    }) && catalog_matches;

    // Fail closed (`404 {"allowed":false}`) unless the tutorial is ACTIVE + LISTED/UNLISTED
    // and its RepoCatalog owner/repo/branch matches the requested raw GitHub URL.
    if !published {
        return MediaAccessDecision::not_found();
    }

    let oversized = facts.image.exists
        && facts
            .image
            .byte_size
            .and_then(|n| u64::try_from(n).ok())
            .is_some_and(|bytes| bytes > MAX_PUBLIC_MEDIA_BYTES);
    if oversized {
        return MediaAccessDecision::payload_too_large();
    }

    let stored = facts.image.exists
        && facts.image.channel.as_deref() == Some("prod")
        && facts.image.slug.as_deref() == source.slug.as_deref()
        && source.slug.is_some();

    let fallback = if !stored && facts.associated_visibility.as_deref() == Some("ROLE_GATED") {
        Some("prerelease".to_string())
    } else {
        None
    };

    MediaAccessDecision {
        status: StatusCode::OK,
        body: MediaAccessResponseBody {
            allowed: true,
            private_channel: None,
            fallback_channel: Some(fallback),
            may_persist: Some(!facts.image.exists),
            cacheable: Some(!facts.image.exists || stored),
        },
    }
}

/// Boxed future returned by [`MediaAccessStore::fetch_facts`].
pub type MediaAccessFuture<'a> =
    Pin<Box<dyn Future<Output = Result<MediaAccessFacts>> + Send + 'a>>;

/// Pluggable async store supplying HANA facts for public `/content/media-access`.
pub trait MediaAccessStore: Send + Sync {
    /// Load `TutorialImages`, `Tutorials`, and `RepoCatalog` metadata for `source`.
    fn fetch_facts<'a>(
        &'a self,
        config: &'a MediaAccessConfig,
        raw_url: &'a str,
        source: &'a ParsedMediaUrl,
    ) -> MediaAccessFuture<'a>;
}

/// Production SAP HANA implementation of [`MediaAccessStore`] backed by [`HanaPool`].
#[derive(Clone)]
pub struct HanaMediaAccessStore {
    pool: HanaPool,
}

impl HanaMediaAccessStore {
    /// Wrap a [`HanaPool`].
    #[must_use]
    pub const fn new(pool: HanaPool) -> Self {
        Self { pool }
    }

    async fn query_image_meta(
        conn: &sap_hdbhelper_pool::PooledHana,
        images_table: &str,
        raw_url: &str,
    ) -> Result<ImageMetaRow> {
        let q_table = quote_table_identifier("media_access.images_table", images_table)?;
        let sql = format!(
            r#"SELECT TOP 1 "SLUG", "CHANNEL", "BYTESIZE" FROM {q_table} WHERE "SOURCEURL" = ?"#
        );
        let mut stmt = conn
            .connection()
            .prepare(&sql)
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?;
        let mut rs = stmt
            .execute(&(raw_url,))
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?
            .into_result_set()
            .map_err(|e| CapEdgeError::Database(e.to_string()))?;
        let Some(row) = rs
            .next_row()
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?
        else {
            return Ok(ImageMetaRow::default());
        };
        let mut iter = row.into_iter();
        let slug = next_opt_string(&mut iter);
        let channel = next_opt_string(&mut iter);
        let byte_size = next_opt_i64(&mut iter);
        Ok(ImageMetaRow {
            exists: true,
            slug,
            channel,
            byte_size,
        })
    }

    async fn query_tutorial_and_catalog(
        conn: &sap_hdbhelper_pool::PooledHana,
        tutorials_table: &str,
        repo_catalog_table: &str,
        slug: &str,
    ) -> Result<(Option<TutorialMetaRow>, Option<RepoCatalogRow>)> {
        let q_tut = quote_table_identifier("media_access.tutorials_table", tutorials_table)?;
        let q_cat = quote_table_identifier("media_access.repo_catalog_table", repo_catalog_table)?;
        let sql = format!(
            r#"SELECT TOP 1 t."STATUS", t."VISIBILITY", r."OWNER", r."REPO", r."BRANCH" FROM {q_tut} AS t LEFT JOIN {q_cat} AS r ON r."SLUG" = t."SLUG" WHERE t."SLUG" = ?"#
        );
        let mut stmt = conn
            .connection()
            .prepare(&sql)
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?;
        let mut rs = stmt
            .execute(&(slug,))
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?
            .into_result_set()
            .map_err(|e| CapEdgeError::Database(e.to_string()))?;
        let Some(row) = rs
            .next_row()
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?
        else {
            return Ok((None, None));
        };
        let mut iter = row.into_iter();
        let status = next_opt_string(&mut iter);
        let visibility = next_opt_string(&mut iter);
        let owner = next_opt_string(&mut iter);
        let repo = next_opt_string(&mut iter);
        let branch = next_opt_string(&mut iter);

        let tutorial = Some(TutorialMetaRow { status, visibility });
        let catalog = if owner.is_some() || repo.is_some() || branch.is_some() {
            Some(RepoCatalogRow {
                owner,
                repo,
                branch,
            })
        } else {
            None
        };
        Ok((tutorial, catalog))
    }

    async fn query_tutorial_visibility(
        conn: &sap_hdbhelper_pool::PooledHana,
        tutorials_table: &str,
        slug: &str,
    ) -> Result<Option<String>> {
        let q_tut = quote_table_identifier("media_access.tutorials_table", tutorials_table)?;
        let sql = format!(r#"SELECT TOP 1 "VISIBILITY" FROM {q_tut} WHERE "SLUG" = ?"#);
        let mut stmt = conn
            .connection()
            .prepare(&sql)
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?;
        let mut rs = stmt
            .execute(&(slug,))
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?
            .into_result_set()
            .map_err(|e| CapEdgeError::Database(e.to_string()))?;
        let Some(row) = rs
            .next_row()
            .await
            .map_err(|e| CapEdgeError::Database(e.to_string()))?
        else {
            return Ok(None);
        };
        let mut iter = row.into_iter();
        Ok(next_opt_string(&mut iter))
    }
}

impl MediaAccessStore for HanaMediaAccessStore {
    fn fetch_facts<'a>(
        &'a self,
        config: &'a MediaAccessConfig,
        raw_url: &'a str,
        source: &'a ParsedMediaUrl,
    ) -> MediaAccessFuture<'a> {
        Box::pin(async move {
            let conn = self
                .pool
                .get()
                .await
                .map_err(|e| CapEdgeError::Database(e.to_string()))?;

            let image = Self::query_image_meta(&conn, &config.images_table, raw_url).await?;

            let (tutorial, catalog) = if let Some(slug) = source.slug.as_deref() {
                Self::query_tutorial_and_catalog(
                    &conn,
                    &config.tutorials_table,
                    &config.repo_catalog_table,
                    slug,
                )
                .await?
            } else {
                (None, None)
            };

            let associated_visibility = match image.slug.as_deref() {
                Some(img_slug) if Some(img_slug) != source.slug.as_deref() => {
                    Self::query_tutorial_visibility(&conn, &config.tutorials_table, img_slug)
                        .await?
                }
                _ => tutorial.as_ref().and_then(|t| t.visibility.clone()),
            };

            Ok(MediaAccessFacts {
                image,
                tutorial,
                associated_visibility,
                catalog,
            })
        })
    }
}

fn next_opt_string(iter: &mut impl Iterator<Item = HdbValue<'static>>) -> Option<String> {
    let val = iter.next()?;
    match val {
        HdbValue::NULL => None,
        HdbValue::STRING(s) => Some(s),
        other => Some(other.to_string()),
    }
}

fn next_opt_i64(iter: &mut impl Iterator<Item = HdbValue<'static>>) -> Option<i64> {
    let val = iter.next()?;
    match val {
        HdbValue::NULL => None,
        HdbValue::BIGINT(n) => Some(n),
        HdbValue::INT(n) => Some(i64::from(n)),
        HdbValue::SMALLINT(n) => Some(i64::from(n)),
        HdbValue::TINYINT(n) => Some(i64::from(n)),
        other => other.to_string().trim().parse::<i64>().ok(),
    }
}

/// In-memory [`MediaAccessStore`] for fast offline unit & router integration tests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryMediaAccessStore {
    images: Arc<RwLock<HashMap<String, ImageMetaRow>>>,
    tutorials: Arc<RwLock<HashMap<String, TutorialMetaRow>>>,
    catalogs: Arc<RwLock<HashMap<String, RepoCatalogRow>>>,
    fail_with: Arc<RwLock<Option<String>>>,
}

impl InMemoryMediaAccessStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed a `TutorialImages` row for `source_url`.
    pub fn insert_image(&self, source_url: impl Into<String>, row: ImageMetaRow) {
        self.images.write().unwrap().insert(source_url.into(), row);
    }

    /// Seed a `Tutorials` row for `slug`.
    pub fn insert_tutorial(&self, slug: impl Into<String>, row: TutorialMetaRow) {
        self.tutorials.write().unwrap().insert(slug.into(), row);
    }

    /// Seed a `RepoCatalog` row for `slug`.
    pub fn insert_catalog(&self, slug: impl Into<String>, row: RepoCatalogRow) {
        self.catalogs.write().unwrap().insert(slug.into(), row);
    }

    /// Simulate a HANA error on subsequent lookups (for fail-open fallback testing).
    pub fn set_error(&self, err: Option<String>) {
        *self.fail_with.write().unwrap() = err;
    }
}

impl MediaAccessStore for InMemoryMediaAccessStore {
    fn fetch_facts<'a>(
        &'a self,
        _config: &'a MediaAccessConfig,
        raw_url: &'a str,
        source: &'a ParsedMediaUrl,
    ) -> MediaAccessFuture<'a> {
        Box::pin(async move {
            if let Some(err) = self.fail_with.read().unwrap().clone() {
                return Err(CapEdgeError::Database(err));
            }
            let image = self
                .images
                .read()
                .unwrap()
                .get(raw_url)
                .cloned()
                .unwrap_or_default();
            let tutorial = source
                .slug
                .as_deref()
                .and_then(|s| self.tutorials.read().unwrap().get(s).cloned());
            let catalog = source
                .slug
                .as_deref()
                .and_then(|s| self.catalogs.read().unwrap().get(s).cloned());
            let associated_visibility = match image.slug.as_deref() {
                Some(img_slug) if Some(img_slug) != source.slug.as_deref() => self
                    .tutorials
                    .read()
                    .unwrap()
                    .get(img_slug)
                    .and_then(|t| t.visibility.clone()),
                _ => tutorial.as_ref().and_then(|t| t.visibility.clone()),
            };
            Ok(MediaAccessFacts {
                image,
                tutorial,
                associated_visibility,
                catalog,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_media_url_matches_js_policy() {
        let ok = parse_media_url(
            "https://raw.githubusercontent.com/sap-tutorials/abap-core-development/main/tutorials/abap-cloud-ui-from-interface/001.png",
        )
        .unwrap();
        assert_eq!(ok.owner, "sap-tutorials");
        assert_eq!(ok.repo, "abap-core-development");
        assert_eq!(ok.git_ref, "main");
        assert_eq!(ok.slug.as_deref(), Some("abap-cloud-ui-from-interface"));
        assert!(!ok.qa);

        let qa = parse_media_url(
            "https://raw.githubusercontent.com/sap-tutorials/abap-Contribution/main/tutorials/my-slug/shot.WEBP",
        )
        .unwrap();
        assert!(qa.qa);
        assert_eq!(qa.slug.as_deref(), Some("my-slug"));

        // Non-tutorial path has slug = None
        let root_img = parse_media_url(
            "https://raw.githubusercontent.com/sap-tutorials/Tutorials/main/logo.png",
        )
        .unwrap();
        assert!(root_img.slug.is_none());

        // Reject invalid hosts, schemes, query strings, traversal, non-image extensions
        assert!(parse_media_url("http://raw.githubusercontent.com/a/b/c/d.png").is_none());
        assert!(parse_media_url("https://evil.example.com/a/b/c/d.png").is_none());
        assert!(parse_media_url("https://raw.githubusercontent.com/a/b/c/d.png?x=1").is_none());
        assert!(parse_media_url("https://raw.githubusercontent.com/a/b/c/d.png#h").is_none());
        assert!(parse_media_url("https://raw.githubusercontent.com:8443/a/b/c/d.png").is_none());
        assert!(parse_media_url("https://raw.githubusercontent.com/a/b/c/../d.png").is_none());
        assert!(parse_media_url("https://raw.githubusercontent.com/a/b/c/%2e%2e/d.png").is_none());
        assert!(parse_media_url("https://raw.githubusercontent.com/a/b/c/script.js").is_none());
        assert!(
            parse_media_url(&format!(
                "https://raw.githubusercontent.com/a/b/c/{}.png",
                "x".repeat(1024)
            ))
            .is_none()
        );
    }

    #[test]
    fn evaluate_policy_covers_all_security_branches() {
        let pub_src = parse_media_url(
            "https://raw.githubusercontent.com/sap-tutorials/abap-core-development/main/tutorials/my-tut/01.png",
        )
        .unwrap();

        // 1. QA contribution repo -> 403 privateChannel=qa
        let qa_src = parse_media_url(
            "https://raw.githubusercontent.com/sap-tutorials/abap-Contribution/main/tutorials/my-tut/01.png",
        )
        .unwrap();
        let d_qa = evaluate_public_media_access(&qa_src, &MediaAccessFacts::default());
        assert_eq!(d_qa.status, StatusCode::FORBIDDEN);
        assert_eq!(d_qa.body.private_channel.as_deref(), Some("qa"));

        // 2. ROLE_GATED tutorial -> 403 privateChannel=prerelease
        let d_gate = evaluate_public_media_access(
            &pub_src,
            &MediaAccessFacts {
                tutorial: Some(TutorialMetaRow {
                    status: Some("ACTIVE".into()),
                    visibility: Some("ROLE_GATED".into()),
                }),
                ..Default::default()
            },
        );
        assert_eq!(d_gate.status, StatusCode::FORBIDDEN);
        assert_eq!(d_gate.body.private_channel.as_deref(), Some("prerelease"));

        // 3. Active published + stored prod image -> 200 cacheable=true, mayPersist=false
        let d_stored = evaluate_public_media_access(
            &pub_src,
            &MediaAccessFacts {
                image: ImageMetaRow {
                    exists: true,
                    slug: Some("my-tut".into()),
                    channel: Some("prod".into()),
                    byte_size: Some(1024),
                },
                tutorial: Some(TutorialMetaRow {
                    status: Some("ACTIVE".into()),
                    visibility: Some("LISTED".into()),
                }),
                associated_visibility: Some("LISTED".into()),
                catalog: Some(RepoCatalogRow {
                    owner: None,                                // defaults to sap-tutorials
                    repo: Some("ABAP-Core-Development".into()), // case-insensitive repo match
                    branch: Some("main".into()),
                }),
            },
        );
        assert_eq!(d_stored.status, StatusCode::OK);
        assert!(d_stored.body.allowed);
        assert_eq!(d_stored.body.cacheable, Some(true));
        assert_eq!(d_stored.body.may_persist, Some(false));
        assert_eq!(d_stored.body.fallback_channel, Some(None));

        // 4. Active published UNLISTED + cold (not stored yet) -> 200 cacheable=true, mayPersist=true
        let d_cold = evaluate_public_media_access(
            &pub_src,
            &MediaAccessFacts {
                image: ImageMetaRow::default(),
                tutorial: Some(TutorialMetaRow {
                    status: Some("ACTIVE".into()),
                    visibility: Some("UNLISTED".into()),
                }),
                associated_visibility: None,
                catalog: Some(RepoCatalogRow {
                    owner: Some("SAP-Tutorials".into()),
                    repo: Some("abap-core-development".into()),
                    branch: Some("main".into()),
                }),
            },
        );
        assert_eq!(d_cold.status, StatusCode::OK);
        assert_eq!(d_cold.body.cacheable, Some(true));
        assert_eq!(d_cold.body.may_persist, Some(true));

        // 5. Unpublished / INACTIVE / non-LISTED-UNLISTED / non-catalog URLs MUST fail closed (404 allowed=false)
        let d_missing = evaluate_public_media_access(&pub_src, &MediaAccessFacts::default());
        assert_eq!(d_missing.status, StatusCode::NOT_FOUND);
        assert!(!d_missing.body.allowed);

        let d_inactive = evaluate_public_media_access(
            &pub_src,
            &MediaAccessFacts {
                tutorial: Some(TutorialMetaRow {
                    status: Some("INACTIVE".into()),
                    visibility: Some("LISTED".into()),
                }),
                catalog: Some(RepoCatalogRow {
                    owner: Some("sap-tutorials".into()),
                    repo: Some("abap-core-development".into()),
                    branch: Some("main".into()),
                }),
                ..Default::default()
            },
        );
        assert_eq!(d_inactive.status, StatusCode::NOT_FOUND);
        assert!(!d_inactive.body.allowed);

        let d_non_listed = evaluate_public_media_access(
            &pub_src,
            &MediaAccessFacts {
                tutorial: Some(TutorialMetaRow {
                    status: Some("ACTIVE".into()),
                    visibility: Some("ARCHIVED".into()),
                }),
                catalog: Some(RepoCatalogRow {
                    owner: Some("sap-tutorials".into()),
                    repo: Some("abap-core-development".into()),
                    branch: Some("main".into()),
                }),
                ..Default::default()
            },
        );
        assert_eq!(d_non_listed.status, StatusCode::NOT_FOUND);
        assert!(!d_non_listed.body.allowed);

        let foreign_owner = parse_media_url(
            "https://raw.githubusercontent.com/evil-org/abap-core-development/main/tutorials/my-tut/01.png",
        )
        .unwrap();
        let d_bad_owner = evaluate_public_media_access(
            &foreign_owner,
            &MediaAccessFacts {
                tutorial: Some(TutorialMetaRow {
                    status: Some("ACTIVE".into()),
                    visibility: Some("LISTED".into()),
                }),
                catalog: Some(RepoCatalogRow {
                    owner: Some("sap-tutorials".into()),
                    repo: Some("abap-core-development".into()),
                    branch: Some("main".into()),
                }),
                ..Default::default()
            },
        );
        assert_eq!(d_bad_owner.status, StatusCode::NOT_FOUND);
        assert!(!d_bad_owner.body.allowed);

        let d_bad_branch = evaluate_public_media_access(
            &pub_src,
            &MediaAccessFacts {
                tutorial: Some(TutorialMetaRow {
                    status: Some("ACTIVE".into()),
                    visibility: Some("LISTED".into()),
                }),
                catalog: Some(RepoCatalogRow {
                    owner: Some("sap-tutorials".into()),
                    repo: Some("abap-core-development".into()),
                    branch: Some("master".into()),
                }),
                ..Default::default()
            },
        );
        assert_eq!(d_bad_branch.status, StatusCode::NOT_FOUND);
        assert!(!d_bad_branch.body.allowed);

        // 6. Oversized stored image (> 25 MiB) -> 413 Payload Too Large (allowed=false)
        let d_oversized = evaluate_public_media_access(
            &pub_src,
            &MediaAccessFacts {
                image: ImageMetaRow {
                    exists: true,
                    slug: Some("my-tut".into()),
                    channel: Some("prod".into()),
                    byte_size: Some(i64::try_from(MAX_PUBLIC_MEDIA_BYTES + 1).unwrap()),
                },
                tutorial: Some(TutorialMetaRow {
                    status: Some("ACTIVE".into()),
                    visibility: Some("LISTED".into()),
                }),
                catalog: Some(RepoCatalogRow {
                    owner: Some("sap-tutorials".into()),
                    repo: Some("abap-core-development".into()),
                    branch: Some("main".into()),
                }),
                ..Default::default()
            },
        );
        assert_eq!(d_oversized.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(!d_oversized.body.allowed);

        // 7. Published tutorial whose historical image row belongs to a ROLE_GATED sibling ->
        //    200 cacheable=false, mayPersist=false, fallbackChannel=prerelease
        let d_fallback = evaluate_public_media_access(
            &pub_src,
            &MediaAccessFacts {
                image: ImageMetaRow {
                    exists: true,
                    slug: Some("beta-tut".into()),
                    channel: Some("prod".into()),
                    byte_size: Some(2048),
                },
                tutorial: Some(TutorialMetaRow {
                    status: Some("ACTIVE".into()),
                    visibility: Some("LISTED".into()),
                }),
                associated_visibility: Some("ROLE_GATED".into()),
                catalog: Some(RepoCatalogRow {
                    owner: Some("sap-tutorials".into()),
                    repo: Some("abap-core-development".into()),
                    branch: Some("main".into()),
                }),
            },
        );
        assert_eq!(d_fallback.status, StatusCode::OK);
        assert_eq!(d_fallback.body.cacheable, Some(false));
        assert_eq!(d_fallback.body.may_persist, Some(false));
        assert_eq!(
            d_fallback.body.fallback_channel,
            Some(Some("prerelease".to_string()))
        );
    }
}
