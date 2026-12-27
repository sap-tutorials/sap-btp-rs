//! Configuration for the `sap-img-cdn` image optimization pipeline.

use std::collections::HashMap;
use std::time::Duration;

use sap_btp_env::SecretString;

/// Default `Cache-Control` header returned on `200 OK` `/img-cdn` responses.
pub const DEFAULT_CACHE_CONTROL: &str = "public, max-age=86400, stale-while-revalidate=604800";

/// Default maximum resize width in pixels.
pub const DEFAULT_MAX_WIDTH: u32 = 2400;

/// Default maximum upstream response body size in bytes (25 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 25 * 1024 * 1024;

/// Default pixel-bomb guard (`width * height` <= 40,000,000 pixels).
pub const DEFAULT_MAX_PIXELS: u64 = 40_000_000;

/// Default off-heap/in-memory `moka` cache byte budget (128 MiB).
pub const DEFAULT_CACHE_MAX_BYTES: u64 = 128 * 1024 * 1024;

/// Default cache entry time-to-live (6 hours).
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(6 * 3600);

/// Default per-request upstream HTTP timeout (12 seconds).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(12);

/// Default timeout for pre-cache media authorization calls (15 seconds, matching Node `IMG_CDN_TIMEOUT_MS`).
pub const DEFAULT_AUTHORIZE_TIMEOUT: Duration = Duration::from_secs(15);

/// Default retry count for transient `429` / `5xx` upstream responses.
pub const DEFAULT_MAX_RETRIES: usize = 2;

/// Default maximum concurrent download + CPU-bound image processing tasks.
pub const DEFAULT_MAX_CONCURRENT_PROCESSING: usize = 8;

/// Default maximum aggregate reserved byte budget across concurrent cold media fetches
/// (200 MiB, matching `tutorials-ims` `media-resource-budget.js`).
pub const DEFAULT_MAX_IN_FLIGHT_BYTES: usize = 200 * 1024 * 1024;

/// Build the default private channel redirect map (`qa` and `prerelease`).
#[must_use]
pub fn default_private_channel_redirects() -> HashMap<String, String> {
    HashMap::from([
        ("qa".to_string(), "/media-qa/img-cdn".to_string()),
        (
            "prerelease".to_string(),
            "/media-prerelease/img-cdn".to_string(),
        ),
    ])
}

/// Configuration for [`crate::ImgCdnService`].
#[derive(Debug, Clone)]
pub struct ImgCdnConfig {
    /// Upstream hostnames permitted by the SSRF allowlist (matched case-insensitively).
    ///
    /// Defaults to `["raw.githubusercontent.com"]`.
    pub allowed_hosts: Vec<String>,

    /// Maximum allowed output width in pixels. Larger requested `?w=` values are clamped.
    ///
    /// Defaults to `2400`.
    pub max_width: u32,

    /// Maximum upstream response body size in bytes. Responses exceeding this return `413`.
    ///
    /// Defaults to `25 * 1024 * 1024` (25 MiB).
    pub max_body_bytes: usize,

    /// Maximum decoded pixel count (`width * height`) allowed before rejecting as a pixel bomb.
    ///
    /// Defaults to `40_000_000`.
    pub max_pixels: u64,

    /// Maximum in-memory `moka` cache capacity in bytes (weighed by processed byte length).
    ///
    /// Defaults to `128 * 1024 * 1024` (128 MiB).
    pub cache_max_bytes: u64,

    /// Time-to-live for cached processed image variants.
    ///
    /// Defaults to 6 hours (`21_600` seconds).
    pub cache_ttl: Duration,

    /// Per-request HTTP timeout for store and upstream origin calls.
    ///
    /// Defaults to `12s`.
    pub timeout: Duration,

    /// Maximum number of retries on transient upstream `429` / `5xx` responses
    /// (total attempts = `1 + max_retries`).
    ///
    /// Defaults to `2`.
    pub max_retries: usize,

    /// Optional base URL of a backing media store (for example, a CAP `srv-api` URL)
    /// supporting `GET {base}/content/image-source?u=...`.
    ///
    /// When set, the service checks the store first and fails open to the allowed
    /// upstream host on store miss or transient store errors.
    pub store_origin_base_url: Option<String>,

    /// When `true` and [`Self::store_origin_base_url`] is configured, asynchronously
    /// `POST {store}/content/image?u=...` with the fetched original bytes after a
    /// store-miss fail-open fetch (fire-and-forget, deduplicated per URL).
    ///
    /// Defaults to `false`.
    pub heal_enabled: bool,

    /// Optional bearer token sent as `Authorization: Bearer <token>` on heal `POST` calls.
    pub heal_api_key: Option<SecretString>,

    /// Maximum concurrent download + CPU-intensive decode/resize/encode tasks.
    ///
    /// Acquired **before** cold upstream/store fetches so buffered downloads are strictly bounded.
    /// Defaults to `8`.
    pub max_concurrent_processing: usize,

    /// Maximum aggregate worst-case response byte reservation across concurrent cold fetches.
    ///
    /// Each active cold fetch reserves `min(max_body_bytes, max_in_flight_bytes)` before
    /// issuing upstream network I/O (matching `tutorials-ims` `media-resource-budget.js`).
    /// Defaults to `200 * 1024 * 1024` (200 MiB).
    pub max_in_flight_bytes: usize,

    /// `Cache-Control` header value emitted on `200 OK` responses.
    ///
    /// Defaults to `"public, max-age=86400, stale-while-revalidate=604800"`.
    pub cache_control: String,

    /// Allow `http://` URLs and private/loopback IP addresses.
    ///
    /// **SECURITY:** Must remain `false` in production. Only set `true` in unit tests
    /// targeting a local mock server (such as `wiremock`).
    pub allow_private_ips: bool,

    /// Optional full base URL + path for pre-cache media authorization
    /// (for example, `https://srv-api/content/media-access`).
    ///
    /// When set, `GET {authorize_url}?u={url_encoded_canonical_source_url}` is executed
    /// before any `moka` cache lookup on every request. Fails closed on non-200 responses
    /// or transport errors.
    pub authorize_url: Option<String>,

    /// Per-request HTTP timeout for [`Self::authorize_url`] calls.
    ///
    /// Defaults to `5s`.
    pub authorize_timeout: Duration,

    /// Maps private media channel names (e.g. `"qa"`, `"prerelease"`) to redirect path
    /// prefixes (e.g. `"/media-qa/img-cdn"`, `"/media-prerelease/img-cdn"`).
    ///
    /// Defaults to `{"qa": "/media-qa/img-cdn", "prerelease": "/media-prerelease/img-cdn"}`.
    pub private_channel_redirects: HashMap<String, String>,

    /// When `true`, forwards the caller's `Cookie` and `Authorization` headers to
    /// [`Self::authorize_url`]. When `false` (default), calls the authorization endpoint
    /// anonymously (matching `tutorials-ims`).
    pub forward_auth_headers_to_authorize: bool,
}

impl Default for ImgCdnConfig {
    fn default() -> Self {
        Self {
            allowed_hosts: vec!["raw.githubusercontent.com".to_string()],
            max_width: DEFAULT_MAX_WIDTH,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_pixels: DEFAULT_MAX_PIXELS,
            cache_max_bytes: DEFAULT_CACHE_MAX_BYTES,
            cache_ttl: DEFAULT_CACHE_TTL,
            timeout: DEFAULT_TIMEOUT,
            max_retries: DEFAULT_MAX_RETRIES,
            store_origin_base_url: None,
            heal_enabled: false,
            heal_api_key: None,
            max_concurrent_processing: DEFAULT_MAX_CONCURRENT_PROCESSING,
            max_in_flight_bytes: DEFAULT_MAX_IN_FLIGHT_BYTES,
            cache_control: DEFAULT_CACHE_CONTROL.to_string(),
            allow_private_ips: false,
            authorize_url: None,
            authorize_timeout: DEFAULT_AUTHORIZE_TIMEOUT,
            private_channel_redirects: default_private_channel_redirects(),
            forward_auth_headers_to_authorize: false,
        }
    }
}
