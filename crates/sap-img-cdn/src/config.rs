//! Configuration for the `sap-img-cdn` image optimization pipeline.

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

/// Default retry count for transient `429` / `5xx` upstream responses.
pub const DEFAULT_MAX_RETRIES: usize = 2;

/// Default maximum concurrent CPU-bound image processing tasks.
pub const DEFAULT_MAX_CONCURRENT_PROCESSING: usize = 8;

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

    /// Maximum concurrent CPU-intensive decode/resize/encode tasks inside `spawn_blocking`.
    ///
    /// Defaults to `8`.
    pub max_concurrent_processing: usize,

    /// `Cache-Control` header value emitted on `200 OK` responses.
    ///
    /// Defaults to `"public, max-age=86400, stale-while-revalidate=604800"`.
    pub cache_control: String,

    /// Allow `http://` URLs and private/loopback IP addresses.
    ///
    /// **SECURITY:** Must remain `false` in production. Only set `true` in unit tests
    /// targeting a local mock server (such as `wiremock`).
    pub allow_private_ips: bool,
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
            cache_control: DEFAULT_CACHE_CONTROL.to_string(),
            allow_private_ips: false,
        }
    }
}
