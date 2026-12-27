//! Origin fetching (store-first + fail-open upstream with retries),
//! single-flight coalescing, byte-weighed `moka` cache, and async store healing.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use moka::future::Cache;
use reqwest::Client;
use reqwest::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, RETRY_AFTER, USER_AGENT,
};
use sap_btp_env::ensure_rustls_ring_provider;
use serde::Deserialize;
use tokio::sync::Semaphore;
use tracing::{debug, warn};
use url::Url;

use crate::config::ImgCdnConfig;
use crate::error::{ImgCdnError, Result};
use crate::process::{OriginSource, ProcessedImage, is_safe_image_mime, process_image};
use crate::ssrf;

/// Default deduplication window for fire-and-forget heal requests (10 minutes).
const HEAL_DEDUP_TTL: Duration = Duration::from_secs(10 * 60);

/// Maximum number of URLs tracked in the heal deduplication cache.
const HEAL_DEDUP_MAX_ENTRIES: u64 = 2000;

/// Base exponential backoff window for transient `429`/`5xx` upstream retries.
const RETRY_BASE_MS: u64 = 200;

/// Cap for exponential backoff and `Retry-After` honor window.
const RETRY_CAP_MS: u64 = 2000;

/// Maximum `Retry-After` delta-seconds accepted from an upstream response (300s).
const MAX_RETRY_AFTER_SECS: u64 = 300;

/// Maximum JSON response body size accepted from the media authorization endpoint (64 KiB).
const MAX_AUTHORIZE_BODY_BYTES: usize = 64 * 1024;

const fn default_true() -> bool {
    true
}

/// Authorization decision returned by the pre-cache media access endpoint
/// (`GET {authorize_url}?u=...`, matching `tutorials-ims` `/content/media-access`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaAccessDecision {
    /// Whether access to the requested image URL is permitted.
    pub allowed: bool,
    /// Optional private channel name (e.g. `"qa"`, `"prerelease"`) to redirect to when denied.
    #[serde(default)]
    pub private_channel: Option<String>,
    /// Optional fallback channel name to redirect to if upstream origin returns `404`.
    #[serde(default)]
    pub fallback_channel: Option<String>,
    /// Whether fetched origin bytes may be persisted via store healing (`POST /content/image`).
    #[serde(default = "default_true")]
    pub may_persist: bool,
    /// Whether processed image variants may be cached in `moka` and by downstream caches.
    #[serde(default = "default_true")]
    pub cacheable: bool,
}

/// Composite cache key for processed image variants.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Canonicalized upstream image URL.
    pub url: String,
    /// Clamped target width (`0` = original width).
    pub width: u32,
    /// Whether the client accepts `image/webp`.
    pub accepts_webp: bool,
}

/// Result returned by [`ImgCdnService::get_image`] and [`ImgCdnService::get_image_with_headers`].
#[derive(Debug, Clone)]
pub struct ImgCdnOutcome {
    /// Processed (or passed-through) image payload and metadata.
    pub image: Arc<ProcessedImage>,
    /// `true` if served from the in-memory `moka` cache without executing a fresh origin load.
    pub cache_hit: bool,
    /// `true` if the response may be cached publicly (`false` emits `Cache-Control: private, no-store`).
    pub cacheable: bool,
}

impl ImgCdnOutcome {
    /// Format the `X-Img-Cdn` response header value: `<fmt>[/w=<n>];src=<store|origin|cache>`.
    #[must_use]
    pub fn x_img_cdn_header(&self) -> String {
        self.image.x_img_cdn_header(self.cache_hit)
    }
}

/// Thread-safe, cloneable image optimization & caching service.
///
/// Cloning an [`ImgCdnService`] is cheap (`Arc`-backed) and shares the same HTTP pool,
/// `moka` byte cache, single-flight coalescer, and CPU processing semaphore.
#[derive(Clone)]
pub struct ImgCdnService {
    inner: Arc<ServiceInner>,
}

struct ServiceInner {
    config: ImgCdnConfig,
    http: Client,
    cache: Cache<CacheKey, Arc<ProcessedImage>>,
    heal_dedup: Cache<String, ()>,
    processing_semaphore: Arc<Semaphore>,
    in_flight_kib_semaphore: Arc<Semaphore>,
    per_request_kib_reservation: u32,
}

fn bytes_to_kib_permits(bytes: usize) -> usize {
    bytes.max(1024).div_ceil(1024).min(Semaphore::MAX_PERMITS)
}

impl ImgCdnService {
    /// Construct a new [`ImgCdnService`] from [`ImgCdnConfig`].
    ///
    /// Configures a pure-Rust `rustls` (`ring`) HTTP client with **all automatic redirects
    /// disabled** (`reqwest::redirect::Policy::none()`) to prevent 3xx SSRF pivots.
    pub fn new(config: ImgCdnConfig) -> Result<Self> {
        ensure_rustls_ring_provider();

        if let Some(store_base) = &config.store_origin_base_url {
            Url::parse(store_base.trim()).map_err(|e| {
                ImgCdnError::Config(format!("invalid store_origin_base_url '{store_base}': {e}"))
            })?;
        }

        if let Some(auth_url) = &config.authorize_url {
            Url::parse(auth_url.trim()).map_err(|e| {
                ImgCdnError::Config(format!("invalid authorize_url '{auth_url}': {e}"))
            })?;
        }

        let http = Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(config.timeout)
            .pool_idle_timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| ImgCdnError::Config(format!("failed to build reqwest client: {e}")))?;

        let cache = Cache::builder()
            .weigher(|_key: &CacheKey, value: &Arc<ProcessedImage>| {
                value.bytes.len().min(u32::MAX as usize) as u32
            })
            .max_capacity(config.cache_max_bytes)
            .time_to_live(config.cache_ttl)
            .build();

        let heal_dedup = Cache::builder()
            .max_capacity(HEAL_DEDUP_MAX_ENTRIES)
            .time_to_live(HEAL_DEDUP_TTL)
            .build();

        let permits = config.max_concurrent_processing.max(1);
        let total_kib = bytes_to_kib_permits(config.max_in_flight_bytes.max(config.max_body_bytes));
        let per_req_kib = bytes_to_kib_permits(config.max_body_bytes).min(total_kib);
        let per_request_kib_reservation = u32::try_from(per_req_kib).unwrap_or(u32::MAX);

        Ok(Self {
            inner: Arc::new(ServiceInner {
                config,
                http,
                cache,
                heal_dedup,
                processing_semaphore: Arc::new(Semaphore::new(permits)),
                in_flight_kib_semaphore: Arc::new(Semaphore::new(total_kib)),
                per_request_kib_reservation,
            }),
        })
    }

    /// Access the active [`ImgCdnConfig`].
    #[must_use]
    pub fn config(&self) -> &ImgCdnConfig {
        &self.inner.config
    }

    /// Return the number of currently available cold download/processing permits.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.inner.processing_semaphore.available_permits()
    }

    /// Return the currently unreserved in-flight KiB budget.
    #[must_use]
    pub fn available_in_flight_kib(&self) -> usize {
        self.inner.in_flight_kib_semaphore.available_permits()
    }

    /// Fetch, validate, authorize, process, and cache an image variant with single-flight coalescing.
    ///
    /// Concurrent requests for the same `(url, clamped_width, accepts_webp)` share a single
    /// upstream fetch and decode/resize/encode job via `moka::future::Cache::try_get_with`.
    /// Errors are never cached.
    pub async fn get_image(
        &self,
        raw_url: &str,
        requested_width: u32,
        accepts_webp: bool,
    ) -> Result<ImgCdnOutcome> {
        self.get_image_with_headers(raw_url, requested_width, accepts_webp, None)
            .await
    }

    /// Fetch, validate, authorize (with optional caller auth header forwarding), process,
    /// and cache an image variant.
    ///
    /// When [`ImgCdnConfig::authorize_url`] is configured:
    /// 1. Validates `raw_url` against SSRF/`allowed_hosts` rules first (bad URLs fail immediately).
    /// 2. Calls `GET {authorize_url}?u={encoded_url}` BEFORE any `moka` cache lookup on EVERY request.
    /// 3. Fails closed on non-200 responses, transport errors, or invalid JSON.
    /// 4. Honors `allowed`, `private_channel`, `fallback_channel`, `cacheable`, and `may_persist`.
    pub async fn get_image_with_headers(
        &self,
        raw_url: &str,
        requested_width: u32,
        accepts_webp: bool,
        request_headers: Option<&HeaderMap>,
    ) -> Result<ImgCdnOutcome> {
        let validated_url = ssrf::validate_url(
            raw_url,
            &self.inner.config.allowed_hosts,
            self.inner.config.allow_private_ips,
        )?;

        let (cacheable, may_persist, fallback_channel) =
            if let Some(auth_url) = &self.inner.config.authorize_url {
                let decision = self
                    .authorize_media(auth_url, validated_url.as_str(), request_headers)
                    .await?;
                if !decision.allowed {
                    if let Some((channel, prefix)) =
                        self.resolve_private_channel(decision.private_channel.as_deref())
                    {
                        return Err(ImgCdnError::PrivateChannelRedirect { channel, prefix });
                    }
                    return Err(ImgCdnError::AuthorizeStatus(403));
                }
                (
                    decision.cacheable,
                    decision.may_persist,
                    decision.fallback_channel,
                )
            } else {
                (true, true, None)
            };

        let width = requested_width.min(self.inner.config.max_width);

        let result = if !cacheable {
            // Non-cacheable decision: bypass Moka cache and single-flight completely.
            self.load_and_process(validated_url, width, accepts_webp, may_persist)
                .await
                .map(|image| ImgCdnOutcome {
                    image: Arc::new(image),
                    cache_hit: false,
                    cacheable: false,
                })
        } else {
            let key = CacheKey {
                url: validated_url.to_string(),
                width,
                accepts_webp,
            };

            let ran_loader = Arc::new(AtomicBool::new(false));
            let ran_loader_flag = Arc::clone(&ran_loader);
            let service = self.clone();

            let init = async move {
                ran_loader_flag.store(true, Ordering::Relaxed);
                service
                    .load_and_process(validated_url, width, accepts_webp, may_persist)
                    .await
                    .map(Arc::new)
            };

            self.inner
                .cache
                .try_get_with(key, init)
                .await
                .map_err(|arc_err| match Arc::try_unwrap(arc_err) {
                    Ok(err) => err,
                    Err(shared) => clone_shared_error(&shared),
                })
                .map(|image| {
                    let cache_hit = !ran_loader.load(Ordering::Relaxed);
                    ImgCdnOutcome {
                        image,
                        cache_hit,
                        cacheable: true,
                    }
                })
        };

        match result {
            Err(ImgCdnError::UpstreamStatus(404)) => {
                if let Some((channel, prefix)) =
                    self.resolve_private_channel(fallback_channel.as_deref())
                {
                    return Err(ImgCdnError::PrivateChannelRedirect { channel, prefix });
                }
                Err(ImgCdnError::UpstreamStatus(404))
            }
            other => other,
        }
    }

    fn resolve_private_channel(&self, channel: Option<&str>) -> Option<(String, String)> {
        let ch = channel?.trim();
        if ch.is_empty() {
            return None;
        }
        let redirects = &self.inner.config.private_channel_redirects;
        let prefix = redirects
            .get(ch)
            .or_else(|| redirects.get(&ch.to_ascii_lowercase()))?;
        let trimmed = prefix.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some((ch.to_string(), trimmed.to_string()))
    }

    async fn authorize_media(
        &self,
        authorize_url: &str,
        canonical_url: &str,
        request_headers: Option<&HeaderMap>,
    ) -> Result<MediaAccessDecision> {
        let url = build_authorize_url(authorize_url, canonical_url)?;
        let mut req = self
            .inner
            .http
            .get(url)
            .timeout(self.inner.config.authorize_timeout)
            .header(CACHE_CONTROL, "no-store");

        if self.inner.config.forward_auth_headers_to_authorize
            && let Some(hdrs) = request_headers
        {
            if let Some(auth_val) = hdrs.get(AUTHORIZATION)
                && let Ok(auth_str) = auth_val.to_str()
            {
                req = req.header(AUTHORIZATION, auth_str);
            }
            let cookies: Vec<&str> = hdrs
                .get_all(COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .filter(|s| !s.is_empty())
                .collect();
            if !cookies.is_empty() {
                req = req.header(COOKIE, cookies.join("; "));
            }
        }

        let response = req
            .send()
            .await
            .map_err(|e| ImgCdnError::AuthorizeFailed(format!("HTTP error: {e}")))?;

        let status = response.status();
        if status != reqwest::StatusCode::OK {
            return Err(ImgCdnError::AuthorizeStatus(status.as_u16()));
        }

        let body = read_bounded_body(response, MAX_AUTHORIZE_BODY_BYTES)
            .await
            .map_err(|e| ImgCdnError::AuthorizeFailed(format!("failed reading body: {e}")))?;

        serde_json::from_slice::<MediaAccessDecision>(&body)
            .map_err(|e| ImgCdnError::AuthorizeFailed(format!("invalid decision JSON: {e}")))
    }

    async fn load_and_process(
        &self,
        validated_url: Url,
        width: u32,
        accepts_webp: bool,
        may_persist: bool,
    ) -> Result<ProcessedImage> {
        // Acquire both concurrency and worst-case response byte reservations BEFORE issuing
        // any store/upstream cold download so buffered payloads never accumulate unboundedly.
        let acquire_timeout = self.inner.config.timeout;
        let (_request_permit, _byte_permit) = tokio::time::timeout(acquire_timeout, async {
            let req_permit = self
                .inner
                .processing_semaphore
                .acquire()
                .await
                .map_err(|_| ImgCdnError::Internal("image processing semaphore closed".into()))?;
            let byte_permit = self
                .inner
                .in_flight_kib_semaphore
                .acquire_many(self.inner.per_request_kib_reservation)
                .await
                .map_err(|_| ImgCdnError::Internal("image byte-budget semaphore closed".into()))?;
            Ok::<_, ImgCdnError>((req_permit, byte_permit))
        })
        .await
        .map_err(|_| ImgCdnError::ResourceBudgetExhausted)??;

        let (raw_bytes, content_type, source) = self
            .load_original_bytes(&validated_url, may_persist)
            .await?;

        if !is_safe_image_mime(&content_type) {
            return Err(ImgCdnError::UnsupportedMediaType(content_type));
        }

        let max_pixels = self.inner.config.max_pixels;
        tokio::task::spawn_blocking(move || {
            process_image(
                raw_bytes,
                &content_type,
                width,
                accepts_webp,
                max_pixels,
                source,
            )
        })
        .await
        .map_err(|e| ImgCdnError::Internal(format!("image worker panicked or cancelled: {e}")))?
    }

    /// Fetch raw original image bytes: store-first (if configured) with fail-open fallback
    /// to the SSRF-validated upstream origin.
    async fn load_original_bytes(
        &self,
        target_url: &Url,
        may_persist: bool,
    ) -> Result<(Bytes, String, OriginSource)> {
        if let Some(store_base) = &self.inner.config.store_origin_base_url {
            match self.fetch_from_store(store_base, target_url.as_str()).await {
                Ok(Some((bytes, content_type))) => {
                    return Ok((bytes, content_type, OriginSource::Store));
                }
                Ok(None) => {
                    // Store miss / transient non-2xx — fail open to upstream origin.
                }
                Err(err) => {
                    // Auth denials (401/403) from the store are respected and not bypassed.
                    return Err(err);
                }
            }
        }

        let (bytes, content_type) = self.fetch_from_upstream(target_url).await?;

        if may_persist
            && self.inner.config.heal_enabled
            && self.inner.config.store_origin_base_url.is_some()
            && is_safe_image_mime(&content_type)
        {
            self.spawn_heal(target_url.as_str(), bytes.clone(), content_type.clone());
        }

        Ok((bytes, content_type, OriginSource::Origin))
    }

    /// Try loading original bytes from `GET {store_base}/content/image-source?u=...`.
    ///
    /// Returns:
    /// - `Ok(Some((bytes, content_type)))` on HTTP 2xx
    /// - `Ok(None)` on store miss (`404`, `5xx`, or transport failure) -> caller fails open
    /// - `Err(ImgCdnError::UpstreamStatus(401 | 403))` when store denies access
    async fn fetch_from_store(
        &self,
        store_base: &str,
        original_url: &str,
    ) -> Result<Option<(Bytes, String)>> {
        let store_url = build_store_url(store_base, "/content/image-source", original_url)?;
        let response = match self.inner.http.get(store_url).send().await {
            Ok(res) => res,
            Err(err) => {
                warn!(url = %original_url, error = %err, "img-cdn store fetch error; failing open to origin");
                return Ok(None);
            }
        };

        let status = response.status();
        if status.is_success() {
            let content_type = extract_content_type(&response);
            let bytes = read_bounded_body(response, self.inner.config.max_body_bytes).await?;
            return Ok(Some((bytes, content_type)));
        }

        let code = status.as_u16();
        if matches!(code, 401 | 403 | 413 | 415) {
            return Err(ImgCdnError::UpstreamStatus(code));
        }

        warn!(url = %original_url, status = code, "img-cdn store miss/error; failing open to origin");
        Ok(None)
    }

    /// Fetch raw bytes from the allowlisted upstream host with DNS SSRF check,
    /// redirect blocking, bounded streaming read, and jittered retry on `429`/`5xx`.
    async fn fetch_from_upstream(&self, target_url: &Url) -> Result<(Bytes, String)> {
        ssrf::verify_dns(target_url, self.inner.config.allow_private_ips).await?;

        let max_retries = self.inner.config.max_retries;
        for attempt in 0..=max_retries {
            let response = match self
                .inner
                .http
                .get(target_url.clone())
                .header(USER_AGENT, "sap-img-cdn")
                .send()
                .await
            {
                Ok(res) => res,
                Err(err) => {
                    if attempt < max_retries && (err.is_timeout() || err.is_connect()) {
                        let delay = backoff_duration(attempt, 0);
                        warn!(
                            url = %target_url,
                            attempt,
                            delay_ms = delay.as_millis(),
                            error = %err,
                            "transient upstream transport error; retrying"
                        );
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Err(ImgCdnError::Http(err));
                }
            };

            let status = response.status();
            if status.is_redirection() {
                return Err(ImgCdnError::RedirectBlocked(status.as_u16()));
            }

            let code = status.as_u16();
            if is_retryable_status(code) && attempt < max_retries {
                let retry_after_ms = response
                    .headers()
                    .get(RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .map(parse_retry_after_ms)
                    .unwrap_or(0);
                let delay = backoff_duration(attempt, retry_after_ms);
                warn!(
                    url = %target_url,
                    status = code,
                    attempt,
                    delay_ms = delay.as_millis(),
                    "transient upstream HTTP status; retrying"
                );
                tokio::time::sleep(delay).await;
                continue;
            }

            if !status.is_success() {
                return Err(ImgCdnError::UpstreamStatus(code));
            }

            let content_type = extract_content_type(&response);
            let bytes = read_bounded_body(response, self.inner.config.max_body_bytes).await?;
            return Ok((bytes, content_type));
        }

        Err(ImgCdnError::Internal(
            "upstream retry loop exited unexpectedly".into(),
        ))
    }

    /// Fire-and-forget asynchronous store heal (`POST {store}/content/image?u=...`).
    ///
    /// Deduplicated per URL for 10 minutes so hot misses never hammer the backing store.
    fn spawn_heal(&self, original_url: &str, bytes: Bytes, content_type: String) {
        if bytes.is_empty() {
            return;
        }
        let Some(store_base) = self.inner.config.store_origin_base_url.clone() else {
            return;
        };

        let inner = Arc::clone(&self.inner);
        let target_u = original_url.to_string();

        tokio::spawn(async move {
            // Dedup claim: skip if this URL was already healed recently.
            if inner.heal_dedup.get(&target_u).await.is_some() {
                return;
            }
            inner.heal_dedup.insert(target_u.clone(), ()).await;

            let post_url = match build_store_url(&store_base, "/content/image", &target_u) {
                Ok(url) => url,
                Err(err) => {
                    warn!(error = %err, "img-cdn heal skipped due to invalid store URL");
                    return;
                }
            };

            let mut req = inner
                .http
                .post(post_url)
                .header(CONTENT_TYPE, content_type)
                .body(bytes);

            if let Some(api_key) = &inner.config.heal_api_key {
                req = req.header(AUTHORIZATION, format!("Bearer {}", api_key.expose()));
            }

            match req.send().await {
                Ok(res) if res.status().is_success() => {
                    debug!(url = %target_u, status = res.status().as_u16(), "img-cdn store healed");
                }
                Ok(res) => {
                    warn!(
                        url = %target_u,
                        status = res.status().as_u16(),
                        "img-cdn store heal returned non-2xx"
                    );
                }
                Err(err) => {
                    warn!(url = %target_u, error = %err, "img-cdn store heal request failed");
                }
            }
        });
    }
}

fn build_store_url(base_url: &str, path_suffix: &str, target_u: &str) -> Result<Url> {
    let base = base_url.trim().trim_end_matches('/');
    let mut url = Url::parse(&format!("{base}{path_suffix}"))
        .map_err(|e| ImgCdnError::Config(format!("invalid store_origin_base_url: {e}")))?;
    url.query_pairs_mut().append_pair("u", target_u);
    Ok(url)
}

fn build_authorize_url(authorize_url: &str, target_u: &str) -> Result<Url> {
    let mut url = Url::parse(authorize_url.trim())
        .map_err(|e| ImgCdnError::Config(format!("invalid authorize_url: {e}")))?;
    url.query_pairs_mut().append_pair("u", target_u);
    Ok(url)
}

fn extract_content_type(response: &reqwest::Response) -> String {
    response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string)
        .unwrap_or_else(|| "application/octet-stream".to_string())
}

/// Read an HTTP response body incrementally, aborting with `413` if it exceeds `max_bytes`.
async fn read_bounded_body(mut response: reqwest::Response, max_bytes: usize) -> Result<Bytes> {
    if let Some(declared) = response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && declared > max_bytes
    {
        return Err(ImgCdnError::BodyTooLarge { max_bytes });
    }

    let mut buf = BytesMut::new();
    while let Some(chunk) = response.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ImgCdnError::BodyTooLarge { max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf.freeze())
}

/// Returns `true` for transient upstream statuses worth retrying (`429` and `5xx`).
#[must_use]
pub const fn is_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 500..=599)
}

/// Parse a numeric delta-seconds `Retry-After` header into milliseconds (capped at 300s).
#[must_use]
pub fn parse_retry_after_ms(header_val: &str) -> u64 {
    let trimmed = header_val.trim();
    if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        trimmed
            .parse::<u64>()
            .map(|secs| secs.min(MAX_RETRY_AFTER_SECS).saturating_mul(1000))
            .unwrap_or(0)
    } else {
        0
    }
}

/// Compute equal-jitter exponential backoff for a 0-based retry attempt.
fn backoff_duration(attempt: usize, retry_after_ms: u64) -> Duration {
    let shift = u32::try_from(attempt).unwrap_or(16).min(16);
    let exp = RETRY_BASE_MS
        .saturating_mul(1u64 << shift)
        .min(RETRY_CAP_MS);
    let half = exp / 2;
    let jitter = (rand::random::<f64>() * (half as f64)).floor() as u64;
    let delay_ms = (half + jitter).max(retry_after_ms.min(RETRY_CAP_MS));
    Duration::from_millis(delay_ms)
}

/// Clone an `Arc<ImgCdnError>` returned by `moka::try_get_with` for coalesced followers.
fn clone_shared_error(err: &ImgCdnError) -> ImgCdnError {
    match err {
        ImgCdnError::Config(m) => ImgCdnError::Config(m.clone()),
        ImgCdnError::InvalidUrl(m) => ImgCdnError::InvalidUrl(m.clone()),
        ImgCdnError::SsrfBlocked(m) => ImgCdnError::SsrfBlocked(m.clone()),
        ImgCdnError::RedirectBlocked(c) => ImgCdnError::RedirectBlocked(*c),
        ImgCdnError::UnsupportedMediaType(m) => ImgCdnError::UnsupportedMediaType(m.clone()),
        ImgCdnError::BodyTooLarge { max_bytes } => ImgCdnError::BodyTooLarge {
            max_bytes: *max_bytes,
        },
        ImgCdnError::PixelLimitExceeded {
            width,
            height,
            max_pixels,
        } => ImgCdnError::PixelLimitExceeded {
            width: *width,
            height: *height,
            max_pixels: *max_pixels,
        },
        ImgCdnError::AuthorizeStatus(c) => ImgCdnError::AuthorizeStatus(*c),
        ImgCdnError::AuthorizeFailed(m) => ImgCdnError::AuthorizeFailed(m.clone()),
        ImgCdnError::PrivateChannelRedirect { channel, prefix } => {
            ImgCdnError::PrivateChannelRedirect {
                channel: channel.clone(),
                prefix: prefix.clone(),
            }
        }
        ImgCdnError::UpstreamStatus(c) => ImgCdnError::UpstreamStatus(*c),
        ImgCdnError::ResourceBudgetExhausted => ImgCdnError::ResourceBudgetExhausted,
        ImgCdnError::Http(e) => ImgCdnError::Internal(format!("upstream HTTP error: {e}")),
        ImgCdnError::ImageProcessing(m) => ImgCdnError::ImageProcessing(m.clone()),
        ImgCdnError::Internal(m) => ImgCdnError::Internal(m.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_helpers_behave_as_expected() {
        assert!(is_retryable_status(429));
        assert!(is_retryable_status(500));
        assert!(is_retryable_status(503));
        assert!(!is_retryable_status(404));
        assert!(!is_retryable_status(403));
        assert!(!is_retryable_status(200));

        assert_eq!(parse_retry_after_ms("5"), 5_000);
        assert_eq!(parse_retry_after_ms("99999"), 300_000);
        assert_eq!(parse_retry_after_ms("Wed, 21 Oct 2026 07:28:00 GMT"), 0);
        assert_eq!(parse_retry_after_ms(""), 0);
    }

    #[test]
    fn store_url_builder_percent_encodes_query() {
        let url = build_store_url(
            "https://srv.cfapps.eu10.hana.ondemand.com/",
            "/content/image-source",
            "https://raw.githubusercontent.com/org/repo/main/a b.png",
        )
        .expect("valid store URL");
        assert_eq!(url.path(), "/content/image-source");
        let pairs: Vec<_> = url.query_pairs().collect();
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0, "u");
        assert_eq!(
            pairs[0].1,
            "https://raw.githubusercontent.com/org/repo/main/a b.png"
        );
    }
}
