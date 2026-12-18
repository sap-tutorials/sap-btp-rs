//! Zero-gunzip BLOB fast-path, off-heap `moka` coherence cache, pre-V8 load shedding,
//! and unified Axum router composition.

use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::response::Response;
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode};
use moka::future::Cache;
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::blob_store::{BlobStore, StoredBlob};
use crate::config::{BlobRouteConfig, CapEdgeConfig};
use crate::error::{CapEdgeError, Result};
use crate::proxy::CapUpstreamProxy;
use crate::rate_limit::{EdgeRateLimiter, RateLimitDecision, too_many_requests_response};

/// Header name identifying whether a response was served from the Rust edge cache or DB.
pub const HEADER_CONTENT_SOURCE: &str = "x-content-source";

/// Value of `X-Content-Source` when served directly from the off-heap `moka` cache.
pub const SOURCE_EDGE_CACHE: &str = "rust-edge-cache";

/// Safety ceiling on gunzipped BLOB output size (64 MiB) to guard against malformed payloads.
const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    generation: u64,
    route_index: usize,
    key: String,
}

#[derive(Debug)]
enum FetchFailure {
    LoadShed,
    NotFound,
    Backend(String),
}

/// Snapshot of runtime [`CapEdge`] cache and concurrency metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EdgeStats {
    /// Approximate number of compressed BLOBs currently cached off-heap.
    pub cache_entries: u64,
    /// Approximate weighted byte footprint of cached compressed BLOBs.
    pub cache_weighted_bytes: u64,
    /// Active cache coherence generation counter.
    pub generation: u64,
    /// Available concurrent DB-read permits before load shedding triggers.
    pub available_db_permits: usize,
    /// Configured maximum concurrent DB-read ceiling.
    pub max_concurrent_db_reads: usize,
    /// Number of configured HANA BLOB fast-path routes.
    pub blob_routes: usize,
    /// Number of configured pre-V8 rate-limit rules.
    pub rate_limit_rules: usize,
    /// Whether a [`BlobStore`] is attached (false when running in proxy-only degradation mode).
    pub blob_store_enabled: bool,
}

struct CapEdgeInner {
    config: CapEdgeConfig,
    /// Routes sorted by descending `path_prefix` length while preserving original `route_index`.
    routes_by_specificity: Vec<(usize, BlobRouteConfig)>,
    blob_store: Option<Arc<dyn BlobStore>>,
    cache: Cache<CacheKey, StoredBlob>,
    generation: AtomicU64,
    db_semaphore: Arc<Semaphore>,
    rate_limiter: EdgeRateLimiter,
    proxy: CapUpstreamProxy,
}

/// Generic SAP CAP data-plane edge combining:
/// 1. Pre-V8 per-IP rate limiting (`governor`),
/// 2. Zero-gunzip HANA BLOB fast-path + off-heap weighted `moka` coherence cache + load shedding,
/// 3. Transparent streaming reverse proxy (HTTP + WebSocket) to CAP `cds-serve`.
#[derive(Clone)]
pub struct CapEdge {
    inner: Arc<CapEdgeInner>,
}

impl CapEdge {
    /// Construct a [`CapEdge`] with an optional [`BlobStore`].
    ///
    /// When `blob_store` is `None`, the edge degrades gracefully into a pure pre-V8
    /// rate-limiting and streaming reverse proxy in front of CAP `cds-serve`.
    pub fn new(
        config: CapEdgeConfig,
        blob_store: Option<Arc<dyn BlobStore>>,
        proxy: CapUpstreamProxy,
    ) -> Result<Self> {
        config.validate()?;
        let rate_limiter = EdgeRateLimiter::new(&config.rate_limits)?;

        let mut routes_by_specificity: Vec<(usize, BlobRouteConfig)> =
            config.blob_routes.iter().cloned().enumerate().collect();
        routes_by_specificity.sort_by_key(|a| std::cmp::Reverse(a.1.path_prefix.len()));

        let cache = Cache::builder()
            .max_capacity(config.cache_max_bytes)
            .weigher(|_key: &CacheKey, value: &StoredBlob| -> u32 {
                let weight = value
                    .bytes
                    .len()
                    .saturating_add(value.content_hash.len())
                    .saturating_add(value.mime_type.len())
                    .saturating_add(64);
                u32::try_from(weight).unwrap_or(u32::MAX)
            })
            .time_to_live(Duration::from_secs(config.cache_ttl_secs))
            .build();

        let db_semaphore = Arc::new(Semaphore::new(config.max_concurrent_db_reads));

        Ok(Self {
            inner: Arc::new(CapEdgeInner {
                config,
                routes_by_specificity,
                blob_store,
                cache,
                generation: AtomicU64::new(1),
                db_semaphore,
                rate_limiter,
                proxy,
            }),
        })
    }

    /// Construct a [`CapEdge`] backed by the given [`BlobStore`].
    pub fn with_blob_store(
        config: CapEdgeConfig,
        blob_store: Arc<dyn BlobStore>,
        proxy: CapUpstreamProxy,
    ) -> Result<Self> {
        Self::new(config, Some(blob_store), proxy)
    }

    /// Construct a [`CapEdge`] without a [`BlobStore`] (graceful proxy + rate-limit mode).
    pub fn with_upstream_only(config: CapEdgeConfig, proxy: CapUpstreamProxy) -> Result<Self> {
        Self::new(config, None, proxy)
    }

    /// Build an Axum [`Router`] handling all HTTP methods and paths through the edge pipeline.
    pub fn router(&self) -> Router {
        Router::new()
            .fallback(handle_edge_request)
            .with_state(self.clone())
    }

    /// Atomically increment the coherence generation counter and invalidate all cached BLOBs.
    ///
    /// Call this after a full content publish / version cutover to force immediate refresh.
    pub fn bump_generation(&self) -> u64 {
        let next = self.inner.generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.inner.cache.invalidate_all();
        tracing::info!(generation = next, "bumped CAP edge BLOB cache generation");
        next
    }

    /// Invalidate a single canonical key across all configured BLOB routes in the active generation.
    pub async fn invalidate(&self, key: &str) {
        let generation = self.generation();
        let canonical = key.to_ascii_lowercase();
        for (route_index, _) in &self.inner.routes_by_specificity {
            let cache_key = CacheKey {
                generation,
                route_index: *route_index,
                key: canonical.clone(),
            };
            self.inner.cache.invalidate(&cache_key).await;
            if canonical != key {
                let raw_cache_key = CacheKey {
                    generation,
                    route_index: *route_index,
                    key: key.to_string(),
                };
                self.inner.cache.invalidate(&raw_cache_key).await;
            }
        }
    }

    /// Invalidate a single key on the route matching `path_prefix`.
    pub async fn invalidate_route(&self, path_prefix: &str, key: &str) {
        let generation = self.generation();
        let canonical = key.to_ascii_lowercase();
        for (route_index, route) in &self.inner.routes_by_specificity {
            if route.path_prefix == path_prefix {
                let cache_key = CacheKey {
                    generation,
                    route_index: *route_index,
                    key: canonical.clone(),
                };
                self.inner.cache.invalidate(&cache_key).await;
            }
        }
    }

    /// Return the active cache coherence generation counter.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::Acquire)
    }

    /// Borrow the active [`CapEdgeConfig`].
    #[must_use]
    pub fn config(&self) -> &CapEdgeConfig {
        &self.inner.config
    }

    /// Borrow the pre-V8 [`EdgeRateLimiter`].
    #[must_use]
    pub fn rate_limiter(&self) -> &EdgeRateLimiter {
        &self.inner.rate_limiter
    }

    /// Borrow the configured [`CapUpstreamProxy`].
    #[must_use]
    pub fn proxy(&self) -> &CapUpstreamProxy {
        &self.inner.proxy
    }

    /// Return a snapshot of current cache, coherence generation, and load-shedding metrics.
    #[must_use]
    pub fn stats(&self) -> EdgeStats {
        EdgeStats {
            cache_entries: self.inner.cache.entry_count(),
            cache_weighted_bytes: self.inner.cache.weighted_size(),
            generation: self.generation(),
            available_db_permits: self.inner.db_semaphore.available_permits(),
            max_concurrent_db_reads: self.inner.config.max_concurrent_db_reads,
            blob_routes: self.inner.config.blob_routes.len(),
            rate_limit_rules: self.inner.rate_limiter.rule_count(),
            blob_store_enabled: self.inner.blob_store.is_some(),
        }
    }

    fn match_blob_route<'a>(&self, path: &'a str) -> Option<(usize, &BlobRouteConfig, &'a str)> {
        for (route_index, route) in &self.inner.routes_by_specificity {
            if let Some(key) = route.match_key(path) {
                return Some((*route_index, route, key));
            }
        }
        None
    }

    async fn serve_blob_route(
        &self,
        req: Request,
        peer_ip: Option<std::net::IpAddr>,
        store: Arc<dyn BlobStore>,
        route_index: usize,
        route: BlobRouteConfig,
        raw_key: String,
    ) -> Response {
        // 1. Passthrough prefixes (e.g. "group-", "mission-") bypass Rust and fall through to CAP SSR.
        if route.is_passthrough(&raw_key) {
            tracing::debug!(
                path = %req.uri().path(),
                key = %raw_key,
                "passthrough prefix matched; forwarding to CAP upstream"
            );
            return self.inner.proxy.forward(req, peer_ip).await;
        }

        // 2. Canonical lowercase 301 redirect.
        if route.lowercase_canonical_redirect && raw_key.bytes().any(|b| b.is_ascii_uppercase()) {
            let mut location = format!(
                "{}{}",
                route.normalized_prefix(),
                raw_key.to_ascii_lowercase()
            );
            if let Some(query) = req.uri().query() {
                location.push('?');
                location.push_str(query);
            }
            return canonical_redirect_response(&location);
        }

        // 3. Off-heap cache lookup with single-flight coalescing + pre-V8 semaphore load shedding.
        let generation = self.generation();
        let cache_key = CacheKey {
            generation,
            route_index,
            key: raw_key.clone(),
        };

        let (blob, source_header): (StoredBlob, &'static str) = if let Some(cached) =
            self.inner.cache.get(&cache_key).await
        {
            (cached, SOURCE_EDGE_CACHE)
        } else {
            let sem = Arc::clone(&self.inner.db_semaphore);
            let fetch_route = route.clone();
            let fetch_key = raw_key.clone();
            let fetch_store = Arc::clone(&store);

            let result = self
                .inner
                .cache
                .try_get_with(cache_key, async move {
                    let _permit = sem
                        .try_acquire_owned()
                        .map_err(|_| FetchFailure::LoadShed)?;
                    match fetch_store.fetch(&fetch_route, &fetch_key).await {
                        Ok(Some(blob)) => Ok(blob),
                        Ok(None) => Err(FetchFailure::NotFound),
                        Err(err) => Err(FetchFailure::Backend(err.to_string())),
                    }
                })
                .await;

            match result {
                Ok(blob) => {
                    let src = blob.source_label;
                    (blob, src)
                }
                Err(err) => match err.as_ref() {
                    FetchFailure::LoadShed => {
                        tracing::warn!(
                            key = %raw_key,
                            ceiling = self.inner.config.max_concurrent_db_reads,
                            "BLOB read concurrency ceiling reached; shedding with 503"
                        );
                        return load_shed_response(self.inner.config.load_shed_retry_after_secs);
                    }
                    FetchFailure::NotFound => {
                        // Fall through cleanly to CAP for styled 404 or slug-rename redirects.
                        return self.inner.proxy.forward(req, peer_ip).await;
                    }
                    FetchFailure::Backend(msg) => {
                        tracing::warn!(
                            key = %raw_key,
                            error = %msg,
                            "HANA BLOB fast-path read failed; falling through to CAP upstream"
                        );
                        return self.inner.proxy.forward(req, peer_ip).await;
                    }
                },
            }
        };

        // 4. Conditional GET (`If-None-Match`) -> 304 Not Modified with zero decompression!
        let etag = format!("\"{}\"", blob.content_hash);
        if !blob.content_hash.is_empty() && if_none_match_matches(req.headers(), &blob.content_hash)
        {
            return not_modified_response(&etag, &route.cache_control, source_header);
        }

        let is_head = req.method() == Method::HEAD;
        let content_type = format_content_type(&blob.mime_type);
        let client_accepts_gzip = accepts_gzip(req.headers());

        // 5. Zero-gunzip fast-path: serve stored gzip bytes verbatim when client accepts gzip.
        if blob.is_gzipped && client_accepts_gzip {
            return build_blob_response(
                blob.bytes,
                &content_type,
                &etag,
                &route.cache_control,
                source_header,
                true,
                is_head,
            );
        }

        // 6. Auto-decompress in blocking pool for clients that do not accept gzip.
        if blob.is_gzipped {
            let compressed = blob.bytes;
            let decompressed = tokio::task::spawn_blocking(move || gunzip_bytes(&compressed)).await;
            match decompressed {
                Ok(Ok(plain)) => {
                    return build_blob_response(
                        plain,
                        &content_type,
                        &etag,
                        &route.cache_control,
                        source_header,
                        false,
                        is_head,
                    );
                }
                Ok(Err(err)) => {
                    tracing::warn!(
                        key = %raw_key,
                        error = %err,
                        "failed to gunzip BLOB for non-gzip client; falling through to CAP"
                    );
                    return self.inner.proxy.forward(req, peer_ip).await;
                }
                Err(join_err) => {
                    tracing::warn!(
                        key = %raw_key,
                        error = %join_err,
                        "gunzip blocking task failed; falling through to CAP"
                    );
                    return self.inner.proxy.forward(req, peer_ip).await;
                }
            }
        }

        // 7. Plain (uncompressed) BLOB route.
        build_blob_response(
            blob.bytes,
            &content_type,
            &etag,
            &route.cache_control,
            source_header,
            false,
            is_head,
        )
    }
}

async fn handle_edge_request(State(edge): State<CapEdge>, req: Request) -> Response {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());

    // Step 1: Pre-V8 per-IP rate limiting BEFORE cache/DB/Node.
    if let RateLimitDecision::Limited {
        retry_after_secs,
        rule_prefix,
    } = edge
        .inner
        .rate_limiter
        .check(req.uri().path(), req.headers(), peer_ip)
    {
        tracing::debug!(
            path = %req.uri().path(),
            rule_prefix = %rule_prefix,
            retry_after_secs,
            "request rejected by pre-V8 edge rate limiter"
        );
        return too_many_requests_response(retry_after_secs);
    }

    // Step 2: Zero-gunzip BLOB fast-path for GET/HEAD requests matching a configured BlobRouteConfig.
    if matches!(*req.method(), Method::GET | Method::HEAD)
        && let Some(store) = edge.inner.blob_store.clone()
        && let Some((route_index, route, key)) = edge.match_blob_route(req.uri().path())
    {
        let route = route.clone();
        let key = key.to_string();
        return edge
            .serve_blob_route(req, peer_ip, store, route_index, route, key)
            .await;
    }

    // Step 3: Transparent streaming reverse proxy to CAP `cds-serve`.
    edge.inner.proxy.forward(req, peer_ip).await
}

/// Decompress gzip bytes with a safety output ceiling.
fn gunzip_bytes(compressed: &[u8]) -> Result<Bytes> {
    let decoder = GzDecoder::new(compressed);
    let mut limited = decoder.take(MAX_DECOMPRESSED_BYTES.saturating_add(1));
    let mut out = Vec::with_capacity(compressed.len().saturating_mul(3));
    limited
        .read_to_end(&mut out)
        .map_err(|e| CapEdgeError::Decompress(e.to_string()))?;

    if (out.len() as u64) > MAX_DECOMPRESSED_BYTES {
        return Err(CapEdgeError::Decompress(format!(
            "decompressed BLOB exceeded safety limit of {MAX_DECOMPRESSED_BYTES} bytes"
        )));
    }

    Ok(Bytes::from(out))
}

/// Parse `Accept-Encoding` per RFC 9110 and return `true` when `gzip` is accepted with `q > 0`.
#[must_use]
pub fn accepts_gzip(headers: &HeaderMap) -> bool {
    for raw in headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
    {
        for item in raw.split(',') {
            let mut parts = item.split(';');
            let Some(encoding) = parts.next().map(str::trim) else {
                continue;
            };
            if !encoding.eq_ignore_ascii_case("gzip") && !encoding.eq_ignore_ascii_case("x-gzip") {
                continue;
            }
            let mut q_value: f32 = 1.0;
            for param in parts {
                let param = param.trim();
                if let Some(val) = param
                    .strip_prefix("q=")
                    .or_else(|| param.strip_prefix("Q="))
                    && let Ok(parsed) = val.trim().parse::<f32>()
                {
                    q_value = parsed;
                }
            }
            if q_value > 0.0 {
                return true;
            }
        }
    }
    false
}

/// Return `true` if `If-None-Match` matches `"<content_hash>"` (including weak `W/"..."` and lists).
#[must_use]
pub fn if_none_match_matches(headers: &HeaderMap, content_hash: &str) -> bool {
    let target = format!("\"{content_hash}\"");
    for raw in headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
    {
        for candidate in raw.split(',') {
            let trimmed = candidate.trim();
            if trimmed == "*" {
                return true;
            }
            let stripped = trimmed
                .strip_prefix("W/")
                .or_else(|| trimmed.strip_prefix("w/"))
                .unwrap_or(trimmed);
            if stripped == target {
                return true;
            }
        }
    }
    false
}

fn format_content_type(mime_type: &str) -> String {
    let trimmed = mime_type.trim();
    if trimmed.is_empty() {
        return "application/octet-stream".to_string();
    }
    if trimmed.to_ascii_lowercase().contains("charset=") {
        return trimmed.to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("text/")
        || lower == "application/json"
        || lower == "application/javascript"
        || lower == "application/xml"
    {
        format!("{trimmed}; charset=utf-8")
    } else {
        trimmed.to_string()
    }
}

fn canonical_redirect_response(location: &str) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::MOVED_PERMANENTLY)
        .header(header::CACHE_CONTROL, "public, max-age=3600");
    if let Ok(val) = HeaderValue::from_str(location) {
        builder = builder.header(header::LOCATION, val);
    }
    builder
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn load_shed_response(retry_after_secs: u64) -> Response {
    let payload = serde_json::json!({ "error": "Service temporarily unavailable" }).to_string();
    let mut resp = Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(payload))
        .unwrap_or_else(|_| Response::new(Body::empty()));

    if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }

    resp
}

fn not_modified_response(etag: &str, cache_control: &str, source_header: &'static str) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(header::VARY, "Accept-Encoding")
        .header(
            HeaderName::from_static(HEADER_CONTENT_SOURCE),
            source_header,
        );

    if let Ok(val) = HeaderValue::from_str(etag) {
        builder = builder.header(header::ETAG, val);
    }
    if let Ok(val) = HeaderValue::from_str(cache_control) {
        builder = builder.header(header::CACHE_CONTROL, val);
    }

    builder
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn build_blob_response(
    bytes: Bytes,
    content_type: &str,
    etag: &str,
    cache_control: &str,
    source_header: &'static str,
    is_gzip_encoded: bool,
    is_head: bool,
) -> Response {
    let content_len = bytes.len();
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::VARY, "Accept-Encoding")
        .header(
            HeaderName::from_static(HEADER_CONTENT_SOURCE),
            source_header,
        );

    if let Ok(val) = HeaderValue::from_str(content_type) {
        builder = builder.header(header::CONTENT_TYPE, val);
    }
    if let Ok(val) = HeaderValue::from_str(etag) {
        builder = builder.header(header::ETAG, val);
    }
    if let Ok(val) = HeaderValue::from_str(cache_control) {
        builder = builder.header(header::CACHE_CONTROL, val);
    }
    if let Ok(val) = HeaderValue::from_str(&content_len.to_string()) {
        builder = builder.header(header::CONTENT_LENGTH, val);
    }
    if is_gzip_encoded {
        builder = builder.header(header::CONTENT_ENCODING, "gzip");
    }

    let body = if is_head {
        Body::empty()
    } else {
        Body::from(bytes)
    };

    builder
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::atomic::AtomicUsize;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http_body_util::BodyExt;
    use tokio::sync::Notify;
    use tower::ServiceExt;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::blob_store::{BlobFuture, InMemoryBlobStore};
    use crate::config::RateLimitRule;

    fn gzip_payload(plain: &[u8]) -> Bytes {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(plain).unwrap();
        Bytes::from(enc.finish().unwrap())
    }

    fn base_config() -> CapEdgeConfig {
        let mut route = BlobRouteConfig::new(
            "/content/tutorials/",
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
        );
        route.fallback_table = Some("COM_SAP_DEVELOPERS_IMS_CONTENTFILES".to_string());
        route.passthrough_prefixes = vec!["group-".to_string(), "mission-".to_string()];

        CapEdgeConfig {
            blob_routes: vec![route],
            cache_max_bytes: 1024 * 1024,
            cache_ttl_secs: 300,
            max_concurrent_db_reads: 8,
            load_shed_retry_after_secs: 5,
            rate_limits: Vec::new(),
        }
    }

    #[tokio::test]
    async fn zero_gunzip_passthrough_when_client_accepts_gzip() {
        let upstream = MockServer::start().await;
        let plain_html = b"<html><body><h1>SAP CAP Rust Edge</h1></body></html>";
        let gz_bytes = gzip_payload(plain_html);

        let store = Arc::new(InMemoryBlobStore::new());
        store.insert(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "cap-rust-edge",
            StoredBlob {
                bytes: gz_bytes.clone(),
                content_hash: "sha256-abc123".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
        );

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_blob_store(base_config(), store, proxy).unwrap();
        let app = edge.router();

        // First request: cache miss -> served from DB without gunzipping.
        let req1 = Request::builder()
            .uri("/content/tutorials/cap-rust-edge")
            .header(header::ACCEPT_ENCODING, "br, gzip, deflate")
            .body(Body::empty())
            .unwrap();
        let resp1 = app.clone().oneshot(req1).await.unwrap();

        assert_eq!(resp1.status(), StatusCode::OK);
        assert_eq!(
            resp1.headers().get(header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        assert_eq!(
            resp1.headers().get(header::VARY).unwrap(),
            "Accept-Encoding"
        );
        assert_eq!(
            resp1.headers().get(header::ETAG).unwrap(),
            "\"sha256-abc123\""
        );
        assert_eq!(
            resp1.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            "rust-edge-db"
        );
        assert_eq!(
            resp1.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        let body1 = resp1.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            body1, gz_bytes,
            "expected verbatim gzip bytes without re-compression"
        );

        // Second request: served from off-heap cache!
        let req2 = Request::builder()
            .uri("/content/tutorials/cap-rust-edge")
            .header(header::ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let resp2 = app.oneshot(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        assert_eq!(
            resp2.headers().get(header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        assert_eq!(
            resp2.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            SOURCE_EDGE_CACHE
        );
        let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body2, gz_bytes);
    }

    #[tokio::test]
    async fn auto_decompresses_when_accept_encoding_omits_gzip() {
        let upstream = MockServer::start().await;
        let plain_html = b"<html><body>Plain HTML for non-gzip client</body></html>";
        let gz_bytes = gzip_payload(plain_html);

        let store = Arc::new(InMemoryBlobStore::new());
        store.insert(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "plain-client-slug",
            StoredBlob {
                bytes: gz_bytes,
                content_hash: "hash-plain".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
        );

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_blob_store(base_config(), store, proxy).unwrap();
        let app = edge.router();

        let req = Request::builder()
            .uri("/content/tutorials/plain-client-slug")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(resp.headers().get(header::VARY).unwrap(), "Accept-Encoding");
        assert_eq!(resp.headers().get(header::ETAG).unwrap(), "\"hash-plain\"");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), plain_html);
    }

    #[tokio::test]
    async fn if_none_match_returns_304_not_modified() {
        let upstream = MockServer::start().await;
        let gz_bytes = gzip_payload(b"<p>cached tutorial</p>");

        let store = Arc::new(InMemoryBlobStore::new());
        store.insert(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "etag-slug",
            StoredBlob {
                bytes: gz_bytes,
                content_hash: "etag-v1-hash".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
        );

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_blob_store(base_config(), store, proxy).unwrap();
        let app = edge.router();

        let req = Request::builder()
            .uri("/content/tutorials/etag-slug")
            .header(header::IF_NONE_MATCH, "\"etag-v1-hash\"")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            resp.headers().get(header::ETAG).unwrap(),
            "\"etag-v1-hash\""
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn uppercase_slug_returns_301_lowercase_canonical_redirect() {
        let upstream = MockServer::start().await;
        let store = Arc::new(InMemoryBlobStore::new());
        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_blob_store(base_config(), store, proxy).unwrap();
        let app = edge.router();

        let req = Request::builder()
            .uri("/content/tutorials/Cap-Intro-Foo?lang=en")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            resp.headers().get(header::LOCATION).unwrap(),
            "/content/tutorials/cap-intro-foo?lang=en"
        );
    }

    #[tokio::test]
    async fn passthrough_prefixes_and_db_misses_fall_through_to_cap_upstream() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/content/tutorials/group-cap-basics"))
            .respond_with(ResponseTemplate::new(200).set_body_string("SSR group page from CAP"))
            .expect(1)
            .mount(&upstream)
            .await;

        Mock::given(method("GET"))
            .and(path("/content/tutorials/mission-btp-intro"))
            .respond_with(ResponseTemplate::new(200).set_body_string("SSR mission page from CAP"))
            .expect(1)
            .mount(&upstream)
            .await;

        Mock::given(method("GET"))
            .and(path("/content/tutorials/renamed-old-slug"))
            .respond_with(
                ResponseTemplate::new(301).insert_header("location", "/content/tutorials/new-slug"),
            )
            .expect(1)
            .mount(&upstream)
            .await;

        let store = Arc::new(InMemoryBlobStore::new());
        // Even if a group- key exists in store, passthrough must bypass it and hit CAP.
        store.insert(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "group-cap-basics",
            StoredBlob {
                bytes: gzip_payload(b"should not be served"),
                content_hash: "ignored".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
        );

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_blob_store(base_config(), store, proxy).unwrap();
        let app = edge.router();

        let resp_group = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/group-cap-basics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_group.status(), StatusCode::OK);
        let group_body = resp_group.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(group_body.as_ref(), b"SSR group page from CAP");

        let resp_mission = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/mission-btp-intro")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_mission.status(), StatusCode::OK);
        let mission_body = resp_mission.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(mission_body.as_ref(), b"SSR mission page from CAP");

        // DB miss falls through to CAP (e.g. slug-rename redirect or styled 404).
        let resp_miss = app
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/renamed-old-slug")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_miss.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            resp_miss.headers().get(header::LOCATION).unwrap(),
            "/content/tutorials/new-slug"
        );
    }

    #[tokio::test]
    async fn rate_limiter_returns_429_without_hitting_cap_upstream() {
        let upstream = MockServer::start().await;
        // Upstream must receive EXACTLY 2 requests (burst = 2), NOT the 3rd!
        Mock::given(method("GET"))
            .and(path("/odata/v4/CatalogService/Books"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"value":[]}"#))
            .expect(2)
            .mount(&upstream)
            .await;

        let mut cfg = base_config();
        cfg.rate_limits = vec![RateLimitRule::new("/odata/v4/", 6, 2)];

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_upstream_only(cfg, proxy).unwrap();
        let app = edge.router();

        for expected_status in [
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            let req = Request::builder()
                .uri("/odata/v4/CatalogService/Books")
                .header("x-forwarded-for", "198.51.100.42, 10.0.0.1")
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), expected_status);
            if expected_status == StatusCode::TOO_MANY_REQUESTS {
                let retry_after = resp
                    .headers()
                    .get(header::RETRY_AFTER)
                    .expect("429 must include Retry-After")
                    .to_str()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap();
                assert!(retry_after >= 1);
            }
        }
    }

    struct BlockingBlobStore {
        started: Arc<Notify>,
        release: Arc<Notify>,
        calls: Arc<AtomicUsize>,
    }

    impl BlobStore for BlockingBlobStore {
        fn fetch<'a>(&'a self, _route: &'a BlobRouteConfig, key: &'a str) -> BlobFuture<'a> {
            let key = key.to_string();
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.started.notify_one();
                self.release.notified().await;
                Ok(Some(StoredBlob {
                    bytes: gzip_payload(format!("hello {key}").as_bytes()),
                    content_hash: format!("hash-{key}"),
                    mime_type: "text/html".into(),
                    is_gzipped: true,
                    source_label: "rust-edge-db",
                }))
            })
        }
    }

    #[tokio::test]
    async fn load_shed_semaphore_returns_503_when_db_concurrency_saturated() {
        let upstream = MockServer::start().await;
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));

        let store = Arc::new(BlockingBlobStore {
            started: Arc::clone(&started),
            release: Arc::clone(&release),
            calls: Arc::clone(&calls),
        });

        let mut cfg = base_config();
        cfg.max_concurrent_db_reads = 1;
        cfg.load_shed_retry_after_secs = 5;

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_blob_store(cfg, store, proxy).unwrap();
        let app = edge.router();

        // Spawn first request that occupies the sole DB permit.
        let app1 = app.clone();
        let task1 = tokio::spawn(async move {
            app1.oneshot(
                Request::builder()
                    .uri("/content/tutorials/slow-slug-1")
                    .header(header::ACCEPT_ENCODING, "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
        });

        // Wait until request 1 is definitely inside `BlobStore::fetch` holding the permit.
        started.notified().await;

        // Second concurrent miss for a distinct slug must be shed immediately with 503.
        let resp2 = app
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/slow-slug-2")
                    .header(header::ACCEPT_ENCODING, "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp2.headers().get(header::RETRY_AFTER).unwrap(), "5");
        assert_eq!(
            resp2.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        // Verify the shed request never touched the DB store.
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Unblock request 1 and confirm it completes cleanly.
        release.notify_waiters();
        let resp1 = task1.await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bump_generation_and_invalidate_refresh_cached_blob() {
        let upstream = MockServer::start().await;
        let store = Arc::new(InMemoryBlobStore::new());
        store.insert(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "coherent-slug",
            StoredBlob {
                bytes: gzip_payload(b"v1"),
                content_hash: "h-v1".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
        );

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_blob_store(
            base_config(),
            Arc::clone(&store) as Arc<dyn BlobStore>,
            proxy,
        )
        .unwrap();
        let app = edge.router();

        // Warm cache with v1.
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/coherent-slug")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.headers().get(header::ETAG).unwrap(), "\"h-v1\"");

        // Update store to v2 and bump generation -> next read immediately sees v2.
        store.insert(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "coherent-slug",
            StoredBlob {
                bytes: gzip_payload(b"v2"),
                content_hash: "h-v2".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
        );
        let next_gen = edge.bump_generation();
        assert_eq!(next_gen, 2);

        let r2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/coherent-slug")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.headers().get(header::ETAG).unwrap(), "\"h-v2\"");
        assert_eq!(
            r2.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            "rust-edge-db"
        );

        // Update store to v3 and invalidate only this key -> next read immediately sees v3.
        store.insert(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "coherent-slug",
            StoredBlob {
                bytes: gzip_payload(b"v3"),
                content_hash: "h-v3".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
        );
        edge.invalidate("coherent-slug").await;

        let r3 = app
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/coherent-slug")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r3.headers().get(header::ETAG).unwrap(), "\"h-v3\"");
    }

    #[test]
    fn parses_accept_encoding_q_values_accurately() {
        let mut h = HeaderMap::new();
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br, gzip;q=0.8"),
        );
        assert!(accepts_gzip(&h));

        let mut h_zero = HeaderMap::new();
        h_zero.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0, br"),
        );
        assert!(!accepts_gzip(&h_zero));

        let empty = HeaderMap::new();
        assert!(!accepts_gzip(&empty));
    }
}
