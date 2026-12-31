//! Zero-gunzip BLOB fast-path, off-heap `moka` coherence cache, pre-V8 load shedding,
//! and unified Axum router composition.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::response::Response;
use bytes::Bytes;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode};
use moka::future::Cache;
use sap_btp_env::SecretString;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::blob_store::{BlobLookup, BlobStore, StoredBlob};
use crate::config::{BlobRouteConfig, CapEdgeConfig, ProxyCacheRule};
use crate::error::{CapEdgeError, Result};
use crate::graphql_guard::inspect_graphql_request;
use crate::json_waf::inspect_json_request;
use crate::media_access::{
    DEFAULT_MEDIA_ACCESS_CACHE_MAX_ENTRIES, DEFAULT_MEDIA_ACCESS_CACHE_TTL_SECS, MediaAccessConfig,
    MediaAccessDecision, MediaAccessStore, evaluate_public_media_access, parse_media_url,
};
use crate::proxy::CapUpstreamProxy;
use crate::rate_limit::{
    DistributedRateLimitBackend, EdgeRateLimiter, RateLimitDecision, TrustedProxyChain,
    too_many_requests_response,
};

/// Header name identifying whether a response was served from the Rust edge cache or DB.
pub const HEADER_CONTENT_SOURCE: &str = "x-content-source";

/// Value of `X-Content-Source` when served directly from the off-heap `moka` cache.
pub const SOURCE_EDGE_CACHE: &str = "rust-edge-cache";

/// Value of `X-Content-Source` when served from the off-heap `[[proxy_cache]]`.
pub const SOURCE_PROXY_CACHE: &str = "rust-edge-proxy-cache";

/// Safety ceiling on gunzipped BLOB output size (64 MiB) to guard against malformed payloads.
const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum JSON request body accepted by `POST /_edge/invalidate` (64 KiB).
const MAX_INVALIDATE_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    generation: u64,
    route_index: usize,
    key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProxyCacheKey {
    generation: u64,
    rule_index: usize,
    uri_key: String,
}

#[derive(Debug, Clone)]
struct CachedProxyResponse {
    content_type: Option<HeaderValue>,
    cache_control: Option<HeaderValue>,
    etag: Option<String>,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
    body: Bytes,
    is_gzipped: bool,
    expires_at: Instant,
}

#[derive(Debug)]
enum FetchFailure {
    LoadShed,
    NotFound,
    BypassToUpstream,
    Backend(String),
}

#[derive(Debug, Deserialize)]
struct InvalidateRequest {
    #[serde(default)]
    all: bool,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    slugs: Vec<String>,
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
    /// Whether a distributed rate-limit backend (e.g. Redis) is attached.
    pub distributed_rate_limit_enabled: bool,
    /// Whether the pre-V8 streaming JSON-shape WAF (`[json_waf]`) is enabled.
    pub json_waf_enabled: bool,
    /// Whether the pre-V8 GraphQL guard (`[graphql_guard]`) is enabled.
    pub graphql_guard_enabled: bool,
}

struct CapEdgeInner {
    config: CapEdgeConfig,
    /// Routes sorted by descending `path_prefix` length while preserving original `route_index`.
    routes_by_specificity: Vec<(usize, BlobRouteConfig)>,
    /// Proxy cache rules sorted by exact-first, then descending `path_prefix` length.
    proxy_cache_rules_by_specificity: Vec<(usize, ProxyCacheRule)>,
    blob_store: Option<Arc<dyn BlobStore>>,
    cache: Cache<CacheKey, StoredBlob>,
    proxy_cache: Cache<ProxyCacheKey, CachedProxyResponse>,
    media_access_store: Option<Arc<dyn MediaAccessStore>>,
    media_access_cache: Cache<(u64, String), MediaAccessDecision>,
    generation: Arc<AtomicU64>,
    db_semaphore: Arc<Semaphore>,
    rate_limiter: EdgeRateLimiter,
    proxy: CapUpstreamProxy,
    invalidate_token: Option<SecretString>,
}

/// Generic SAP CAP data-plane edge combining:
/// 1. Cache invalidation webhook (`POST /_edge/invalidate`) + HANA generation coherence,
/// 2. Pre-V8 per-IP rate limiting (optional Redis distributed + local `governor` fail-open),
/// 3. Zero-gunzip HANA BLOB fast-path + visibility guard + off-heap weighted `moka` cache + load shedding,
/// 4. Transparent streaming reverse proxy (HTTP + WebSocket) to CAP `cds-serve`.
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
        let mut rate_limiter = EdgeRateLimiter::new(&config.rate_limits)?;
        if let Some(hops) = &config.trusted_proxy_chain {
            rate_limiter =
                rate_limiter.with_trusted_proxy_chain(TrustedProxyChain::from_hops(hops));
        }
        let invalidate_token = resolve_invalidate_token(&config);

        let mut routes_by_specificity: Vec<(usize, BlobRouteConfig)> =
            config.blob_routes.iter().cloned().enumerate().collect();
        routes_by_specificity.sort_by_key(|a| std::cmp::Reverse(a.1.path_prefix.len()));

        let mut proxy_cache_rules_by_specificity: Vec<(usize, ProxyCacheRule)> =
            config.proxy_cache.iter().cloned().enumerate().collect();
        proxy_cache_rules_by_specificity
            .sort_by_key(|a| (!a.1.exact, std::cmp::Reverse(a.1.path_prefix.len())));

        let max_proxy_ttl_secs = config
            .proxy_cache
            .iter()
            .map(|r| r.ttl_secs)
            .max()
            .unwrap_or(60);

        let proxy_cache = Cache::builder()
            .max_capacity(config.proxy_cache_max_bytes)
            .weigher(|_key: &ProxyCacheKey, value: &CachedProxyResponse| -> u32 {
                let weight = value.body.len().saturating_add(128);
                u32::try_from(weight).unwrap_or(u32::MAX)
            })
            .time_to_live(Duration::from_secs(max_proxy_ttl_secs))
            .build();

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

        let ma_ttl = config
            .media_access
            .as_ref()
            .map_or(DEFAULT_MEDIA_ACCESS_CACHE_TTL_SECS, |c| c.cache_ttl_secs);
        let ma_max = config
            .media_access
            .as_ref()
            .map_or(DEFAULT_MEDIA_ACCESS_CACHE_MAX_ENTRIES, |c| {
                c.cache_max_entries
            });
        let media_access_cache = Cache::builder()
            .max_capacity(ma_max)
            .time_to_live(Duration::from_secs(ma_ttl))
            .build();

        let db_semaphore = Arc::new(Semaphore::new(config.max_concurrent_db_reads));

        Ok(Self {
            inner: Arc::new(CapEdgeInner {
                config,
                routes_by_specificity,
                proxy_cache_rules_by_specificity,
                blob_store,
                cache,
                proxy_cache,
                media_access_store: None,
                media_access_cache,
                generation: Arc::new(AtomicU64::new(1)),
                db_semaphore,
                rate_limiter,
                proxy,
                invalidate_token,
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

    /// Return a [`CapEdge`] sharing cache/generation state with an explicit shared bearer token
    /// protecting `POST /_edge/invalidate`.
    #[must_use]
    pub fn with_invalidate_token(self, token: impl Into<SecretString>) -> Self {
        let secret = token.into();
        let invalidate_token = if secret.is_empty() {
            None
        } else {
            Some(secret)
        };
        Self {
            inner: Arc::new(CapEdgeInner {
                config: self.inner.config.clone(),
                routes_by_specificity: self.inner.routes_by_specificity.clone(),
                proxy_cache_rules_by_specificity: self
                    .inner
                    .proxy_cache_rules_by_specificity
                    .clone(),
                blob_store: self.inner.blob_store.clone(),
                cache: self.inner.cache.clone(),
                proxy_cache: self.inner.proxy_cache.clone(),
                media_access_store: self.inner.media_access_store.clone(),
                media_access_cache: self.inner.media_access_cache.clone(),
                generation: Arc::clone(&self.inner.generation),
                db_semaphore: Arc::clone(&self.inner.db_semaphore),
                rate_limiter: self.inner.rate_limiter.clone(),
                proxy: self.inner.proxy.clone(),
                invalidate_token,
            }),
        }
    }

    /// Return a [`CapEdge`] sharing cache/generation state with a [`MediaAccessStore`]
    /// attached for native `/content/media-access` public authorization.
    #[must_use]
    pub fn with_media_access_store(self, store: Arc<dyn MediaAccessStore>) -> Self {
        Self {
            inner: Arc::new(CapEdgeInner {
                config: self.inner.config.clone(),
                routes_by_specificity: self.inner.routes_by_specificity.clone(),
                proxy_cache_rules_by_specificity: self
                    .inner
                    .proxy_cache_rules_by_specificity
                    .clone(),
                blob_store: self.inner.blob_store.clone(),
                cache: self.inner.cache.clone(),
                proxy_cache: self.inner.proxy_cache.clone(),
                media_access_store: Some(store),
                media_access_cache: self.inner.media_access_cache.clone(),
                generation: Arc::clone(&self.inner.generation),
                db_semaphore: Arc::clone(&self.inner.db_semaphore),
                rate_limiter: self.inner.rate_limiter.clone(),
                proxy: self.inner.proxy.clone(),
                invalidate_token: self.inner.invalidate_token.clone(),
            }),
        }
    }

    /// Return a [`CapEdge`] sharing cache/generation state with a distributed rate-limit backend
    /// (such as [`crate::RedisRateLimitBackend`]) attached.
    #[must_use]
    pub fn with_distributed_rate_limiter(
        self,
        backend: Arc<dyn DistributedRateLimitBackend>,
    ) -> Self {
        Self {
            inner: Arc::new(CapEdgeInner {
                config: self.inner.config.clone(),
                routes_by_specificity: self.inner.routes_by_specificity.clone(),
                proxy_cache_rules_by_specificity: self
                    .inner
                    .proxy_cache_rules_by_specificity
                    .clone(),
                blob_store: self.inner.blob_store.clone(),
                cache: self.inner.cache.clone(),
                proxy_cache: self.inner.proxy_cache.clone(),
                media_access_store: self.inner.media_access_store.clone(),
                media_access_cache: self.inner.media_access_cache.clone(),
                generation: Arc::clone(&self.inner.generation),
                db_semaphore: Arc::clone(&self.inner.db_semaphore),
                rate_limiter: self.inner.rate_limiter.with_distributed_backend(backend),
                proxy: self.inner.proxy.clone(),
                invalidate_token: self.inner.invalidate_token.clone(),
            }),
        }
    }

    /// Build an Axum [`Router`] handling all HTTP methods and paths through the edge pipeline.
    pub fn router(&self) -> Router {
        Router::new()
            .fallback(handle_edge_request)
            .with_state(self.clone())
    }

    /// Atomically increment the coherence generation counter and invalidate all cached BLOBs
    /// and media-access decisions.
    ///
    /// Call this after a full content publish / version cutover to force immediate refresh.
    pub fn bump_generation(&self) -> u64 {
        let next = self.inner.generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.inner.cache.invalidate_all();
        self.inner.proxy_cache.invalidate_all();
        self.inner.media_access_cache.invalidate_all();
        tracing::info!(generation = next, "bumped CAP edge BLOB cache generation");
        next
    }

    /// Invalidate a single canonical key across all configured BLOB routes in the active generation.
    pub async fn invalidate(&self, key: &str) {
        let generation = self.generation();
        let canonical = key.to_ascii_lowercase();
        for (route_index, route) in &self.inner.routes_by_specificity {
            let cache_key = CacheKey {
                generation,
                route_index: *route_index,
                key: canonical.clone(),
            };
            self.inner.cache.invalidate(&cache_key).await;
            if let Some(prefix) = &route.key_prefix
                && !canonical.starts_with(prefix.as_str())
            {
                let prefixed = CacheKey {
                    generation,
                    route_index: *route_index,
                    key: format!("{prefix}{canonical}"),
                };
                self.inner.cache.invalidate(&prefixed).await;
            }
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
                if let Some(prefix) = &route.key_prefix
                    && !canonical.starts_with(prefix.as_str())
                {
                    let prefixed = CacheKey {
                        generation,
                        route_index: *route_index,
                        key: format!("{prefix}{canonical}"),
                    };
                    self.inner.cache.invalidate(&prefixed).await;
                }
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

    /// Serve native `/content/media-access?u=<url>` directly from HANA + coherence-invalidated `moka` cache.
    async fn serve_media_access(
        &self,
        req: Request,
        peer_ip: Option<IpAddr>,
        ma_cfg: MediaAccessConfig,
        store: Arc<dyn MediaAccessStore>,
    ) -> Response {
        let raw_u = req.uri().query().and_then(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .find(|(k, _)| k == "u")
                .map(|(_, v)| v.into_owned())
        });

        let Some(raw_u) = raw_u else {
            return build_media_access_response(
                &MediaAccessDecision::not_found(),
                SOURCE_EDGE_CACHE,
            );
        };

        let Some(parsed) = parse_media_url(&raw_u) else {
            return build_media_access_response(
                &MediaAccessDecision::not_found(),
                SOURCE_EDGE_CACHE,
            );
        };

        // QA contribution repos require no DB lookup at all.
        if parsed.qa {
            return build_media_access_response(
                &MediaAccessDecision::private_redirect("qa"),
                SOURCE_EDGE_CACHE,
            );
        }

        let generation = self.generation();
        let cache_key = (generation, raw_u.clone());
        if let Some(cached) = self.inner.media_access_cache.get(&cache_key).await {
            return build_media_access_response(&cached, SOURCE_EDGE_CACHE);
        }

        let sem = Arc::clone(&self.inner.db_semaphore);
        let fetch_u = raw_u.clone();
        let fetch_parsed = parsed.clone();
        let fetch_cfg = ma_cfg.clone();

        let res = self
            .inner
            .media_access_cache
            .try_get_with(cache_key, async move {
                let _permit = sem
                    .try_acquire_owned()
                    .map_err(|_| FetchFailure::LoadShed)?;
                match store.fetch_facts(&fetch_cfg, &fetch_u, &fetch_parsed).await {
                    Ok(facts) => Ok(evaluate_public_media_access(&fetch_parsed, &facts)),
                    Err(err) => Err(FetchFailure::Backend(err.to_string())),
                }
            })
            .await;

        match res {
            Ok(decision) => build_media_access_response(&decision, "rust-edge-db"),
            Err(err) => {
                tracing::warn!(
                    error = ?err,
                    "native media-access lookup failed; falling through to CAP upstream"
                );
                self.inner.proxy.forward(req, peer_ip).await
            }
        }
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
            distributed_rate_limit_enabled: self.inner.rate_limiter.has_distributed_backend(),
            json_waf_enabled: self.inner.config.json_waf.enabled,
            graphql_guard_enabled: self.inner.config.graphql_guard.enabled,
        }
    }

    fn match_blob_route(&self, path: &str) -> Option<(usize, BlobRouteConfig, String)> {
        for (route_index, route) in &self.inner.routes_by_specificity {
            if let Some(key) = route.match_key(path) {
                return Some((*route_index, route.clone(), key.to_string()));
            }
        }
        None
    }

    fn match_proxy_cache_rule(&self, path: &str) -> Option<(usize, ProxyCacheRule)> {
        for (rule_index, rule) in &self.inner.proxy_cache_rules_by_specificity {
            if rule.matches_path(path) {
                return Some((*rule_index, rule.clone()));
            }
        }
        None
    }

    async fn handle_invalidate_request(&self, req: Request, peer_ip: Option<IpAddr>) -> Response {
        // Enforce constant-time bearer token check (when configured) OR direct loopback-only IP check.
        if let Some(expected_token) = &self.inner.invalidate_token {
            let provided = extract_bearer_token(req.headers());
            let authorized = provided.is_some_and(|tok| {
                constant_time_eq(tok.as_bytes(), expected_token.expose().as_bytes())
            });
            if !authorized {
                tracing::warn!(
                    ?peer_ip,
                    "rejected unauthorized cache invalidation request (invalid or missing bearer token)"
                );
                return json_error_response(StatusCode::FORBIDDEN, "Forbidden");
            }
        } else {
            let has_forwarded_for = req.headers().contains_key("x-forwarded-for");
            let is_direct_loopback =
                !has_forwarded_for && peer_ip.is_some_and(|ip| ip.is_loopback());
            if !is_direct_loopback {
                tracing::warn!(
                    ?peer_ip,
                    has_forwarded_for,
                    "rejected cache invalidation request from non-loopback caller"
                );
                return json_error_response(StatusCode::FORBIDDEN, "Forbidden");
            }
        }

        if req.method() != Method::POST {
            return method_not_allowed_response("POST");
        }

        let body_bytes =
            match axum::body::to_bytes(req.into_body(), MAX_INVALIDATE_BODY_BYTES).await {
                Ok(bytes) => bytes,
                Err(err) => {
                    return json_error_response(
                        StatusCode::BAD_REQUEST,
                        &format!("failed to read invalidation payload: {err}"),
                    );
                }
            };

        let payload: InvalidateRequest = match serde_json::from_slice(&body_bytes) {
            Ok(parsed) => parsed,
            Err(err) => {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid JSON payload: {err}"),
                );
            }
        };

        if payload.all {
            let generation = self.bump_generation();
            return invalidate_ok_response(generation);
        }

        let mut keys: Vec<String> = Vec::new();
        if let Some(slug) = payload.slug {
            let trimmed = slug.trim();
            if !trimmed.is_empty() {
                keys.push(trimmed.to_string());
            }
        }
        for slug in payload.slugs {
            let trimmed = slug.trim();
            if !trimmed.is_empty() {
                keys.push(trimmed.to_string());
            }
        }

        if keys.is_empty() {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalidation payload must specify {\"all\": true}, {\"slug\": \"...\"}, or {\"slugs\": [...]}",
            );
        }

        for key in &keys {
            self.invalidate(key).await;
        }
        let generation = self.generation();
        tracing::info!(
            invalidated_keys = keys.len(),
            generation,
            "processed explicit CAP edge cache invalidation webhook"
        );
        invalidate_ok_response(generation)
    }

    async fn serve_blob_route(
        &self,
        req: Request,
        peer_ip: Option<IpAddr>,
        store: Arc<dyn BlobStore>,
        route_index: usize,
        route: BlobRouteConfig,
        raw_key: String,
    ) -> Response {
        // 1. Passthrough prefixes/suffixes (e.g. "group-", "mission-", ".md", "/provenance", "/skill")
        //    and explicit `Accept` media-type negotiation (e.g. `Accept: text/markdown`)
        //    bypass Rust and fall through to CAP `cds-serve`.
        if route.is_passthrough(&raw_key)
            || accepts_media_type(req.headers(), &route.passthrough_accept_types)
        {
            tracing::debug!(
                path = %req.uri().path(),
                key = %raw_key,
                "passthrough rule matched; forwarding to CAP upstream"
            );
            return self.inner.proxy.forward(req, peer_ip).await;
        }

        // 2. Canonical lowercase 301 redirect (direct slug routes only; key_map routes
        //    canonicalize the incoming path and resolve directly to the mapped HANA key).
        if route.key_map.is_empty()
            && route.lowercase_canonical_redirect
            && raw_key.bytes().any(|b| b.is_ascii_uppercase())
        {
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
        //    Apply optional static `key_prefix` (e.g. "concept-" or "topic-") for direct slug routes
        //    while keeping `raw_key` for response header `{key}` templates.
        let lookup_key = if route.key_map.is_empty()
            && let Some(prefix) = &route.key_prefix
            && !prefix.is_empty()
        {
            format!("{prefix}{raw_key}")
        } else {
            raw_key.clone()
        };

        let generation = self.generation();
        let cache_key = CacheKey {
            generation,
            route_index,
            key: lookup_key.clone(),
        };

        let (blob, source_header): (StoredBlob, &'static str) = if let Some(cached) =
            self.inner.cache.get(&cache_key).await
        {
            (cached, SOURCE_EDGE_CACHE)
        } else {
            let sem = Arc::clone(&self.inner.db_semaphore);
            let fetch_route = route.clone();
            let fetch_key = lookup_key.clone();
            let fetch_store = Arc::clone(&store);

            let result = self
                .inner
                .cache
                .try_get_with(cache_key, async move {
                    let _permit = sem
                        .try_acquire_owned()
                        .map_err(|_| FetchFailure::LoadShed)?;
                    match fetch_store.fetch(&fetch_route, &fetch_key).await {
                        Ok(BlobLookup::Hit(blob)) => Ok(blob),
                        Ok(BlobLookup::Miss) => Err(FetchFailure::NotFound),
                        Ok(BlobLookup::BypassToUpstream) => Err(FetchFailure::BypassToUpstream),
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
                        if route.passthrough_on_miss {
                            // Fall through cleanly to CAP for baked page-fallback snapshots,
                            // styled 404s, or slug-rename redirects.
                            return self.inner.proxy.forward(req, peer_ip).await;
                        }
                        return not_found_response();
                    }
                    FetchFailure::BypassToUpstream => {
                        // Visibility-guarded (e.g. ROLE_GATED): NEVER cached publicly; forward directly to CAP.
                        tracing::debug!(
                            key = %raw_key,
                            "visibility guard bypassed public edge cache; forwarding directly to CAP upstream"
                        );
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
            return not_modified_response(&etag, &route, &raw_key, source_header);
        }

        let is_head = req.method() == Method::HEAD;
        let effective_mime = route
            .resolve_mime_override(&lookup_key)
            .unwrap_or(blob.mime_type.as_str());
        let content_type = format_content_type(effective_mime);
        let client_accepts_gzip = accepts_gzip(req.headers());

        // 5. Zero-gunzip fast-path: serve stored gzip bytes verbatim when client accepts gzip.
        if blob.is_gzipped && client_accepts_gzip {
            return build_blob_response(
                blob.bytes,
                &content_type,
                &etag,
                &route,
                &raw_key,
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
                        &route,
                        &raw_key,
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
            &route,
            &raw_key,
            source_header,
            false,
            is_head,
        )
    }

    async fn serve_proxy_cache_route(
        &self,
        mut req: Request,
        peer_ip: Option<IpAddr>,
        rule_index: usize,
        rule: ProxyCacheRule,
    ) -> Response {
        // Bypass cache for authenticated callers when configured.
        if rule.bypass_when_authenticated && req.headers().contains_key(header::AUTHORIZATION) {
            return self.inner.proxy.forward(req, peer_ip).await;
        }
        if rule.bypass_on_cookie && req.headers().contains_key(header::COOKIE) {
            return self.inner.proxy.forward(req, peer_ip).await;
        }

        let is_head = *req.method() == Method::HEAD;
        let client_accepts_gzip = accepts_gzip(req.headers());
        let uri_key = if rule.include_query {
            req.uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_else(|| req.uri().path().to_string())
        } else {
            req.uri().path().to_string()
        };

        let generation = if rule.coherence_invalidated {
            self.generation()
        } else {
            0
        };
        let cache_key = ProxyCacheKey {
            generation,
            rule_index,
            uri_key,
        };

        // 1. Fast-path cache hit (honoring per-rule expires_at).
        if let Some(entry) = self.inner.proxy_cache.get(&cache_key).await {
            if entry.expires_at > Instant::now() {
                if let Some(etag_raw) = entry.etag.as_deref()
                    && if_none_match_matches(req.headers(), etag_raw.trim_matches('"'))
                {
                    return build_proxy_not_modified_response(&entry, SOURCE_PROXY_CACHE);
                }
                return build_proxy_cached_response(
                    &entry,
                    client_accepts_gzip,
                    is_head,
                    SOURCE_PROXY_CACHE,
                )
                .await;
            }
            self.inner.proxy_cache.invalidate(&cache_key).await;
        }

        // Do not populate cache from HEAD requests (which carry empty bodies).
        if is_head {
            return self.inner.proxy.forward(req, peer_ip).await;
        }

        // 2. Cache miss: request gzip (or plain) from upstream so we never receive unsupported
        //    encodings like brotli that we can't serve to non-br clients.
        if rule.compress {
            req.headers_mut()
                .insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        } else {
            req.headers_mut().remove(header::ACCEPT_ENCODING);
        }

        let upstream_resp = self.inner.proxy.forward(req, peer_ip).await;
        if upstream_resp.status() != StatusCode::OK {
            return upstream_resp;
        }

        let headers = upstream_resp.headers();
        if !is_cacheable_proxy_response(headers, rule.max_entry_bytes) {
            return upstream_resp;
        }

        let content_encoding = headers
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        let upstream_is_gzip = content_encoding.eq_ignore_ascii_case("gzip");
        if !content_encoding.is_empty()
            && !upstream_is_gzip
            && !content_encoding.eq_ignore_ascii_case("identity")
        {
            return upstream_resp;
        }

        let (parts, body) = upstream_resp.into_parts();
        let raw_bytes = match axum::body::to_bytes(body, rule.max_entry_bytes).await {
            Ok(b) => b,
            Err(err) => {
                tracing::warn!(
                    path = %cache_key.uri_key,
                    error = %err,
                    "proxy cache body exceeded max_entry_bytes or read failed"
                );
                return json_error_response(
                    StatusCode::BAD_GATEWAY,
                    "CAP upstream response could not be buffered",
                );
            }
        };

        let content_type = parts.headers.get(header::CONTENT_TYPE).cloned();
        let cache_control = parts.headers.get(header::CACHE_CONTROL).cloned();
        let etag = parts
            .headers
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        let mut extra_headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
        for name in [
            HeaderName::from_static("content-security-policy"),
            HeaderName::from_static("x-content-type-options"),
            HeaderName::from_static("x-robots-tag"),
            HeaderName::from_static("link"),
        ] {
            if let Some(val) = parts.headers.get(&name) {
                extra_headers.push((name, val.clone()));
            }
        }

        let should_gzip = !upstream_is_gzip
            && rule.compress
            && raw_bytes.len() >= 512
            && content_type
                .as_ref()
                .and_then(|v| v.to_str().ok())
                .is_some_and(is_compressible_mime);

        let (stored_bytes, is_gzipped) = if should_gzip {
            let plain = raw_bytes.clone();
            match tokio::task::spawn_blocking(move || gzip_bytes(&plain)).await {
                Ok(Ok(gz)) if gz.len() < raw_bytes.len() => (gz, true),
                _ => (raw_bytes, false),
            }
        } else {
            (raw_bytes, upstream_is_gzip)
        };

        let entry = CachedProxyResponse {
            content_type,
            cache_control,
            etag,
            extra_headers,
            body: stored_bytes,
            is_gzipped,
            expires_at: Instant::now() + Duration::from_secs(rule.ttl_secs),
        };

        self.inner
            .proxy_cache
            .insert(cache_key, entry.clone())
            .await;

        build_proxy_cached_response(&entry, client_accepts_gzip, false, "rust-edge-proxy-miss")
            .await
    }
}

async fn handle_edge_request(State(edge): State<CapEdge>, req: Request) -> Response {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());

    // Step 0: Internal cache-invalidation webhook (POST /_edge/invalidate) BEFORE proxying to CAP.
    if let Some(endpoint) = edge.inner.config.coherence.normalized_invalidate_endpoint()
        && req.uri().path() == endpoint
    {
        return edge.handle_invalidate_request(req, peer_ip).await;
    }

    // Step 1: Pre-V8 per-IP rate limiting (optional Redis distributed + local governor fail-open)
    // BEFORE cache/DB/Node.
    if let RateLimitDecision::Limited {
        retry_after_secs,
        rule_prefix,
    } = edge
        .inner
        .rate_limiter
        .check_request(req.uri().path(), req.headers(), peer_ip)
        .await
    {
        tracing::debug!(
            path = %req.uri().path(),
            rule_prefix = %rule_prefix,
            retry_after_secs,
            "request rejected by pre-V8 edge rate limiter"
        );
        return too_many_requests_response(retry_after_secs);
    }

    // Step 1.2: Pre-V8 streaming JSON-shape WAF ([json_waf]) for POST/PUT/PATCH JSON payloads.
    let req = if edge.inner.config.json_waf.enabled {
        match inspect_json_request(req, &edge.inner.config.json_waf).await {
            Ok(req) => req,
            Err(resp) => return resp,
        }
    } else {
        req
    };

    // Step 1.3: Pre-V8 GraphQL depth / complexity / introspection guard ([graphql_guard]).
    let req = if edge.inner.config.graphql_guard.enabled {
        match inspect_graphql_request(req, &edge.inner.config.graphql_guard).await {
            Ok(req) => req,
            Err(resp) => return resp,
        }
    } else {
        req
    };

    // Step 1.5: Native Rust `/content/media-access` public media authorization fast-path.
    if *req.method() == Method::GET
        && let Some(ma_cfg) = edge
            .inner
            .config
            .media_access
            .as_ref()
            .filter(|c| c.enabled)
        && let Some(store) = edge.inner.media_access_store.clone()
        && req.uri().path().trim_end_matches('/') == ma_cfg.normalized_path()
    {
        return edge
            .serve_media_access(req, peer_ip, ma_cfg.clone(), store)
            .await;
    }

    // Step 2: Zero-gunzip BLOB fast-path for GET/HEAD requests matching a configured BlobRouteConfig.
    if matches!(*req.method(), Method::GET | Method::HEAD)
        && let Some(store) = edge.inner.blob_store.clone()
        && let Some((route_index, route, key)) = edge.match_blob_route(req.uri().path())
    {
        return edge
            .serve_blob_route(req, peer_ip, store, route_index, route, key)
            .await;
    }

    // Step 2.5: Off-heap proxy response cache for read-only public CAP routes.
    if matches!(*req.method(), Method::GET | Method::HEAD)
        && let Some((rule_index, rule)) = edge.match_proxy_cache_rule(req.uri().path())
    {
        return edge
            .serve_proxy_cache_route(req, peer_ip, rule_index, rule)
            .await;
    }

    // Step 3: Transparent streaming reverse proxy to CAP `cds-serve`.
    edge.inner.proxy.forward(req, peer_ip).await
}

fn is_cacheable_proxy_response(headers: &HeaderMap, max_entry_bytes: usize) -> bool {
    if headers.contains_key(header::SET_COOKIE) {
        return false;
    }
    if let Some(cc) = headers
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
    {
        let lower = cc.to_ascii_lowercase();
        if lower.contains("private") || lower.contains("no-store") {
            return false;
        }
    }
    if let Some(cl) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && cl > max_entry_bytes
    {
        return false;
    }
    true
}

fn is_compressible_mime(content_type: &str) -> bool {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media.starts_with("text/")
        || media == "application/json"
        || media == "application/xml"
        || media == "application/javascript"
        || media == "image/svg+xml"
        || media.ends_with("+json")
        || media.ends_with("+xml")
}

fn gzip_bytes(plain: &[u8]) -> std::io::Result<Bytes> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(plain)?;
    let out = encoder.finish()?;
    Ok(Bytes::from(out))
}

fn build_proxy_not_modified_response(
    entry: &CachedProxyResponse,
    source_header: &'static str,
) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(HEADER_CONTENT_SOURCE, source_header)
        .header(header::VARY, "Accept-Encoding");
    if let Some(etag) = &entry.etag
        && let Ok(v) = HeaderValue::from_str(etag)
    {
        builder = builder.header(header::ETAG, v);
    }
    if let Some(cc) = &entry.cache_control {
        builder = builder.header(header::CACHE_CONTROL, cc.clone());
    }
    builder.body(Body::empty()).unwrap_or_else(|_| {
        json_error_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error")
    })
}

async fn build_proxy_cached_response(
    entry: &CachedProxyResponse,
    client_accepts_gzip: bool,
    is_head: bool,
    source_header: &'static str,
) -> Response {
    let (body_bytes, send_gzip) = if entry.is_gzipped && !client_accepts_gzip {
        let compressed = entry.body.clone();
        match tokio::task::spawn_blocking(move || gunzip_bytes(&compressed)).await {
            Ok(Ok(plain)) => (plain, false),
            _ => {
                return json_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to decompress cached response",
                );
            }
        }
    } else {
        (entry.body.clone(), entry.is_gzipped)
    };

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(HEADER_CONTENT_SOURCE, source_header)
        .header(header::VARY, "Accept-Encoding");

    if let Some(ct) = &entry.content_type {
        builder = builder.header(header::CONTENT_TYPE, ct.clone());
    }
    if let Some(cc) = &entry.cache_control {
        builder = builder.header(header::CACHE_CONTROL, cc.clone());
    }
    if let Some(etag) = &entry.etag
        && let Ok(v) = HeaderValue::from_str(etag)
    {
        builder = builder.header(header::ETAG, v);
    }
    if send_gzip {
        builder = builder.header(header::CONTENT_ENCODING, "gzip");
    }
    if let Ok(len_val) = HeaderValue::from_str(&body_bytes.len().to_string()) {
        builder = builder.header(header::CONTENT_LENGTH, len_val);
    }
    for (name, val) in &entry.extra_headers {
        builder = builder.header(name.clone(), val.clone());
    }

    let body = if is_head {
        Body::empty()
    } else {
        Body::from(body_bytes)
    };
    builder.body(body).unwrap_or_else(|_| {
        json_error_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error")
    })
}

fn build_media_access_response(
    decision: &MediaAccessDecision,
    source_header: &'static str,
) -> Response {
    let payload =
        serde_json::to_vec(&decision.body).unwrap_or_else(|_| b"{\"allowed\":false}".to_vec());
    let mut builder = Response::builder()
        .status(decision.status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(HEADER_CONTENT_SOURCE, source_header);
    if let Ok(len_hdr) = HeaderValue::from_str(&payload.len().to_string()) {
        builder = builder.header(header::CONTENT_LENGTH, len_hdr);
    }
    builder.body(Body::from(payload)).unwrap_or_else(|_| {
        json_error_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error")
    })
}

fn resolve_invalidate_token(config: &CapEdgeConfig) -> Option<SecretString> {
    let env_name = config
        .coherence
        .invalidate_token_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;

    match std::env::var(env_name) {
        Ok(raw) if !raw.trim().is_empty() => Some(SecretString::new(raw.trim().to_string())),
        _ => {
            tracing::warn!(
                env_var = env_name,
                "coherence.invalidate_token_env is configured but unset/empty; restricting invalidate endpoint to loopback callers"
            );
            None
        }
    }
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() { None } else { Some(token) }
}

/// Constant-time byte-slice comparison (no short-circuiting on first differing byte).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(ba ^ bb);
    }
    std::hint::black_box(diff) == 0
}

fn invalidate_ok_response(generation: u64) -> Response {
    let payload = serde_json::json!({
        "ok": true,
        "generation": generation,
    })
    .to_string();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(payload))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn json_error_response(status: StatusCode, message: &str) -> Response {
    let payload = serde_json::json!({ "error": message }).to_string();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(payload))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn method_not_allowed_response(allow: &str) -> Response {
    let payload = serde_json::json!({ "error": "Method not allowed" }).to_string();
    let mut builder = Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store");
    if let Ok(val) = HeaderValue::from_str(allow) {
        builder = builder.header(header::ALLOW, val);
    }
    builder
        .body(Body::from(payload))
        .unwrap_or_else(|_| Response::new(Body::empty()))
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

/// Parse `Accept` per RFC 9110 and return `true` when any explicit media type in `wanted`
/// is accepted with `q > 0`. Wildcard ranges (`*/*`, `text/*`) do not match.
#[must_use]
pub fn accepts_media_type(headers: &HeaderMap, wanted: &[String]) -> bool {
    if wanted.is_empty() {
        return false;
    }
    for raw in headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
    {
        for item in raw.split(',') {
            let mut parts = item.split(';');
            let Some(media_type) = parts.next().map(str::trim) else {
                continue;
            };
            if media_type.is_empty() || media_type.contains('*') {
                continue;
            }
            if !wanted
                .iter()
                .any(|w| w.trim().eq_ignore_ascii_case(media_type))
            {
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

fn not_found_response() -> Response {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from("Not Found"))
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

fn vary_header_value(route: &BlobRouteConfig) -> &'static str {
    if route.passthrough_accept_types.is_empty() {
        "Accept-Encoding"
    } else {
        "Accept-Encoding, Accept"
    }
}

fn apply_route_response_headers(
    headers: &mut HeaderMap,
    route: &BlobRouteConfig,
    canonical_key: &str,
) {
    for (name, template) in &route.response_headers {
        let rendered = template.replace("{key}", canonical_key);
        if let (Ok(header_name), Ok(header_val)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&rendered),
        ) {
            headers.append(header_name, header_val);
        }
    }
}

fn not_modified_response(
    etag: &str,
    route: &BlobRouteConfig,
    canonical_key: &str,
    source_header: &'static str,
) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(header::VARY, vary_header_value(route))
        .header(
            HeaderName::from_static(HEADER_CONTENT_SOURCE),
            source_header,
        );

    if let Ok(val) = HeaderValue::from_str(etag) {
        builder = builder.header(header::ETAG, val);
    }
    if let Ok(val) = HeaderValue::from_str(&route.cache_control) {
        builder = builder.header(header::CACHE_CONTROL, val);
    }

    let mut resp = builder
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()));
    apply_route_response_headers(resp.headers_mut(), route, canonical_key);
    resp
}

#[allow(clippy::too_many_arguments)]
fn build_blob_response(
    bytes: Bytes,
    content_type: &str,
    etag: &str,
    route: &BlobRouteConfig,
    canonical_key: &str,
    source_header: &'static str,
    is_gzip_encoded: bool,
    is_head: bool,
) -> Response {
    let content_len = bytes.len();
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::VARY, vary_header_value(route))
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
    if let Ok(val) = HeaderValue::from_str(&route.cache_control) {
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

    let mut resp = builder
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()));
    apply_route_response_headers(resp.headers_mut(), route, canonical_key);
    resp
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
    use crate::config::{CoherenceConfig, RateLimitRule};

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
            coherence: CoherenceConfig::default(),
            media_access: None,
            ..CapEdgeConfig::default()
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
                Ok(BlobLookup::Hit(StoredBlob {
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

    #[tokio::test]
    async fn role_gated_visibility_bypasses_public_cache_and_hits_cap_upstream_every_time() {
        let upstream = MockServer::start().await;
        // CAP upstream MUST receive BOTH consecutive requests (proving zero public edge caching!).
        Mock::given(method("GET"))
            .and(path("/content/tutorials/partner-only-guide"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("cache-control", "private, no-store")
                    .set_body_string("CAP role-checked HTML"),
            )
            .expect(2)
            .mount(&upstream)
            .await;

        let store = Arc::new(InMemoryBlobStore::new());
        store.insert_with_visibility(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "partner-only-guide",
            StoredBlob {
                bytes: gzip_payload(b"leaked-if-cached"),
                content_hash: "gated-hash".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
            "ROLE_GATED",
        );
        store.insert_with_visibility(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "public-guide",
            StoredBlob {
                bytes: gzip_payload(b"public-html"),
                content_hash: "public-hash".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
            "PUBLIC",
        );

        let mut cfg = base_config();
        cfg.blob_routes[0].visibility_table = Some("COM_SAP_DEVELOPERS_IMS_TUTORIALS".to_string());

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_blob_store(cfg, store, proxy).unwrap();
        let app = edge.router();

        // Request 1 & Request 2 for ROLE_GATED tutorial both forward directly to CAP upstream.
        for _ in 0..2 {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/content/tutorials/partner-only-guide")
                        .header(header::ACCEPT_ENCODING, "gzip")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(resp.headers().get(HEADER_CONTENT_SOURCE).is_none());
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body.as_ref(), b"CAP role-checked HTML");
        }

        // Flush pending moka maintenance tasks and confirm ZERO entries were cached for ROLE_GATED.
        edge.inner.cache.run_pending_tasks().await;
        assert_eq!(edge.stats().cache_entries, 0);

        // Public tutorial still uses the zero-gunzip fast-path and populates cache.
        let r_pub_1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/public-guide")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_pub_1.status(), StatusCode::OK);
        assert_eq!(
            r_pub_1.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            "rust-edge-db"
        );

        let r_pub_2 = app
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/public-guide")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_pub_2.status(), StatusCode::OK);
        assert_eq!(
            r_pub_2.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            SOURCE_EDGE_CACHE
        );
    }

    #[tokio::test]
    async fn invalidate_webhook_enforces_loopback_when_no_token_configured() {
        let upstream = MockServer::start().await;
        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_upstream_only(base_config(), proxy).unwrap();
        let app = edge.router();

        // 1. Missing ConnectInfo -> 403 Forbidden (fail-closed).
        let req_no_ip = Request::builder()
            .method(Method::POST)
            .uri("/_edge/invalidate")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"all":true}"#))
            .unwrap();
        let resp_no_ip = app.clone().oneshot(req_no_ip).await.unwrap();
        assert_eq!(resp_no_ip.status(), StatusCode::FORBIDDEN);
        assert_eq!(edge.generation(), 1);

        // 2. Non-loopback peer IP -> 403 Forbidden.
        let mut req_ext = Request::builder()
            .method(Method::POST)
            .uri("/_edge/invalidate")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"all":true}"#))
            .unwrap();
        req_ext
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 5], 44321))));
        let resp_ext = app.clone().oneshot(req_ext).await.unwrap();
        assert_eq!(resp_ext.status(), StatusCode::FORBIDDEN);
        assert_eq!(edge.generation(), 1);

        // 3. Loopback peer IP WITH X-Forwarded-For (proxied external caller) -> 403 Forbidden.
        let mut req_proxied = Request::builder()
            .method(Method::POST)
            .uri("/_edge/invalidate")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", "198.51.100.7")
            .body(Body::from(r#"{"all":true}"#))
            .unwrap();
        req_proxied
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 55555))));
        let resp_proxied = app.clone().oneshot(req_proxied).await.unwrap();
        assert_eq!(resp_proxied.status(), StatusCode::FORBIDDEN);
        assert_eq!(edge.generation(), 1);

        // 4. Direct loopback 127.0.0.1 -> 200 OK and bumps generation.
        let mut req_local = Request::builder()
            .method(Method::POST)
            .uri("/_edge/invalidate")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"all":true}"#))
            .unwrap();
        req_local
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 55555))));
        let resp_local = app.oneshot(req_local).await.unwrap();
        assert_eq!(resp_local.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&resp_local.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(body, serde_json::json!({ "ok": true, "generation": 2 }));
        assert_eq!(edge.generation(), 2);
    }

    #[tokio::test]
    async fn invalidate_webhook_bearer_token_refreshes_cached_blobs() {
        let upstream = MockServer::start().await;
        let store = Arc::new(InMemoryBlobStore::new());
        store.insert(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "webhook-slug",
            StoredBlob {
                bytes: gzip_payload(b"v1-body"),
                content_hash: "wh-v1".into(),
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
        .unwrap()
        .with_invalidate_token("super-secret-edge-token");
        let app = edge.router();

        // Warm cache with v1.
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/webhook-slug")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.headers().get(header::ETAG).unwrap(), "\"wh-v1\"");

        // Wrong bearer token -> 403 Forbidden.
        let resp_bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/_edge/invalidate")
                    .header(header::AUTHORIZATION, "Bearer wrong-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"all":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_bad.status(), StatusCode::FORBIDDEN);
        assert_eq!(edge.generation(), 1);

        // Update store to v2 and invalidate via {"slug": "webhook-slug"} with valid bearer token.
        store.insert(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "webhook-slug",
            StoredBlob {
                bytes: gzip_payload(b"v2-body"),
                content_hash: "wh-v2".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
        );
        let resp_slug = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/_edge/invalidate")
                    .header(header::AUTHORIZATION, "Bearer super-secret-edge-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"slug":"webhook-slug"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_slug.status(), StatusCode::OK);
        let slug_json: serde_json::Value =
            serde_json::from_slice(&resp_slug.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(
            slug_json,
            serde_json::json!({ "ok": true, "generation": 1 })
        );

        let r2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/webhook-slug")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.headers().get(header::ETAG).unwrap(), "\"wh-v2\"");
        assert_eq!(
            r2.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            "rust-edge-db"
        );

        // Update store to v3 and invalidate via {"all": true} with valid bearer token.
        store.insert(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "webhook-slug",
            StoredBlob {
                bytes: gzip_payload(b"v3-body"),
                content_hash: "wh-v3".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
        );
        let resp_all = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/_edge/invalidate")
                    .header(header::AUTHORIZATION, "Bearer super-secret-edge-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"all":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_all.status(), StatusCode::OK);
        let all_json: serde_json::Value =
            serde_json::from_slice(&resp_all.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(all_json, serde_json::json!({ "ok": true, "generation": 2 }));

        let r3 = app
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/webhook-slug")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r3.headers().get(header::ETAG).unwrap(), "\"wh-v3\"");
        assert_eq!(
            r3.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            "rust-edge-db"
        );
    }

    #[tokio::test]
    async fn native_media_access_caches_invalidates_and_fails_open() {
        use crate::media_access::{
            ImageMetaRow, InMemoryMediaAccessStore, RepoCatalogRow, TutorialMetaRow,
        };

        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(r#"{"allowed":true,"cacheable":false,"from":"cap-fallback"}"#),
            )
            .expect(1)
            .mount(&upstream)
            .await;

        let mut cfg = base_config();
        cfg.media_access = Some(MediaAccessConfig {
            enabled: true,
            path: "/content/media-access".into(),
            images_table: "COM_SAP_DEVELOPERS_IMS_TUTORIALIMAGES".into(),
            tutorials_table: "COM_SAP_DEVELOPERS_IMS_TUTORIALS".into(),
            repo_catalog_table: "COM_SAP_DEVELOPERS_IMS_REPOCATALOG".into(),
            cache_ttl_secs: 30,
            cache_max_entries: 1024,
        });

        let img_url = "https://raw.githubusercontent.com/sap-tutorials/abap-core-development/main/tutorials/my-tut/01.png";
        let ma_store = Arc::new(InMemoryMediaAccessStore::new());
        ma_store.insert_image(
            img_url,
            ImageMetaRow {
                exists: true,
                slug: Some("my-tut".into()),
                channel: Some("prod".into()),
                byte_size: Some(4096),
            },
        );
        ma_store.insert_tutorial(
            "my-tut",
            TutorialMetaRow {
                status: Some("ACTIVE".into()),
                visibility: Some("LISTED".into()),
            },
        );
        ma_store.insert_catalog(
            "my-tut",
            RepoCatalogRow {
                owner: Some("sap-tutorials".into()),
                repo: Some("abap-core-development".into()),
                branch: Some("main".into()),
            },
        );

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_upstream_only(cfg, proxy)
            .unwrap()
            .with_media_access_store(Arc::clone(&ma_store) as Arc<dyn MediaAccessStore>);
        let app = edge.router();

        let enc: String = url::form_urlencoded::byte_serialize(img_url.as_bytes()).collect();
        let uri = format!("/content/media-access?u={enc}");

        // 1. Cold DB lookup -> 200 rust-edge-db, Cache-Control: no-store
        let r1 = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(r1.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            r1.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            "rust-edge-db"
        );
        let b1: serde_json::Value =
            serde_json::from_slice(&r1.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(b1["allowed"], true);
        assert_eq!(b1["cacheable"], true);
        assert_eq!(b1["mayPersist"], false);

        // 2. Warm lookup -> 200 rust-edge-cache
        let r2 = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(
            r2.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            SOURCE_EDGE_CACHE
        );

        // 3. Flip visibility to ROLE_GATED + bump_generation -> immediately 403 prerelease
        ma_store.insert_tutorial(
            "my-tut",
            TutorialMetaRow {
                status: Some("ACTIVE".into()),
                visibility: Some("ROLE_GATED".into()),
            },
        );
        edge.bump_generation();
        let r3 = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::FORBIDDEN);
        let b3: serde_json::Value =
            serde_json::from_slice(&r3.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(b3["allowed"], false);
        assert_eq!(b3["privateChannel"], "prerelease");

        // 4. QA -Contribution URL -> 403 qa (no DB lookup)
        let qa_url = "https://raw.githubusercontent.com/sap-tutorials/abap-Contribution/main/tutorials/my-tut/01.png";
        let qa_enc: String = url::form_urlencoded::byte_serialize(qa_url.as_bytes()).collect();
        let r4 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/content/media-access?u={qa_enc}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r4.status(), StatusCode::FORBIDDEN);
        let b4: serde_json::Value =
            serde_json::from_slice(&r4.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(b4["privateChannel"], "qa");

        // 5. Invalid URL -> 404
        let r5 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/media-access?u=https%3A%2F%2Fevil.example.com%2Fx.png")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r5.status(), StatusCode::NOT_FOUND);

        // 6. DB error -> fail-open passthrough to CAP upstream (wiremock expects exactly 1 hit)
        ma_store.set_error(Some("transient hana error".into()));
        edge.bump_generation();
        let r6 = app
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r6.status(), StatusCode::OK);
        let b6: serde_json::Value =
            serde_json::from_slice(&r6.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(b6["from"], "cap-fallback");
    }

    #[tokio::test]
    async fn passthrough_suffixes_accept_negotiation_inactive_status_and_templated_headers() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/content/tutorials/cap-intro.md"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/markdown")
                    .set_body_string("# CAP Intro Markdown"),
            )
            .expect(1)
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/content/tutorials/cap-intro/provenance"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"signed":true}"#))
            .expect(1)
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/content/tutorials/cap-intro/skill"))
            .respond_with(ResponseTemplate::new(200).set_body_string("skill-bundle"))
            .expect(1)
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/content/tutorials/cap-intro"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/markdown")
                    .set_body_string("# Negotiated Markdown"),
            )
            .expect(1)
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/content/tutorials/retired-tutorial"))
            .respond_with(ResponseTemplate::new(404).set_body_string("inactive 404"))
            .expect(1)
            .mount(&upstream)
            .await;

        let store = Arc::new(InMemoryBlobStore::new());
        store.insert_with_metadata(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "cap-intro",
            StoredBlob {
                bytes: gzip_payload(b"<html>cap-intro</html>"),
                content_hash: "h-cap".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
            Some("PUBLIC".into()),
            Some("ACTIVE".into()),
        );
        store.insert_with_metadata(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "retired-tutorial",
            StoredBlob {
                bytes: gzip_payload(b"<html>retired</html>"),
                content_hash: "h-ret".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
            Some("PUBLIC".into()),
            Some("INACTIVE".into()),
        );

        let mut cfg = base_config();
        let route = &mut cfg.blob_routes[0];
        route.passthrough_suffixes = vec![".md".into(), "/provenance".into(), "/skill".into()];
        route.passthrough_accept_types = vec!["text/markdown".into()];
        route.visibility_table = Some("COM_SAP_DEVELOPERS_IMS_TUTORIALS".into());
        route.status_column = Some("STATUS".into());
        route.response_headers.insert(
            "Link".into(),
            "</tutorials/{key}.md>; rel=\"alternate\"; type=\"text/markdown\"".into(),
        );

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_blob_store(cfg, store, proxy).unwrap();
        let app = edge.router();

        // 1. Standard browser Accept (text/html, */*) hits Rust zero-gunzip cache + emits Link & Vary: Accept-Encoding, Accept
        let r_html = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/cap-intro")
                    .header(header::ACCEPT, "text/html,application/xhtml+xml,*/*;q=0.8")
                    .header(header::ACCEPT_ENCODING, "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_html.status(), StatusCode::OK);
        assert_eq!(
            r_html.headers().get(header::VARY).unwrap(),
            "Accept-Encoding, Accept"
        );
        assert_eq!(
            r_html.headers().get(header::LINK).unwrap(),
            "</tutorials/cap-intro.md>; rel=\"alternate\"; type=\"text/markdown\""
        );

        // 2. Conditional 304 also carries the templated Link header & Vary
        let r_304 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/cap-intro")
                    .header(header::IF_NONE_MATCH, "\"h-cap\"")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_304.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            r_304.headers().get(header::LINK).unwrap(),
            "</tutorials/cap-intro.md>; rel=\"alternate\"; type=\"text/markdown\""
        );

        // 3. Explicit Accept: text/markdown bypasses Rust BLOB cache to CAP
        let r_neg = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/cap-intro")
                    .header(header::ACCEPT, "text/markdown")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_neg.status(), StatusCode::OK);
        assert!(r_neg.headers().get(HEADER_CONTENT_SOURCE).is_none());
        assert_eq!(
            r_neg
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            b"# Negotiated Markdown"
        );

        // 4. Suffix passthrough routes (.md, /provenance, /skill) all forward to CAP
        for (uri, expected) in [
            (
                "/content/tutorials/cap-intro.md",
                b"# CAP Intro Markdown".as_slice(),
            ),
            (
                "/content/tutorials/cap-intro/provenance",
                br#"{"signed":true}"#.as_slice(),
            ),
            (
                "/content/tutorials/cap-intro/skill",
                b"skill-bundle".as_slice(),
            ),
        ] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .as_ref(),
                expected
            );
        }

        // 5. INACTIVE status bypasses public edge cache and forwards to CAP (404)
        let r_inactive = app
            .oneshot(
                Request::builder()
                    .uri("/content/tutorials/retired-tutorial")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_inactive.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn key_map_route_serves_mapped_pages_and_passthrough_on_miss_controls_404_behavior() {
        let upstream = MockServer::start().await;

        // Unmapped route under /content/pages passes straight through to CAP.
        Mock::given(method("GET"))
            .and(path("/content/pages/browse/index.html"))
            .respond_with(ResponseTemplate::new(200).set_body_string("CAP unmapped page"))
            .expect(1)
            .mount(&upstream)
            .await;

        // Mapped route with passthrough_on_miss = true forwards HANA miss to CAP fallback snapshot (200).
        Mock::given(method("GET"))
            .and(path("/content/pages/teched"))
            .respond_with(ResponseTemplate::new(200).set_body_string("CAP baked page-fallback"))
            .expect(1)
            .mount(&upstream)
            .await;

        // Mapped route with passthrough_on_miss = true forwards HANA miss to CAP styled 404.
        Mock::given(method("GET"))
            .and(path("/content/pages/sitemap.xml"))
            .respond_with(ResponseTemplate::new(404).set_body_string("CAP styled 404"))
            .expect(1)
            .mount(&upstream)
            .await;

        // Strict route with passthrough_on_miss = false MUST NOT hit CAP upstream on HANA miss.
        Mock::given(method("GET"))
            .and(path("/content/strict/missing-slug"))
            .respond_with(ResponseTemplate::new(200).set_body_string("should never be called"))
            .expect(0)
            .mount(&upstream)
            .await;

        let store = Arc::new(InMemoryBlobStore::new());
        store.insert(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "page-index",
            StoredBlob {
                bytes: gzip_payload(b"<html>index page</html>"),
                content_hash: "h-index".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
        );
        store.insert(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "page-browse",
            StoredBlob {
                bytes: gzip_payload(b"<html>browse page</html>"),
                content_hash: "h-browse".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
        );

        let mut pages_route =
            BlobRouteConfig::new("/content/pages/", "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT");
        pages_route.passthrough_on_miss = true;
        pages_route.key_map.insert("/".into(), "page-index".into());
        pages_route
            .key_map
            .insert("/browse/".into(), "page-browse".into());
        pages_route
            .key_map
            .insert("/teched/".into(), "page-teched".into());
        pages_route
            .key_map
            .insert("/sitemap.xml".into(), "page-sitemap.xml".into());

        let mut strict_route =
            BlobRouteConfig::new("/content/strict/", "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT");
        strict_route.passthrough_on_miss = false;

        let cfg = CapEdgeConfig {
            blob_routes: vec![pages_route, strict_route],
            cache_max_bytes: 1024 * 1024,
            cache_ttl_secs: 300,
            max_concurrent_db_reads: 8,
            load_shed_retry_after_secs: 5,
            rate_limits: Vec::new(),
            coherence: CoherenceConfig::default(),
            media_access: None,
            ..CapEdgeConfig::default()
        };

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_blob_store(cfg, store, proxy).unwrap();
        let app = edge.router();

        // 1. Bare /content/pages -> page-index served from HANA fast-path.
        let r_index = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/pages")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_index.status(), StatusCode::OK);
        assert_eq!(
            r_index.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            "rust-edge-db"
        );
        assert_eq!(
            r_index
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            b"<html>index page</html>"
        );

        // 2. Uppercase /content/pages/BROWSE -> page-browse directly (no bogus 301 redirect).
        let r_browse = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/pages/BROWSE")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_browse.status(), StatusCode::OK);
        assert_eq!(
            r_browse.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            "rust-edge-db"
        );
        assert_eq!(
            r_browse
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            b"<html>browse page</html>"
        );

        // 3. Unmapped /content/pages/browse/index.html passes straight through to CAP.
        let r_unmapped = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/pages/browse/index.html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_unmapped.status(), StatusCode::OK);
        assert!(r_unmapped.headers().get(HEADER_CONTENT_SOURCE).is_none());
        assert_eq!(
            r_unmapped
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            b"CAP unmapped page"
        );

        // 4. HANA miss with passthrough_on_miss = true forwards to CAP (fallback 200 & styled 404).
        let r_fallback = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/pages/teched")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_fallback.status(), StatusCode::OK);
        assert_eq!(
            r_fallback
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            b"CAP baked page-fallback"
        );

        let r_styled_404 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/pages/sitemap.xml")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_styled_404.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            r_styled_404
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            b"CAP styled 404"
        );

        // 5. HANA miss with passthrough_on_miss = false returns 404 directly from Rust edge.
        let r_strict_404 = app
            .oneshot(
                Request::builder()
                    .uri("/content/strict/missing-slug")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_strict_404.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            r_strict_404.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
    }

    #[tokio::test]
    async fn blob_route_key_prefix_resolves_prefixed_slug_and_preserves_passthrough() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/content/concepts/cap-cds.html"))
            .respond_with(ResponseTemplate::new(301).insert_header("location", "/concepts/cap-cds"))
            .expect(1)
            .mount(&upstream)
            .await;

        let mut concept_route = BlobRouteConfig::new(
            "/content/concepts/",
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
        );
        concept_route.key_prefix = Some("concept-".into());
        concept_route.lowercase_canonical_redirect = false;
        concept_route.passthrough_suffixes = vec![".html".into()];

        let cfg = CapEdgeConfig {
            blob_routes: vec![concept_route],
            ..CapEdgeConfig::default()
        };

        let store = Arc::new(InMemoryBlobStore::new());
        store.insert(
            "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT",
            "concept-cap-cds",
            StoredBlob {
                bytes: gzip_payload(b"<html>concept cap-cds</html>"),
                content_hash: "c-hash-1".into(),
                mime_type: "text/html".into(),
                is_gzipped: true,
                source_label: "rust-edge-db",
            },
        );

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_blob_store(cfg, store, proxy).unwrap();
        let app = edge.router();

        // 1. Canonical /content/concepts/cap-cds/ resolves concept-cap-cds from HANA BLOB fast-path
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/concepts/cap-cds/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(
            r1.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            "rust-edge-db"
        );
        assert_eq!(
            r1.into_body().collect().await.unwrap().to_bytes().as_ref(),
            b"<html>concept cap-cds</html>"
        );

        // 2. .html suffix passes through to CAP for exact 301 redirect
        let r2 = app
            .oneshot(
                Request::builder()
                    .uri("/content/concepts/cap-cds.html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            r2.headers().get(header::LOCATION).unwrap(),
            "/concepts/cap-cds"
        );
    }

    #[tokio::test]
    async fn proxy_cache_caches_public_json_gzips_respects_exact_auth_private_and_coherence() {
        let upstream = MockServer::start().await;
        let big_json = serde_json::json!({
            "version": 42,
            "items": (0..40).map(|i| format!("tutorial-slug-{i:03}")).collect::<Vec<_>>()
        })
        .to_string();

        // 1. Public /content/nav should be hit ONCE before bump_generation, then ONCE after.
        Mock::given(method("GET"))
            .and(path("/content/nav"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json; charset=utf-8")
                    .insert_header("cache-control", "public, max-age=60")
                    .set_body_string(big_json.clone()),
            )
            .expect(2)
            .mount(&upstream)
            .await;

        // 2. /api/alerts/me must NOT match exact = true rule for /api/alerts
        Mock::given(method("GET"))
            .and(path("/api/alerts/me"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .insert_header("cache-control", "private, no-store")
                    .set_body_string(r#"{"user":"alice"}"#),
            )
            .expect(2)
            .mount(&upstream)
            .await;

        // 3. Private Cache-Control response on a cached prefix must NEVER be cached
        Mock::given(method("GET"))
            .and(path("/build/private-item"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .insert_header("cache-control", "private, no-store")
                    .set_body_string(r#"{"secret":true}"#),
            )
            .expect(2)
            .mount(&upstream)
            .await;

        let mut nav_rule = ProxyCacheRule::new("/content/nav", 60);
        nav_rule.exact = true;
        let mut alerts_rule = ProxyCacheRule::new("/api/alerts", 30);
        alerts_rule.exact = true;
        let build_rule = ProxyCacheRule::new("/build/", 60);

        let cfg = CapEdgeConfig {
            proxy_cache: vec![nav_rule, alerts_rule, build_rule],
            ..CapEdgeConfig::default()
        };

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_upstream_only(cfg, proxy).unwrap();
        let app = edge.router();

        // Miss -> populates off-heap gzip cache; gzip client gets Content-Encoding: gzip
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/nav")
                    .header(header::ACCEPT_ENCODING, "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(
            r1.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            "rust-edge-proxy-miss"
        );
        assert_eq!(r1.headers().get(header::CONTENT_ENCODING).unwrap(), "gzip");
        let gz_body = r1.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            gunzip_bytes(&gz_body).unwrap().as_ref(),
            big_json.as_bytes()
        );

        // Hit -> non-gzip client gets auto-decompressed JSON from cache without hitting upstream
        let r2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/nav")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(
            r2.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            SOURCE_PROXY_CACHE
        );
        assert!(r2.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(
            r2.into_body().collect().await.unwrap().to_bytes().as_ref(),
            big_json.as_bytes()
        );

        // Coherence invalidation forces upstream re-fetch (2nd upstream hit)
        edge.bump_generation();
        let r3 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/nav")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r3.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
            "rust-edge-proxy-miss"
        );

        // /api/alerts/me never matches exact /api/alerts rule (2 upstream hits)
        for _ in 0..2 {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/alerts/me")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert!(r.headers().get(HEADER_CONTENT_SOURCE).is_none());
        }

        // Cache-Control: private, no-store on /build/private-item is never cached (2 upstream hits)
        for _ in 0..2 {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/build/private-item")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert!(r.headers().get(HEADER_CONTENT_SOURCE).is_none());
        }
    }

    #[tokio::test]
    async fn json_waf_enforces_size_depth_keys_array_malformed_and_forwards_exact_bytes() {
        use crate::json_waf::JsonWafConfig;
        use wiremock::matchers::body_string;

        let upstream = MockServer::start().await;
        let exact_mcp_body =
            "  { \"jsonrpc\" : \"2.0\", \"method\" : \"tools/list\", \"id\" : 1 }  ";
        let exact_a2a_body = r#"{"task":{"id":"t1"},"items":[1,2,3]}"#;
        let exact_chat_body = r#"{"messages":[{"role":"user","content":"hi"}]}"#;

        Mock::given(method("POST"))
            .and(path("/mcp/v1"))
            .and(body_string(exact_mcp_body))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"ok":"mcp"}"#))
            .expect(1)
            .mount(&upstream)
            .await;

        Mock::given(method("PUT"))
            .and(path("/a2a/task"))
            .and(body_string(exact_a2a_body))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"ok":"a2a"}"#))
            .expect(1)
            .mount(&upstream)
            .await;

        Mock::given(method("PATCH"))
            .and(path("/chat/stream"))
            .and(body_string(exact_chat_body))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"ok":"chat"}"#))
            .expect(1)
            .mount(&upstream)
            .await;

        // Non-JSON Content-Type on a protected path and unmatched paths pass through untouched.
        Mock::given(method("POST"))
            .and(path("/mcp/raw"))
            .respond_with(ResponseTemplate::new(200).set_body_string("raw-ok"))
            .expect(1)
            .mount(&upstream)
            .await;
        Mock::given(method("POST"))
            .and(path("/odata/v4/Books"))
            .respond_with(ResponseTemplate::new(200).set_body_string("odata-ok"))
            .expect(1)
            .mount(&upstream)
            .await;

        let mut cfg = base_config();
        cfg.json_waf = JsonWafConfig {
            enabled: true,
            path_prefixes: vec!["/mcp".into(), "/a2a".into(), "/chat/stream".into()],
            max_body_bytes: 128,
            max_depth: 3,
            max_keys: 6,
            max_array_len: 3,
        };

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_upstream_only(cfg, proxy).unwrap();
        assert!(edge.stats().json_waf_enabled);
        let app = edge.router();

        // 1. Content-Length pre-check -> 413 without hitting upstream
        let r_clen = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp/v1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CONTENT_LENGTH, "99999")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_clen.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let j_clen: serde_json::Value =
            serde_json::from_slice(&r_clen.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(
            j_clen,
            serde_json::json!({ "error": "payload_too_large", "maxBytes": 128 })
        );

        // 2. Streaming body without Content-Length exceeding max_body_bytes -> 413
        let oversized = format!(r#"{{"x":"{}"}}"#, "a".repeat(200));
        let r_stream = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp/v1")
                    .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
                    .body(Body::from(oversized))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_stream.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // 3. Depth violation (depth 4 > 3) -> 400 reason="depth"
        let r_depth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp/v1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"a":{"b":{"c":{"d":1}}}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_depth.status(), StatusCode::BAD_REQUEST);
        let j_depth: serde_json::Value =
            serde_json::from_slice(&r_depth.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(
            j_depth,
            serde_json::json!({ "error": "invalid_body_shape", "reason": "depth" })
        );

        // 4. Keys violation (7 > 6) -> 400 reason="keys"
        let r_keys = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp/v1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"k1":1,"k2":2,"k3":3,"k4":4,"k5":5,"k6":6,"k7":7}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_keys.status(), StatusCode::BAD_REQUEST);
        let j_keys: serde_json::Value =
            serde_json::from_slice(&r_keys.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(
            j_keys,
            serde_json::json!({ "error": "invalid_body_shape", "reason": "keys" })
        );

        // 5. Array length violation (4 > 3) -> 400 reason="array"
        let r_arr = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/a2a/task")
                    .header(header::CONTENT_TYPE, "application/problem+json")
                    .body(Body::from(r#"{"a":[1,2,3,4]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_arr.status(), StatusCode::BAD_REQUEST);
        let j_arr: serde_json::Value =
            serde_json::from_slice(&r_arr.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(
            j_arr,
            serde_json::json!({ "error": "invalid_body_shape", "reason": "array" })
        );

        // 6. Malformed JSON -> 400 error="invalid_json"
        let r_bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri("/chat/stream")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{not-json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bad.status(), StatusCode::BAD_REQUEST);
        let j_bad: serde_json::Value =
            serde_json::from_slice(&r_bad.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(j_bad, serde_json::json!({ "error": "invalid_json" }));

        // 7. Valid POST /mcp, PUT /a2a (+json), PATCH /chat/stream forward EXACT buffered bytes!
        let r_ok_mcp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp/v1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(exact_mcp_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ok_mcp.status(), StatusCode::OK);

        let r_ok_a2a = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/a2a/task")
                    .header(
                        header::CONTENT_TYPE,
                        "application/vnd.a2a+json; charset=utf-8",
                    )
                    .body(Body::from(exact_a2a_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ok_a2a.status(), StatusCode::OK);

        let r_ok_chat = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri("/chat/stream")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(exact_chat_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ok_chat.status(), StatusCode::OK);

        // 8. Non-JSON Content-Type & unmatched path pass through untouched.
        let r_raw = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp/raw")
                    .header(header::CONTENT_TYPE, "text/plain")
                    .body(Body::from("[[[[[[[[[[not json at all"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_raw.status(), StatusCode::OK);

        let r_odata = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/odata/v4/Books")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"a":{"b":{"c":{"d":1}}}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_odata.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn graphql_guard_enforces_depth_complexity_introspection_across_post_json_raw_and_get() {
        use crate::graphql_guard::GraphqlGuardConfig;
        use wiremock::matchers::body_string;

        let upstream = MockServer::start().await;
        let valid_json_body = r#"{"query":"query { tutorials { __typename slug } }"}"#;
        let valid_raw_gql = "query { tutorials { slug title } }";
        let auth_introspection_body = r#"{"query":"{ __schema { types { name } } }"}"#;

        Mock::given(method("POST"))
            .and(path("/graphql/public"))
            .and(body_string(valid_json_body))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(r#"{"data":{"tutorials":[]}}"#),
            )
            .expect(1)
            .mount(&upstream)
            .await;

        Mock::given(method("POST"))
            .and(path("/graphql/public"))
            .and(body_string(valid_raw_gql))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(r#"{"data":{"tutorials":[]}}"#),
            )
            .expect(1)
            .mount(&upstream)
            .await;

        Mock::given(method("GET"))
            .and(path("/graphql/public"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(r#"{"data":{"tutorials":[]}}"#),
            )
            .expect(1)
            .mount(&upstream)
            .await;

        Mock::given(method("POST"))
            .and(path("/graphql"))
            .and(body_string(auth_introspection_body))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"data":{"__schema":{}}}"#))
            .expect(1)
            .mount(&upstream)
            .await;

        let mut cfg = base_config();
        cfg.graphql_guard = GraphqlGuardConfig {
            enabled: true,
            public_paths: vec!["/graphql/public".into()],
            auth_paths: vec!["/graphql".into()],
            max_body_bytes: 512,
            max_depth: 3,
            max_complexity: 6,
            block_introspection_on_public: true,
        };

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_upstream_only(cfg, proxy).unwrap();
        assert!(edge.stats().graphql_guard_enabled);
        let app = edge.router();

        // 1. Valid POST JSON to /graphql/public (including __typename) -> forwarded verbatim!
        let r_ok_json = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/graphql/public")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(valid_json_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ok_json.status(), StatusCode::OK);

        // 2. Valid POST application/graphql to /graphql/public -> forwarded verbatim!
        let r_ok_raw = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/graphql/public")
                    .header(header::CONTENT_TYPE, "application/graphql; charset=utf-8")
                    .body(Body::from(valid_raw_gql))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ok_raw.status(), StatusCode::OK);

        // 3. Valid GET ?query=... to /graphql/public -> forwarded!
        let encoded_ok: String =
            url::form_urlencoded::byte_serialize(b"{ tutorials { slug } }").collect();
        let r_ok_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/graphql/public?query={encoded_ok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ok_get.status(), StatusCode::OK);

        // 4. Introspection on /graphql/public (POST JSON, aliased __type) -> 400 GraphQL error JSON!
        let r_intro_pub = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/graphql/public")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"query":"{ x: __type(name: \"T\") { name } }"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_intro_pub.status(), StatusCode::BAD_REQUEST);
        let j_intro: serde_json::Value =
            serde_json::from_slice(&r_intro_pub.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert!(
            j_intro["errors"][0]["message"]
                .as_str()
                .unwrap()
                .contains("__type")
        );

        // 5. Introspection on /graphql/public via GET ?query=... -> 400 GraphQL error JSON!
        let encoded_intro: String =
            url::form_urlencoded::byte_serialize(b"{ __schema { types { name } } }").collect();
        let r_intro_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/graphql/public?query={encoded_intro}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_intro_get.status(), StatusCode::BAD_REQUEST);

        // 6. Introspection on authenticated /graphql -> ALLOWED and forwarded!
        let r_intro_auth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/graphql")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(auth_introspection_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_intro_auth.status(), StatusCode::OK);

        // 7. Depth violation on authenticated /graphql (depth 4 > 3) -> 400 GraphQL error JSON!
        let r_depth_auth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/graphql")
                    .header(header::CONTENT_TYPE, "application/graphql")
                    .body(Body::from("{ a { b { c { d } } } }"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_depth_auth.status(), StatusCode::BAD_REQUEST);
        let j_depth: serde_json::Value =
            serde_json::from_slice(&r_depth_auth.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert!(
            j_depth["errors"][0]["message"]
                .as_str()
                .unwrap()
                .contains("maximum depth")
        );

        // 8. Complexity violation (7 > 6) -> 400 GraphQL error JSON!
        let r_complex = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/graphql/public")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"query":"{ a b c d e f g }"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_complex.status(), StatusCode::BAD_REQUEST);
        let j_complex: serde_json::Value =
            serde_json::from_slice(&r_complex.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert!(
            j_complex["errors"][0]["message"]
                .as_str()
                .unwrap()
                .contains("maximum complexity")
        );

        // 9. Oversized GraphQL POST body -> 413 GraphQL error JSON!
        let huge = format!(r#"{{"query":"{{ {} }}"}}"#, "a ".repeat(400));
        let r_big = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/graphql/public")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(huge))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let j_big: serde_json::Value =
            serde_json::from_slice(&r_big.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert!(
            j_big["errors"][0]["message"]
                .as_str()
                .unwrap()
                .contains("maximum size")
        );
    }

    #[tokio::test]
    async fn blob_route_mime_map_overrides_db_mimetype_on_miss_and_cache_hit_and_catalog_routes_work()
     {
        let upstream = MockServer::start().await;
        let table = "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT";
        let store = Arc::new(InMemoryBlobStore::new());

        // Seed SEO feed BLOBs with stale/wrong DB MIMETYPE ("text/html" or "application/octet-stream")
        // so the test proves mime_map overrides the DB MIMETYPE column on BOTH miss and Moka hit!
        for (key, body, db_mime) in [
            ("page-sitemap-xml", b"<urlset/>".as_slice(), "text/html"),
            (
                "page-index-xml",
                b"<rss/>".as_slice(),
                "application/octet-stream",
            ),
            (
                "page-llms-txt",
                b"# SAP Developers\n".as_slice(),
                "text/html",
            ),
            (
                "page-llms-full-txt",
                b"# Full Docs\n".as_slice(),
                "text/html",
            ),
            (
                "page-browse",
                b"<html>browse</html>".as_slice(),
                "text/html",
            ),
        ] {
            store.insert(
                table,
                key,
                StoredBlob {
                    bytes: gzip_payload(body),
                    content_hash: format!("hash-{key}"),
                    mime_type: db_mime.into(),
                    is_gzipped: true,
                    source_label: "rust-edge-db",
                },
            );
        }

        // Seed catalog BLOBs served via key_prefix: group-*, mission-*, channel-*, puzzle-*
        for (key, body) in [
            (
                "group-cap-basics",
                b"<html>group cap-basics</html>".as_slice(),
            ),
            (
                "mission-btp-intro",
                b"<html>mission btp-intro</html>".as_slice(),
            ),
            ("channel-abap", b"<html>channel abap</html>".as_slice()),
            ("puzzle-week-1", b"<html>puzzle week-1</html>".as_slice()),
        ] {
            store.insert(
                table,
                key,
                StoredBlob {
                    bytes: gzip_payload(body),
                    content_hash: format!("hash-{key}"),
                    mime_type: "text/html".into(),
                    is_gzipped: true,
                    source_label: "rust-edge-db",
                },
            );
        }

        let mut pages_route = BlobRouteConfig::new("/content/pages/", table);
        pages_route
            .key_map
            .insert("/sitemap.xml".into(), "page-sitemap-xml".into());
        pages_route
            .key_map
            .insert("/index.xml".into(), "page-index-xml".into());
        pages_route
            .key_map
            .insert("/llms.txt".into(), "page-llms-txt".into());
        pages_route
            .key_map
            .insert("/llms-full.txt".into(), "page-llms-full-txt".into());
        pages_route
            .key_map
            .insert("/browse/".into(), "page-browse".into());
        pages_route.mime_map.insert(
            "page-sitemap-xml".into(),
            "application/xml; charset=utf-8".into(),
        );
        pages_route.mime_map.insert(
            "page-index-xml".into(),
            "application/rss+xml; charset=utf-8".into(),
        );
        pages_route
            .mime_map
            .insert("page-llms-txt".into(), "text/plain; charset=utf-8".into());
        pages_route.mime_map.insert(
            "page-llms-full-txt".into(),
            "text/markdown; charset=utf-8".into(),
        );

        let mut groups_route = BlobRouteConfig::new("/content/groups/", table);
        groups_route.key_prefix = Some("group-".into());
        let mut missions_route = BlobRouteConfig::new("/content/missions/", table);
        missions_route.key_prefix = Some("mission-".into());
        let mut channels_route = BlobRouteConfig::new("/content/channels/", table);
        channels_route.key_prefix = Some("channel-".into());
        let mut puzzles_route = BlobRouteConfig::new("/content/puzzles/", table);
        puzzles_route.key_prefix = Some("puzzle-".into());

        let cfg = CapEdgeConfig {
            blob_routes: vec![
                pages_route,
                groups_route,
                missions_route,
                channels_route,
                puzzles_route,
            ],
            ..CapEdgeConfig::default()
        };

        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_blob_store(cfg, store, proxy).unwrap();
        let app = edge.router();

        // 1. SEO feeds: BOTH first request (DB miss->fetch) AND second request (Moka cache hit)
        //    must serve the authoritative mime_map Content-Type!
        for (uri, expected_ct, expected_body) in [
            (
                "/content/pages/sitemap.xml",
                "application/xml; charset=utf-8",
                b"<urlset/>".as_slice(),
            ),
            (
                "/content/pages/index.xml",
                "application/rss+xml; charset=utf-8",
                b"<rss/>".as_slice(),
            ),
            (
                "/content/pages/llms.txt",
                "text/plain; charset=utf-8",
                b"# SAP Developers\n".as_slice(),
            ),
            (
                "/content/pages/llms-full.txt",
                "text/markdown; charset=utf-8",
                b"# Full Docs\n".as_slice(),
            ),
            // Unmapped key in mime_map falls back cleanly to DB MIMETYPE:
            (
                "/content/pages/browse/",
                "text/html; charset=utf-8",
                b"<html>browse</html>".as_slice(),
            ),
        ] {
            // Miss -> DB fetch
            let r1 = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(r1.status(), StatusCode::OK);
            assert_eq!(
                r1.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
                "rust-edge-db"
            );
            assert_eq!(r1.headers().get(header::CONTENT_TYPE).unwrap(), expected_ct);
            assert_eq!(
                r1.into_body().collect().await.unwrap().to_bytes().as_ref(),
                expected_body
            );

            // Cache hit -> Moka
            let r2 = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(r2.status(), StatusCode::OK);
            assert_eq!(
                r2.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
                SOURCE_EDGE_CACHE
            );
            assert_eq!(r2.headers().get(header::CONTENT_TYPE).unwrap(), expected_ct);
            assert_eq!(
                r2.into_body().collect().await.unwrap().to_bytes().as_ref(),
                expected_body
            );
        }

        // 2. Catalog BLOBs (group-*, mission-*, channel-*, puzzle-*) via key_prefix:
        for (uri, expected_body) in [
            (
                "/content/groups/cap-basics",
                b"<html>group cap-basics</html>".as_slice(),
            ),
            (
                "/content/missions/btp-intro",
                b"<html>mission btp-intro</html>".as_slice(),
            ),
            (
                "/content/channels/abap",
                b"<html>channel abap</html>".as_slice(),
            ),
            (
                "/content/puzzles/week-1",
                b"<html>puzzle week-1</html>".as_slice(),
            ),
        ] {
            let r = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(
                r.headers().get(HEADER_CONTENT_SOURCE).unwrap(),
                "rust-edge-db"
            );
            assert_eq!(
                r.into_body().collect().await.unwrap().to_bytes().as_ref(),
                expected_body
            );
        }
    }
}
