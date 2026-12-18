//! Pre-V8 per-IP rate limiting backed by local `governor` and optional distributed Redis.
//!
//! Enforces per-route request quotas keyed by `(rule_index, client_ip)` BEFORE
//! requests touch the BLOB cache, HANA pool, or CAP Node.js upstream.
//!
//! When a [`DistributedRateLimitBackend`] (such as [`RedisRateLimitBackend`]) is attached,
//! [`EdgeRateLimiter::check_async`] checks the shared 1-minute fixed window in Redis with a
//! tight 150 ms timeout and **fails open seamlessly to the local `governor` limiter** on any
//! Redis error or timeout so a Redis hiccup never disrupts traffic.

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::response::Response;
use governor::clock::{Clock, DefaultClock};
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use sap_btp_env::{RedisCredentials, ensure_rustls_ring_provider};
use url::Url;

use crate::config::RateLimitRule;
use crate::error::{CapEdgeError, Result};

/// Default per-command Redis timeout for distributed rate-limit checks (150 ms).
pub const DEFAULT_REDIS_RATE_LIMIT_TIMEOUT: Duration = Duration::from_millis(150);

/// Default boot-time connect timeout for establishing the Redis connection manager (3 s).
const REDIS_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Fixed rate-limit window duration in milliseconds (1 minute).
const FIXED_WINDOW_MS: u64 = 60_000;

/// Minimum interval between Redis fallback warning logs (seconds) to avoid log floods.
const REDIS_WARN_COOLDOWN_SECS: u64 = 30;

type KeyedLimiter =
    RateLimiter<(usize, IpAddr), DefaultKeyedStateStore<(usize, IpAddr)>, DefaultClock>;

/// Boxed future returned by [`DistributedRateLimitBackend::increment_window`].
pub type RateLimitBackendFuture<'a> =
    Pin<Box<dyn Future<Output = Result<DistributedWindowStatus>> + Send + 'a>>;

/// Counter snapshot returned by a [`DistributedRateLimitBackend`] for the active window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DistributedWindowStatus {
    /// Total requests observed in the current fixed window after incrementing.
    pub count: u64,
    /// Remaining window TTL in milliseconds (used to compute `Retry-After`).
    pub ttl_ms: u64,
}

/// Pluggable distributed fixed-window rate-limit counter backend.
pub trait DistributedRateLimitBackend: Send + Sync + fmt::Debug {
    /// Atomically increment the counter for `key`, setting a `window_ms` expiration when newly created.
    fn increment_window<'a>(&'a self, key: &'a str, window_ms: u64) -> RateLimitBackendFuture<'a>;
}

/// Redis-backed distributed rate-limit backend using `redis::aio::ConnectionManager`.
///
/// Executes an atomic `MULTI`/`EXEC` pipeline (`INCR` + `PEXPIRE <key> 60000 NX` + `PTTL`)
/// bounded by a tight command timeout (default 150 ms).
#[derive(Clone)]
pub struct RedisRateLimitBackend {
    manager: redis::aio::ConnectionManager,
    timeout: Duration,
}

impl fmt::Debug for RedisRateLimitBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisRateLimitBackend")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl RedisRateLimitBackend {
    /// Connect to Redis using SAP BTP [`RedisCredentials`] (handling `rediss://` TLS and auth).
    pub async fn from_btp_credentials(creds: &RedisCredentials) -> Result<Self> {
        let url = build_redis_url(creds)?;
        Self::from_url(&url).await
    }

    /// Connect to Redis using an explicit `redis://` or `rediss://` connection URL.
    pub async fn from_url(redis_url: &str) -> Result<Self> {
        ensure_rustls_ring_provider();

        let client = redis::Client::open(redis_url).map_err(|err| {
            CapEdgeError::Config(format!("invalid Redis rate-limit client config: {err}"))
        })?;

        let manager_config = redis::aio::ConnectionManagerConfig::new()
            .set_connection_timeout(Some(REDIS_CONNECT_TIMEOUT))
            .set_response_timeout(Some(DEFAULT_REDIS_RATE_LIMIT_TIMEOUT))
            .set_number_of_retries(1);

        let manager = tokio::time::timeout(
            REDIS_CONNECT_TIMEOUT,
            redis::aio::ConnectionManager::new_with_config(client, manager_config),
        )
        .await
        .map_err(|_| {
            CapEdgeError::Upstream(format!(
                "timed out after {} ms connecting to Redis rate-limit backend",
                REDIS_CONNECT_TIMEOUT.as_millis()
            ))
        })?
        .map_err(|err| {
            CapEdgeError::Upstream(format!("failed to connect Redis rate-limit backend: {err}"))
        })?;

        Ok(Self {
            manager,
            timeout: DEFAULT_REDIS_RATE_LIMIT_TIMEOUT,
        })
    }

    /// Override the per-command Redis timeout (default `150ms`).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Return the active per-command Redis timeout.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

impl DistributedRateLimitBackend for RedisRateLimitBackend {
    fn increment_window<'a>(&'a self, key: &'a str, window_ms: u64) -> RateLimitBackendFuture<'a> {
        let mut conn = self.manager.clone();
        let timeout = self.timeout;
        Box::pin(async move {
            let mut pipe = redis::pipe();
            pipe.atomic()
                .cmd("INCR")
                .arg(key)
                .cmd("PEXPIRE")
                .arg(key)
                .arg(window_ms)
                .arg("NX")
                .cmd("PTTL")
                .arg(key);

            let (count, _expire_applied, pttl): (u64, i64, i64) =
                tokio::time::timeout(timeout, pipe.query_async(&mut conn))
                    .await
                    .map_err(|_| {
                        CapEdgeError::Upstream(format!(
                            "Redis rate-limit check timed out after {} ms",
                            timeout.as_millis()
                        ))
                    })?
                    .map_err(|err| {
                        CapEdgeError::Upstream(format!("Redis rate-limit command failed: {err}"))
                    })?;

            let ttl_ms = if pttl > 0 {
                u64::try_from(pttl).unwrap_or(window_ms)
            } else {
                remaining_minute_window_ms()
            };

            Ok(DistributedWindowStatus { count, ttl_ms })
        })
    }
}

/// Build a `redis://` or `rediss://` URL from SAP BTP [`RedisCredentials`].
pub(crate) fn build_redis_url(creds: &RedisCredentials) -> Result<String> {
    if let Some(uri) = &creds.uri {
        let raw = uri.expose().trim();
        if !raw.is_empty() {
            let mut parsed = Url::parse(raw).map_err(|err| {
                CapEdgeError::Config(format!("invalid BTP Redis URI format: {err}"))
            })?;
            if creds.tls && parsed.scheme() == "redis" {
                let _ = parsed.set_scheme("rediss");
            }
            if !creds.password.is_empty() && parsed.password().is_none() {
                let _ = parsed.set_password(Some(creds.password.expose()));
            }
            return Ok(parsed.to_string());
        }
    }

    let hostname = creds.hostname.trim();
    if hostname.is_empty() {
        return Err(CapEdgeError::Config(
            "BTP Redis credentials missing both uri and hostname".into(),
        ));
    }

    let scheme = if creds.tls { "rediss" } else { "redis" };
    let port = if creds.port == 0 { 6379 } else { creds.port };
    let host_part = if hostname.contains(':') && !hostname.starts_with('[') {
        format!("[{hostname}]")
    } else {
        hostname.to_string()
    };

    let mut parsed = Url::parse(&format!("{scheme}://{host_part}:{port}"))
        .map_err(|err| CapEdgeError::Config(format!("failed to construct BTP Redis URL: {err}")))?;

    if !creds.password.is_empty() {
        let _ = parsed.set_password(Some(creds.password.expose()));
    }

    Ok(parsed.to_string())
}

#[derive(Debug)]
struct CompiledRule {
    rule_index: usize,
    path_prefix: String,
    requests_per_minute: u32,
    limiter: KeyedLimiter,
}

/// Outcome of checking an incoming request against [`EdgeRateLimiter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitDecision {
    /// Request is within quota and may proceed.
    Allowed,
    /// Request exceeded the matching rule's burst/sustained quota.
    Limited {
        /// Recommended `Retry-After` delay in whole seconds (>= 1).
        retry_after_secs: u64,
        /// The `path_prefix` of the rule that rejected the request.
        rule_prefix: String,
    },
}

/// Pre-V8 per-IP rate limiter enforcing [`RateLimitRule`] entries using local `governor`
/// and an optional fail-open [`DistributedRateLimitBackend`] (e.g. [`RedisRateLimitBackend`]).
///
/// Keyed by `(rule_index, client_ip)` where `client_ip` is extracted from the leftmost
/// valid address in `X-Forwarded-For` with fallback to the TCP peer IP.
#[derive(Debug, Clone)]
pub struct EdgeRateLimiter {
    rules: Arc<Vec<CompiledRule>>,
    distributed: Option<Arc<dyn DistributedRateLimitBackend>>,
    last_warn_epoch_secs: Arc<AtomicU64>,
}

impl Default for EdgeRateLimiter {
    fn default() -> Self {
        Self {
            rules: Arc::new(Vec::new()),
            distributed: None,
            last_warn_epoch_secs: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl EdgeRateLimiter {
    /// Build an [`EdgeRateLimiter`] from configured [`RateLimitRule`] entries.
    ///
    /// Rules are sorted by descending `path_prefix` length (preserving config order on ties)
    /// so the most specific prefix always matches first.
    pub fn new(rules: &[RateLimitRule]) -> Result<Self> {
        let mut compiled = Vec::with_capacity(rules.len());
        for (rule_index, rule) in rules.iter().enumerate() {
            rule.validate()?;
            let rpm = NonZeroU32::new(rule.requests_per_minute).ok_or_else(|| {
                CapEdgeError::Config("rate limit requests_per_minute must be > 0".into())
            })?;
            let burst = NonZeroU32::new(rule.effective_burst())
                .ok_or_else(|| CapEdgeError::Config("rate limit burst must be > 0".into()))?;

            let quota = Quota::per_minute(rpm).allow_burst(burst);
            compiled.push(CompiledRule {
                rule_index,
                path_prefix: rule.path_prefix.clone(),
                requests_per_minute: rule.requests_per_minute,
                limiter: RateLimiter::keyed(quota),
            });
        }

        // Longest prefix wins; stable sort preserves declaration order on equal lengths.
        compiled.sort_by_key(|a| std::cmp::Reverse(a.path_prefix.len()));

        Ok(Self {
            rules: Arc::new(compiled),
            distributed: None,
            last_warn_epoch_secs: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Return a new [`EdgeRateLimiter`] sharing local `governor` state with a distributed
    /// backend (such as [`RedisRateLimitBackend`]) attached for [`Self::check_async`].
    #[must_use]
    pub fn with_distributed_backend(&self, backend: Arc<dyn DistributedRateLimitBackend>) -> Self {
        Self {
            rules: Arc::clone(&self.rules),
            distributed: Some(backend),
            last_warn_epoch_secs: Arc::clone(&self.last_warn_epoch_secs),
        }
    }

    /// Return `true` when a distributed rate-limit backend (e.g. Redis) is attached.
    #[must_use]
    pub fn has_distributed_backend(&self) -> bool {
        self.distributed.is_some()
    }

    /// Return `true` if no rate limit rules are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Return the number of configured rate limit rules.
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Synchronously evaluate a request against the local in-process `governor` limiter.
    #[must_use]
    pub fn check(
        &self,
        path: &str,
        headers: &HeaderMap,
        peer_ip: Option<IpAddr>,
    ) -> RateLimitDecision {
        let Some(entry) = self.match_rule(path) else {
            return RateLimitDecision::Allowed;
        };

        let client_ip = extract_client_ip(headers, peer_ip);
        Self::check_local(entry, client_ip)
    }

    /// Asynchronously evaluate a request path and resolved `client_ip` against distributed
    /// Redis rate limits (if attached), failing open seamlessly to the local `governor`
    /// limiter on any Redis error or timeout.
    pub async fn check_async(&self, path: &str, client_ip: IpAddr) -> RateLimitDecision {
        let Some(entry) = self.match_rule(path) else {
            return RateLimitDecision::Allowed;
        };

        if let Some(backend) = &self.distributed {
            let minute_bucket = now_unix_secs() / 60;
            let key = format!(
                "cap_edge:rl:{}:{client_ip}:{minute_bucket}",
                entry.rule_index
            );

            match backend.increment_window(&key, FIXED_WINDOW_MS).await {
                Ok(status) => {
                    if status.count <= u64::from(entry.requests_per_minute) {
                        return RateLimitDecision::Allowed;
                    }
                    let retry_after_secs = status.ttl_ms.div_ceil(1000).max(1);
                    return RateLimitDecision::Limited {
                        retry_after_secs,
                        rule_prefix: entry.path_prefix.clone(),
                    };
                }
                Err(err) => {
                    self.warn_redis_fallback(&entry.path_prefix, &err);
                }
            }
        }

        Self::check_local(entry, client_ip)
    }

    /// Convenience helper extracting `client_ip` from `headers` / `peer_ip` and calling
    /// [`Self::check_async`].
    pub async fn check_request(
        &self,
        path: &str,
        headers: &HeaderMap,
        peer_ip: Option<IpAddr>,
    ) -> RateLimitDecision {
        if self.rules.is_empty() {
            return RateLimitDecision::Allowed;
        }
        let client_ip = extract_client_ip(headers, peer_ip);
        self.check_async(path, client_ip).await
    }

    /// Evict stale IP keys across all local rule state stores to bound memory usage.
    pub fn retain_recent(&self) {
        for entry in self.rules.iter() {
            entry.limiter.retain_recent();
            entry.limiter.shrink_to_fit();
        }
    }

    fn match_rule(&self, path: &str) -> Option<&CompiledRule> {
        self.rules.iter().find(|r| path.starts_with(&r.path_prefix))
    }

    fn check_local(entry: &CompiledRule, client_ip: IpAddr) -> RateLimitDecision {
        let key = (entry.rule_index, client_ip);
        match entry.limiter.check_key(&key) {
            Ok(()) => RateLimitDecision::Allowed,
            Err(not_until) => {
                let wait = not_until.wait_time_from(entry.limiter.clock().now());
                let retry_after_secs = if wait.subsec_nanos() > 0 {
                    wait.as_secs().saturating_add(1)
                } else {
                    wait.as_secs().max(1)
                };
                RateLimitDecision::Limited {
                    retry_after_secs,
                    rule_prefix: entry.path_prefix.clone(),
                }
            }
        }
    }

    fn warn_redis_fallback(&self, rule_prefix: &str, err: &CapEdgeError) {
        let now = now_unix_secs();
        let prev = self.last_warn_epoch_secs.load(Ordering::Relaxed);
        if now.saturating_sub(prev) >= REDIS_WARN_COOLDOWN_SECS
            && self
                .last_warn_epoch_secs
                .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                rule_prefix,
                error = %err,
                "distributed Redis rate-limit check failed; failing open to local governor limiter"
            );
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn remaining_minute_window_ms() -> u64 {
    let elapsed_secs = now_unix_secs() % 60;
    let remaining_secs = 60_u64.saturating_sub(elapsed_secs).max(1);
    remaining_secs.saturating_mul(1000)
}

/// Extract the client [`IpAddr`] from the leftmost entry in `X-Forwarded-For`,
/// falling back to `peer_ip` and finally `127.0.0.1`.
#[must_use]
pub fn extract_client_ip(headers: &HeaderMap, peer_ip: Option<IpAddr>) -> IpAddr {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(leftmost) = xff.split(',').next()
        && let Some(parsed) = parse_ip_token(leftmost)
    {
        return parsed;
    }

    peer_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn parse_ip_token(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    // Strip brackets around bare IPv6 literals like "[::1]"
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<IpAddr>().ok();
    }
    None
}

/// Build a standard `429 Too Many Requests` response with `Retry-After` and `Cache-Control: no-store`.
#[must_use]
pub fn too_many_requests_response(retry_after_secs: u64) -> Response {
    let body = serde_json::json!({
        "error": "Too many requests",
        "retry_after": retry_after_secs,
    })
    .to_string();

    let mut resp = Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()));

    if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }

    resp
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use sap_btp_env::SecretString;

    use super::*;

    #[derive(Debug, Default)]
    struct MockDistributedBackend {
        counts: Mutex<HashMap<String, u64>>,
        fail: bool,
    }

    impl DistributedRateLimitBackend for MockDistributedBackend {
        fn increment_window<'a>(
            &'a self,
            key: &'a str,
            window_ms: u64,
        ) -> RateLimitBackendFuture<'a> {
            let key = key.to_string();
            let fail = self.fail;
            Box::pin(async move {
                if fail {
                    return Err(CapEdgeError::Upstream("simulated Redis timeout".into()));
                }
                let mut guard = self.counts.lock().unwrap();
                let entry = guard.entry(key).or_insert(0);
                *entry += 1;
                Ok(DistributedWindowStatus {
                    count: *entry,
                    ttl_ms: window_ms / 2,
                })
            })
        }
    }

    #[test]
    fn builds_redis_url_with_tls_and_password_encoding() {
        let creds = RedisCredentials {
            hostname: "redis.btp.internal".into(),
            port: 6380,
            password: SecretString::new("p@ss/w:rd"),
            uri: None,
            tls: true,
        };
        let url = build_redis_url(&creds).unwrap();
        assert_eq!(url, "rediss://:p%40ss%2Fw%3Ard@redis.btp.internal:6380");

        let uri_creds = RedisCredentials {
            hostname: String::new(),
            port: 0,
            password: SecretString::default(),
            uri: Some(SecretString::new("redis://:secret@cache.example:6379")),
            tls: true,
        };
        let upgraded = build_redis_url(&uri_creds).unwrap();
        assert_eq!(upgraded, "rediss://:secret@cache.example:6379");
    }

    #[test]
    fn extracts_leftmost_x_forwarded_for_and_falls_back_to_peer_ip() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.10, 10.0.0.1, 10.0.0.2"),
        );
        assert_eq!(
            extract_client_ip(&headers, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))
        );

        let mut ipv6_headers = HeaderMap::new();
        ipv6_headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("[2001:db8::42]:54321, 10.0.0.1"),
        );
        assert_eq!(
            extract_client_ip(&ipv6_headers, None),
            "2001:db8::42".parse::<IpAddr>().unwrap()
        );

        let empty = HeaderMap::new();
        assert_eq!(
            extract_client_ip(&empty, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))
        );
    }

    #[test]
    fn enforces_burst_per_ip_independently() {
        let limiter = EdgeRateLimiter::new(&[RateLimitRule::new("/api/", 6, 2)]).unwrap();

        let mut h_a = HeaderMap::new();
        h_a.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.1"));

        let mut h_b = HeaderMap::new();
        h_b.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.2"));

        assert_eq!(
            limiter.check("/api/items", &h_a, None),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check("/api/items", &h_a, None),
            RateLimitDecision::Allowed
        );
        assert!(matches!(
            limiter.check("/api/items", &h_a, None),
            RateLimitDecision::Limited { retry_after_secs, .. } if retry_after_secs >= 1
        ));

        // Different client IP still has its own fresh bucket.
        assert_eq!(
            limiter.check("/api/items", &h_b, None),
            RateLimitDecision::Allowed
        );

        // Non-matching path is unaffected.
        assert_eq!(
            limiter.check("/health/ready", &h_a, None),
            RateLimitDecision::Allowed
        );
    }

    #[tokio::test]
    async fn check_async_uses_local_governor_when_redis_absent() {
        let limiter = EdgeRateLimiter::new(&[RateLimitRule::new("/odata/", 6, 2)]).unwrap();
        assert!(!limiter.has_distributed_backend());

        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
        assert_eq!(
            limiter.check_async("/odata/Books", ip).await,
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_async("/odata/Books", ip).await,
            RateLimitDecision::Allowed
        );
        assert!(matches!(
            limiter.check_async("/odata/Books", ip).await,
            RateLimitDecision::Limited { retry_after_secs, .. } if retry_after_secs >= 1
        ));
    }

    #[tokio::test]
    async fn check_async_enforces_distributed_backend_quota() {
        let backend = Arc::new(MockDistributedBackend::default());
        let limiter = EdgeRateLimiter::new(&[RateLimitRule::new("/odata/", 2, 2)])
            .unwrap()
            .with_distributed_backend(backend);
        assert!(limiter.has_distributed_backend());

        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
        assert_eq!(
            limiter.check_async("/odata/Items", ip).await,
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_async("/odata/Items", ip).await,
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_async("/odata/Items", ip).await,
            RateLimitDecision::Limited {
                retry_after_secs: 30,
                rule_prefix: "/odata/".to_string(),
            }
        );
    }

    #[tokio::test]
    async fn check_async_fails_open_to_local_governor_on_redis_error() {
        let failing_backend = Arc::new(MockDistributedBackend {
            counts: Mutex::new(HashMap::new()),
            fail: true,
        });
        let limiter = EdgeRateLimiter::new(&[RateLimitRule::new("/api/", 6, 2)])
            .unwrap()
            .with_distributed_backend(failing_backend);

        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        // Even though Redis errors every time, local governor allows burst=2 and limits the 3rd!
        assert_eq!(
            limiter.check_async("/api/search", ip).await,
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_async("/api/search", ip).await,
            RateLimitDecision::Allowed
        );
        assert!(matches!(
            limiter.check_async("/api/search", ip).await,
            RateLimitDecision::Limited { retry_after_secs, .. } if retry_after_secs >= 1
        ));
    }
}
