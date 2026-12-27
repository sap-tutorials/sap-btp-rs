//! Pre-V8 per-IP rate limiting backed by local `governor` and optional distributed Redis.
//!
//! Enforces per-route request quotas keyed by `(rule_index, client_ip)` BEFORE
//! requests touch the BLOB cache, HANA pool, or CAP Node.js upstream.
//!
//! When a [`DistributedRateLimitBackend`] (such as [`RedisRateLimitBackend`]) is attached,
//! [`EdgeRateLimiter::check_async`] checks the shared 1-minute fixed window in Redis with a
//! tight 150 ms timeout and **fails open seamlessly to the local `governor` limiter** on any
//! Redis error or timeout so a Redis hiccup never disrupts traffic.

use std::env;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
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

/// Timeout for the boot-time `INFO cluster` auto-detection probe (500 ms).
const REDIS_CLUSTER_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// Environment variable allowing operators to force or disable Redis Cluster Mode (`true` / `false`).
const REDIS_CLUSTER_ENV_VAR: &str = "CAP_EDGE_REDIS_CLUSTER";

/// Atomic fixed-window rate-limit Lua script executed via `EVALSHA`/`EVAL` on `KEYS[1]`.
///
/// Compatible with both Redis 6 and Redis 7, and 100% single-slot safe in Redis Cluster Mode
/// (unlike Redis-7-only `PEXPIRE ... NX` or multi-command `MULTI`/`EXEC` pipelines).
pub const RATE_LIMIT_LUA_SCRIPT: &str = "\
local c = redis.call('INCR', KEYS[1])
if c == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('PTTL', KEYS[1])
return {c, ttl}";

static RATE_LIMIT_SCRIPT: LazyLock<redis::Script> =
    LazyLock::new(|| redis::Script::new(RATE_LIMIT_LUA_SCRIPT));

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

#[derive(Clone)]
enum RedisConn {
    Standalone(redis::aio::ConnectionManager),
    Cluster(redis::cluster_async::ClusterConnection),
}

/// Redis-backed distributed rate-limit backend supporting both standalone
/// (`redis::aio::ConnectionManager`) and Cluster Mode (`redis::cluster_async::ClusterConnection`).
///
/// Executes a single-key atomic Lua `EVALSHA`/`EVAL` script ([`RATE_LIMIT_LUA_SCRIPT`])
/// compatible with both Redis 6 and Redis 7 (standalone and Cluster Mode), bounded by a
/// tight command timeout (default 150 ms).
#[derive(Clone)]
pub struct RedisRateLimitBackend {
    conn: RedisConn,
    timeout: Duration,
}

impl fmt::Debug for RedisRateLimitBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisRateLimitBackend")
            .field("cluster", &self.is_cluster())
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl RedisRateLimitBackend {
    /// Connect to Redis using SAP BTP [`RedisCredentials`] (handling `rediss://` TLS, auth,
    /// `cluster_mode`, `CAP_EDGE_REDIS_CLUSTER`, and automatic `INFO cluster` detection).
    pub async fn from_btp_credentials(creds: &RedisCredentials) -> Result<Self> {
        let url = build_redis_url(creds)?;
        let force_cluster = if creds.cluster_mode { Some(true) } else { None };
        Self::from_url_auto(&url, force_cluster).await
    }

    /// Connect to standalone Redis using an explicit `redis://` or `rediss://` connection URL.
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
            conn: RedisConn::Standalone(manager),
            timeout: DEFAULT_REDIS_RATE_LIMIT_TIMEOUT,
        })
    }

    /// Connect to a Redis Cluster using an explicit `redis://` or `rediss://` seed URL.
    pub async fn from_cluster_url(redis_url: &str) -> Result<Self> {
        ensure_rustls_ring_provider();

        let client = redis::cluster::ClusterClientBuilder::new(vec![redis_url])
            .connection_timeout(REDIS_CONNECT_TIMEOUT)
            .response_timeout(DEFAULT_REDIS_RATE_LIMIT_TIMEOUT)
            .retries(1)
            .build()
            .map_err(|err| {
                CapEdgeError::Config(format!(
                    "invalid Redis cluster rate-limit client config: {err}"
                ))
            })?;

        let cluster_conn =
            tokio::time::timeout(REDIS_CONNECT_TIMEOUT, client.get_async_connection())
                .await
                .map_err(|_| {
                    CapEdgeError::Upstream(format!(
                        "timed out after {} ms connecting to Redis cluster rate-limit backend",
                        REDIS_CONNECT_TIMEOUT.as_millis()
                    ))
                })?
                .map_err(|err| {
                    CapEdgeError::Upstream(format!(
                        "failed to connect Redis cluster rate-limit backend: {err}"
                    ))
                })?;

        Ok(Self {
            conn: RedisConn::Cluster(cluster_conn),
            timeout: DEFAULT_REDIS_RATE_LIMIT_TIMEOUT,
        })
    }

    /// Connect to Redis with optional Cluster Mode override or automatic `INFO cluster` detection.
    ///
    /// - `Some(true)` (or `CAP_EDGE_REDIS_CLUSTER=true` when `force_cluster` is `None`):
    ///   connects directly via [`Self::from_cluster_url`].
    /// - `Some(false)` (or `CAP_EDGE_REDIS_CLUSTER=false` when `force_cluster` is `None`):
    ///   connects directly via standalone [`Self::from_url`].
    /// - `None`: connects standalone first and probes `INFO cluster` (500 ms timeout); if the
    ///   server reports `cluster_enabled:1`, transparently switches to [`Self::from_cluster_url`].
    pub async fn from_url_auto(redis_url: &str, force_cluster: Option<bool>) -> Result<Self> {
        match force_cluster.or_else(redis_cluster_env_override) {
            Some(true) => return Self::from_cluster_url(redis_url).await,
            Some(false) => return Self::from_url(redis_url).await,
            None => {}
        }

        let standalone = Self::from_url(redis_url).await?;
        let mut probe_conn = match &standalone.conn {
            RedisConn::Standalone(mgr) => mgr.clone(),
            RedisConn::Cluster(_) => return Ok(standalone),
        };

        let probe_result = tokio::time::timeout(
            REDIS_CLUSTER_PROBE_TIMEOUT,
            redis::cmd("INFO")
                .arg("cluster")
                .query_async::<String>(&mut probe_conn),
        )
        .await;

        if let Ok(Ok(info)) = probe_result
            && is_cluster_enabled_info(&info)
        {
            tracing::debug!(
                "detected Redis Cluster Mode (cluster_enabled:1); switching to ClusterConnection"
            );
            return Self::from_cluster_url(redis_url).await;
        }

        Ok(standalone)
    }

    /// Return `true` if connected in Redis Cluster Mode, or `false` for standalone mode.
    #[must_use]
    pub fn is_cluster(&self) -> bool {
        matches!(self.conn, RedisConn::Cluster(_))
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
        let conn = self.conn.clone();
        let timeout = self.timeout;
        Box::pin(async move {
            let mut invocation = RATE_LIMIT_SCRIPT.key(key);
            invocation.arg(window_ms);

            let (count, pttl): (u64, i64) = match conn {
                RedisConn::Standalone(mut mgr) => {
                    tokio::time::timeout(timeout, invocation.invoke_async(&mut mgr))
                        .await
                        .map_err(|_| {
                            CapEdgeError::Upstream(format!(
                                "Redis rate-limit check timed out after {} ms",
                                timeout.as_millis()
                            ))
                        })?
                        .map_err(|err| {
                            CapEdgeError::Upstream(format!(
                                "Redis rate-limit command failed: {err}"
                            ))
                        })?
                }
                RedisConn::Cluster(mut cluster) => {
                    tokio::time::timeout(timeout, invocation.invoke_async(&mut cluster))
                        .await
                        .map_err(|_| {
                            CapEdgeError::Upstream(format!(
                                "Redis cluster rate-limit check timed out after {} ms",
                                timeout.as_millis()
                            ))
                        })?
                        .map_err(|err| {
                            CapEdgeError::Upstream(format!(
                                "Redis cluster rate-limit command failed: {err}"
                            ))
                        })?
                }
            };

            let ttl_ms = if pttl > 0 {
                u64::try_from(pttl).unwrap_or(window_ms)
            } else {
                remaining_minute_window_ms()
            };

            Ok(DistributedWindowStatus { count, ttl_ms })
        })
    }
}

/// Parse a Redis `INFO cluster` response and return `true` if `cluster_enabled:1` is present.
#[must_use]
pub fn is_cluster_enabled_info(info: &str) -> bool {
    info.lines().any(|line| {
        line.trim()
            .strip_prefix("cluster_enabled:")
            .is_some_and(|val| val.trim() == "1")
    })
}

fn redis_cluster_env_override() -> Option<bool> {
    env::var(REDIS_CLUSTER_ENV_VAR)
        .ok()
        .and_then(|raw| parse_cluster_env_value(&raw))
}

fn parse_cluster_env_value(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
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
/// Keyed by `(rule_index, client_ip)` where `client_ip` is resolved via [`TrustedProxyChain`]
/// (walking right-to-left from the TCP peer IP across verified `TRUSTED_PROXY_CHAIN` hops,
/// and falling back safely to the TCP peer IP when `TRUSTED_PROXY_CHAIN` is unset).
#[derive(Debug, Clone)]
pub struct EdgeRateLimiter {
    rules: Arc<Vec<CompiledRule>>,
    distributed: Option<Arc<dyn DistributedRateLimitBackend>>,
    trusted_proxy_chain: Arc<TrustedProxyChain>,
    last_warn_epoch_secs: Arc<AtomicU64>,
}

impl Default for EdgeRateLimiter {
    fn default() -> Self {
        Self {
            rules: Arc::new(Vec::new()),
            distributed: None,
            trusted_proxy_chain: Arc::new(TrustedProxyChain::empty()),
            last_warn_epoch_secs: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl EdgeRateLimiter {
    /// Build an [`EdgeRateLimiter`] from configured [`RateLimitRule`] entries.
    ///
    /// Rules are sorted by descending `path_prefix` length (preserving config order on ties)
    /// so the most specific prefix always matches first. Automatically loads
    /// `TRUSTED_PROXY_CHAIN` from the process environment when present.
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
            trusted_proxy_chain: Arc::new(TrustedProxyChain::from_env()),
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
            trusted_proxy_chain: Arc::clone(&self.trusted_proxy_chain),
            last_warn_epoch_secs: Arc::clone(&self.last_warn_epoch_secs),
        }
    }

    /// Return a new [`EdgeRateLimiter`] using an explicit [`TrustedProxyChain`] instead of
    /// the process `TRUSTED_PROXY_CHAIN` environment variable.
    #[must_use]
    pub fn with_trusted_proxy_chain(&self, chain: TrustedProxyChain) -> Self {
        Self {
            rules: Arc::clone(&self.rules),
            distributed: self.distributed.clone(),
            trusted_proxy_chain: Arc::new(chain),
            last_warn_epoch_secs: Arc::clone(&self.last_warn_epoch_secs),
        }
    }

    /// Borrow the active [`TrustedProxyChain`].
    #[must_use]
    pub fn trusted_proxy_chain(&self) -> &TrustedProxyChain {
        &self.trusted_proxy_chain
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

        let client_ip = self.trusted_proxy_chain.resolve(headers, peer_ip);
        Self::check_local(entry, client_ip)
    }

    /// Asynchronously evaluate a request path and resolved `client_ip` against distributed
    /// Redis rate limits (if attached), failing open seamlessly to the local `governor`
    /// limiter on any Redis error or timeout.
    pub async fn check_async(&self, path: &str, client_ip: IpAddr) -> RateLimitDecision {
        let Some(entry) = self.match_rule(path) else {
            return RateLimitDecision::Allowed;
        };

        let client_ip = normalize_ip(client_ip);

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

    /// Convenience helper extracting `client_ip` from `headers` / `peer_ip` via the active
    /// [`TrustedProxyChain`] and calling [`Self::check_async`].
    pub async fn check_request(
        &self,
        path: &str,
        headers: &HeaderMap,
        peer_ip: Option<IpAddr>,
    ) -> RateLimitDecision {
        if self.rules.is_empty() {
            return RateLimitDecision::Allowed;
        }
        let client_ip = self.trusted_proxy_chain.resolve(headers, peer_ip);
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

const TRUSTED_PROXY_CHAIN_ENV_VAR: &str = "TRUSTED_PROXY_CHAIN";
const MAX_TRUSTED_HOPS: usize = 16;
const MAX_RANGES_PER_HOP: usize = 64;
const MAX_IP_TOKEN_LEN: usize = 64;
const XFF_HOP_WINDOW_BYTES: usize = 65;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpRange {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpRange {
    fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.split('/');
        let addr_part = parts.next()?;
        let prefix_part = parts.next();
        if parts.next().is_some() {
            return None;
        }
        let addr = normalize_ip_str(addr_part)?;
        match (addr, prefix_part) {
            (IpAddr::V4(v4), None) => Some(Self::V4 {
                net: u32::from(v4),
                mask: u32::MAX,
            }),
            (IpAddr::V6(v6), None) => Some(Self::V6 {
                net: u128::from(v6),
                mask: u128::MAX,
            }),
            (IpAddr::V4(v4), Some(p)) => {
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let prefix = p.parse::<u32>().ok()?;
                // A wildcard `/0` is not a meaningful proof of a proxy hop (`trusted-client-ip.cjs`).
                if !(1..=32).contains(&prefix) {
                    return None;
                }
                let mask = u32::MAX << (32 - prefix);
                let raw_u32 = u32::from(v4);
                Some(Self::V4 {
                    net: raw_u32 & mask,
                    mask,
                })
            }
            (IpAddr::V6(v6), Some(p)) => {
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let prefix = p.parse::<u32>().ok()?;
                if !(1..=128).contains(&prefix) {
                    return None;
                }
                let mask = u128::MAX << (128 - prefix);
                let raw_u128 = u128::from(v6);
                Some(Self::V6 {
                    net: raw_u128 & mask,
                    mask,
                })
            }
        }
    }

    fn contains(self, ip: IpAddr) -> bool {
        match (self, normalize_ip(ip)) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TrustedProxyHop {
    Valid(Vec<IpRange>),
    Invalid,
}

impl TrustedProxyHop {
    fn from_strings<I, S>(ranges: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = Vec::new();
        for item in ranges {
            if parsed.len() >= MAX_RANGES_PER_HOP {
                return Self::Invalid;
            }
            let Some(range) = IpRange::parse(item.as_ref()) else {
                return Self::Invalid;
            };
            parsed.push(range);
        }
        if parsed.is_empty() {
            Self::Invalid
        } else {
            Self::Valid(parsed)
        }
    }

    fn matches(&self, ip: IpAddr) -> bool {
        match self {
            Self::Valid(ranges) => ranges.iter().any(|r| r.contains(ip)),
            Self::Invalid => false,
        }
    }
}

/// Ordered proxy-hop IP/CIDR allowlist chain matching `packages/core/trusted-client-ip.cjs`.
///
/// Hop `0` verifies the immediate TCP socket peer; subsequent hops verify `X-Forwarded-For`
/// entries right-to-left. When empty or when any hop fails verification, client attribution
/// falls back safely to the normalized TCP socket peer IP without trusting `X-Forwarded-For`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxyChain {
    hops: Vec<TrustedProxyHop>,
    invalid: bool,
}

impl TrustedProxyChain {
    /// Construct an empty chain (never trusts `X-Forwarded-For`; always uses socket peer).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            hops: Vec::new(),
            invalid: false,
        }
    }

    /// Build a [`TrustedProxyChain`] from an ordered slice/iterator of hop allowlists.
    #[must_use]
    pub fn from_hops<I, H, S>(hops: I) -> Self
    where
        I: IntoIterator<Item = H>,
        H: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut compiled = Vec::new();
        for hop in hops {
            if compiled.len() >= MAX_TRUSTED_HOPS {
                return Self {
                    hops: Vec::new(),
                    invalid: true,
                };
            }
            compiled.push(TrustedProxyHop::from_strings(hop));
        }
        Self {
            hops: compiled,
            invalid: false,
        }
    }

    /// Parse a `TRUSTED_PROXY_CHAIN` JSON string (e.g. `[["127.0.0.1/32"], ["10.0.0.0/8"]]`).
    ///
    /// Invalid JSON, non-arrays, empty arrays, or chains longer than 16 hops fail closed
    /// to socket-peer attribution (matching `trusted-client-ip.cjs`).
    #[must_use]
    pub fn from_json_str(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self::empty();
        }
        let Ok(serde_json::Value::Array(arr)) = serde_json::from_str::<serde_json::Value>(trimmed)
        else {
            return Self {
                hops: Vec::new(),
                invalid: true,
            };
        };
        if arr.is_empty() || arr.len() > MAX_TRUSTED_HOPS {
            return Self {
                hops: Vec::new(),
                invalid: arr.len() > MAX_TRUSTED_HOPS,
            };
        }
        let mut hops = Vec::with_capacity(arr.len());
        for hop_val in arr {
            match hop_val {
                serde_json::Value::Array(items)
                    if !items.is_empty() && items.len() <= MAX_RANGES_PER_HOP =>
                {
                    let mut strs = Vec::with_capacity(items.len());
                    let mut all_strings = true;
                    for v in items {
                        if let serde_json::Value::String(s) = v {
                            strs.push(s);
                        } else {
                            all_strings = false;
                            break;
                        }
                    }
                    if all_strings {
                        hops.push(TrustedProxyHop::from_strings(&strs));
                    } else {
                        hops.push(TrustedProxyHop::Invalid);
                    }
                }
                _ => hops.push(TrustedProxyHop::Invalid),
            }
        }
        Self {
            hops,
            invalid: false,
        }
    }

    /// Load `TRUSTED_PROXY_CHAIN` from the process environment.
    #[must_use]
    pub fn from_env() -> Self {
        match env::var(TRUSTED_PROXY_CHAIN_ENV_VAR) {
            Ok(raw) => Self::from_json_str(&raw),
            Err(_) => Self::empty(),
        }
    }

    /// Resolve the attributed client [`IpAddr`] for `headers` and `peer_ip` with 100% parity
    /// to `packages/core/trusted-client-ip.cjs`.
    #[must_use]
    pub fn resolve(&self, headers: &HeaderMap, peer_ip: Option<IpAddr>) -> IpAddr {
        let Some(peer) = peer_ip.map(normalize_ip) else {
            return IpAddr::V4(Ipv4Addr::LOCALHOST);
        };
        let fallback = peer;
        if self.invalid || self.hops.is_empty() || self.hops.len() > MAX_TRUSTED_HOPS {
            return fallback;
        }

        let xff_cow = match extract_joined_xff(headers) {
            Some(xff) => xff,
            None => return fallback,
        };
        let xff_bytes = xff_cow.as_bytes();

        let mut current = peer;
        let mut end: isize = isize::try_from(xff_bytes.len()).unwrap_or(isize::MAX);

        for hop in &self.hops {
            if !hop.matches(current) {
                return fallback;
            }
            if end < 0 {
                return fallback;
            }
            let end_usize = end as usize;
            let start = end_usize.saturating_sub(XFF_HOP_WINDOW_BYTES);
            let suffix = &xff_bytes[start..end_usize];
            let comma = suffix.iter().rposition(|&b| b == b',');
            if comma.is_none() && start > 0 {
                return fallback;
            }
            let token_bytes = match comma {
                Some(idx) => &suffix[idx + 1..],
                None => suffix,
            };
            let Ok(token_str) = std::str::from_utf8(token_bytes) else {
                return fallback;
            };
            let Some(parsed) = normalize_ip_str(token_str) else {
                return fallback;
            };
            current = parsed;
            end = match comma {
                Some(idx) => isize::try_from(start + idx).unwrap_or(-1),
                None => -1,
            };
        }

        current
    }
}

fn extract_joined_xff(headers: &HeaderMap) -> Option<std::borrow::Cow<'_, str>> {
    let mut iter = headers.get_all("x-forwarded-for").iter();
    let first = iter.next()?.to_str().ok()?;
    let Some(second) = iter.next() else {
        return Some(std::borrow::Cow::Borrowed(first));
    };
    let mut joined = String::from(first);
    joined.push_str(", ");
    joined.push_str(second.to_str().ok()?);
    for rest in iter {
        joined.push_str(", ");
        joined.push_str(rest.to_str().ok()?);
    }
    Some(std::borrow::Cow::Owned(joined))
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(v6.octets())),
        },
    }
}

fn normalize_ip_str(raw: &str) -> Option<IpAddr> {
    if raw.len() > MAX_IP_TOKEN_LEN {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('%') {
        return None;
    }
    trimmed.parse::<IpAddr>().ok().map(normalize_ip)
}

/// Extract the attributed client [`IpAddr`] using `TRUSTED_PROXY_CHAIN` from the environment,
/// walking right-to-left from `peer_ip` across verified proxy hops and falling back safely to
/// `peer_ip` (never leftmost `X-Forwarded-For`) when `TRUSTED_PROXY_CHAIN` is unset.
#[must_use]
pub fn extract_client_ip(headers: &HeaderMap, peer_ip: Option<IpAddr>) -> IpAddr {
    TrustedProxyChain::from_env().resolve(headers, peer_ip)
}

/// Pure helper resolving the attributed client [`IpAddr`] against an explicit [`TrustedProxyChain`].
#[must_use]
pub fn extract_client_ip_with_chain(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    chain: &TrustedProxyChain,
) -> IpAddr {
    chain.resolve(headers, peer_ip)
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
            cluster_mode: false,
        };
        let url = build_redis_url(&creds).unwrap();
        assert_eq!(url, "rediss://:p%40ss%2Fw%3Ard@redis.btp.internal:6380");

        let uri_creds = RedisCredentials {
            hostname: String::new(),
            port: 0,
            password: SecretString::default(),
            uri: Some(SecretString::new("redis://:secret@cache.example:6379")),
            tls: true,
            cluster_mode: true,
        };
        let upgraded = build_redis_url(&uri_creds).unwrap();
        assert_eq!(upgraded, "rediss://:secret@cache.example:6379");
    }

    #[test]
    fn lua_rate_limit_script_is_redis6_and_cluster_compatible() {
        assert!(RATE_LIMIT_LUA_SCRIPT.contains("redis.call('INCR', KEYS[1])"));
        assert!(RATE_LIMIT_LUA_SCRIPT.contains("if c == 1 then"));
        assert!(RATE_LIMIT_LUA_SCRIPT.contains("redis.call('PEXPIRE', KEYS[1], ARGV[1])"));
        assert!(RATE_LIMIT_LUA_SCRIPT.contains("redis.call('PTTL', KEYS[1])"));
        assert!(RATE_LIMIT_LUA_SCRIPT.contains("return {c, ttl}"));
        // Must NOT rely on Redis 7-only `PEXPIRE ... NX` or multi-key access.
        assert!(!RATE_LIMIT_LUA_SCRIPT.contains("'NX'"));
        assert!(!RATE_LIMIT_LUA_SCRIPT.contains("KEYS[2]"));
        assert_eq!(RATE_LIMIT_SCRIPT.get_hash().len(), 40);
    }

    #[test]
    fn detects_cluster_enabled_from_info_cluster_output() {
        assert!(is_cluster_enabled_info("cluster_enabled:1\r\n"));
        assert!(is_cluster_enabled_info(
            "# Cluster\r\ncluster_enabled:1\r\n"
        ));
        assert!(is_cluster_enabled_info("# Cluster\ncluster_enabled: 1 \n"));
        assert!(!is_cluster_enabled_info("cluster_enabled:0\r\n"));
        assert!(!is_cluster_enabled_info(
            "# Cluster\r\ncluster_enabled:0\r\n"
        ));
        assert!(!is_cluster_enabled_info("cluster_enabled:10\r\n"));
        assert!(!is_cluster_enabled_info(""));
    }

    #[test]
    fn parses_cluster_env_override_values() {
        assert_eq!(parse_cluster_env_value("true"), Some(true));
        assert_eq!(parse_cluster_env_value("TRUE"), Some(true));
        assert_eq!(parse_cluster_env_value("1"), Some(true));
        assert_eq!(parse_cluster_env_value("yes"), Some(true));
        assert_eq!(parse_cluster_env_value("on"), Some(true));
        assert_eq!(parse_cluster_env_value("false"), Some(false));
        assert_eq!(parse_cluster_env_value("0"), Some(false));
        assert_eq!(parse_cluster_env_value("no"), Some(false));
        assert_eq!(parse_cluster_env_value("off"), Some(false));
        assert_eq!(parse_cluster_env_value(""), None);
        assert_eq!(parse_cluster_env_value("auto"), None);
    }

    #[test]
    fn resolves_trusted_proxy_chain_right_to_left_and_ignores_spoofed_xff() {
        // 1. Unset / empty chain: NEVER trusts leftmost XFF, falls back safely to socket peer!
        let empty_chain = TrustedProxyChain::empty();
        let mut spoofed = HeaderMap::new();
        spoofed.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 203.0.113.9"),
        );
        let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        assert_eq!(
            extract_client_ip_with_chain(&spoofed, Some(peer), &empty_chain),
            peer
        );

        // 2. Single-hop verified chain (e.g. Gorouter 10.0.0.0/8): ignores spoofed leftmost 1.1.1.1!
        let one_hop = TrustedProxyChain::from_json_str(r#"[["10.0.0.0/8"]]"#);
        assert_eq!(
            extract_client_ip_with_chain(
                &spoofed,
                Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
                &one_hop
            ),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))
        );

        // Changing spoofed leftmost entry MUST NOT change the resolved bucket!
        let mut spoofed_2 = HeaderMap::new();
        spoofed_2.insert(
            "x-forwarded-for",
            HeaderValue::from_static("8.8.8.8, 9.9.9.9, 203.0.113.9"),
        );
        assert_eq!(
            extract_client_ip_with_chain(
                &spoofed_2,
                Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
                &one_hop
            ),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))
        );

        // 3. Multi-hop chain (loopback edge -> Gorouter -> client) + IPv4-mapped IPv6 normalization:
        let two_hop = TrustedProxyChain::from_json_str(
            r#"[["127.0.0.1/32"], ["10.0.0.0/8", "2001:db8::/32"]]"#,
        );
        let mut multi_hdr = HeaderMap::new();
        multi_hdr.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, ::ffff:203.0.113.42, 10.2.3.4"),
        );
        assert_eq!(
            extract_client_ip_with_chain(
                &multi_hdr,
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                &two_hop
            ),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))
        );

        // 4. Untrusted socket peer or wildcard `/0` CIDR fails closed to socket peer!
        assert_eq!(
            extract_client_ip_with_chain(
                &spoofed,
                Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))),
                &one_hop
            ),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))
        );
        let wildcard_chain = TrustedProxyChain::from_json_str(r#"[["0.0.0.0/0"]]"#);
        assert_eq!(
            extract_client_ip_with_chain(
                &spoofed,
                Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
                &wildcard_chain
            ),
            IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))
        );

        // 5. Huge spoofed prefix with multi-byte UTF-8 still resolves rightmost verified hop safely.
        let long_prefix = format!("{}, 203.0.113.88", "é".repeat(4000));
        let mut long_hdr = HeaderMap::new();
        long_hdr.insert(
            "x-forwarded-for",
            HeaderValue::from_bytes(long_prefix.as_bytes()).unwrap(),
        );
        // HeaderValue allows opaque bytes >= 0x80; non-ASCII `to_str()` fails closed to peer,
        // while huge ASCII prefixes resolve the verified rightmost hop in O(1):
        assert_eq!(
            extract_client_ip_with_chain(
                &long_hdr,
                Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
                &one_hop
            ),
            IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))
        );
        let ascii_long = format!(
            "{}, 203.0.113.88",
            "1.2.3.4, ".repeat(1000).trim_end_matches(", ")
        );
        let mut ascii_long_hdr = HeaderMap::new();
        ascii_long_hdr.insert(
            "x-forwarded-for",
            HeaderValue::from_str(&ascii_long).unwrap(),
        );
        assert_eq!(
            extract_client_ip_with_chain(
                &ascii_long_hdr,
                Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
                &one_hop
            ),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))
        );
    }

    #[test]
    fn enforces_burst_per_ip_independently_and_resists_xff_evasion() {
        let limiter = EdgeRateLimiter::new(&[RateLimitRule::new("/api/", 6, 2)])
            .unwrap()
            .with_trusted_proxy_chain(TrustedProxyChain::from_json_str(r#"[["10.0.0.0/8"]]"#));
        let gorouter_peer = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)));

        let mut h_a1 = HeaderMap::new();
        h_a1.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 203.0.113.1"),
        );
        let mut h_a2 = HeaderMap::new();
        h_a2.insert(
            "x-forwarded-for",
            HeaderValue::from_static("9.9.9.9, 203.0.113.1"),
        );

        let mut h_b = HeaderMap::new();
        h_b.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 203.0.113.2"),
        );

        assert_eq!(
            limiter.check("/api/items", &h_a1, gorouter_peer),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check("/api/items", &h_a2, gorouter_peer),
            RateLimitDecision::Allowed
        );
        // Rotating leftmost spoofed XFF does NOT evade the rate limit for 203.0.113.1!
        assert!(matches!(
            limiter.check("/api/items", &h_a2, gorouter_peer),
            RateLimitDecision::Limited { retry_after_secs, .. } if retry_after_secs >= 1
        ));

        // Different verified client IP still has its own fresh bucket.
        assert_eq!(
            limiter.check("/api/items", &h_b, gorouter_peer),
            RateLimitDecision::Allowed
        );

        // Non-matching path is unaffected.
        assert_eq!(
            limiter.check("/health/ready", &h_a1, gorouter_peer),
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
