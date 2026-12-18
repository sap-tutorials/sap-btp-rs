//! Hot-reloadable dynamic redirect table polling and batched hit-counter flushing.
//!
//! Mirrors the `tutorials-ims` approuter pattern (`legacy-redirects-loader.js` +
//! `hit-counter.js`) in pure Rust:
//! - Serves `bootstrap_rules` synchronously at startup until the first live fetch succeeds
//!   (eliminating bootstrap-vs-live races by construction).
//! - Polls `fetch_url` (supporting both OData v4 `{ "value": [...] }` envelopes and bare
//!   JSON arrays `[...]`, in either `camelCase` or `snake_case`) and atomically swaps the
//!   compiled [`RedirectEngine`] while preserving the shared [`HitCounter`] across reloads.
//! - Sanitizes rows individually: inactive (`isActive == false`), malformed regex, or unsafe
//!   open-redirect rows are logged and skipped without discarding valid rules.
//! - Fails open on HTTP/network/envelope errors so the last-good redirect table stays active.
//! - Periodically drains the shared [`HitCounter`] and POSTs batched
//!   `{ "hits": [{ "id": "...", "count": N }] }` telemetry to `hits_url` (best-effort,
//!   skipping the HTTP call when empty), with a final best-effort flush on shutdown.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use regex::Regex;
use reqwest::redirect::Policy;
use sap_btp_env::ensure_rustls_ring_provider;
use serde::{Deserialize, Deserializer, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use url::Url;

use crate::error::{Result, XsRouterError};
use crate::redirects::{
    HitCounter, RedirectEngine, RedirectHit, RedirectRule, StaticDirIndex, is_safe_redirect_target,
};

/// Default redirect table refresh interval (1 hour).
pub const DEFAULT_REDIRECT_REFRESH_INTERVAL: Duration = Duration::from_secs(3600);

/// Default redirect hit-counter batch flush interval (60 seconds).
pub const DEFAULT_HITS_FLUSH_INTERVAL: Duration = Duration::from_secs(60);

/// Default HTTP request timeout for redirect refresh and hit-flush calls (5 seconds).
pub const DEFAULT_REDIRECT_HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for [`DynamicRedirects`] polling and hit-counter flushing.
#[derive(Debug, Clone)]
pub struct DynamicRedirectConfig {
    /// Upstream URL returning active redirect rules (e.g. `"{srv_url}/homepage/redirectsActive"`).
    pub fetch_url: String,
    /// Optional upstream URL accepting batched hit counts
    /// (e.g. `Some("{srv_url}/homepage/recordRedirectHits")`).
    pub hits_url: Option<String>,
    /// Interval between periodic redirect table refreshes (default: `3600s` / 1 hour).
    pub refresh_interval: Duration,
    /// Interval between periodic hit-counter flushes (default: `60s`).
    pub hits_flush_interval: Duration,
    /// HTTP timeout for refresh and hit-flush requests (default: `5s`).
    pub timeout: Duration,
    /// Additional allowed absolute redirect origins (relative `/...` paths are always allowed).
    pub allowed_origins: Vec<String>,
    /// Fallback rules served until the first live fetch succeeds; never clobbers live rules.
    pub bootstrap_rules: Vec<RedirectRule>,
}

impl Default for DynamicRedirectConfig {
    fn default() -> Self {
        Self {
            fetch_url: String::new(),
            hits_url: None,
            refresh_interval: DEFAULT_REDIRECT_REFRESH_INTERVAL,
            hits_flush_interval: DEFAULT_HITS_FLUSH_INTERVAL,
            timeout: DEFAULT_REDIRECT_HTTP_TIMEOUT,
            allowed_origins: Vec::new(),
            bootstrap_rules: Vec::new(),
        }
    }
}

impl DynamicRedirectConfig {
    /// Construct a [`DynamicRedirectConfig`] with default intervals and the given `fetch_url`.
    #[must_use]
    pub fn new(fetch_url: impl Into<String>) -> Self {
        Self {
            fetch_url: fetch_url.into(),
            ..Self::default()
        }
    }

    /// Configure the optional batched hit-counter flush URL.
    #[must_use]
    pub fn with_hits_url(mut self, hits_url: impl Into<String>) -> Self {
        self.hits_url = Some(hits_url.into());
        self
    }

    /// Override the periodic refresh interval.
    #[must_use]
    pub fn with_refresh_interval(mut self, interval: Duration) -> Self {
        self.refresh_interval = interval;
        self
    }

    /// Override the periodic hit-counter flush interval.
    #[must_use]
    pub fn with_hits_flush_interval(mut self, interval: Duration) -> Self {
        self.hits_flush_interval = interval;
        self
    }

    /// Override the HTTP request timeout for refresh and hit-flush calls.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Configure additional allowed absolute redirect origins.
    #[must_use]
    pub fn with_allowed_origins(mut self, origins: Vec<String>) -> Self {
        self.allowed_origins = origins;
        self
    }

    /// Configure bootstrap rules served until the first live refresh succeeds.
    #[must_use]
    pub fn with_bootstrap_rules(mut self, rules: Vec<RedirectRule>) -> Self {
        self.bootstrap_rules = rules;
        self
    }
}

#[derive(Debug, Deserialize)]
struct WireRedirectRule {
    #[serde(default, alias = "ID", deserialize_with = "deserialize_flexible_id")]
    id: String,
    #[serde(alias = "fromPath")]
    from_path: String,
    #[serde(alias = "toPath")]
    to_path: String,
    #[serde(default = "default_status_code", alias = "statusCode")]
    status_code: u16,
    #[serde(default, alias = "isPattern", alias = "isRegex", alias = "is_pattern")]
    is_regex: bool,
    #[serde(default = "default_is_active", alias = "isActive")]
    is_active: bool,
}

fn default_status_code() -> u16 {
    301
}

fn default_is_active() -> bool {
    true
}

fn deserialize_flexible_id<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(String::new()),
        Some(serde_json::Value::String(s)) => Ok(s),
        Some(serde_json::Value::Number(n)) => Ok(n.to_string()),
        Some(other) => Err(serde::de::Error::custom(format!(
            "expected string or number for redirect id, got {other}"
        ))),
    }
}

#[derive(Debug, Serialize)]
struct HitRecord {
    id: String,
    count: u64,
}

#[derive(Debug, Serialize)]
struct RecordHitsPayload {
    hits: Vec<HitRecord>,
}

/// Parse and sanitize redirect rules from either a bare JSON array (`[...]`) or an OData v4
/// envelope (`{ "value": [...] }`), accepting both `camelCase` and `snake_case` field names.
///
/// - Filters out rows with `isActive == false` / `is_active == false`.
/// - Logs `tracing::warn!` and skips individual rows that fail deserialization, have empty
///   paths, have malformed regex patterns, or target unsafe open-redirect destinations.
/// - Returns `Err` only if the top-level JSON is malformed or neither an array nor a
///   `{ "value": [...] }` envelope.
pub fn parse_redirect_rules_json(
    body: &str,
    allowed_origins: &[String],
) -> Result<Vec<RedirectRule>> {
    let value: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| XsRouterError::RedirectRefresh(format!("invalid JSON body: {e}")))?;
    parse_redirect_rules_value(value, allowed_origins)
}

fn parse_redirect_rules_value(
    value: serde_json::Value,
    allowed_origins: &[String],
) -> Result<Vec<RedirectRule>> {
    let raw_rows = match value {
        serde_json::Value::Array(arr) => arr,
        serde_json::Value::Object(mut map) => match map.remove("value") {
            Some(serde_json::Value::Array(arr)) => arr,
            _ => {
                return Err(XsRouterError::RedirectRefresh(
                    "response JSON is neither a bare array nor an OData { \"value\": [...] } envelope"
                        .to_string(),
                ));
            }
        },
        _ => {
            return Err(XsRouterError::RedirectRefresh(
                "response JSON is neither a bare array nor an OData { \"value\": [...] } envelope"
                    .to_string(),
            ));
        }
    };

    let mut parsed_rules = Vec::with_capacity(raw_rows.len());
    for (idx, row_val) in raw_rows.into_iter().enumerate() {
        let wire: WireRedirectRule = match serde_json::from_value(row_val) {
            Ok(w) => w,
            Err(err) => {
                warn!(
                    row_index = idx,
                    error = %err,
                    "skipping malformed redirect rule row"
                );
                continue;
            }
        };

        if !wire.is_active {
            debug!(rule_id = %wire.id, from_path = %wire.from_path, "skipping inactive redirect rule");
            continue;
        }

        let candidate = RedirectRule {
            id: wire.id,
            from_path: wire.from_path,
            to_path: wire.to_path,
            status_code: if wire.status_code == 0 {
                301
            } else {
                wire.status_code
            },
            is_regex: wire.is_regex,
        };

        if let Some(valid) = sanitize_rule(candidate, allowed_origins) {
            parsed_rules.push(valid);
        }
    }

    Ok(parsed_rules)
}

fn sanitize_rule(rule: RedirectRule, allowed_origins: &[String]) -> Option<RedirectRule> {
    if rule.from_path.is_empty() || rule.to_path.is_empty() {
        warn!(
            rule_id = %rule.id,
            from_path = %rule.from_path,
            to_path = %rule.to_path,
            "skipping redirect rule with empty from_path or to_path"
        );
        return None;
    }

    if !is_safe_redirect_target(&rule.to_path, allowed_origins) {
        warn!(
            rule_id = %rule.id,
            from_path = %rule.from_path,
            to_path = %rule.to_path,
            "skipping redirect rule with unsafe target (open-redirect defense)"
        );
        return None;
    }

    if rule.is_regex
        && let Err(err) = Regex::new(&rule.from_path)
    {
        warn!(
            rule_id = %rule.id,
            pattern = %rule.from_path,
            error = %err,
            "skipping redirect rule with malformed regex pattern"
        );
        return None;
    }

    Some(rule)
}

fn sanitize_rules(rules: Vec<RedirectRule>, allowed_origins: &[String]) -> Vec<RedirectRule> {
    rules
        .into_iter()
        .filter_map(|r| sanitize_rule(r, allowed_origins))
        .collect()
}

struct DynamicRedirectsInner {
    config: DynamicRedirectConfig,
    static_dirs: StaticDirIndex,
    http_client: reqwest::Client,
}

/// Hot-reloadable redirect engine with periodic upstream polling and batched hit-counter flushing.
///
/// Cloning [`DynamicRedirects`] is O(1) and shares the same atomic engine pointer and
/// [`HitCounter`] instance.
#[derive(Clone)]
pub struct DynamicRedirects {
    engine: Arc<RwLock<Arc<RedirectEngine>>>,
    hits: Arc<HitCounter>,
    loaded_from_live: Arc<AtomicBool>,
    inner: Arc<DynamicRedirectsInner>,
}

impl std::fmt::Debug for DynamicRedirects {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicRedirects")
            .field("fetch_url", &self.inner.config.fetch_url)
            .field("hits_url", &self.inner.config.hits_url)
            .field("loaded_from_live", &self.has_loaded_live())
            .field("rule_count", &self.rule_count())
            .finish()
    }
}

impl DynamicRedirects {
    /// Construct a [`DynamicRedirects`] seeded synchronously with `config.bootstrap_rules`.
    ///
    /// Because bootstrap compilation finishes before any live refresh can run, bootstrap
    /// rules can never clobber live rules fetched later.
    pub fn new(config: DynamicRedirectConfig, static_dirs: StaticDirIndex) -> Result<Self> {
        let _ = Url::parse(&config.fetch_url).map_err(|source| XsRouterError::InvalidUrl {
            url: config.fetch_url.clone(),
            source,
        })?;
        if let Some(hits_url) = &config.hits_url {
            let _ = Url::parse(hits_url).map_err(|source| XsRouterError::InvalidUrl {
                url: hits_url.clone(),
                source,
            })?;
        }

        ensure_rustls_ring_provider();
        let http_client = reqwest::Client::builder()
            .use_rustls_tls()
            .redirect(Policy::none())
            .timeout(config.timeout)
            .pool_idle_timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| {
                XsRouterError::RedirectRefresh(format!("failed to build HTTP client: {e}"))
            })?;

        let hits = Arc::new(HitCounter::default());
        let bootstrap = sanitize_rules(config.bootstrap_rules.clone(), &config.allowed_origins);
        let initial_engine = RedirectEngine::with_shared_hits(
            bootstrap,
            config.allowed_origins.clone(),
            static_dirs.clone(),
            Arc::clone(&hits),
        )?;

        Ok(Self {
            engine: Arc::new(RwLock::new(Arc::new(initial_engine))),
            hits,
            loaded_from_live: Arc::new(AtomicBool::new(false)),
            inner: Arc::new(DynamicRedirectsInner {
                config,
                static_dirs,
                http_client,
            }),
        })
    }

    /// Return a cloned handle to the currently active [`RedirectEngine`] in O(1) time.
    #[must_use]
    pub fn current_engine(&self) -> Arc<RedirectEngine> {
        let guard = self
            .engine
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(&guard)
    }

    /// Resolve a redirect against the latest hot-reloaded [`RedirectEngine`].
    ///
    /// Releases the read lock immediately after cloning the `Arc<RedirectEngine>`, so pattern
    /// matching and hit counting run completely lock-free of the swap lock.
    #[must_use]
    pub fn resolve(&self, path_and_query: &str) -> Option<RedirectHit> {
        self.current_engine().resolve(path_and_query)
    }

    /// Access the shared [`HitCounter`] that survives all engine hot-reloads.
    #[must_use]
    pub fn hits(&self) -> &Arc<HitCounter> {
        &self.hits
    }

    /// Returns `true` once at least one live refresh from `fetch_url` has succeeded.
    #[must_use]
    pub fn has_loaded_live(&self) -> bool {
        self.loaded_from_live.load(Ordering::Acquire)
    }

    /// Number of active compiled redirect rules in the currently active [`RedirectEngine`].
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.current_engine().rule_count()
    }

    /// Fetch active redirect rules from `fetch_url`, build a new [`RedirectEngine`] reusing
    /// the pre-indexed [`StaticDirIndex`] and shared [`HitCounter`], and atomically swap it in.
    ///
    /// **Fail-open:** on any HTTP, network, or top-level JSON envelope error, logs a warning
    /// and returns `Err` while keeping the last-good [`RedirectEngine`] active.
    ///
    /// Returns the number of active valid rules loaded into the new engine.
    pub async fn refresh_once(&self) -> Result<usize> {
        let url = &self.inner.config.fetch_url;
        let resp = match self.inner.http_client.get(url).send().await {
            Ok(r) => r,
            Err(err) => {
                warn!(
                    url = %url,
                    error = %err,
                    "dynamic redirect refresh HTTP request failed; keeping last-good table"
                );
                return Err(XsRouterError::RedirectRefresh(format!(
                    "GET {url} failed: {err}"
                )));
            }
        };

        let status = resp.status();
        if !status.is_success() {
            warn!(
                url = %url,
                status = %status,
                "dynamic redirect refresh returned non-success HTTP status; keeping last-good table"
            );
            return Err(XsRouterError::RedirectRefresh(format!(
                "GET {url} returned HTTP {status}"
            )));
        }

        let body = match resp.text().await {
            Ok(b) => b,
            Err(err) => {
                warn!(
                    url = %url,
                    error = %err,
                    "failed to read dynamic redirect refresh body; keeping last-good table"
                );
                return Err(XsRouterError::RedirectRefresh(format!(
                    "failed reading response body from {url}: {err}"
                )));
            }
        };

        let rules = match parse_redirect_rules_json(&body, &self.inner.config.allowed_origins) {
            Ok(r) => r,
            Err(err) => {
                warn!(
                    url = %url,
                    error = %err,
                    "failed to parse dynamic redirect response; keeping last-good table"
                );
                return Err(err);
            }
        };

        let new_engine = match RedirectEngine::with_shared_hits(
            rules,
            self.inner.config.allowed_origins.clone(),
            self.inner.static_dirs.clone(),
            Arc::clone(&self.hits),
        ) {
            Ok(engine) => engine,
            Err(err) => {
                warn!(
                    url = %url,
                    error = %err,
                    "failed to compile refreshed redirect engine; keeping last-good table"
                );
                return Err(err);
            }
        };

        let loaded_count = new_engine.rule_count();
        {
            let mut guard = self
                .engine
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Arc::new(new_engine);
        }
        self.loaded_from_live.store(true, Ordering::Release);

        info!(
            url = %url,
            rules = loaded_count,
            "refreshed dynamic redirect table"
        );
        Ok(loaded_count)
    }

    /// Atomically drain pending counts from the shared [`HitCounter`] and POST
    /// `{ "hits": [{ "id": "...", "count": N }] }` to `hits_url`.
    ///
    /// - Skips the HTTP call and returns `Ok(0)` when `hits_url` is `None` or no hits have
    ///   accumulated since the previous flush.
    /// - **Best-effort fail-open:** counts are drained atomically before the network call so
    ///   concurrent `bump()` calls are never lost; on transport or non-2xx failure, logs a
    ///   warning and returns `Err`.
    ///
    /// Returns the number of distinct redirect rule hit entries flushed.
    pub async fn flush_hits_once(&self) -> Result<usize> {
        let Some(hits_url) = self.inner.config.hits_url.as_deref() else {
            return Ok(0);
        };

        let drained = self.hits.drain_hits();
        if drained.is_empty() {
            return Ok(0);
        }

        let mut records: Vec<HitRecord> = drained
            .into_iter()
            .map(|(id, count)| HitRecord { id, count })
            .collect();
        records.sort_by(|a, b| a.id.cmp(&b.id));

        let entry_count = records.len();
        let payload = RecordHitsPayload { hits: records };

        let resp = match self
            .inner
            .http_client
            .post(hits_url)
            .json(&payload)
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                warn!(
                    url = %hits_url,
                    entries = entry_count,
                    error = %err,
                    "redirect hit-counter flush failed; counts dropped (best-effort)"
                );
                return Err(XsRouterError::RedirectHitFlush(format!(
                    "POST {hits_url} failed: {err}"
                )));
            }
        };

        let status = resp.status();
        if !status.is_success() {
            warn!(
                url = %hits_url,
                status = %status,
                entries = entry_count,
                "redirect hit-counter flush returned non-success HTTP status; counts dropped (best-effort)"
            );
            return Err(XsRouterError::RedirectHitFlush(format!(
                "POST {hits_url} returned HTTP {status}"
            )));
        }

        debug!(
            url = %hits_url,
            entries = entry_count,
            "flushed redirect hit-counter batch"
        );
        Ok(entry_count)
    }

    /// Spawn background Tokio tasks for:
    /// 1. An immediate startup [`Self::refresh_once`], followed by periodic refreshes every
    ///    `refresh_interval`.
    /// 2. Periodic [`Self::flush_hits_once`] every `hits_flush_interval` (when `hits_url` is set).
    ///
    /// Call [`DynamicRedirectHandles::shutdown`] on process exit to cancel both loops cleanly
    /// and perform one final best-effort hit-counter flush.
    #[must_use]
    pub fn spawn_background_tasks(&self) -> DynamicRedirectHandles {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let refresh_interval = self
            .inner
            .config
            .refresh_interval
            .max(Duration::from_millis(1));
        let refresh_target = self.clone();
        let mut refresh_rx = shutdown_rx.clone();

        let refresh_task = tokio::spawn(async move {
            let _ = refresh_target.refresh_once().await;
            let mut interval = tokio::time::interval(refresh_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate t=0 tick since startup refresh just ran.
            interval.tick().await;

            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let _ = refresh_target.refresh_once().await;
                    }
                    changed = refresh_rx.changed() => {
                        if changed.is_err() || *refresh_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        let flush_task = if self.inner.config.hits_url.is_some() {
            let flush_interval = self
                .inner
                .config
                .hits_flush_interval
                .max(Duration::from_millis(1));
            let flush_target = self.clone();
            let mut flush_rx = shutdown_rx;

            Some(tokio::spawn(async move {
                let mut interval = tokio::time::interval(flush_interval);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                // First flush fires after hits_flush_interval, not at t=0.
                interval.tick().await;

                loop {
                    tokio::select! {
                        _ = interval.tick() => {
                            let _ = flush_target.flush_hits_once().await;
                        }
                        changed = flush_rx.changed() => {
                            if changed.is_err() || *flush_rx.borrow() {
                                break;
                            }
                        }
                    }
                }
            }))
        } else {
            None
        };

        DynamicRedirectHandles {
            shutdown_tx,
            refresh_task: Some(refresh_task),
            flush_task,
            redirects: self.clone(),
        }
    }
}

/// Cancellation and graceful-shutdown handle for background [`DynamicRedirects`] tasks.
///
/// Dropping this handle automatically signals both background tasks to stop. Prefer
/// awaiting [`DynamicRedirectHandles::shutdown`] during graceful exit to join the tasks
/// and perform one final best-effort hit-counter flush.
pub struct DynamicRedirectHandles {
    shutdown_tx: watch::Sender<bool>,
    refresh_task: Option<JoinHandle<()>>,
    flush_task: Option<JoinHandle<()>>,
    redirects: DynamicRedirects,
}

impl std::fmt::Debug for DynamicRedirectHandles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicRedirectHandles")
            .field("refresh_active", &self.refresh_task.is_some())
            .field("flush_active", &self.flush_task.is_some())
            .finish()
    }
}

impl DynamicRedirectHandles {
    /// Signal the background refresh and hit-flush loops to stop without awaiting them.
    pub fn cancel(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Cancel both background loops, await their completion, and perform one final
    /// best-effort hit-counter flush.
    pub async fn shutdown(mut self) {
        self.cancel();
        if let Some(handle) = self.refresh_task.take() {
            let _ = handle.await;
        }
        if let Some(handle) = self.flush_task.take() {
            let _ = handle.await;
        }
        let _ = self.redirects.flush_hits_once().await;
    }
}

impl Drop for DynamicRedirectHandles {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[test]
    fn parses_odata_envelope_and_plain_array_skipping_inactive_open_redirect_and_bad_regex() {
        let odata_payload = r#"{
            "@odata.context": "$metadata#Collection(HomepageService.ActiveRedirect)",
            "value": [
                {
                    "id": "r-exact",
                    "fromPath": "/abap",
                    "toPath": "/topics/abap-platform/",
                    "statusCode": 301,
                    "isPattern": false,
                    "isActive": true
                },
                {
                    "id": "r-inactive",
                    "fromPath": "/disabled",
                    "toPath": "/never",
                    "statusCode": 301,
                    "isPattern": false,
                    "isActive": false
                },
                {
                    "id": "r-open-redirect",
                    "fromPath": "/phish",
                    "toPath": "https://evil.example/steal",
                    "statusCode": 302,
                    "isPattern": false,
                    "isActive": true
                },
                {
                    "id": "r-proto-rel",
                    "fromPath": "/proto",
                    "toPath": "//evil.example/phish",
                    "statusCode": 302,
                    "isPattern": false,
                    "isActive": true
                },
                {
                    "id": "r-bad-regex",
                    "fromPath": "^/broken/([a-z+$",
                    "toPath": "/tutorials/$1",
                    "statusCode": 301,
                    "isPattern": true,
                    "isActive": true
                },
                {
                    "id": "r-good-regex",
                    "fromPath": "^/legacy/([a-z0-9-]+)$",
                    "toPath": "/tutorials/$1",
                    "statusCode": 302,
                    "isPattern": true
                },
                {
                    "id": "r-allowed-origin",
                    "fromPath": "/community",
                    "toPath": "https://community.sap.com/t5/developers",
                    "statusCode": 301,
                    "isPattern": false,
                    "isActive": true
                }
            ]
        }"#;

        let allowed = vec!["https://community.sap.com".to_string()];
        let rules = parse_redirect_rules_json(odata_payload, &allowed).unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].id, "r-exact");
        assert_eq!(rules[0].from_path, "/abap");
        assert_eq!(rules[0].to_path, "/topics/abap-platform/");
        assert!(!rules[0].is_regex);

        assert_eq!(rules[1].id, "r-good-regex");
        assert!(rules[1].is_regex);
        assert_eq!(rules[1].status_code, 302);

        assert_eq!(rules[2].id, "r-allowed-origin");
        assert_eq!(rules[2].to_path, "https://community.sap.com/t5/developers");

        // Plain JSON array with snake_case keys
        let plain_payload = r#"[
            {
                "id": "s-1",
                "from_path": "/old-snake",
                "to_path": "/new-snake",
                "status_code": 308,
                "is_regex": false,
                "is_active": true
            },
            {
                "id": "s-inactive",
                "from_path": "/skip-me",
                "to_path": "/ignored",
                "status_code": 301,
                "is_regex": false,
                "is_active": false
            },
            {
                "id": "s-bad-regex",
                "from_path": "[unclosed",
                "to_path": "/ok",
                "is_regex": true,
                "is_active": true
            },
            {
                "id": "s-evil",
                "from_path": "/evil-regex/(.*)",
                "to_path": "https://attacker.invalid/$1",
                "is_regex": true,
                "is_active": true
            }
        ]"#;

        let snake_rules = parse_redirect_rules_json(plain_payload, &allowed).unwrap();
        assert_eq!(snake_rules.len(), 1);
        assert_eq!(snake_rules[0].id, "s-1");
        assert_eq!(snake_rules[0].from_path, "/old-snake");
        assert_eq!(snake_rules[0].to_path, "/new-snake");
        assert_eq!(snake_rules[0].status_code, 308);
        assert!(!snake_rules[0].is_regex);

        // Non-array / non-envelope rejected
        assert!(parse_redirect_rules_json(r#"{"error":"boom"}"#, &allowed).is_err());
        assert!(parse_redirect_rules_json("not json", &allowed).is_err());
    }

    #[tokio::test]
    async fn startup_refresh_swaps_bootstrap_to_live_and_failed_refresh_fails_open() {
        let srv = MockServer::start().await;

        // First call succeeds with live OData rules
        Mock::given(method("GET"))
            .and(path("/homepage/redirectsActive"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{
                    "@odata.context": "$metadata#redirectsActive",
                    "value": [
                        {
                            "id": "live-abap",
                            "fromPath": "/abap",
                            "toPath": "/topics/abap-platform/",
                            "statusCode": 301,
                            "isPattern": false,
                            "isActive": true
                        },
                        {
                            "id": "live-bad-regex",
                            "fromPath": "(unclosed",
                            "toPath": "/ignored",
                            "statusCode": 301,
                            "isPattern": true,
                            "isActive": true
                        }
                    ]
                }"#,
            ))
            .up_to_n_times(1)
            .expect(1)
            .mount(&srv)
            .await;

        // Second call fails with HTTP 503 — must fail-open and preserve live rules!
        Mock::given(method("GET"))
            .and(path("/homepage/redirectsActive"))
            .respond_with(ResponseTemplate::new(503).set_body_string("temporarily unavailable"))
            .expect(1)
            .mount(&srv)
            .await;

        let bootstrap = vec![RedirectRule {
            id: "b1".into(),
            from_path: "/tutorial-navigator.html".into(),
            to_path: "/tutorial-navigator/".into(),
            status_code: 301,
            is_regex: false,
        }];

        let cfg = DynamicRedirectConfig::new(format!("{}/homepage/redirectsActive", srv.uri()))
            .with_bootstrap_rules(bootstrap);

        let dyn_redirects = DynamicRedirects::new(cfg, StaticDirIndex::default()).unwrap();

        // Before refresh: bootstrap rule works, live rule is absent
        assert!(!dyn_redirects.has_loaded_live());
        let b_hit = dyn_redirects.resolve("/tutorial-navigator.html").unwrap();
        assert_eq!(b_hit.id.as_deref(), Some("b1"));
        assert_eq!(b_hit.location, "/tutorial-navigator/");
        assert!(dyn_redirects.resolve("/abap").is_none());

        // Live refresh swaps from bootstrap to live table while preserving pre-reload hit counts!
        let loaded = dyn_redirects.refresh_once().await.unwrap();
        assert_eq!(loaded, 1);
        assert!(dyn_redirects.has_loaded_live());

        let live_hit = dyn_redirects.resolve("/abap").unwrap();
        assert_eq!(live_hit.id.as_deref(), Some("live-abap"));
        assert_eq!(live_hit.location, "/topics/abap-platform/");
        assert!(dyn_redirects.resolve("/tutorial-navigator.html").is_none());

        // Failed subsequent refresh returns Err AND preserves live rules (fail-open!)
        assert!(dyn_redirects.refresh_once().await.is_err());
        let still_live = dyn_redirects.resolve("/abap").unwrap();
        assert_eq!(still_live.location, "/topics/abap-platform/");

        // Shared HitCounter preserved both pre-reload `b1` (1 hit) and post-reload `live-abap` (2 hits)
        let drained = dyn_redirects.hits().drain_hits();
        assert_eq!(drained.get("b1"), Some(&1));
        assert_eq!(drained.get("live-abap"), Some(&2));
    }

    #[tokio::test]
    async fn flush_hits_skips_http_when_empty_and_posts_batched_json_when_non_empty() {
        let srv = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/homepage/recordRedirectHits"))
            .and(body_json(serde_json::json!({
                "hits": [
                    { "id": "r-a", "count": 2 },
                    { "id": "r-b", "count": 1 }
                ]
            })))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&srv)
            .await;

        let cfg = DynamicRedirectConfig::new(format!("{}/homepage/redirectsActive", srv.uri()))
            .with_hits_url(format!("{}/homepage/recordRedirectHits", srv.uri()))
            .with_bootstrap_rules(vec![
                RedirectRule {
                    id: "r-a".into(),
                    from_path: "/a".into(),
                    to_path: "/target-a".into(),
                    status_code: 301,
                    is_regex: false,
                },
                RedirectRule {
                    id: "r-b".into(),
                    from_path: "/b".into(),
                    to_path: "/target-b".into(),
                    status_code: 302,
                    is_regex: false,
                },
            ]);

        let dyn_redirects = DynamicRedirects::new(cfg, StaticDirIndex::default()).unwrap();

        // No hits yet -> skips HTTP call entirely (mock expects 1 POST total, not 2)
        assert_eq!(dyn_redirects.flush_hits_once().await.unwrap(), 0);

        assert!(dyn_redirects.resolve("/a").is_some());
        assert!(dyn_redirects.resolve("/a").is_some());
        assert!(dyn_redirects.resolve("/b").is_some());

        assert_eq!(dyn_redirects.flush_hits_once().await.unwrap(), 2);
        // Drained; second flush skips HTTP again
        assert_eq!(dyn_redirects.flush_hits_once().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn background_tasks_run_startup_refresh_and_final_flush_on_shutdown() {
        let srv = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/homepage/redirectsActive"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"[{"id":"bg-1","fromPath":"/bg-old","toPath":"/bg-new","statusCode":301,"isPattern":false,"isActive":true}]"#,
            ))
            .expect(1..)
            .mount(&srv)
            .await;

        Mock::given(method("POST"))
            .and(path("/homepage/recordRedirectHits"))
            .and(body_json(serde_json::json!({
                "hits": [{ "id": "bg-1", "count": 1 }]
            })))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&srv)
            .await;

        let cfg = DynamicRedirectConfig::new(format!("{}/homepage/redirectsActive", srv.uri()))
            .with_hits_url(format!("{}/homepage/recordRedirectHits", srv.uri()))
            .with_refresh_interval(Duration::from_secs(3600))
            .with_hits_flush_interval(Duration::from_secs(3600));

        let dyn_redirects = DynamicRedirects::new(cfg, StaticDirIndex::default()).unwrap();
        let handles = dyn_redirects.spawn_background_tasks();

        // Wait briefly for immediate startup refresh to finish
        for _ in 0..50 {
            if dyn_redirects.has_loaded_live() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(dyn_redirects.has_loaded_live());

        let hit = dyn_redirects.resolve("/bg-old").unwrap();
        assert_eq!(hit.location, "/bg-new");

        // Graceful shutdown cancels both loops and performs final best-effort hit flush!
        handles.shutdown().await;
        assert!(dyn_redirects.hits().drain_hits().is_empty());
    }
}
