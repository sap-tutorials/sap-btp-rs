//! Cross-instance cache-generation coherence (`tutorials-ims` `#1621`).
//!
//! Polls a shared generation token stored in SAP HANA (typically by CAP `cds-caching`
//! in `CDS_CACHING_CACHE` under key `content-cache-generation`) and calls
//! [`CapEdge::bump_generation`] whenever the observed token changes.
//!
//! Mirrors `packages/content/content-cache-coherence.js`: all read errors fail open
//! so a transient HANA hiccup never interrupts edge serving.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use sap_hdbhelper_pool::HanaPool;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::blob_store::{hdb_value_to_string, quote_sql_identifier, quote_table_identifier};
use crate::config::CoherenceConfig;
use crate::edge::CapEdge;
use crate::error::{CapEdgeError, Result};

/// Boxed future returned by [`GenerationSource::read_generation`].
pub type GenerationFuture<'a> = Pin<Box<dyn Future<Output = Result<Option<String>>> + Send + 'a>>;

/// Pluggable source for reading the shared cache-coherence generation token.
pub trait GenerationSource: Send + Sync {
    /// Read the active generation token, or `Ok(None)` if no token has been published yet.
    fn read_generation(&self) -> GenerationFuture<'_>;
}

/// SAP HANA [`GenerationSource`] backed by [`HanaPool`].
///
/// Executes a single `SELECT TOP 1 {value_column} FROM {table} WHERE {key_column} = '{generation_key}'`
/// with strict SQL identifier validation.
#[derive(Clone)]
pub struct HanaGenerationSource {
    pool: HanaPool,
    query_sql: String,
}

impl HanaGenerationSource {
    /// Construct a [`HanaGenerationSource`] from a [`HanaPool`] and [`CoherenceConfig`].
    ///
    /// Validates all SQL table/column identifiers eagerly before any query runs.
    pub fn new(pool: HanaPool, config: &CoherenceConfig) -> Result<Self> {
        let query_sql = Self::build_query_sql(config)?;
        Ok(Self { pool, query_sql })
    }

    /// Build and validate the single-row HANA generation query SQL for `config`.
    pub fn build_query_sql(config: &CoherenceConfig) -> Result<String> {
        config.validate()?;
        let q_table = quote_table_identifier("coherence.table", &config.table)?;
        let q_key = quote_sql_identifier("coherence.key_column", &config.key_column)?;
        let q_val = quote_sql_identifier("coherence.value_column", &config.value_column)?;

        if config.generation_key.contains('\0') {
            return Err(CapEdgeError::InvalidSqlIdentifier {
                kind: "coherence.generation_key",
                value: config.generation_key.clone(),
            });
        }
        let escaped_key = config.generation_key.replace('\'', "''");

        Ok(format!(
            "SELECT TOP 1 {q_val} FROM {q_table} WHERE {q_key} = '{escaped_key}'"
        ))
    }

    /// Borrow the underlying [`HanaPool`].
    #[must_use]
    pub fn pool(&self) -> &HanaPool {
        &self.pool
    }

    /// Return the pre-validated SQL statement used to poll the generation token.
    #[must_use]
    pub fn query_sql(&self) -> &str {
        &self.query_sql
    }
}

impl GenerationSource for HanaGenerationSource {
    fn read_generation(&self) -> GenerationFuture<'_> {
        Box::pin(async move {
            let conn = self.pool.get().await?;
            let mut rs = conn
                .connection()
                .query(&self.query_sql)
                .await
                .map_err(|e| CapEdgeError::Database(e.to_string()))?;

            let Some(row) = rs
                .next_row()
                .await
                .map_err(|e| CapEdgeError::Database(e.to_string()))?
            else {
                return Ok(None);
            };

            let mut iter = row.into_iter();
            let Some(val) = iter.next() else {
                return Ok(None);
            };

            let token = hdb_value_to_string(val).await?;
            drop(rs);
            Ok(token.filter(|s| !s.trim().is_empty()))
        })
    }
}

/// Background task polling a [`GenerationSource`] and bumping [`CapEdge`] generation on change.
#[derive(Debug)]
pub struct CoherencePoller {
    handle: JoinHandle<()>,
}

impl CoherencePoller {
    /// Spawn a background coherence poller task polling `source` every `poll_interval`.
    ///
    /// Remembers the last observed generation token (`last_seen: Option<String>`) and calls
    /// [`CapEdge::bump_generation`] whenever the observed non-empty token changes.
    /// Any error from `source` is logged at `warn` level and ignored (fail-open).
    #[must_use]
    pub fn spawn(
        edge: CapEdge,
        source: Arc<dyn GenerationSource>,
        poll_interval: Duration,
    ) -> Self {
        let effective_interval = if poll_interval.is_zero() {
            Duration::from_secs(1)
        } else {
            poll_interval
        };

        let handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(effective_interval);
            interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
            let mut last_seen: Option<String> = None;

            loop {
                interval.tick().await;
                Self::poll_once(&edge, source.as_ref(), &mut last_seen).await;
            }
        });

        Self { handle }
    }

    /// Execute a single fail-open coherence poll against `source`.
    ///
    /// Returns `true` if a new generation token was observed and [`CapEdge::bump_generation`]
    /// was invoked.
    pub async fn poll_once(
        edge: &CapEdge,
        source: &dyn GenerationSource,
        last_seen: &mut Option<String>,
    ) -> bool {
        match source.read_generation().await {
            Ok(Some(token)) if !token.trim().is_empty() => {
                if last_seen.as_deref() != Some(token.as_str()) {
                    tracing::info!(
                        previous = ?last_seen,
                        current = %token,
                        "shared cache generation changed; invalidating local CAP edge BLOB cache"
                    );
                    *last_seen = Some(token);
                    edge.bump_generation();
                    return true;
                }
                false
            }
            Ok(_) => false,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "cache coherence generation read failed (fail-open)"
                );
                false
            }
        }
    }

    /// Abort the background polling task.
    pub fn abort(&self) {
        self.handle.abort();
    }

    /// Return `true` if the background polling task has terminated.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }

    /// Consume the poller and return the underlying [`JoinHandle`].
    #[must_use]
    pub fn into_handle(self) -> JoinHandle<()> {
        self.handle
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use wiremock::MockServer;

    use super::*;
    use crate::config::CapEdgeConfig;
    use crate::proxy::CapUpstreamProxy;

    struct ScriptedGenerationSource {
        responses: Mutex<VecDeque<Result<Option<String>>>>,
    }

    impl ScriptedGenerationSource {
        fn new(responses: Vec<Result<Option<String>>>) -> Self {
            Self {
                responses: Mutex::new(VecDeque::from(responses)),
            }
        }
    }

    impl GenerationSource for ScriptedGenerationSource {
        fn read_generation(&self) -> GenerationFuture<'_> {
            let next = self
                .responses
                .lock()
                .ok()
                .and_then(|mut q| q.pop_front())
                .unwrap_or(Ok(None));
            Box::pin(async move { next })
        }
    }

    #[test]
    fn builds_validated_hana_generation_query() {
        let cfg = CoherenceConfig {
            enabled: true,
            table: "APP_SCHEMA.CDS_CACHING_CACHE".to_string(),
            key_column: "ID".to_string(),
            value_column: "VALUE".to_string(),
            generation_key: "content-cache-generation".to_string(),
            ..CoherenceConfig::default()
        };

        let sql = HanaGenerationSource::build_query_sql(&cfg).unwrap();
        assert_eq!(
            sql,
            "SELECT TOP 1 \"VALUE\" FROM \"APP_SCHEMA\".\"CDS_CACHING_CACHE\" WHERE \"ID\" = 'content-cache-generation'"
        );
    }

    #[test]
    fn rejects_invalid_coherence_sql_identifiers() {
        let cfg = CoherenceConfig {
            enabled: true,
            table: "CDS_CACHING_CACHE; DROP TABLE X--".to_string(),
            ..CoherenceConfig::default()
        };

        let err = HanaGenerationSource::build_query_sql(&cfg).unwrap_err();
        assert!(matches!(err, CapEdgeError::InvalidSqlIdentifier { .. }));
    }

    #[tokio::test]
    async fn poller_bumps_generation_on_token_change_and_fails_open_on_error() {
        let upstream = MockServer::start().await;
        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_upstream_only(CapEdgeConfig::default(), proxy).unwrap();
        assert_eq!(edge.generation(), 1);

        let source = ScriptedGenerationSource::new(vec![
            Ok(None),
            Ok(Some("1700000-10-1".to_string())),
            Ok(Some("1700000-10-1".to_string())),
            Err(CapEdgeError::Database("transient HANA disconnect".into())),
            Ok(Some("1700000-10-1".to_string())),
            Ok(Some("1700000-10-2".to_string())),
        ]);

        let mut last_seen = None;

        // 1. None -> no bump.
        assert!(!CoherencePoller::poll_once(&edge, &source, &mut last_seen).await);
        assert_eq!(edge.generation(), 1);
        assert_eq!(last_seen, None);

        // 2. First observed token -> bumps generation (1 -> 2).
        assert!(CoherencePoller::poll_once(&edge, &source, &mut last_seen).await);
        assert_eq!(edge.generation(), 2);
        assert_eq!(last_seen.as_deref(), Some("1700000-10-1"));

        // 3. Same token -> no bump.
        assert!(!CoherencePoller::poll_once(&edge, &source, &mut last_seen).await);
        assert_eq!(edge.generation(), 2);

        // 4. Error -> fails open, preserves last_seen, no bump.
        assert!(!CoherencePoller::poll_once(&edge, &source, &mut last_seen).await);
        assert_eq!(edge.generation(), 2);
        assert_eq!(last_seen.as_deref(), Some("1700000-10-1"));

        // 5. Same token after recovery -> still no bump.
        assert!(!CoherencePoller::poll_once(&edge, &source, &mut last_seen).await);
        assert_eq!(edge.generation(), 2);

        // 6. New token -> bumps generation (2 -> 3).
        assert!(CoherencePoller::poll_once(&edge, &source, &mut last_seen).await);
        assert_eq!(edge.generation(), 3);
        assert_eq!(last_seen.as_deref(), Some("1700000-10-2"));
    }

    #[tokio::test]
    async fn spawned_poller_detects_token_changes_asynchronously() {
        let upstream = MockServer::start().await;
        let proxy = CapUpstreamProxy::new(&upstream.uri()).unwrap();
        let edge = CapEdge::with_upstream_only(CapEdgeConfig::default(), proxy).unwrap();

        let source = Arc::new(ScriptedGenerationSource::new(vec![
            Err(CapEdgeError::Database("boot blip".into())),
            Ok(Some("gen-a".to_string())),
            Ok(Some("gen-a".to_string())),
            Ok(Some("gen-b".to_string())),
        ]));

        let poller = CoherencePoller::spawn(edge.clone(), source, Duration::from_millis(10));

        tokio::time::timeout(Duration::from_secs(2), async {
            while edge.generation() < 3 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("poller should observe both gen-a and gen-b");

        assert_eq!(edge.generation(), 3);
        poller.abort();
    }
}
