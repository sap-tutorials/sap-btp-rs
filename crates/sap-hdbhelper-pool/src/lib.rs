//! Pure-async SAP HANA Cloud connection pool wrapping [`hdbhelper::AsyncDb`] (`sap-hdbhelper-rs`
//! with `default-features = false, features = ["async"]`) via `deadpool::managed`.
//!
//! Features:
//! - Pure-async `hdbconnect_async` dependency tree (zero `hdbconnect/sync` feature unification)
//! - 2 MiB default LOB read chunk size (`set_lob_read_length`) so large HANA BLOBs transfer in a
//!   single network roundtrip
//! - Ergonomic construction from [`hdbhelper::ConnectionConfig`], [`sap_btp_env::BtpEnvironment`],
//!   or [`hdbhelper::EnvOptions`]
//! - Optional `SELECT 1 FROM DUMMY` ping validation on connection recycle

pub mod error;

use std::time::Duration;

use deadpool::Runtime;
use deadpool::managed::{Manager, Metrics, Object, Pool, RecycleError, RecycleResult};
use sap_btp_env::{BtpEnvironment, HanaCredentials, ensure_rustls_ring_provider};
use serde::Serialize;

pub use error::{HanaPoolError, Result};
pub use hdbhelper;
pub use hdbhelper::hdbconnect_async;

/// Default maximum number of concurrent SAP HANA connections in a [`HanaPool`].
pub const DEFAULT_MAX_SIZE: usize = 16;

/// Default LOB read chunk length (2 MiB) so typical compressed BLOBs transfer in 1 roundtrip.
pub const DEFAULT_LOB_READ_LENGTH: u32 = 2 * 1024 * 1024;

/// Checked-out pooled SAP HANA connection handle that dereferences to [`hdbhelper::AsyncDb`].
pub type PooledHana = Object<HanaManager>;

/// Configuration for [`HanaPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanaPoolConfig {
    /// Maximum number of concurrent HANA connections managed by the pool (default `16`).
    pub max_size: usize,
    /// Maximum time to wait for an available connection from the pool.
    pub wait_timeout: Option<Duration>,
    /// Maximum time allowed to establish a new HANA connection.
    pub create_timeout: Option<Duration>,
    /// Maximum time allowed to validate/recycle an idle HANA connection.
    pub recycle_timeout: Option<Duration>,
    /// Whether to run `conn.ping().await` (`SELECT 1 FROM DUMMY`) when recycling a connection (default `true`).
    pub validate_on_recycle: bool,
    /// LOB read chunk length in bytes configured on each pooled connection (default `2 MiB`).
    pub lob_read_length: u32,
}

impl Default for HanaPoolConfig {
    fn default() -> Self {
        Self {
            max_size: DEFAULT_MAX_SIZE,
            wait_timeout: Some(Duration::from_secs(30)),
            create_timeout: Some(Duration::from_secs(15)),
            recycle_timeout: Some(Duration::from_secs(5)),
            validate_on_recycle: true,
            lob_read_length: DEFAULT_LOB_READ_LENGTH,
        }
    }
}

impl HanaPoolConfig {
    /// Create a [`HanaPoolConfig`] with default settings (`max_size = 16`, `validate_on_recycle = true`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the maximum pool size.
    #[must_use]
    pub fn with_max_size(mut self, max_size: usize) -> Self {
        self.max_size = max_size;
        self
    }

    /// Set the checkout wait timeout.
    #[must_use]
    pub fn with_wait_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.wait_timeout = timeout;
        self
    }

    /// Set the connection creation timeout.
    #[must_use]
    pub fn with_create_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.create_timeout = timeout;
        self
    }

    /// Set the connection recycle/validation timeout.
    #[must_use]
    pub fn with_recycle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.recycle_timeout = timeout;
        self
    }

    /// Enable or disable `ping()` validation when recycling connections.
    #[must_use]
    pub fn with_validate_on_recycle(mut self, validate: bool) -> Self {
        self.validate_on_recycle = validate;
        self
    }

    /// Override the LOB read chunk length (in bytes) configured on each pooled connection.
    #[must_use]
    pub fn with_lob_read_length(mut self, bytes: u32) -> Self {
        self.lob_read_length = bytes;
        self
    }
}

/// Snapshot of runtime [`HanaPool`] utilization metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PoolStatus {
    /// Current total number of connections created by the pool (in-use + idle).
    pub size: usize,
    /// Number of idle connections immediately available for checkout.
    pub available: usize,
    /// Number of tasks currently waiting for a connection.
    pub waiting: usize,
    /// Configured maximum number of connections allowed in the pool.
    pub max_size: usize,
}

/// Convert [`sap_btp_env::HanaCredentials`] into a [`hdbhelper::ConnectionConfig`].
///
/// Defaults port `0` to `443` and enables TLS automatically for SAP HANA Cloud bindings via
/// [`HanaCredentials::effective_encrypt`].
#[must_use]
pub fn credentials_to_connection_config(creds: &HanaCredentials) -> hdbhelper::ConnectionConfig {
    let port = if creds.port == 0 {
        hdbhelper::DEFAULT_PORT
    } else {
        creds.port
    };
    hdbhelper::ConnectionConfig {
        host: creds.host.clone(),
        port,
        user: creds.user.clone(),
        password: creds.password.expose().to_string(),
        schema: creds.schema.clone(),
        encrypt: creds.effective_encrypt(),
        certificate: creds.certificate.clone(),
        validate_certificate: creds.ssl_validate_certificate,
    }
}

/// `deadpool::managed::Manager` implementation for pure-async [`hdbhelper::AsyncDb`] connections.
#[derive(Debug, Clone)]
pub struct HanaManager {
    config: hdbhelper::ConnectionConfig,
    validate_on_recycle: bool,
    lob_read_length: u32,
}

impl HanaManager {
    /// Create a new [`HanaManager`] with explicit connection config and recycle validation toggle.
    #[must_use]
    pub fn new(config: hdbhelper::ConnectionConfig, validate_on_recycle: bool) -> Self {
        Self {
            config,
            validate_on_recycle,
            lob_read_length: DEFAULT_LOB_READ_LENGTH,
        }
    }

    /// Configure the LOB read chunk length applied to newly opened connections.
    #[must_use]
    pub fn with_lob_read_length(mut self, bytes: u32) -> Self {
        self.lob_read_length = bytes;
        self
    }

    /// Borrow the underlying [`hdbhelper::ConnectionConfig`].
    #[must_use]
    pub fn config(&self) -> &hdbhelper::ConnectionConfig {
        &self.config
    }

    /// Return whether connections are pinged during recycle.
    #[must_use]
    pub fn validate_on_recycle(&self) -> bool {
        self.validate_on_recycle
    }
}

impl Manager for HanaManager {
    type Type = hdbhelper::AsyncDb;
    type Error = hdbhelper::HdbHelperError;

    async fn create(&self) -> std::result::Result<Self::Type, Self::Error> {
        tracing::debug!(
            host = %self.config.host,
            port = self.config.port,
            schema = %self.config.schema,
            lob_read_length = self.lob_read_length,
            "opening new pooled pure-async SAP HANA connection via sap-hdbhelper-rs"
        );
        let db = hdbhelper::async_open(&self.config).await?;
        if self.lob_read_length > 0 {
            db.connection()
                .set_lob_read_length(self.lob_read_length)
                .await;
        }
        Ok(db)
    }

    async fn recycle(
        &self,
        conn: &mut Self::Type,
        _metrics: &Metrics,
    ) -> RecycleResult<Self::Error> {
        if self.validate_on_recycle && !conn.ping().await {
            tracing::warn!("pooled SAP HANA connection failed ping on recycle; discarding");
            return Err(RecycleError::message("HANA connection ping failed"));
        }
        Ok(())
    }
}

/// Ergonomic pure-async SAP HANA connection pool backed by `deadpool::managed` and `sap-hdbhelper-rs`.
#[derive(Clone)]
pub struct HanaPool {
    pool: Pool<HanaManager>,
}

impl HanaPool {
    /// Build a [`HanaPool`] from an explicit [`hdbhelper::ConnectionConfig`] and [`HanaPoolConfig`].
    pub fn from_config(
        config: hdbhelper::ConnectionConfig,
        pool_config: HanaPoolConfig,
    ) -> Result<Self> {
        if pool_config.max_size == 0 {
            return Err(HanaPoolError::Config(
                "pool max_size must be greater than 0".into(),
            ));
        }
        if config.host.trim().is_empty() {
            return Err(HanaPoolError::Config(
                "HANA connection host must not be empty".into(),
            ));
        }

        ensure_rustls_ring_provider();

        let manager = HanaManager::new(config, pool_config.validate_on_recycle)
            .with_lob_read_length(pool_config.lob_read_length);
        let pool = Pool::builder(manager)
            .max_size(pool_config.max_size)
            .wait_timeout(pool_config.wait_timeout)
            .create_timeout(pool_config.create_timeout)
            .recycle_timeout(pool_config.recycle_timeout)
            .runtime(Runtime::Tokio1)
            .build()?;

        Ok(Self { pool })
    }

    /// Build a [`HanaPool`] from a resolved [`BtpEnvironment`] and optional HANA service instance name.
    pub fn from_btp_env(
        env: &BtpEnvironment,
        service_name: Option<&str>,
        pool_config: HanaPoolConfig,
    ) -> Result<Self> {
        let creds = env.hana(service_name)?;
        let config = credentials_to_connection_config(&creds);
        Self::from_config(config, pool_config)
    }

    /// Build a [`HanaPool`] using [`hdbhelper::load_config_from_env`] (`VCAP_SERVICES` / `default-env.json`).
    pub fn from_env(opts: hdbhelper::EnvOptions, pool_config: HanaPoolConfig) -> Result<Self> {
        let config = hdbhelper::load_config_from_env(&opts)?;
        Self::from_config(config, pool_config)
    }

    /// Check out a pooled SAP HANA connection (`PooledHana`, dereferencing to [`hdbhelper::AsyncDb`]).
    pub async fn get(&self) -> Result<PooledHana> {
        Ok(self.pool.get().await?)
    }

    /// Return current pool size and utilization metrics.
    #[must_use]
    pub fn status(&self) -> PoolStatus {
        let st = self.pool.status();
        PoolStatus {
            size: st.size,
            available: st.available,
            waiting: st.waiting,
            max_size: st.max_size,
        }
    }

    /// Acquire a connection from the pool and verify database connectivity via `SELECT 1 FROM DUMMY`.
    pub async fn ping(&self) -> bool {
        match self.get().await {
            Ok(conn) => conn.ping().await,
            Err(err) => {
                tracing::debug!(error = %err, "HANA pool ping failed to acquire connection");
                false
            }
        }
    }

    /// Borrow the underlying `deadpool::managed::Pool`.
    #[must_use]
    pub fn inner(&self) -> &Pool<HanaManager> {
        &self.pool
    }

    /// Close the pool, preventing new checkouts and dropping idle connections.
    pub fn close(&self) {
        self.pool.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sap_btp_env::SecretString;

    #[test]
    fn converts_hana_credentials_to_connection_config() {
        let creds = HanaCredentials {
            host: "hana.eu10.hanacloud.ondemand.com".into(),
            port: 443,
            user: "RT_USER".into(),
            password: SecretString::new("s3cr3t"),
            schema: "APP_SCHEMA".into(),
            encrypt: false,
            certificate: Some(
                "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----".into(),
            ),
            ssl_validate_certificate: true,
            hdi_user: None,
            hdi_password: None,
        };

        let cfg = credentials_to_connection_config(&creds);
        assert_eq!(cfg.host, "hana.eu10.hanacloud.ondemand.com");
        assert_eq!(cfg.port, 443);
        assert_eq!(cfg.user, "RT_USER");
        assert_eq!(cfg.password, "s3cr3t");
        assert_eq!(cfg.schema, "APP_SCHEMA");
        assert!(cfg.encrypt);
        assert!(cfg.validate_certificate);
        assert!(cfg.certificate.is_some());
    }

    #[test]
    fn defaults_zero_port_to_hana_cloud_port_443() {
        let creds = HanaCredentials {
            host: "hana.local".into(),
            port: 0,
            user: "U".into(),
            password: SecretString::new("P"),
            schema: String::new(),
            encrypt: false,
            certificate: None,
            ssl_validate_certificate: false,
            hdi_user: None,
            hdi_password: None,
        };
        let cfg = credentials_to_connection_config(&creds);
        assert_eq!(cfg.port, hdbhelper::DEFAULT_PORT);
        assert!(!cfg.validate_certificate);
    }

    #[test]
    fn constructs_pool_from_btp_env_and_reports_status() {
        let env = BtpEnvironment::from_vcap_json(
            r#"{
              "hana": [{
                "name": "tutorials-hana",
                "label": "hana",
                "plan": "hdi-shared",
                "tags": ["hana"],
                "credentials": {
                  "host": "hana.example.internal",
                  "port": "443",
                  "user": "RT_USER",
                  "password": "secret",
                  "schema": "TUTORIALS",
                  "encrypt": true
                }
              }]
            }"#,
        )
        .unwrap();

        let pool = HanaPool::from_btp_env(&env, None, HanaPoolConfig::new().with_max_size(8))
            .expect("build pool");
        let st = pool.status();
        assert_eq!(st.max_size, 8);
        assert_eq!(st.size, 0);
        assert_eq!(st.available, 0);
        assert_eq!(st.waiting, 0);
    }

    #[test]
    fn rejects_invalid_pool_or_connection_config() {
        let valid = hdbhelper::ConnectionConfig {
            host: "hana.example.internal".into(),
            ..hdbhelper::ConnectionConfig::default()
        };
        let err = HanaPool::from_config(valid, HanaPoolConfig::new().with_max_size(0))
            .err()
            .expect("zero max_size should fail");
        assert!(matches!(err, HanaPoolError::Config(_)));

        let empty_host = hdbhelper::ConnectionConfig::default();
        let err = HanaPool::from_config(empty_host, HanaPoolConfig::default())
            .err()
            .expect("empty host should fail");
        assert!(matches!(err, HanaPoolError::Config(_)));
    }
}
