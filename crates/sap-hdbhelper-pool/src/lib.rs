//! Pure-async SAP HANA Cloud connection pool built on `hdbconnect_async` and `deadpool::managed`.
//!
//! Uses `hdbconnect_async` without unifying `hdbconnect`'s `sync` feature so that
//! `PreparedStatement` and streaming `BLob` result-set drops always execute the async path cleanly.

pub mod error;

use std::time::Duration;

use deadpool::Runtime;
use deadpool::managed::{Manager, Metrics, Object, Pool, RecycleError, RecycleResult};
use hdbconnect_async::{ConnectParams, Connection, HdbError, ServerCerts};
use sap_btp_env::{BtpEnvironment, HanaCredentials, SecretString, ensure_rustls_ring_provider};
use serde::Serialize;

pub use error::{HanaPoolError, Result};
pub use hdbconnect_async;

/// Default SAP HANA Cloud SQL port (`443`).
pub const DEFAULT_PORT: u16 = 443;

/// Default maximum number of concurrent SAP HANA connections in a [`HanaPool`].
pub const DEFAULT_MAX_SIZE: usize = 16;

/// Checked-out pooled SAP HANA connection handle that dereferences to [`AsyncHanaConn`].
pub type PooledHana = Object<HanaManager>;

/// Explicit SAP HANA connection parameters for [`HanaPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionConfig {
    /// HANA host name or IP address.
    pub host: String,
    /// HANA SQL port (defaults to `443`).
    pub port: u16,
    /// Database user name.
    pub user: String,
    /// Database user password (redacted in `Debug`, zeroized on drop).
    pub password: SecretString,
    /// Optional default schema to activate via `SET SCHEMA` after connecting.
    pub schema: String,
    /// Enable TLS encryption (`true` for SAP HANA Cloud).
    pub encrypt: bool,
    /// Optional PEM-encoded server CA certificate from service credentials.
    pub certificate: Option<String>,
    /// Validate server TLS certificate when `encrypt` is `true` (defaults to `true`).
    pub validate_certificate: bool,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: DEFAULT_PORT,
            user: String::new(),
            password: SecretString::default(),
            schema: String::new(),
            encrypt: true,
            certificate: None,
            validate_certificate: true,
        }
    }
}

impl ConnectionConfig {
    /// Build `hdbconnect_async::ConnectParams` from this configuration.
    pub fn to_connect_params(&self) -> Result<ConnectParams> {
        if self.host.trim().is_empty() {
            return Err(HanaPoolError::Config(
                "HANA connection host must not be empty".into(),
            ));
        }
        let mut builder = ConnectParams::builder();
        builder
            .hostname(&self.host)
            .port(self.port)
            .dbuser(&self.user)
            .password(self.password.expose());

        if self.encrypt {
            ensure_rustls_ring_provider();
            if self.validate_certificate {
                if let Some(cert) = &self.certificate
                    && !cert.trim().is_empty()
                {
                    builder.tls_with(ServerCerts::Direct(cert.clone()));
                }
                builder.tls_with(ServerCerts::RootCertificates);
            } else {
                builder.tls_without_server_verification();
            }
        }

        Ok(builder.build()?)
    }
}

/// Thin async SAP HANA connection wrapper managed by [`HanaPool`].
#[derive(Debug)]
pub struct AsyncHanaConn {
    conn: Connection,
    schema: String,
}

impl AsyncHanaConn {
    /// Borrow the underlying [`hdbconnect_async::Connection`].
    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Return the configured default schema (may be empty).
    #[must_use]
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// Verify that the database connection is alive (`SELECT 1 FROM DUMMY`).
    pub async fn ping(&self) -> bool {
        match self.conn.query("SELECT 1 FROM DUMMY").await {
            Ok(rs) => rs.try_into::<i32>().await.is_ok(),
            Err(_) => false,
        }
    }
}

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
}

impl Default for HanaPoolConfig {
    fn default() -> Self {
        Self {
            max_size: DEFAULT_MAX_SIZE,
            wait_timeout: Some(Duration::from_secs(30)),
            create_timeout: Some(Duration::from_secs(15)),
            recycle_timeout: Some(Duration::from_secs(5)),
            validate_on_recycle: true,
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

/// Convert [`sap_btp_env::HanaCredentials`] into a [`ConnectionConfig`].
///
/// Defaults port `0` to `443` and enables TLS automatically for SAP HANA Cloud bindings via
/// [`HanaCredentials::effective_encrypt`].
#[must_use]
pub fn credentials_to_connection_config(creds: &HanaCredentials) -> ConnectionConfig {
    let port = if creds.port == 0 {
        DEFAULT_PORT
    } else {
        creds.port
    };
    ConnectionConfig {
        host: creds.host.clone(),
        port,
        user: creds.user.clone(),
        password: creds.password.clone(),
        schema: creds.schema.clone(),
        encrypt: creds.effective_encrypt(),
        certificate: creds.certificate.clone(),
        validate_certificate: creds.ssl_validate_certificate,
    }
}

/// `deadpool::managed::Manager` implementation for pure-async SAP HANA connections.
#[derive(Debug, Clone)]
pub struct HanaManager {
    config: ConnectionConfig,
    validate_on_recycle: bool,
}

impl HanaManager {
    /// Create a new [`HanaManager`] with explicit connection config and recycle validation toggle.
    #[must_use]
    pub fn new(config: ConnectionConfig, validate_on_recycle: bool) -> Self {
        Self {
            config,
            validate_on_recycle,
        }
    }

    /// Borrow the underlying [`ConnectionConfig`].
    #[must_use]
    pub fn config(&self) -> &ConnectionConfig {
        &self.config
    }

    /// Return whether connections are pinged during recycle.
    #[must_use]
    pub fn validate_on_recycle(&self) -> bool {
        self.validate_on_recycle
    }
}

impl Manager for HanaManager {
    type Type = AsyncHanaConn;
    type Error = HdbError;

    async fn create(&self) -> std::result::Result<Self::Type, Self::Error> {
        tracing::debug!(
            host = %self.config.host,
            port = self.config.port,
            schema = %self.config.schema,
            "opening new pooled pure-async SAP HANA connection"
        );
        let params = self
            .config
            .to_connect_params()
            .map_err(|e| HdbError::Usage(e.to_string().into()))?;
        let conn = Connection::new(params).await?;
        if !self.config.schema.trim().is_empty() {
            let quoted = format!("\"{}\"", self.config.schema.replace('"', "\"\""));
            conn.exec(&format!("SET SCHEMA {quoted}")).await?;
        }
        Ok(AsyncHanaConn {
            conn,
            schema: self.config.schema.clone(),
        })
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

/// Ergonomic pure-async SAP HANA connection pool backed by `deadpool::managed`.
#[derive(Clone)]
pub struct HanaPool {
    pool: Pool<HanaManager>,
}

impl HanaPool {
    /// Build a [`HanaPool`] from an explicit [`ConnectionConfig`] and [`HanaPoolConfig`].
    pub fn from_config(config: ConnectionConfig, pool_config: HanaPoolConfig) -> Result<Self> {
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

        let manager = HanaManager::new(config, pool_config.validate_on_recycle);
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

    /// Check out a pooled SAP HANA connection (`PooledHana`, dereferencing to [`AsyncHanaConn`]).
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
        assert_eq!(cfg.password.expose(), "s3cr3t");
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
        assert_eq!(cfg.port, DEFAULT_PORT);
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
        let valid = ConnectionConfig {
            host: "hana.example.internal".into(),
            ..ConnectionConfig::default()
        };
        let err = HanaPool::from_config(valid, HanaPoolConfig::new().with_max_size(0))
            .err()
            .expect("zero max_size should fail");
        assert!(matches!(err, HanaPoolError::Config(_)));

        let empty_host = ConnectionConfig::default();
        let err = HanaPool::from_config(empty_host, HanaPoolConfig::default())
            .err()
            .expect("empty host should fail");
        assert!(matches!(err, HanaPoolError::Config(_)));
    }
}
