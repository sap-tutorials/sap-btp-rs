//! Error types for `sap-hdbhelper-pool`.

use thiserror::Error;

/// Errors returned by [`crate::HanaPool`].
#[derive(Debug, Error)]
pub enum HanaPoolError {
    /// Failed to resolve a SAP HANA service binding from the BTP environment.
    #[error("failed to resolve HANA binding from BTP environment: {0}")]
    Env(#[from] sap_btp_env::EnvError),

    /// Underlying `hdbconnect_async` SAP HANA driver error.
    #[error("HANA driver error: {0}")]
    Hdb(#[from] hdbconnect_async::HdbError),

    /// Failed to construct the `deadpool` pool.
    #[error("failed to build HANA connection pool: {0}")]
    Build(#[from] deadpool::managed::BuildError),

    /// Failed to check out a connection from the pool (timeout, closed, or backend failure).
    #[error("failed to acquire pooled HANA connection: {0}")]
    Pool(#[from] deadpool::managed::PoolError<hdbconnect_async::HdbError>),

    /// Invalid pool or connection configuration.
    #[error("invalid HANA pool configuration: {0}")]
    Config(String),
}

/// Convenience result alias using [`HanaPoolError`].
pub type Result<T> = std::result::Result<T, HanaPoolError>;
