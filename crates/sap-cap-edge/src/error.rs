//! Error types for `sap-cap-edge`.

use thiserror::Error;

/// Convenience result alias for `sap-cap-edge`.
pub type Result<T> = std::result::Result<T, CapEdgeError>;

/// Errors produced by CAP edge configuration, HANA BLOB reads, decompression,
/// upstream proxying, or child process supervision.
#[derive(Debug, Error)]
pub enum CapEdgeError {
    /// Invalid or incomplete edge configuration.
    #[error("invalid CAP edge configuration: {0}")]
    Config(String),

    /// Filesystem or process I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// TOML configuration parsing error.
    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),

    /// Unsafe or malformed SQL table/column identifier.
    #[error("invalid SQL {kind} identifier {value:?}")]
    InvalidSqlIdentifier {
        /// Identifier role (e.g. `"table"`, `"key_column"`).
        kind: &'static str,
        /// Rejected identifier value.
        value: String,
    },

    /// SAP HANA connection pool error.
    #[error("SAP HANA pool error: {0}")]
    HanaPool(#[from] sap_hdbhelper_pool::HanaPoolError),

    /// SAP HANA driver/helper error.
    #[error("SAP HANA query error: {0}")]
    Hdb(#[from] sap_hdbhelper_pool::hdbconnect_async::HdbError),

    /// Underlying database error not covered by `HdbHelperError`.
    #[error("database error: {0}")]
    Database(String),

    /// Failed to gunzip a stored BLOB payload for a non-gzip client.
    #[error("failed to decompress gzip BLOB: {0}")]
    Decompress(String),

    /// Reverse proxy upstream error.
    #[error("CAP upstream proxy error: {0}")]
    Upstream(String),

    /// CAP child process supervision error.
    #[error("CAP supervisor error: {0}")]
    Supervisor(String),
}
