//! Error types for `sap-btp-env`.

use std::path::PathBuf;

use thiserror::Error;

/// Errors produced when loading or resolving SAP BTP environment bindings.
#[derive(Debug, Error)]
pub enum EnvError {
    /// No matching service binding was found for the given query.
    #[error("service binding not found: {0}")]
    ServiceNotFound(String),

    /// Multiple matching service bindings were found when an unambiguous single match was required.
    #[error("ambiguous service binding ({count} matches) for query: {query}")]
    AmbiguousService {
        /// Human-readable description of the query.
        query: String,
        /// Number of matched bindings.
        count: usize,
    },

    /// Failed to read a local environment or Kubernetes binding file.
    #[error("failed to read {path}: {source}")]
    Io {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to parse JSON from an environment variable or file.
    #[error("invalid JSON in {context}: {source}")]
    Json {
        /// Source label (e.g. `VCAP_SERVICES`, `destinations`).
        context: String,
        /// Underlying `serde_json` error.
        #[source]
        source: serde_json::Error,
    },

    /// A required credential field was missing or had an invalid format.
    #[error("invalid binding configuration: {0}")]
    InvalidConfig(String),
}

/// Convenience result alias for `sap-btp-env`.
pub type Result<T> = std::result::Result<T, EnvError>;
