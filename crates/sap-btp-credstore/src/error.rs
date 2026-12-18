//! Error types for `sap-btp-credstore`.

use thiserror::Error;

/// Errors returned by [`crate::CredStoreClient`] and JWE helpers.
#[derive(Debug, Error)]
pub enum CredStoreError {
    /// Invalid Credential Store binding or client configuration.
    #[error("invalid Credential Store configuration: {0}")]
    Config(String),

    /// Invalid namespace, alias, or write value rejected by strict validation.
    #[error("Credential Store validation error: {0}")]
    Validation(String),

    /// JWE key parsing, encryption, or decryption error.
    #[error("JWE cryptographic error: {0}")]
    Jwe(String),

    /// JWE protected header violated the strict algorithm allowlist (`RSA-OAEP-256` + `A256GCM`).
    #[error(
        "unsupported JWE algorithm/encoding (alg={alg:?}, enc={enc:?}); only RSA-OAEP-256 + A256GCM is permitted"
    )]
    UnsupportedAlgorithm {
        /// The `alg` value found in the JWE protected header.
        alg: String,
        /// The `enc` value found in the JWE protected header.
        enc: String,
    },

    /// Network or TLS transport failure calling the Credential Store API.
    #[error("Credential Store HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    /// Non-2xx response returned by the Credential Store REST API.
    #[error("Credential Store API returned HTTP {status}: {body}")]
    Api {
        /// HTTP status code.
        status: u16,
        /// Truncated response body for diagnostics.
        body: String,
    },

    /// JSON serialization or deserialization failure.
    #[error("Credential Store JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Invalid Credential Store base URL.
    #[error("invalid Credential Store URL: {0}")]
    Url(#[from] url::ParseError),
}

/// Convenience result alias for `sap-btp-credstore`.
pub type Result<T> = std::result::Result<T, CredStoreError>;
