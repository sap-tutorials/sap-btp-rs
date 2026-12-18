//! Error types for `sap-btp-observability`.

use thiserror::Error;

/// Errors returned by `sap-btp-observability`.
#[derive(Debug, Error)]
pub enum ObservabilityError {
    /// Invalid or incomplete observability configuration (e.g., missing OTLP binding fields).
    #[error("invalid observability configuration: {0}")]
    Config(String),

    /// Failed to install the global `tracing` subscriber (e.g., already initialized).
    #[error("failed to initialize tracing subscriber: {0}")]
    SubscriberInit(String),

    /// Invalid URL in an OTLP or dashboard endpoint binding.
    #[error("invalid observability endpoint URL: {0}")]
    InvalidUrl(#[from] url::ParseError),
}

/// Convenience result alias using [`ObservabilityError`].
pub type Result<T> = std::result::Result<T, ObservabilityError>;
