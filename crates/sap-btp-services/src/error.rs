//! Error types for `sap-btp-services`.

use thiserror::Error;

/// Errors returned by SAP BTP platform service clients.
#[derive(Debug, Error)]
pub enum ServiceError {
    /// Invalid or incomplete service binding configuration.
    #[error("invalid BTP service configuration: {0}")]
    Config(String),

    /// OAuth2 token acquisition failure.
    #[error("OAuth2 authentication error: {0}")]
    OAuth(#[from] sap_btp_oauth::OAuthError),

    /// Network, TLS, or HTTP serialization failure.
    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    /// Non-2xx response returned by a BTP service endpoint.
    #[error("SAP BTP {service} API returned HTTP {status}: {body}")]
    Api {
        /// Logical service name (e.g. `"audit-log"`, `"malware-scanner"`).
        service: &'static str,
        /// HTTP status code.
        status: u16,
        /// Truncated response body for diagnostics.
        body: String,
    },
}

/// Convenience result alias using [`ServiceError`].
pub type Result<T> = std::result::Result<T, ServiceError>;
