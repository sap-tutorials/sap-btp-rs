//! Error types for `sap-btp-destination`.

use thiserror::Error;

/// Errors returned when resolving or applying SAP BTP destinations.
#[derive(Debug, Error)]
pub enum DestinationError {
    /// No destination with the requested name was found in the configured sources.
    #[error("destination not found: {0}")]
    NotFound(String),

    /// Missing or invalid Destination Service configuration / binding.
    #[error("invalid destination client configuration: {0}")]
    Config(String),

    /// OAuth2 token acquisition failed while authenticating to the Destination Service.
    #[error("destination OAuth2 error: {0}")]
    OAuth(#[from] sap_btp_oauth::OAuthError),

    /// HTTP transport error calling the Destination Service REST API.
    #[error("destination HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    /// Non-2xx response returned by the BTP Destination Service REST API.
    #[error("destination service returned HTTP {status}: {body}")]
    ServiceError {
        /// HTTP status code returned by the Destination Service.
        status: u16,
        /// Truncated response body for diagnostics.
        body: String,
    },

    /// Invalid Destination Service URI.
    #[error("invalid destination service URL: {0}")]
    Url(#[from] url::ParseError),

    /// Malformed or incomplete destination payload returned by the service.
    #[error("failed to parse destination response: {0}")]
    Parse(String),
}

/// Convenience result alias for `sap-btp-destination`.
pub type Result<T> = std::result::Result<T, DestinationError>;
