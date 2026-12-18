//! Error types for `sap-btp-connectivity`.

use std::time::Duration;

use thiserror::Error;

/// Errors returned by `sap-btp-connectivity`.
#[derive(Debug, Error)]
pub enum ConnectivityError {
    /// Missing or invalid Connectivity Service binding configuration.
    #[error("invalid connectivity configuration: {0}")]
    Config(String),

    /// OAuth2 token acquisition failed.
    #[error("connectivity OAuth2 error: {0}")]
    OAuth(#[from] sap_btp_oauth::OAuthError),

    /// HTTP client or proxy configuration error.
    #[error("connectivity HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// Invalid HTTP header value in connectivity headers.
    #[error("invalid connectivity header value: {0}")]
    InvalidHeader(String),

    /// Underlying TCP transport I/O failure.
    #[error("connectivity TCP I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// TCP connect or SOCKS5 handshake exceeded the configured timeout.
    #[error("connectivity tunnel timed out after {0:?}")]
    Timeout(Duration),

    /// Malformed or unexpected SOCKS5 protocol framing from the Cloud Connector proxy.
    #[error("SOCKS5 protocol error: {0}")]
    Socks5Protocol(String),

    /// SAP Cloud Connector custom authentication method `0x80` rejected the credentials.
    #[error("SAP Cloud Connector SOCKS5 authentication failed with status 0x{status:02x}")]
    Socks5AuthFailed {
        /// Status byte returned by the SAP `0x80` sub-negotiation.
        status: u8,
    },

    /// SOCKS5 CONNECT command returned a non-zero reply code.
    #[error("SOCKS5 CONNECT failed with reply code 0x{code:02x}: {message}")]
    Socks5ConnectFailed {
        /// RFC 1928 reply code (`REP`).
        code: u8,
        /// Human-readable description of the reply code.
        message: &'static str,
    },
}

/// Convenience result alias for `sap-btp-connectivity`.
pub type Result<T> = std::result::Result<T, ConnectivityError>;
