//! Error types for `sap-xs-router`.

use std::path::PathBuf;
use std::process::ExitStatus;

use thiserror::Error;

/// Errors returned by `sap-xs-router` operations.
#[derive(Debug, Error)]
pub enum XsRouterError {
    /// Failed to read or parse `xs-app.json`.
    #[error("failed to parse xs-app.json: {0}")]
    ConfigJson(#[from] serde_json::Error),

    /// I/O error reading config, static files, or spawning child processes.
    #[error("I/O error ({context}): {source}")]
    Io {
        /// Human-readable operation context.
        context: String,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Invalid regular expression in `xs-app.json` route `source`.
    #[error("invalid regex in xs-app.json route #{index} ({pattern:?}): {source}")]
    InvalidRouteRegex {
        /// Zero-based route index in `xs-app.json`.
        index: usize,
        /// Raw `source` pattern.
        pattern: String,
        /// Regex compiler error.
        #[source]
        source: regex::Error,
    },

    /// Invalid regular expression in a redirect rule.
    #[error("invalid redirect regex for rule {id:?} ({pattern:?}): {source}")]
    InvalidRedirectRegex {
        /// Redirect rule identifier.
        id: String,
        /// Raw pattern string.
        pattern: String,
        /// Regex compiler error.
        #[source]
        source: regex::Error,
    },

    /// Invalid HTTP header name or value in configuration.
    #[error("invalid header {name:?}: {reason}")]
    InvalidHeader {
        /// Header name.
        name: String,
        /// Reason the header could not be parsed.
        reason: String,
    },

    /// Failed to build the underlying HTTP client or OAuth transport.
    #[error("HTTP client configuration error: {0}")]
    HttpClient(#[from] sap_btp_oauth::OAuthError),

    /// Invalid upstream destination URL.
    #[error("invalid destination URL {url:?}: {source}")]
    InvalidUrl {
        /// Raw URL string.
        url: String,
        /// URL parser error.
        #[source]
        source: url::ParseError,
    },

    /// Upstream HTTP proxy transport failure.
    #[error("upstream proxy error: {0}")]
    ProxyTransport(String),

    /// Attempted path traversal outside the configured `localDir`.
    #[error("path traversal rejected for path: {0}")]
    PathTraversal(String),

    /// Static file does not exist.
    #[error("static asset not found: {0}")]
    NotFound(PathBuf),

    /// Invalid supervisor configuration (e.g., empty command).
    #[error("invalid supervisor configuration: {0}")]
    SupervisorConfig(String),

    /// Supervised Node child exited before becoming ready.
    #[error("supervised Node process exited prematurely with status {status}")]
    SupervisorEarlyExit {
        /// Exit status reported by the OS.
        status: ExitStatus,
    },

    /// Supervised Node child did not open its internal port before the deadline.
    #[error("supervised Node process did not become ready on port {port} within {timeout:?}")]
    SupervisorReadinessTimeout {
        /// Internal loopback port polled.
        port: u16,
        /// Configured readiness timeout.
        timeout: std::time::Duration,
    },

    /// Failed to fetch or parse dynamic redirect rules from upstream.
    #[error("dynamic redirect refresh failed: {0}")]
    RedirectRefresh(String),

    /// Failed to flush redirect hit-counter batch to upstream.
    #[error("redirect hit-counter flush failed: {0}")]
    RedirectHitFlush(String),

    /// Invalid declarative router configuration (e.g. passthrough proxy or stateless route).
    #[error("invalid router configuration: {0}")]
    InvalidConfig(String),
}

/// Convenience result alias for `sap-xs-router`.
pub type Result<T> = std::result::Result<T, XsRouterError>;
