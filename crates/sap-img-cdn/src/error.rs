//! Error types and HTTP status mapping for `sap-img-cdn`.

use http::StatusCode;
use thiserror::Error;

/// Errors returned by the `sap-img-cdn` pipeline.
#[derive(Debug, Error)]
pub enum ImgCdnError {
    /// Invalid configuration (e.g. malformed `store_origin_base_url` or TLS client init error).
    #[error("invalid img-cdn configuration: {0}")]
    Config(String),

    /// Missing or syntactically invalid `u` URL query parameter.
    #[error("invalid image URL: {0}")]
    InvalidUrl(String),

    /// Request blocked by SSRF policy (disallowed scheme, host not in allowlist, or private IP).
    #[error("SSRF policy blocked image request: {0}")]
    SsrfBlocked(String),

    /// Upstream attempted an HTTP 3xx redirect, which is unconditionally disabled to prevent SSRF pivots.
    #[error("upstream redirect blocked (HTTP {0})")]
    RedirectBlocked(u16),

    /// Upstream returned a non-image or disallowed `Content-Type`.
    #[error("unsupported image media type: {0}")]
    UnsupportedMediaType(String),

    /// Upstream response body exceeded `max_body_bytes`.
    #[error("image body exceeds maximum allowed size of {max_bytes} bytes")]
    BodyTooLarge {
        /// Configured byte limit.
        max_bytes: usize,
    },

    /// Decoded image dimensions exceeded `max_pixels` (pixel-bomb defense).
    #[error("image dimensions {width}x{height} exceed maximum pixel budget of {max_pixels}")]
    PixelLimitExceeded {
        /// Image width in pixels.
        width: u32,
        /// Image height in pixels.
        height: u32,
        /// Configured maximum total pixel count (`width * height`).
        max_pixels: u64,
    },

    /// Pre-cache media authorization endpoint returned a non-200 HTTP status or denied access.
    #[error("media authorization returned HTTP {0}")]
    AuthorizeStatus(u16),

    /// Pre-cache media authorization call failed (transport, timeout, or invalid JSON).
    #[error("media authorization failed: {0}")]
    AuthorizeFailed(String),

    /// Access requires redirecting to a configured private media channel prefix.
    #[error("image requires redirect to private channel '{channel}' ({prefix})")]
    PrivateChannelRedirect {
        /// Private channel name (e.g. `"qa"`, `"prerelease"`).
        channel: String,
        /// Configured redirect path prefix (e.g. `"/media-qa/img-cdn"`).
        prefix: String,
    },

    /// Upstream returned a non-2xx HTTP status.
    #[error("upstream returned HTTP {0}")]
    UpstreamStatus(u16),

    /// HTTP transport or timeout failure fetching from upstream.
    #[error("upstream HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    /// Image decoding, resizing, or encoding failure.
    #[error("image processing failed: {0}")]
    ImageProcessing(String),

    /// Cold download/processing concurrency or byte reservation timed out under load.
    #[error("media resource budget exhausted")]
    ResourceBudgetExhausted,

    /// Internal runtime error (e.g. blocking worker join failure).
    #[error("internal img-cdn error: {0}")]
    Internal(String),
}

impl ImgCdnError {
    /// Map this error to the HTTP status code returned by `/img-cdn`.
    #[must_use]
    pub fn http_status(&self) -> StatusCode {
        match self {
            Self::InvalidUrl(_) => StatusCode::BAD_REQUEST,
            Self::SsrfBlocked(_) | Self::RedirectBlocked(_) => StatusCode::FORBIDDEN,
            Self::UnsupportedMediaType(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::BodyTooLarge { .. } | Self::PixelLimitExceeded { .. } => {
                StatusCode::PAYLOAD_TOO_LARGE
            }
            Self::AuthorizeStatus(code) => match *code {
                401 => StatusCode::UNAUTHORIZED,
                403 => StatusCode::FORBIDDEN,
                404 => StatusCode::NOT_FOUND,
                413 => StatusCode::PAYLOAD_TOO_LARGE,
                _ => StatusCode::BAD_GATEWAY,
            },
            Self::AuthorizeFailed(_) => StatusCode::BAD_GATEWAY,
            Self::PrivateChannelRedirect { .. } => StatusCode::FOUND,
            Self::UpstreamStatus(code) => match *code {
                401 => StatusCode::UNAUTHORIZED,
                403 => StatusCode::FORBIDDEN,
                404 => StatusCode::NOT_FOUND,
                413 => StatusCode::PAYLOAD_TOO_LARGE,
                415 => StatusCode::UNSUPPORTED_MEDIA_TYPE,
                _ => StatusCode::BAD_GATEWAY,
            },
            Self::ResourceBudgetExhausted => StatusCode::SERVICE_UNAVAILABLE,
            Self::Http(_) | Self::ImageProcessing(_) => StatusCode::BAD_GATEWAY,
            Self::Config(_) | Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Client-safe plain-text error message (never leaks internal URLs, IPs, or secrets).
    #[must_use]
    pub fn client_message(&self) -> &'static str {
        match self {
            Self::InvalidUrl(_) => "Invalid image URL",
            Self::SsrfBlocked(_) | Self::RedirectBlocked(_) => "Forbidden image source",
            Self::UnsupportedMediaType(_) => "Unsupported image type",
            Self::BodyTooLarge { .. }
            | Self::PixelLimitExceeded { .. }
            | Self::AuthorizeStatus(413) => "Image too large",
            Self::AuthorizeStatus(401) => "Authentication required",
            Self::AuthorizeStatus(403) => "Forbidden image source",
            Self::AuthorizeStatus(404) => "Image not found",
            Self::AuthorizeStatus(_) | Self::AuthorizeFailed(_) => "Image unavailable",
            Self::PrivateChannelRedirect { .. } => "Redirecting to private media channel",
            Self::UpstreamStatus(401) => "Authentication required",
            Self::UpstreamStatus(403) => "Forbidden image source",
            Self::UpstreamStatus(404) => "Image not found",
            Self::UpstreamStatus(413) => "Image too large",
            Self::UpstreamStatus(415) => "Unsupported image type",
            Self::ResourceBudgetExhausted => "Image service busy",
            Self::UpstreamStatus(_) | Self::Http(_) | Self::ImageProcessing(_) => {
                "Image unavailable"
            }
            Self::Config(_) | Self::Internal(_) => "Internal image proxy error",
        }
    }
}

/// Convenience result alias for `sap-img-cdn`.
pub type Result<T> = std::result::Result<T, ImgCdnError>;
