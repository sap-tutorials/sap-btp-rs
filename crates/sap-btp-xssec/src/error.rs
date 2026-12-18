//! Error types and HTTP response mapping for `sap-btp-xssec`.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use thiserror::Error;

/// Errors returned by `sap-btp-xssec` JWT validation and Axum authorization middleware.
#[derive(Debug, Error)]
pub enum XssecError {
    /// Invalid validator or binding configuration (e.g. neither XSUAA nor IAS configured).
    #[error("invalid xssec configuration: {0}")]
    Config(String),

    /// Authentication failed (missing/malformed bearer token, untrusted `jku`/`iss`,
    /// disallowed algorithm, invalid signature, expired/not-yet-valid token, or audience mismatch).
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Authenticated principal lacks a required scope or permission.
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Upstream JWKS or OIDC discovery document fetch/parse failed.
    #[error("failed to fetch JWKS / OIDC metadata: {0}")]
    JwksFetch(String),

    /// Error loading service bindings from [`sap_btp_env::BtpEnvironment`].
    #[error("environment binding error: {0}")]
    Env(#[from] sap_btp_env::EnvError),
}

impl XssecError {
    /// Returns `true` if this error represents an HTTP 401 Unauthorized failure.
    #[must_use]
    pub fn is_unauthorized(&self) -> bool {
        matches!(self, Self::Unauthorized(_))
    }

    /// Returns `true` if this error represents an HTTP 403 Forbidden failure.
    #[must_use]
    pub fn is_forbidden(&self) -> bool {
        matches!(self, Self::Forbidden(_))
    }
}

/// Convenience result alias for `sap-btp-xssec`.
pub type Result<T> = std::result::Result<T, XssecError>;

impl IntoResponse for XssecError {
    fn into_response(self) -> Response {
        let (status, code, include_www_auth) = match &self {
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized", true),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden", false),
            Self::JwksFetch(_) => (StatusCode::SERVICE_UNAVAILABLE, "jwks_unavailable", false),
            Self::Config(_) | Self::Env(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "auth_config_error",
                false,
            ),
        };

        let body = Json(json!({
            "error": code,
            "message": self.to_string(),
        }));

        let mut response = (status, body).into_response();
        if include_www_auth {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}
