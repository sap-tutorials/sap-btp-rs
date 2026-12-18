//! Axum & Tower middleware, layers, and request extractors for `sap-btp-xssec`.
//!
//! # One-line route protection
//!
//! ```no_run
//! use axum::{Router, routing::get};
//! use sap_btp_xssec::{AuthenticatedPrincipal, JwtValidator, XssecLayer};
//!
//! async fn admin(principal: AuthenticatedPrincipal) -> String {
//!     format!("Hello, {}!", principal.display_name())
//! }
//!
//! fn app(validator: JwtValidator) -> Router {
//!     Router::new()
//!         .route("/admin", get(admin))
//!         .layer(XssecLayer::new(validator).require_scope("$XSAPPNAME.Admin"))
//! }
//! ```

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::extract::{FromRef, FromRequestParts, Request, State};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tower::{Layer, Service};

use crate::error::{Result, XssecError};
use crate::principal::AuthenticatedPrincipal;
use crate::validator::JwtValidator;

/// Extract [`AuthenticatedPrincipal`] from request extensions populated by [`XssecLayer`] or
/// [`require_auth`].
impl<S> FromRequestParts<S> for AuthenticatedPrincipal
where
    S: Send + Sync,
{
    type Rejection = XssecError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self> {
        parts
            .extensions
            .get::<AuthenticatedPrincipal>()
            .cloned()
            .ok_or_else(|| {
                XssecError::Unauthorized(
                    "missing authenticated principal; apply XssecLayer or require_auth middleware"
                        .into(),
                )
            })
    }
}

/// Direct state-backed Axum extractor that validates the `Authorization: Bearer <jwt>` header
/// using a [`JwtValidator`] stored in router state (without requiring [`XssecLayer`]).
///
/// If [`XssecLayer`] or [`require_auth`] has already validated the request, the cached
/// [`AuthenticatedPrincipal`] in request extensions is reused without re-validating.
#[derive(Debug, Clone)]
pub struct XssecAuth(pub AuthenticatedPrincipal);

impl<S> FromRequestParts<S> for XssecAuth
where
    JwtValidator: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = XssecError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self> {
        if let Some(existing) = parts.extensions.get::<AuthenticatedPrincipal>() {
            return Ok(Self(existing.clone()));
        }

        let validator = JwtValidator::from_ref(state);
        let auth_header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| XssecError::Unauthorized("missing Authorization header".into()))?;

        let principal = validator.validate_authorization_header(auth_header).await?;
        parts.extensions.insert(principal.clone());
        Ok(Self(principal))
    }
}

/// Tower [`Layer`] that validates `Authorization: Bearer <jwt>` tokens, inserts
/// [`AuthenticatedPrincipal`] into request extensions, and optionally enforces a required scope.
#[derive(Clone, Debug)]
pub struct XssecLayer {
    validator: JwtValidator,
    required_scope: Option<String>,
}

impl XssecLayer {
    /// Create a new authentication layer backed by `validator`.
    #[must_use]
    pub fn new(validator: JwtValidator) -> Self {
        Self {
            validator,
            required_scope: None,
        }
    }

    /// Create a layer that authenticates requests AND enforces `scope`
    /// (accepts both full scopes and `$XSAPPNAME.<Scope>`).
    #[must_use]
    pub fn with_scope(validator: JwtValidator, scope: impl Into<String>) -> Self {
        Self {
            validator,
            required_scope: Some(scope.into()),
        }
    }

    /// Require `scope` on all requests passing through this layer.
    #[must_use]
    pub fn require_scope(mut self, scope: impl Into<String>) -> Self {
        self.required_scope = Some(scope.into());
        self
    }
}

impl<S> Layer<S> for XssecLayer {
    type Service = XssecMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        XssecMiddleware {
            inner,
            validator: self.validator.clone(),
            required_scope: self.required_scope.clone(),
        }
    }
}

/// Tower [`Service`] produced by [`XssecLayer`].
#[derive(Clone, Debug)]
pub struct XssecMiddleware<S> {
    inner: S,
    validator: JwtValidator,
    required_scope: Option<String>,
}

impl<S, B> Service<axum::http::Request<B>> for XssecMiddleware<S>
where
    S: Service<axum::http::Request<B>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: axum::http::Request<B>) -> Self::Future {
        let mut inner = self.inner.clone();
        // Ensure readiness is preserved on the cloned service per Tower convention.
        std::mem::swap(&mut self.inner, &mut inner);
        let validator = self.validator.clone();
        let required_scope = self.required_scope.clone();

        Box::pin(async move {
            let auth_header = match req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
            {
                Some(h) => h.to_string(),
                None => {
                    return Ok(
                        XssecError::Unauthorized("missing Authorization header".into())
                            .into_response(),
                    );
                }
            };

            let principal = match validator.validate_authorization_header(&auth_header).await {
                Ok(p) => p,
                Err(err) => return Ok(err.into_response()),
            };

            if let Some(scope) = required_scope.as_deref()
                && let Err(err) = principal.require_scope(scope)
            {
                return Ok(err.into_response());
            }

            req.extensions_mut().insert(principal);
            inner.call(req).await
        })
    }
}

/// Axum middleware helper for `axum::middleware::from_fn_with_state(validator, require_auth)`.
///
/// Validates `Authorization: Bearer <jwt>` and stores [`AuthenticatedPrincipal`] in request
/// extensions so handlers can extract `principal: AuthenticatedPrincipal`.
pub async fn require_auth(
    State(validator): State<JwtValidator>,
    mut req: Request,
    next: Next,
) -> Result<Response> {
    let auth_header = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| XssecError::Unauthorized("missing Authorization header".into()))?;

    let principal = validator.validate_authorization_header(auth_header).await?;
    req.extensions_mut().insert(principal);
    Ok(next.run(req).await)
}

/// Axum middleware helper for `axum::middleware::from_fn_with_state(scope, require_scope)`.
///
/// Requires that [`require_auth`] or [`XssecLayer`] has already authenticated the request,
/// and enforces the configured scope (supporting both full scopes and `$XSAPPNAME.<Scope>`).
pub async fn require_scope(
    State(scope): State<String>,
    req: Request,
    next: Next,
) -> Result<Response> {
    let principal = req
        .extensions()
        .get::<AuthenticatedPrincipal>()
        .ok_or_else(|| XssecError::Unauthorized("missing authenticated principal".into()))?;

    principal.require_scope(&scope)?;
    Ok(next.run(req).await)
}
