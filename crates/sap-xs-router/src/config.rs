//! SAP AppRouter `xs-app.json` configuration model.

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, XsRouterError};

/// Top-level `authenticationMethod` in `xs-app.json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthenticationMethod {
    /// Enforce authentication per route (`authenticationType` on each route; defaults to `"xsuaa"`).
    #[default]
    Route,
    /// Disable authentication globally unless overridden by a route.
    None,
}

/// WebSocket support toggle (`websockets` block in `xs-app.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebsocketsConfig {
    /// Whether WebSocket upgrades are enabled.
    #[serde(default)]
    pub enabled: bool,
}

/// Global response header entry in `xs-app.json` `responseHeaders`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseHeader {
    /// HTTP header name (e.g. `Content-Security-Policy`).
    pub name: String,
    /// HTTP header value.
    pub value: String,
}

/// Login configuration block (`login` in `xs-app.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginConfig {
    /// OAuth callback endpoint path (typically `/login/callback`).
    pub callback_endpoint: String,
}

/// Logout configuration block (`logout` in `xs-app.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogoutConfig {
    /// Logout endpoint path (typically `/logout`).
    pub logout_endpoint: String,
    /// Optional post-logout landing page path (e.g. `/`).
    #[serde(default)]
    pub logout_page: Option<String>,
    /// Optional OIDC Back-Channel Logout endpoint path (e.g. `/backchannel-logout`).
    #[serde(default)]
    pub back_channel_logout_endpoint: Option<String>,
}

/// Custom static error page mapping (`errorPage` array in `xs-app.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorPage {
    /// HTTP status code (e.g. `404`, `500`, `502`, `503`).
    pub status: u16,
    /// Relative path to the static HTML error page (e.g. `static/404.html`).
    pub file: String,
}

/// Route `scope` definition in `xs-app.json`.
///
/// SAP AppRouter allows `scope` to be a single string (`"$XSAPPNAME.Admin"`),
/// a list of strings, or a map of HTTP methods to scope strings/lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum XsScope {
    /// Single required scope string.
    Single(String),
    /// Any of the listed scopes.
    List(Vec<String>),
    /// Method-specific scopes (e.g. `{"GET": ["$XSAPPNAME.Read"], "POST": "$XSAPPNAME.Write"}`).
    ByMethod(HashMap<String, Value>),
}

/// A single routing rule inside `xs-app.json` `routes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XsRoute {
    /// Regular expression matched against the incoming request path and query string.
    pub source: String,
    /// Optional rewritten path template supporting `$1`, `$2`, ... capture-group substitutions.
    #[serde(default)]
    pub target: Option<String>,
    /// Local directory from which to serve static assets (relative to the approuter base dir).
    #[serde(default)]
    pub local_dir: Option<String>,
    /// Logical destination name from the MTA `destinations` env var or BTP Destination Service.
    #[serde(default)]
    pub destination: Option<String>,
    /// Route-level authentication type (`"none"`, `"xsuaa"`, `"ias"`, `"basic"`).
    #[serde(default)]
    pub authentication_type: Option<String>,
    /// Optional required OAuth scope(s).
    #[serde(default)]
    pub scope: Option<XsScope>,
    /// Optional CSRF protection override (`Some(false)` explicitly disables CSRF enforcement).
    #[serde(default)]
    pub csrf_protection: Option<bool>,
    /// Optional `Cache-Control` header value for static responses.
    #[serde(default)]
    pub cache_control: Option<String>,
    /// Optional fixed Identity Provider origin key (e.g. `"sap.default"`).
    #[serde(default)]
    pub identity_provider: Option<String>,
    /// Whether dynamic IdP selection is enabled on this route.
    #[serde(default)]
    pub dynamic_identity_provider: Option<bool>,
    /// Optional bound BTP service name (e.g. HTML5 Repo / Launchpad service routes).
    #[serde(default)]
    pub service: Option<String>,
    /// Optional list of allowed HTTP methods (e.g. `["GET", "HEAD"]`).
    #[serde(default)]
    pub http_methods: Option<Vec<String>>,
}

impl XsRoute {
    /// Resolve the effective authentication type for this route given the top-level
    /// `authenticationMethod`.
    ///
    /// Mirrors `@sap/approuter` semantics (fail-closed):
    /// - If `route.authenticationType` is specified, returns it.
    /// - Otherwise, if `app_method == AuthenticationMethod::None`, returns `"none"`.
    /// - Otherwise, returns `"xsuaa"`.
    #[must_use]
    pub fn effective_auth(&self, app_method: AuthenticationMethod) -> &str {
        if let Some(auth) = self.authentication_type.as_deref() {
            return auth;
        }
        match app_method {
            AuthenticationMethod::None => "none",
            AuthenticationMethod::Route => "xsuaa",
        }
    }

    /// Returns `true` if `method` is permitted by this route's `httpMethods` filter
    /// (or if `httpMethods` is unset / empty).
    #[must_use]
    pub fn allows_method(&self, method: &http::Method) -> bool {
        match self.http_methods.as_deref() {
            None | Some([]) => true,
            Some(allowed) => allowed
                .iter()
                .any(|m| m.eq_ignore_ascii_case(method.as_str())),
        }
    }
}

/// Deserialized SAP AppRouter `xs-app.json` document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XsAppConfig {
    /// Top-level authentication method (`"route"` or `"none"`).
    #[serde(default)]
    pub authentication_method: AuthenticationMethod,
    /// WebSocket configuration block.
    #[serde(default)]
    pub websockets: WebsocketsConfig,
    /// Global HTTP response headers added to responses.
    #[serde(default)]
    pub response_headers: Vec<ResponseHeader>,
    /// Login endpoint configuration.
    #[serde(default)]
    pub login: Option<LoginConfig>,
    /// Logout endpoint configuration.
    #[serde(default)]
    pub logout: Option<LogoutConfig>,
    /// Custom static error pages keyed by HTTP status code.
    #[serde(default)]
    pub error_page: Vec<ErrorPage>,
    /// Ordered routing rules (top-to-bottom precedence).
    #[serde(default)]
    pub routes: Vec<XsRoute>,
}

impl XsAppConfig {
    /// Parse an `xs-app.json` document from a JSON string.
    pub fn from_json_str(json: &str) -> Result<Self> {
        Ok(serde_json::from_str(json)?)
    }

    /// Read and parse an `xs-app.json` file from disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path_ref = path.as_ref();
        let raw = std::fs::read_to_string(path_ref).map_err(|source| XsRouterError::Io {
            context: format!("reading xs-app.json at {}", path_ref.display()),
            source,
        })?;
        Self::from_json_str(&raw)
    }
}
