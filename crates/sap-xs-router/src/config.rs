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

/// Default maximum request body size for transparent passthrough proxy routes (512 KiB).
pub const DEFAULT_PASSTHROUGH_MAX_BODY_BYTES: usize = 512 * 1024;

/// Default upstream HTTP timeout in seconds for transparent passthrough proxy routes (30s).
pub const DEFAULT_PASSTHROUGH_TIMEOUT_SECS: u64 = 30;

/// Default HTTP status code for declarative stateless redirects (`301 Moved Permanently`).
pub const DEFAULT_STATELESS_REDIRECT_STATUS: u16 = 301;

const fn default_true() -> bool {
    true
}

const fn default_passthrough_max_body_bytes() -> usize {
    DEFAULT_PASSTHROUGH_MAX_BODY_BYTES
}

const fn default_passthrough_timeout_secs() -> u64 {
    DEFAULT_PASSTHROUGH_TIMEOUT_SECS
}

const fn default_stateless_redirect_status() -> u16 {
    DEFAULT_STATELESS_REDIRECT_STATUS
}

fn default_search_redirect_path() -> String {
    "/search".to_string()
}

fn default_search_redirect_target() -> String {
    "/tutorial-navigator/".to_string()
}

fn default_sitemap_index_prefix() -> String {
    "/sitemap_".to_string()
}

fn default_sitemap_index_target() -> String {
    "/sitemap.xml".to_string()
}

fn default_security_txt_path() -> String {
    "/.well-known/security.txt".to_string()
}

/// Declarative transparent passthrough reverse-proxy route (`[[passthrough_proxies]]` in
/// `approuter-rs.toml`), designed for stateful backends such as SAP ADT (`SAPSE.adt-vscode` /
/// Eclipse ADT) that require verbatim multi-value `Set-Cookie` and manual `302` redirect handling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassthroughProxyConfig {
    /// Segment-aware request path prefixes forwarded to `destination`
    /// (e.g. `["/sap/bc/adt", "/sap/public/bc/icf/logoff"]`).
    /// Entries ending with `*` perform raw prefix matching.
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    /// Optional paths excluded from Rust passthrough handling so they fail closed to the
    /// supervised Node `@sap/approuter` process (e.g. `["/sap/bc/adt/core/http/reentranceticket"]`).
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    /// Logical destination name resolved from the MTA `destinations` environment variable
    /// (e.g. `"srv-mcp-abap-api"`).
    pub destination: String,
    /// When `true` (default), preserves ALL multi-value `Set-Cookie` response headers verbatim
    /// from upstream instead of stripping backend session cookies.
    #[serde(default = "default_true")]
    pub preserve_set_cookie: bool,
    /// Case-insensitive request header name prefixes stripped before forwarding to upstream
    /// to prevent client spoofing of internal headers (e.g. `["x-abap-user-", "x-abap-auth-"]`).
    #[serde(default)]
    pub strip_header_prefixes: Vec<String>,
    /// Maximum request body size in bytes (default `524288` = 512 KiB). Payloads exceeding this
    /// limit are rejected with `413 Payload Too Large`.
    #[serde(default = "default_passthrough_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Per-request upstream HTTP timeout in seconds (default `30`).
    #[serde(default = "default_passthrough_timeout_secs")]
    pub timeout_secs: u64,
    /// Optional environment variable name holding the shared HMAC-SHA256 service-auth secret.
    /// When set and the environment variable is non-empty, outbound requests include signed
    /// `x-abap-auth-ts` and `x-abap-auth-sig` headers.
    #[serde(default)]
    pub hmac_secret_env: Option<String>,
    /// Optional exact path (e.g. `"/sap/public/bc/icf/virtualhost"`) served directly in Rust
    /// with `{ "relatedUrls": { "ui": "https://<validated-host>", "api": "<destination-url>" } }`.
    #[serde(default)]
    pub virtualhost_path: Option<String>,
}

/// Declarative stateless public routes (`[stateless_routes]` in `approuter-rs.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StatelessRoutesConfig {
    /// Legacy `/search` entry-point redirect preserving query string.
    pub search_redirect: Option<SearchRedirectConfig>,
    /// Legacy AEM sitemap index / numbered shard redirect (`/sitemap_index.xml`, `/sitemap_<n>.xml`).
    pub sitemap_index_redirect: Option<SitemapIndexRedirectConfig>,
    /// RFC 9116 `/.well-known/security.txt` responder served directly from Rust.
    pub security_txt: Option<SecurityTxtConfig>,
}

/// Configuration for `[stateless_routes.search_redirect]` (mirrors `approuter/lib/search-redirect.js`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SearchRedirectConfig {
    /// Whether this stateless redirect is active.
    pub enabled: bool,
    /// Exact entry-point path to redirect (matches `<path>` and `<path>/`, NOT deeper `<path>/...`;
    /// default `"/search"`).
    #[serde(default = "default_search_redirect_path")]
    pub path: String,
    /// Redirect target path/URL (default `"/tutorial-navigator/"`). Query strings are preserved.
    #[serde(default = "default_search_redirect_target")]
    pub target: String,
    /// HTTP redirect status code (default `301`).
    #[serde(default = "default_stateless_redirect_status")]
    pub status_code: u16,
}

impl Default for SearchRedirectConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: default_search_redirect_path(),
            target: default_search_redirect_target(),
            status_code: DEFAULT_STATELESS_REDIRECT_STATUS,
        }
    }
}

/// Configuration for `[stateless_routes.sitemap_index_redirect]`
/// (mirrors `approuter/lib/sitemap-index-redirect.js`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SitemapIndexRedirectConfig {
    /// Whether this stateless redirect is active.
    pub enabled: bool,
    /// Case-insensitive legacy sitemap filename prefix (default `"/sitemap_"`).
    /// Matches `<prefix>index.xml` and `<prefix><digits>.xml` (case-insensitive) while leaving
    /// canonical `/sitemap.xml` untouched.
    #[serde(default = "default_sitemap_index_prefix")]
    pub prefix: String,
    /// Canonical sitemap redirect target (default `"/sitemap.xml"`). Query strings are dropped.
    #[serde(default = "default_sitemap_index_target")]
    pub target: String,
    /// HTTP redirect status code (default `301`).
    #[serde(default = "default_stateless_redirect_status")]
    pub status_code: u16,
}

impl Default for SitemapIndexRedirectConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            prefix: default_sitemap_index_prefix(),
            target: default_sitemap_index_target(),
            status_code: DEFAULT_STATELESS_REDIRECT_STATUS,
        }
    }
}

/// Configuration for `[stateless_routes.security_txt]` (mirrors `approuter/lib/security-txt.js`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityTxtConfig {
    /// Whether `security.txt` is served directly from Rust.
    pub enabled: bool,
    /// Exact URL path to serve (default `"/.well-known/security.txt"`).
    #[serde(default = "default_security_txt_path")]
    pub path: String,
    /// Inline UTF-8 body text (takes precedence over `file` when both are provided).
    pub body: Option<String>,
    /// Path to a UTF-8 `security.txt` file on disk (resolved relative to the approuter base dir
    /// when relative) read once at startup.
    pub file: Option<String>,
    /// Optional `Cache-Control` header value (defaults to `"public, max-age=3600"`).
    pub cache_control: Option<String>,
}

impl Default for SecurityTxtConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: default_security_txt_path(),
            body: None,
            file: None,
            cache_control: None,
        }
    }
}
