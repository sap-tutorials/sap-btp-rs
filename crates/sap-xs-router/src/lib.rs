//! Pure-Rust SAP AppRouter (`xs-app.json`) fast-path router, ReDoS-safe redirect engine,
//! route-scoped CSP header splicer, static asset server, pooled HTTP/WebSocket reverse proxy,
//! and cross-platform Node `@sap/approuter` supervisor.
//!
//! # Architecture (Fail-Closed Hybrid Acceleration)
//!
//! `sap-xs-router` accelerates public static assets (`localDir`), safe unauthenticated
//! destination reads (`authenticationType: "none"`), explicit CSRF-disabled public endpoints
//! (`csrfProtection: false`), legacy redirects, and route-scoped CSP header splicing directly
//! in Rust, while **failing closed** to a supervised Node `@sap/approuter` child process for
//! every authenticated route (`xsuaa` / `ias` / `basic`), `service` route, login/logout/OAuth
//! shim path, or CSRF-protected mutating request.

pub mod config;
pub mod dynamic_redirects;
pub mod error;
pub mod headers;
pub mod matcher;
pub mod passthrough;
pub mod proxy;
pub mod redirects;
pub mod stateless;
pub mod static_files;
pub mod supervisor;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::response::Response;
use http::header::{CACHE_CONTROL, LOCATION};
use http::{HeaderValue, Method, Request, StatusCode};
use sap_btp_env::MtaDestination;
use tracing::{debug, warn};
use url::Url;

pub use config::{
    AuthenticationMethod, DEFAULT_PASSTHROUGH_MAX_BODY_BYTES, DEFAULT_PASSTHROUGH_TIMEOUT_SECS,
    DEFAULT_STATELESS_REDIRECT_STATUS, ErrorPage, LoginConfig, LogoutConfig,
    PassthroughProxyConfig, ResponseHeader, SearchRedirectConfig, SecurityTxtConfig,
    SitemapIndexRedirectConfig, StatelessRoutesConfig, WebsocketsConfig, XsAppConfig, XsRoute,
    XsScope,
};
pub use dynamic_redirects::{
    DEFAULT_HITS_FLUSH_INTERVAL, DEFAULT_REDIRECT_HTTP_TIMEOUT, DEFAULT_REDIRECT_REFRESH_INTERVAL,
    DynamicRedirectConfig, DynamicRedirectHandles, DynamicRedirects, parse_redirect_rules_json,
};
pub use error::{Result, XsRouterError};
pub use headers::{HeaderPolicy, HeaderRuleAction, RouteHeaderRule, splice_csp_directive};
pub use matcher::{MatchedRoute, RouteAction, RouteMatcher, expand_target, validate_pathname};
pub use passthrough::{
    CompiledPassthroughProxy, HEADER_ABAP_AUTH_SIG, HEADER_ABAP_AUTH_TS, PassthroughAction,
    PassthroughProxyRouter, build_virtualhost_payload, build_virtualhost_response,
    is_valid_virtualhost_header, payload_too_large_response, sha256_hex, sign_abap_service_request,
};
pub use proxy::{
    DEFAULT_PLATFORM_COOKIE_NAME, DEFAULT_PROXY_TIMEOUT, DEFAULT_SESSION_COOKIE_NAME, NodeBackend,
    ProxyTarget, ReverseProxy, build_target_url, filter_hop_by_hop_headers,
    sanitize_destination_request_headers, sanitize_destination_response_headers,
};
pub use redirects::{
    HitCounter, RedirectEngine, RedirectHit, RedirectRule, StaticDirIndex, is_safe_redirect_target,
    normalize_legacy_catalog_url,
};
pub use stateless::{DEFAULT_SECURITY_TXT_CACHE_CONTROL, StatelessRoutes};
pub use static_files::{StaticFileServer, if_none_match_matches, mime_type_for_path};
pub use supervisor::{NodeSupervisor, SupervisorConfig, pick_free_loopback_port};

/// Optional pre-route hook invoked before redirect and `xs-app.json` evaluation.
///
/// Returning `Some(Response)` short-circuits routing (global headers and CSP splice rules are
/// still applied); returning `None` continues through normal `xs-app.json` dispatch.
pub type PreRouteHook = Arc<dyn Fn(&Request<Body>) -> Option<Response> + Send + Sync>;

struct XsRouterState {
    config: XsAppConfig,
    matcher: RouteMatcher,
    destinations: HashMap<String, Url>,
    passthrough_proxies: PassthroughProxyRouter,
    stateless_routes: StatelessRoutes,
    redirects: Option<Arc<RedirectEngine>>,
    dynamic_redirects: Option<Arc<DynamicRedirects>>,
    headers: HeaderPolicy,
    static_files: StaticFileServer,
    proxy: ReverseProxy,
    node_backend: Option<NodeBackend>,
    pre_route_hook: Option<PreRouteHook>,
}

/// Unified hybrid SAP AppRouter Axum service.
pub struct XsRouter {
    config: XsAppConfig,
    matcher: RouteMatcher,
    base_dir: PathBuf,
    destinations: HashMap<String, Url>,
    passthrough_proxies: PassthroughProxyRouter,
    stateless_routes: StatelessRoutes,
    redirects: Option<Arc<RedirectEngine>>,
    dynamic_redirects: Option<Arc<DynamicRedirects>>,
    headers: HeaderPolicy,
    proxy_timeout: Duration,
    node_backend: Option<NodeBackend>,
    pre_route_hook: Option<PreRouteHook>,
    mounted_routers: Vec<(String, Router)>,
    merged_routers: Vec<Router>,
}

impl XsRouter {
    /// Create a new [`XsRouter`] from a parsed [`XsAppConfig`] and approuter base directory
    /// (the directory containing `localDir` folders such as `static/`).
    pub fn new(config: XsAppConfig, base_dir: impl Into<PathBuf>) -> Result<Self> {
        let matcher = RouteMatcher::compile(&config)?;
        let headers = HeaderPolicy::from_xs_app(&config)?;
        Ok(Self {
            config,
            matcher,
            base_dir: base_dir.into(),
            destinations: HashMap::new(),
            passthrough_proxies: PassthroughProxyRouter::default(),
            stateless_routes: StatelessRoutes::default(),
            redirects: None,
            dynamic_redirects: None,
            headers,
            proxy_timeout: DEFAULT_PROXY_TIMEOUT,
            node_backend: None,
            pre_route_hook: None,
            mounted_routers: Vec::new(),
            merged_routers: Vec::new(),
        })
    }

    /// Register MTA destination definitions (e.g. from `BtpEnvironment::destinations()`).
    pub fn with_destinations(
        mut self,
        destinations: impl IntoIterator<Item = MtaDestination>,
    ) -> Result<Self> {
        for dest in destinations {
            let parsed = Url::parse(&dest.url).map_err(|source| XsRouterError::InvalidUrl {
                url: dest.url.clone(),
                source,
            })?;
            self.destinations.insert(dest.name, parsed);
        }
        Ok(self)
    }

    /// Register a single logical destination URL by name (e.g. `"srv-api"`).
    pub fn with_destination_url(
        mut self,
        name: impl Into<String>,
        url: impl AsRef<str>,
    ) -> Result<Self> {
        let raw = url.as_ref();
        let parsed = Url::parse(raw).map_err(|source| XsRouterError::InvalidUrl {
            url: raw.to_string(),
            source,
        })?;
        self.destinations.insert(name.into(), parsed);
        Ok(self)
    }

    /// Attach a compiled [`RedirectEngine`] evaluated on `GET`/`HEAD` requests before `xs-app.json` matching.
    #[must_use]
    pub fn with_redirects(mut self, redirects: Arc<RedirectEngine>) -> Self {
        self.redirects = Some(redirects);
        self.dynamic_redirects = None;
        self
    }

    /// Attach a hot-reloadable [`DynamicRedirects`] evaluated on `GET`/`HEAD` requests before
    /// `xs-app.json` matching.
    ///
    /// Reads the latest atomically swapped [`RedirectEngine`] in O(1) time per request and
    /// accumulates hit telemetry on the shared [`HitCounter`].
    #[must_use]
    pub fn with_dynamic_redirects(mut self, redirects: Arc<DynamicRedirects>) -> Self {
        self.dynamic_redirects = Some(redirects);
        self.redirects = None;
        self
    }

    /// Append a declarative [`RouteHeaderRule`] (such as a `/devtoberfest` CSP splice).
    #[must_use]
    pub fn with_header_rule(mut self, rule: RouteHeaderRule) -> Self {
        self.headers = self.headers.with_rule(rule);
        self
    }

    /// Append multiple declarative [`RouteHeaderRule`] entries.
    #[must_use]
    pub fn with_header_rules(mut self, rules: impl IntoIterator<Item = RouteHeaderRule>) -> Self {
        self.headers = self.headers.with_rules(rules);
        self
    }

    /// Replace the [`HeaderPolicy`] completely.
    #[must_use]
    pub fn with_header_policy(mut self, policy: HeaderPolicy) -> Self {
        self.headers = policy;
        self
    }

    /// Configure the fallback supervised Node `@sap/approuter` backend.
    #[must_use]
    pub fn with_node_backend(mut self, backend: NodeBackend) -> Self {
        self.node_backend = Some(backend);
        self
    }

    /// Register path prefixes that must bypass Rust redirects/static/destination fast-paths
    /// and fail closed directly to the supervised Node `@sap/approuter` process.
    #[must_use]
    pub fn with_delegate_prefixes(mut self, prefixes: impl IntoIterator<Item = String>) -> Self {
        self.matcher = self.matcher.with_delegate_prefixes(prefixes);
        self
    }

    /// Register declarative transparent passthrough reverse-proxy routes (`[[passthrough_proxies]]`,
    /// e.g. SAP ADT endpoints preserving multi-value `Set-Cookie` headers and manual `302` redirects).
    pub fn with_passthrough_proxies(mut self, configs: &[PassthroughProxyConfig]) -> Result<Self> {
        self.passthrough_proxies = PassthroughProxyRouter::from_configs(configs)?;
        Ok(self)
    }

    /// Register pre-compiled [`CompiledPassthroughProxy`] routes directly (useful for injecting
    /// HMAC secrets in tests without mutating process environment variables).
    #[must_use]
    pub fn with_compiled_passthrough_proxies(
        mut self,
        proxies: Vec<CompiledPassthroughProxy>,
    ) -> Self {
        self.passthrough_proxies = PassthroughProxyRouter::from_compiled(proxies);
        self
    }

    /// Register declarative stateless public routes (`[stateless_routes]`: `search_redirect`,
    /// `sitemap_index_redirect`, and `security_txt`). Any `security_txt.file` is resolved relative
    /// to this router's `base_dir` and loaded once into memory.
    pub fn with_stateless_routes(mut self, config: &StatelessRoutesConfig) -> Result<Self> {
        self.stateless_routes = StatelessRoutes::compile(config, &self.base_dir)?;
        Ok(self)
    }

    /// Register pre-compiled [`StatelessRoutes`] directly.
    #[must_use]
    pub fn with_compiled_stateless_routes(mut self, routes: StatelessRoutes) -> Self {
        self.stateless_routes = routes;
        self
    }

    /// Override the upstream HTTP reverse-proxy timeout (defaults to [`DEFAULT_PROXY_TIMEOUT`]).
    #[must_use]
    pub fn with_proxy_timeout(mut self, timeout: Duration) -> Self {
        self.proxy_timeout = timeout;
        self
    }

    /// Install an optional synchronous pre-route hook executed before redirects and `xs-app.json` routing.
    #[must_use]
    pub fn with_pre_route_hook(mut self, hook: PreRouteHook) -> Self {
        self.pre_route_hook = Some(hook);
        self
    }

    /// Nest an external Axum sub-router at `prefix` (e.g. `"/img-cdn"` for `sap-img-cdn`).
    #[must_use]
    pub fn mount_router(mut self, prefix: impl Into<String>, router: Router) -> Self {
        self.mounted_routers.push((prefix.into(), router));
        self
    }

    /// Merge an external Axum router (e.g. pre-configured `/img-cdn` or `/healthz` routes)
    /// directly into the top-level router ahead of the `xs-app.json` fallback handler.
    #[must_use]
    pub fn merge_router(mut self, router: Router) -> Self {
        self.merged_routers.push(router);
        self
    }

    /// Access the parsed [`XsAppConfig`].
    #[must_use]
    pub fn config(&self) -> &XsAppConfig {
        &self.config
    }

    /// Access the compiled [`RouteMatcher`].
    #[must_use]
    pub fn matcher(&self) -> &RouteMatcher {
        &self.matcher
    }

    /// Access the attached static [`RedirectEngine`], if configured.
    #[must_use]
    pub fn redirects(&self) -> Option<&Arc<RedirectEngine>> {
        self.redirects.as_ref()
    }

    /// Access the attached hot-reloadable [`DynamicRedirects`], if configured.
    #[must_use]
    pub fn dynamic_redirects(&self) -> Option<&Arc<DynamicRedirects>> {
        self.dynamic_redirects.as_ref()
    }

    /// Build the unified [`axum::Router`] serving mounted sub-routers, redirects,
    /// `xs-app.json` static & destination fast paths, and fail-closed Node delegation.
    pub fn into_axum_router(self) -> Result<Router> {
        let static_files = StaticFileServer::new(self.base_dir, &self.config.error_page);
        let proxy = ReverseProxy::new(self.proxy_timeout)?;

        let state = Arc::new(XsRouterState {
            config: self.config,
            matcher: self.matcher,
            destinations: self.destinations,
            passthrough_proxies: self.passthrough_proxies,
            stateless_routes: self.stateless_routes,
            redirects: self.redirects,
            dynamic_redirects: self.dynamic_redirects,
            headers: self.headers,
            static_files,
            proxy,
            node_backend: self.node_backend,
            pre_route_hook: self.pre_route_hook,
        });

        let mut router = Router::new();
        for extra in self.merged_routers {
            router = router.merge(extra);
        }
        for (prefix, sub) in self.mounted_routers {
            router = router.nest(&prefix, sub);
        }

        let fallback_router: Router = Router::new().fallback(handle_xs_request).with_state(state);

        Ok(router.fallback_service(fallback_router))
    }
}

async fn handle_xs_request(
    State(state): State<Arc<XsRouterState>>,
    req: Request<Body>,
) -> Response {
    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_string();
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());

    // 0. Reject ambiguous / path-traversal paths BEFORE hooks, redirects, or xs-app.json matching
    // (matches `@sap/approuter` `url-utils.js#validatePathname`).
    if validate_pathname(&path_and_query).is_err() {
        let mut resp = bad_request_response();
        state.headers.apply(&path_and_query, resp.headers_mut());
        return resp;
    }

    // 1. Optional pluggable pre-route hook
    if let Some(hook) = &state.pre_route_hook
        && let Some(mut resp) = hook(&req)
    {
        state.headers.apply(&path_and_query, resp.headers_mut());
        return resp;
    }

    let ws_enabled = state.config.websockets.enabled;

    // 1a. Declarative transparent passthrough reverse-proxy routes (e.g. SAP ADT),
    // never overriding reserved auth/OAuth/OIDC shim paths.
    if !state.matcher.is_reserved_auth_path(&path_and_query)
        && let Some((rule, pt_action)) = state
            .passthrough_proxies
            .match_request(&method, &path_and_query)
    {
        debug!(
            method = %method,
            path = %path_and_query,
            destination = %rule.destination(),
            ?pt_action,
            "passthrough proxy route matched"
        );
        let mut resp = match pt_action {
            PassthroughAction::ExcludeToNode => {
                if let Some(backend) = &state.node_backend {
                    delegate_or_error(&state, backend, req, peer_ip, ws_enabled).await
                } else {
                    state
                        .static_files
                        .serve_error_page(StatusCode::SERVICE_UNAVAILABLE)
                        .await
                }
            }
            PassthroughAction::VirtualHost => {
                if let Some(dest_url) = state.destinations.get(rule.destination()) {
                    build_virtualhost_response(&method, req.headers(), dest_url)
                } else if let Some(backend) = &state.node_backend {
                    delegate_or_error(&state, backend, req, peer_ip, ws_enabled).await
                } else {
                    warn!(
                        destination = %rule.destination(),
                        "passthrough proxy destination not configured and no Node fallback available"
                    );
                    state
                        .static_files
                        .serve_error_page(StatusCode::BAD_GATEWAY)
                        .await
                }
            }
            PassthroughAction::Proxy => {
                if let Some(dest_url) = state.destinations.get(rule.destination()) {
                    match state
                        .proxy
                        .proxy_passthrough(dest_url, rule, req, peer_ip)
                        .await
                    {
                        Ok(r) => r,
                        Err(err) => {
                            warn!(
                                destination = %rule.destination(),
                                path = %path_and_query,
                                error = %err,
                                "passthrough reverse proxy failed"
                            );
                            state
                                .static_files
                                .serve_error_page(StatusCode::BAD_GATEWAY)
                                .await
                        }
                    }
                } else if let Some(backend) = &state.node_backend {
                    delegate_or_error(&state, backend, req, peer_ip, ws_enabled).await
                } else {
                    warn!(
                        destination = %rule.destination(),
                        "passthrough proxy destination not configured and no Node fallback available"
                    );
                    state
                        .static_files
                        .serve_error_page(StatusCode::BAD_GATEWAY)
                        .await
                }
            }
        };
        state.headers.apply(&path_and_query, resp.headers_mut());
        return resp;
    }

    // 1b. Declarative stateless public routes (`security_txt`, `sitemap_index_redirect`,
    // `search_redirect`), never overriding reserved auth/OAuth/OIDC shim paths.
    if !state.matcher.is_reserved_auth_path(&path_and_query)
        && let Some(mut resp) = state.stateless_routes.handle(&method, &path_and_query)
    {
        state.headers.apply(&path_and_query, resp.headers_mut());
        return resp;
    }

    // 2. ReDoS-safe redirect engine (GET & HEAD only, matching approuter server.js).
    // Skip redirect evaluation for explicitly delegated custom-middleware prefixes so
    // Node `insertMiddleware.first` handlers always observe those paths first.
    if (method == Method::GET || method == Method::HEAD)
        && !state.matcher.is_delegated_prefix(&path_and_query)
    {
        let redirect_hit = if let Some(dynamic) = &state.dynamic_redirects {
            dynamic.resolve(&path_and_query)
        } else if let Some(redirects) = &state.redirects {
            redirects.resolve(&path_and_query)
        } else {
            None
        };

        if let Some(hit) = redirect_hit {
            let status =
                StatusCode::from_u16(hit.status_code).unwrap_or(StatusCode::MOVED_PERMANENTLY);
            let mut builder = Response::builder()
                .status(status)
                .header(CACHE_CONTROL, "public, max-age=86400");
            if let Ok(loc) = HeaderValue::from_str(&hit.location) {
                builder = builder.header(LOCATION, loc);
            }
            let mut resp = builder
                .body(Body::empty())
                .unwrap_or_else(|_| Response::new(Body::empty()));
            state.headers.apply(&path_and_query, resp.headers_mut());
            return resp;
        }
    }

    // 3. Classify route via linear-time RegexSet matcher
    let action = state.matcher.classify(&method, &path_and_query);
    debug!(method = %method, path = %path_and_query, ?action, "xs-app route classified");

    let mut resp = match action {
        RouteAction::StaticLocal {
            local_dir,
            rewritten_path,
            cache_control,
        } => {
            state
                .static_files
                .serve_with_original_uri(
                    &local_dir,
                    &rewritten_path,
                    &path_and_query,
                    &method,
                    req.headers(),
                    cache_control.as_deref(),
                )
                .await
        }
        RouteAction::ProxyDestination {
            destination_name,
            rewritten_path,
        } => {
            if let Some(dest_url) = state.destinations.get(&destination_name) {
                match state
                    .proxy
                    .proxy_destination(dest_url, &rewritten_path, req, peer_ip, ws_enabled)
                    .await
                {
                    Ok(r) => r,
                    Err(err) => {
                        warn!(
                            destination = %destination_name,
                            path = %rewritten_path,
                            error = %err,
                            "direct destination proxy failed"
                        );
                        state
                            .static_files
                            .serve_error_page(StatusCode::BAD_GATEWAY)
                            .await
                    }
                }
            } else if let Some(backend) = &state.node_backend {
                // Unregistered destination name -> fail closed to Node delegate
                delegate_or_error(&state, backend, req, peer_ip, ws_enabled).await
            } else {
                warn!(
                    destination = %destination_name,
                    "destination not configured and no Node fallback available"
                );
                state
                    .static_files
                    .serve_error_page(StatusCode::BAD_GATEWAY)
                    .await
            }
        }
        RouteAction::DelegateToNode => {
            if let Some(backend) = &state.node_backend {
                delegate_or_error(&state, backend, req, peer_ip, ws_enabled).await
            } else {
                state
                    .static_files
                    .serve_error_page(StatusCode::SERVICE_UNAVAILABLE)
                    .await
            }
        }
        RouteAction::RejectBadRequest => bad_request_response(),
    };

    // 4. Apply global xs-app.json responseHeaders + declarative route CSP splice rules
    state.headers.apply(&path_and_query, resp.headers_mut());
    resp
}

fn bad_request_response() -> Response {
    Response::builder()
        .status(StatusCode::BAD_REQUEST)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .body(Body::from("Bad Request"))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

async fn delegate_or_error(
    state: &XsRouterState,
    backend: &NodeBackend,
    req: Request<Body>,
    peer_ip: Option<std::net::IpAddr>,
    ws_enabled: bool,
) -> Response {
    match state
        .proxy
        .proxy_to_node(backend, req, peer_ip, ws_enabled)
        .await
    {
        Ok(r) => r,
        Err(err) => {
            warn!(error = %err, "Node @sap/approuter delegate proxy failed");
            state
                .static_files
                .serve_error_page(StatusCode::BAD_GATEWAY)
                .await
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::routing::get;
    use http::header::{CONTENT_SECURITY_POLICY, ETAG, IF_NONE_MATCH};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    use wiremock::matchers::{body_json, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    const FULL_TEST_XS_APP: &str = r#"{
        "authenticationMethod": "route",
        "websockets": { "enabled": true },
        "responseHeaders": [
            {
                "name": "Content-Security-Policy",
                "value": "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' blob:; style-src 'self'"
            },
            {
                "name": "X-Content-Type-Options",
                "value": "nosniff"
            }
        ],
        "login": { "callbackEndpoint": "/login/callback" },
        "logout": {
            "logoutEndpoint": "/logout",
            "logoutPage": "/",
            "backChannelLogoutEndpoint": "/backchannel-logout"
        },
        "errorPage": [
            { "status": 404, "file": "static/404.html" },
            { "status": 502, "file": "static/502.html" },
            { "status": 503, "file": "static/503.html" }
        ],
        "routes": [
            {
                "source": "^/admin-ui/(.*)$",
                "target": "/admin-ui/$1",
                "localDir": "static",
                "authenticationType": "xsuaa",
                "scope": "$XSAPPNAME.Admin"
            },
            {
                "source": "^/tutorials/(.+)\\.model\\.json(\\?.*)?$",
                "target": "/content/tutorial-model/$1$2",
                "destination": "srv-api",
                "authenticationType": "none"
            },
            {
                "source": "^/mcp/(.*)$",
                "target": "/mcp/$1",
                "destination": "srv-api",
                "authenticationType": "none",
                "csrfProtection": false
            },
            {
                "source": "^/devtoberfest(/.*)?$",
                "target": "/devtoberfest$1",
                "localDir": "static",
                "authenticationType": "none"
            },
            {
                "source": "^/((?:css|js)/.*)$",
                "target": "/$1",
                "localDir": "static",
                "authenticationType": "none",
                "cacheControl": "public, max-age=3600"
            },
            {
                "source": "^(.*)$",
                "localDir": "static",
                "authenticationType": "none"
            }
        ]
    }"#;

    #[tokio::test]
    async fn end_to_end_xs_router_static_redirects_csp_proxy_and_node_delegate() {
        let tmp = tempfile::tempdir().unwrap();
        let static_dir = tmp.path().join("static");
        std::fs::create_dir_all(static_dir.join("css")).unwrap();
        std::fs::create_dir_all(static_dir.join("admin-ui")).unwrap();
        std::fs::create_dir_all(static_dir.join("devtoberfest")).unwrap();
        std::fs::create_dir_all(static_dir.join("topics").join("cap")).unwrap();
        std::fs::write(static_dir.join("index.html"), "<h1>Home</h1>").unwrap();
        std::fs::write(
            static_dir.join("admin-ui").join("index.html"),
            "<h1>Admin Shell</h1>",
        )
        .unwrap();
        std::fs::write(static_dir.join("css").join("main.css"), "h1{margin:0}").unwrap();
        std::fs::write(
            static_dir.join("devtoberfest").join("index.html"),
            "<h1>Devtoberfest</h1>",
        )
        .unwrap();
        std::fs::write(
            static_dir.join("topics").join("cap").join("index.html"),
            "<h1>CAP</h1>",
        )
        .unwrap();
        std::fs::write(static_dir.join("404.html"), "<h1>Custom 404</h1>").unwrap();
        std::fs::write(static_dir.join("502.html"), "<h1>Custom 502</h1>").unwrap();
        std::fs::write(static_dir.join("503.html"), "<h1>Custom 503</h1>").unwrap();

        let srv_api = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/content/tutorial-model/cap-intro"))
            .and(query_param("v", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"slug":"cap-intro"}"#))
            .expect(1)
            .mount(&srv_api)
            .await;

        Mock::given(method("POST"))
            .and(path("/mcp/search"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"ok":true}"#))
            .expect(1)
            .mount(&srv_api)
            .await;

        let node_fallback = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/admin-ui/dashboard.html"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "https://uaa.example/oauth/authorize"),
            )
            .expect(1)
            .mount(&node_fallback)
            .await;
        Mock::given(method("GET"))
            .and(path("/login"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "https://uaa.example/oauth/authorize"),
            )
            .expect(1)
            .mount(&node_fallback)
            .await;
        Mock::given(method("POST"))
            .and(path("/tutorials/cap-intro.model.json"))
            .respond_with(ResponseTemplate::new(403).set_body_string("csrf-checked-by-node"))
            .expect(1)
            .mount(&node_fallback)
            .await;

        let config = XsAppConfig::from_json_str(FULL_TEST_XS_APP).unwrap();
        let dir_index = StaticDirIndex::scan(&static_dir).unwrap();
        let redirects = Arc::new(
            RedirectEngine::new(
                vec![
                    RedirectRule {
                        id: "evil-redirect".into(),
                        from_path: "/evil".into(),
                        to_path: "https://evil.example/phish".into(),
                        status_code: 302,
                        is_regex: false,
                    },
                    RedirectRule {
                        id: "good-redirect".into(),
                        from_path: "/old-docs".into(),
                        to_path: "/topics/cap/".into(),
                        status_code: 301,
                        is_regex: false,
                    },
                ],
                vec!["https://developers.sap.com".into()],
                dir_index,
            )
            .unwrap(),
        );

        let img_cdn_stub = Router::new().route("/img-cdn", get(|| async { "img-cdn-ok" }));

        let app = XsRouter::new(config, tmp.path())
            .unwrap()
            .with_destination_url("srv-api", srv_api.uri())
            .unwrap()
            .with_redirects(Arc::clone(&redirects))
            .with_header_rule(RouteHeaderRule::csp_splice(
                "/devtoberfest",
                "script-src",
                "'unsafe-eval'",
            ))
            .with_node_backend(NodeBackend::Tcp(*node_fallback.address()))
            .merge_router(img_cdn_stub)
            .into_axum_router()
            .unwrap();

        // 1. Mounted /img-cdn sub-router works directly
        let r_cdn = app
            .clone()
            .oneshot(Request::get("/img-cdn").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_cdn.status(), StatusCode::OK);
        assert_eq!(
            &r_cdn.into_body().collect().await.unwrap().to_bytes()[..],
            b"img-cdn-ok"
        );

        // 2. Static file + ETag + 304 Not Modified + global CSP (WITHOUT 'unsafe-eval')
        let r_css = app
            .clone()
            .oneshot(Request::get("/css/main.css").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_css.status(), StatusCode::OK);
        let etag = r_css
            .headers()
            .get(ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let css_csps: Vec<&str> = r_css
            .headers()
            .get_all(CONTENT_SECURITY_POLICY)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(css_csps.len(), 1);
        assert!(!css_csps[0].contains("'unsafe-eval'"));

        let r_304 = app
            .clone()
            .oneshot(
                Request::get("/css/main.css")
                    .header(IF_NONE_MATCH, etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_304.status(), StatusCode::NOT_MODIFIED);

        // 3. /devtoberfest/ splices 'unsafe-eval' into a SINGLE Content-Security-Policy header
        let r_devt = app
            .clone()
            .oneshot(Request::get("/devtoberfest/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_devt.status(), StatusCode::OK);
        let devt_csps: Vec<&str> = r_devt
            .headers()
            .get_all(CONTENT_SECURITY_POLICY)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(devt_csps.len(), 1);
        assert!(devt_csps[0].contains("'unsafe-eval'"));
        assert!(devt_csps[0].contains("'wasm-unsafe-eval'"));

        // 4. Path traversal rejected before route matching with 400 Bad Request
        let r_trav = app
            .clone()
            .oneshot(
                Request::get("/../../etc/passwd")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_trav.status(), StatusCode::BAD_REQUEST);

        // 5. Redirects: AEM /group.foo.html, pre-indexed /topics/cap.html, and open-redirect blocked
        let r_aem = app
            .clone()
            .oneshot(Request::get("/group.foo.html").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_aem.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            r_aem.headers().get(LOCATION).unwrap(),
            "/tutorials/group-foo"
        );

        let r_html = app
            .clone()
            .oneshot(
                Request::get("/topics/cap.html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_html.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(r_html.headers().get(LOCATION).unwrap(), "/topics/cap/");

        // Open redirect rule `/evil` -> `https://evil.example/phish` is ignored -> falls through to 404
        let r_evil = app
            .clone()
            .oneshot(Request::get("/evil").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_evil.status(), StatusCode::NOT_FOUND);

        // 6. Direct destination fast-path GET with $1/$2 rewrite + POST with csrfProtection:false
        let r_dest = app
            .clone()
            .oneshot(
                Request::get("/tutorials/cap-intro.model.json?v=2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_dest.status(), StatusCode::OK);
        assert_eq!(
            &r_dest.into_body().collect().await.unwrap().to_bytes()[..],
            br#"{"slug":"cap-intro"}"#
        );

        let r_mcp = app
            .clone()
            .oneshot(
                Request::post("/mcp/search")
                    .body(Body::from(r#"{"q":"cap"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_mcp.status(), StatusCode::OK);

        // 7. Fail-closed delegation to Node: xsuaa route, /login, and CSRF-protected POST
        // Bare `/admin-ui` (falling through to `^(.*)$` static catch-all) MUST 301-redirect to
        // `/admin-ui/` instead of serving `static/admin-ui/index.html` anonymously with 200 OK.
        let r_admin_bare = app
            .clone()
            .oneshot(Request::get("/admin-ui").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_admin_bare.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(r_admin_bare.headers().get(LOCATION).unwrap(), "/admin-ui/");

        let r_admin = app
            .clone()
            .oneshot(
                Request::get("/admin-ui/dashboard.html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_admin.status(), StatusCode::FOUND);
        assert_eq!(
            r_admin.headers().get(LOCATION).unwrap(),
            "https://uaa.example/oauth/authorize"
        );

        let r_login = app
            .clone()
            .oneshot(Request::get("/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_login.status(), StatusCode::FOUND);

        let r_csrf_post = app
            .clone()
            .oneshot(
                Request::post("/tutorials/cap-intro.model.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_csrf_post.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            &r_csrf_post.into_body().collect().await.unwrap().to_bytes()[..],
            b"csrf-checked-by-node"
        );
    }

    #[tokio::test]
    async fn end_to_end_xs_router_with_dynamic_redirects_hot_reload_and_hit_flush() {
        let tmp = tempfile::tempdir().unwrap();
        let static_dir = tmp.path().join("static");
        std::fs::create_dir_all(&static_dir).unwrap();
        std::fs::write(static_dir.join("404.html"), "<h1>404</h1>").unwrap();

        let srv = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/homepage/redirectsActive"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{
                    "@odata.context": "$metadata#redirectsActive",
                    "value": [
                        {
                            "id": "rule-abap",
                            "fromPath": "/abap",
                            "toPath": "/topics/abap-platform/",
                            "statusCode": 301,
                            "isPattern": false,
                            "isActive": true
                        }
                    ]
                }"#,
            ))
            .expect(1)
            .mount(&srv)
            .await;

        Mock::given(method("POST"))
            .and(path("/homepage/recordRedirectHits"))
            .and(body_json(serde_json::json!({
                "hits": [
                    { "id": "b1", "count": 1 },
                    { "id": "rule-abap", "count": 2 }
                ]
            })))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&srv)
            .await;

        let dyn_cfg = DynamicRedirectConfig::new(format!("{}/homepage/redirectsActive", srv.uri()))
            .with_hits_url(format!("{}/homepage/recordRedirectHits", srv.uri()))
            .with_bootstrap_rules(vec![RedirectRule {
                id: "b1".into(),
                from_path: "/index.html".into(),
                to_path: "/".into(),
                status_code: 301,
                is_regex: false,
            }]);

        let dyn_redirects =
            Arc::new(DynamicRedirects::new(dyn_cfg, StaticDirIndex::default()).unwrap());

        let config = XsAppConfig::from_json_str(FULL_TEST_XS_APP).unwrap();
        let app = XsRouter::new(config, tmp.path())
            .unwrap()
            .with_dynamic_redirects(Arc::clone(&dyn_redirects))
            .into_axum_router()
            .unwrap();

        // Hit bootstrap redirect before live refresh
        let r_boot = app
            .clone()
            .oneshot(Request::get("/index.html").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_boot.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(r_boot.headers().get(LOCATION).unwrap(), "/");

        // Hot-reload live table from wiremock
        assert_eq!(dyn_redirects.refresh_once().await.unwrap(), 1);

        // Hit live redirect twice (GET + HEAD) via XsRouter
        let r_live1 = app
            .clone()
            .oneshot(Request::get("/abap?ref=old").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_live1.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            r_live1.headers().get(LOCATION).unwrap(),
            "/topics/abap-platform/?ref=old"
        );

        let r_live2 = app
            .clone()
            .oneshot(Request::head("/abap").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_live2.status(), StatusCode::MOVED_PERMANENTLY);

        // Flush hits -> verifies exact `{ "hits": [{ "id": "b1", "count": 1 }, { "id": "rule-abap", "count": 2 }] }`
        let flushed = dyn_redirects.flush_hits_once().await.unwrap();
        assert_eq!(flushed, 2);
    }

    #[tokio::test]
    async fn delegate_prefixes_bypass_rust_redirects_and_static_files_to_node() {
        let tmp = tempfile::tempdir().unwrap();
        let static_dir = tmp.path().join("static");
        std::fs::create_dir_all(&static_dir).unwrap();
        std::fs::write(static_dir.join("search"), "static-search-file").unwrap();
        std::fs::write(static_dir.join("404.html"), "<h1>404</h1>").unwrap();

        let node_fallback = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/explore/?q=cap"))
            .expect(1)
            .mount(&node_fallback)
            .await;
        Mock::given(method("GET"))
            .and(path("/.well-known/mcp.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"mcp":"ok"}"#))
            .expect(1)
            .mount(&node_fallback)
            .await;

        let redirects = Arc::new(
            RedirectEngine::new(
                vec![RedirectRule {
                    id: "r-search".into(),
                    from_path: "/search".into(),
                    to_path: "/wrong-rust-redirect/".into(),
                    status_code: 301,
                    is_regex: false,
                }],
                vec![],
                StaticDirIndex::default(),
            )
            .unwrap(),
        );

        let config = XsAppConfig::from_json_str(FULL_TEST_XS_APP).unwrap();
        let app = XsRouter::new(config, tmp.path())
            .unwrap()
            .with_redirects(redirects)
            .with_node_backend(NodeBackend::Tcp(*node_fallback.address()))
            .with_delegate_prefixes(vec!["/search".into(), "/.well-known/mcp*".into()])
            .into_axum_router()
            .unwrap();

        // /search skips Rust redirect engine & static file and delegates straight to Node middleware
        let r_search = app
            .clone()
            .oneshot(Request::get("/search?q=cap").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_search.status(), StatusCode::FOUND);
        assert_eq!(r_search.headers().get(LOCATION).unwrap(), "/explore/?q=cap");

        // /.well-known/mcp.json delegates straight to Node
        let r_mcp = app
            .oneshot(
                Request::get("/.well-known/mcp.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_mcp.status(), StatusCode::OK);
        assert_eq!(
            &r_mcp.into_body().collect().await.unwrap().to_bytes()[..],
            br#"{"mcp":"ok"}"#
        );
    }

    #[tokio::test]
    async fn rejects_route_confusion_dot_segments_and_isolates_destination_vs_node_cookies() {
        let tmp = tempfile::tempdir().unwrap();
        let static_dir = tmp.path().join("static");
        std::fs::create_dir_all(&static_dir).unwrap();

        let srv_api = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/mcp/search"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("set-cookie", "JSESSIONID=cap-ws-sid; Path=/; HttpOnly")
                    .set_body_string("ok"),
            )
            .expect(1)
            .mount(&srv_api)
            .await;

        let node_fallback = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/login/callback"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "/")
                    .insert_header(
                        "set-cookie",
                        "JSESSIONID=approuter-session; Path=/; HttpOnly; Secure",
                    ),
            )
            .expect(1)
            .mount(&node_fallback)
            .await;

        let config = XsAppConfig::from_json_str(FULL_TEST_XS_APP).unwrap();
        let app = XsRouter::new(config, tmp.path())
            .unwrap()
            .with_destination_url("srv-api", srv_api.uri())
            .unwrap()
            .with_node_backend(NodeBackend::Tcp(*node_fallback.address()))
            .into_axum_router()
            .unwrap();

        // MED-05: encoded & raw dot-segments, encoded slashes, backslashes, NUL bytes -> 400 with 0 upstream hits
        for bad in [
            "/mcp/%2e%2e/admin/x",
            "/mcp/..%2fadmin",
            "/mcp/.%2E/.%2e/$api-docs/",
            "/mcp/../admin/x",
            "/mcp/%5cadmin",
            "/mcp/foo%00bar",
        ] {
            let r_get = app
                .clone()
                .oneshot(Request::get(bad).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                r_get.status(),
                StatusCode::BAD_REQUEST,
                "expected 400 on GET {bad}"
            );

            let r_post = app
                .clone()
                .oneshot(Request::post(bad).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                r_post.status(),
                StatusCode::BAD_REQUEST,
                "expected 400 on POST {bad}"
            );
        }
        assert!(srv_api.received_requests().await.unwrap().is_empty());
        assert!(node_fallback.received_requests().await.unwrap().is_empty());

        // MED-04: destination route strips JSESSIONID + internal headers and drops upstream JSESSIONID Set-Cookie
        let r_dest = app
            .clone()
            .oneshot(
                Request::post("/mcp/search")
                    .header("cookie", "JSESSIONID=user-apr-session; theme=dark")
                    .header("x-approuter-authorization", "Bearer forged")
                    .header("x-ias-token", "forged-ias")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_dest.status(), StatusCode::OK);
        assert!(r_dest.headers().get(http::header::SET_COOKIE).is_none());

        let dest_reqs = srv_api.received_requests().await.unwrap();
        assert_eq!(dest_reqs.len(), 1);
        assert_eq!(
            dest_reqs[0]
                .headers
                .get("cookie")
                .unwrap()
                .to_str()
                .unwrap(),
            "theme=dark"
        );
        assert!(
            dest_reqs[0]
                .headers
                .get("x-approuter-authorization")
                .is_none()
        );
        assert!(dest_reqs[0].headers.get("x-ias-token").is_none());

        // MED-04: Node supervisor delegation keeps client session/state cookie and passes Node's Set-Cookie through
        let r_login = app
            .oneshot(
                Request::get("/login/callback?code=xyz")
                    .header("cookie", "JSESSIONID=oauth-state-cookie")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_login.status(), StatusCode::FOUND);
        assert_eq!(
            r_login
                .headers()
                .get(http::header::SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap(),
            "JSESSIONID=approuter-session; Path=/; HttpOnly; Secure"
        );
        let node_reqs = node_fallback.received_requests().await.unwrap();
        assert_eq!(node_reqs.len(), 1);
        assert_eq!(
            node_reqs[0]
                .headers
                .get("cookie")
                .unwrap()
                .to_str()
                .unwrap(),
            "JSESSIONID=oauth-state-cookie"
        );
    }

    #[tokio::test]
    async fn passthrough_proxy_preserves_adt_cookies_redirects_strips_headers_signs_hmac_and_excludes_reentrance()
     {
        use http::header::SET_COOKIE;
        use sap_btp_env::SecretString;
        use wiremock::matchers::{header, header_exists};

        let tmp = tempfile::tempdir().unwrap();
        let static_dir = tmp.path().join("static");
        std::fs::create_dir_all(&static_dir).unwrap();
        std::fs::write(static_dir.join("502.html"), "<h1>Custom 502</h1>").unwrap();

        let adt_upstream = MockServer::start().await;
        // 1. Stateful ADT session handshake returning multi-value Set-Cookie + x-csrf-token
        Mock::given(method("GET"))
            .and(path("/sap/bc/adt/core/http/sessions"))
            .and(query_param("_", "1"))
            .and(header("mysapsso2", "PLG_RT_1"))
            .and(header_exists("x-abap-auth-ts"))
            .and(header_exists("x-abap-auth-sig"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "content-type",
                        "application/vnd.sap.adt.core.http.session.v3+xml; charset=utf-8",
                    )
                    .insert_header("x-csrf-token", "ADT_CSRF_123")
                    .append_header(
                        "set-cookie",
                        "SAP_SESSIONID_PLG_100=PLG_ABC; Path=/; HttpOnly; SameSite=Lax",
                    )
                    .append_header("set-cookie", "sap-usercontext=sap-client=100; Path=/")
                    .set_body_string("<http:session/>"),
            )
            .expect(1)
            .mount(&adt_upstream)
            .await;

        // 2. Manual 302 redirect (must NOT be auto-followed) with Set-Cookie + Location
        Mock::given(method("GET"))
            .and(path("/sap/bc/adt/redirect-test"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "http://127.0.0.1:54321/cb?ticket=T1")
                    .append_header("set-cookie", "SAP_SESSIONID_PLG_100=PLG_302; Path=/")
                    .set_body_string("redirecting"),
            )
            .expect(1)
            .mount(&adt_upstream)
            .await;

        // 3. PUT source body with Cookie, x-csrf-token, and HMAC signature over exact wire bytes
        Mock::given(method("PUT"))
            .and(path("/sap/bc/adt/oo/classes/zcl_demo/source/main"))
            .and(query_param("lockHandle", "L1"))
            .and(header("cookie", "SAP_SESSIONID_PLG_100=PLG_ABC"))
            .and(header("x-csrf-token", "ADT_CSRF_123"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("etag", "\"2\"")
                    .set_body_string("saved"),
            )
            .expect(1)
            .mount(&adt_upstream)
            .await;

        let node_fallback = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/sap/bc/adt/core/http/reentranceticket"))
            .and(query_param("sap-client", "100"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "http://127.0.0.1:9999/cb?ticket=NODE_SIGNED"),
            )
            .expect(1)
            .mount(&node_fallback)
            .await;

        let hmac_secret = SecretString::new("super-secret-abap-hmac");
        let pt_cfg = PassthroughProxyConfig {
            path_prefixes: vec!["/sap/bc/adt".into(), "/sap/public/bc/icf/logoff".into()],
            exclude_paths: vec!["/sap/bc/adt/core/http/reentranceticket".into()],
            destination: "srv-mcp-abap-api".into(),
            preserve_set_cookie: true,
            strip_header_prefixes: vec!["x-abap-user-".into(), "x-abap-auth-".into()],
            max_body_bytes: 64,
            timeout_secs: 5,
            hmac_secret_env: None,
            virtualhost_path: Some("/sap/public/bc/icf/virtualhost".into()),
        };
        let compiled_pt = CompiledPassthroughProxy::from_config(&pt_cfg)
            .unwrap()
            .with_hmac_secret(hmac_secret.clone());

        let config = XsAppConfig::from_json_str(FULL_TEST_XS_APP).unwrap();
        let app = XsRouter::new(config, tmp.path())
            .unwrap()
            .with_destination_url("srv-mcp-abap-api", adt_upstream.uri())
            .unwrap()
            .with_compiled_passthrough_proxies(vec![compiled_pt])
            .with_node_backend(NodeBackend::Tcp(*node_fallback.address()))
            .into_axum_router()
            .unwrap();

        // A. Session handshake: multi-value Set-Cookie preserved verbatim & spoofed headers stripped
        let r_sess = app
            .clone()
            .oneshot(
                Request::get("/sap/bc/adt/core/http/sessions?_=1")
                    .header("host", "developers.sap.com")
                    .header("mysapsso2", "PLG_RT_1")
                    .header("connection", "keep-alive, x-hop-custom")
                    .header("x-hop-custom", "must-strip")
                    .header("x-abap-user-id", "spoofed-user")
                    .header("x-abap-user-sig", "deadbeef")
                    .header("x-abap-auth-ts", "111")
                    .header("x-abap-auth-sig", "forged-sig")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_sess.status(), StatusCode::OK);
        assert_eq!(
            r_sess.headers().get("x-csrf-token").unwrap(),
            "ADT_CSRF_123"
        );
        let set_cookies: Vec<&str> = r_sess
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(
            set_cookies,
            vec![
                "SAP_SESSIONID_PLG_100=PLG_ABC; Path=/; HttpOnly; SameSite=Lax",
                "sap-usercontext=sap-client=100; Path=/",
            ]
        );
        assert_eq!(
            &r_sess.into_body().collect().await.unwrap().to_bytes()[..],
            b"<http:session/>"
        );

        // B. Manual 302 redirect preserved verbatim without following
        let r_302 = app
            .clone()
            .oneshot(
                Request::get("/sap/bc/adt/redirect-test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_302.status(), StatusCode::FOUND);
        assert_eq!(
            r_302.headers().get(LOCATION).unwrap(),
            "http://127.0.0.1:54321/cb?ticket=T1"
        );
        assert_eq!(
            r_302.headers().get(SET_COOKIE).unwrap(),
            "SAP_SESSIONID_PLG_100=PLG_302; Path=/"
        );

        // C. PUT within max_body_bytes succeeds and carries valid HMAC signature over exact wire bytes
        let put_body = b"CLASS zcl_demo DEFINITION.";
        let r_put = app
            .clone()
            .oneshot(
                Request::put("/sap/bc/adt/oo/classes/zcl_demo/source/main?lockHandle=L1")
                    .header("cookie", "SAP_SESSIONID_PLG_100=PLG_ABC")
                    .header("x-csrf-token", "ADT_CSRF_123")
                    .body(Body::from(&put_body[..]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_put.status(), StatusCode::OK);
        assert_eq!(r_put.headers().get("etag").unwrap(), "\"2\"");

        // Verify upstream received stripped spoof headers + valid HMAC signature
        let adt_reqs = adt_upstream.received_requests().await.unwrap();
        assert_eq!(adt_reqs.len(), 3);
        let sess_req = &adt_reqs[0];
        assert!(sess_req.headers.get("x-abap-user-id").is_none());
        assert!(sess_req.headers.get("x-abap-user-sig").is_none());
        assert!(sess_req.headers.get("x-hop-custom").is_none());
        let sess_ts: u64 = sess_req
            .headers
            .get("x-abap-auth-ts")
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let (_, expected_sess_sig) = sign_abap_service_request(
            &hmac_secret,
            "GET",
            "/sap/bc/adt/core/http/sessions",
            b"",
            sess_ts,
        );
        assert_eq!(
            sess_req
                .headers
                .get("x-abap-auth-sig")
                .unwrap()
                .to_str()
                .unwrap(),
            expected_sess_sig
        );

        let put_req = &adt_reqs[2];
        assert_eq!(put_req.body, put_body);
        let put_ts: u64 = put_req
            .headers
            .get("x-abap-auth-ts")
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let (_, expected_put_sig) = sign_abap_service_request(
            &hmac_secret,
            "PUT",
            "/sap/bc/adt/oo/classes/zcl_demo/source/main",
            put_body,
            put_ts,
        );
        assert_eq!(
            put_req
                .headers
                .get("x-abap-auth-sig")
                .unwrap()
                .to_str()
                .unwrap(),
            expected_put_sig
        );

        // D. Request exceeding max_body_bytes returns 413 without touching upstream (both Content-Length and streamed)
        let r_big_stream = app
            .clone()
            .oneshot(
                Request::put("/sap/bc/adt/oo/classes/zcl_demo/source/main")
                    .body(Body::from("x".repeat(100)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_big_stream.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let r_big_cl = app
            .clone()
            .oneshot(
                Request::put("/sap/bc/adt/oo/classes/zcl_demo/source/main")
                    .header("content-length", "999999")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_big_cl.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(adt_upstream.received_requests().await.unwrap().len(), 3);

        // E. Excluded path (/sap/bc/adt/core/http/reentranceticket) fails closed to Node delegate!
        let r_reentrance = app
            .clone()
            .oneshot(
                Request::get("/sap/bc/adt/core/http/reentranceticket?sap-client=100")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_reentrance.status(), StatusCode::FOUND);
        assert_eq!(
            r_reentrance.headers().get(LOCATION).unwrap(),
            "http://127.0.0.1:9999/cb?ticket=NODE_SIGNED"
        );
        assert_eq!(adt_upstream.received_requests().await.unwrap().len(), 3);
        assert_eq!(node_fallback.received_requests().await.unwrap().len(), 1);

        // F. virtualhost returns {} for local http:// mock upstream (matches abap-adt-proxy.js!)
        let r_vh_http = app
            .clone()
            .oneshot(
                Request::get("/sap/public/bc/icf/virtualhost")
                    .header("host", "developers.sap.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_vh_http.status(), StatusCode::OK);
        assert_eq!(
            r_vh_http.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "application/json; charset=utf-8"
        );
        assert_eq!(r_vh_http.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            &r_vh_http.into_body().collect().await.unwrap().to_bytes()[..],
            b"{}"
        );

        // G. virtualhost with https:// destination returns exact split UI/API JSON directly in Rust
        let https_app = XsRouter::new(
            XsAppConfig::from_json_str(FULL_TEST_XS_APP).unwrap(),
            tmp.path(),
        )
        .unwrap()
        .with_destination_url(
            "srv-mcp-abap-api",
            "https://tutorial-system-prod-abap-cloud-mcp.cfapps.eu10-005.hana.ondemand.com/",
        )
        .unwrap()
        .with_passthrough_proxies(std::slice::from_ref(&pt_cfg))
        .unwrap()
        .into_axum_router()
        .unwrap();

        let r_vh = https_app
            .oneshot(
                Request::get("/sap/public/bc/icf/virtualhost?_=1")
                    .header("x-forwarded-host", "developers.sap.com, edge.internal")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_vh.status(), StatusCode::OK);
        let vh_json: serde_json::Value =
            serde_json::from_slice(&r_vh.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(
            vh_json,
            serde_json::json!({
                "relatedUrls": {
                    "ui": "https://developers.sap.com",
                    "api": "https://tutorial-system-prod-abap-cloud-mcp.cfapps.eu10-005.hana.ondemand.com",
                }
            })
        );
    }

    #[tokio::test]
    async fn passthrough_proxy_fails_closed_when_destination_missing_or_preserve_cookie_disabled() {
        use http::header::SET_COOKIE;

        let tmp = tempfile::tempdir().unwrap();
        let static_dir = tmp.path().join("static");
        std::fs::create_dir_all(&static_dir).unwrap();
        std::fs::write(static_dir.join("502.html"), "<h1>Custom 502</h1>").unwrap();

        let pt_cfg = PassthroughProxyConfig {
            path_prefixes: vec!["/sap/bc/adt".into()],
            exclude_paths: vec![],
            destination: "srv-mcp-abap-api".into(),
            preserve_set_cookie: false,
            strip_header_prefixes: vec![],
            max_body_bytes: DEFAULT_PASSTHROUGH_MAX_BODY_BYTES,
            timeout_secs: 5,
            hmac_secret_env: None,
            virtualhost_path: Some("/sap/public/bc/icf/virtualhost".into()),
        };

        // 1. Missing destination with NO Node fallback -> fails closed with 502 Bad Gateway
        let app_no_dest = XsRouter::new(
            XsAppConfig::from_json_str(FULL_TEST_XS_APP).unwrap(),
            tmp.path(),
        )
        .unwrap()
        .with_passthrough_proxies(std::slice::from_ref(&pt_cfg))
        .unwrap()
        .into_axum_router()
        .unwrap();

        let r_missing = app_no_dest
            .clone()
            .oneshot(
                Request::get("/sap/bc/adt/discovery")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_missing.status(), StatusCode::BAD_GATEWAY);

        let r_missing_vh = app_no_dest
            .oneshot(
                Request::get("/sap/public/bc/icf/virtualhost")
                    .header("host", "developers.sap.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_missing_vh.status(), StatusCode::BAD_GATEWAY);

        // 2. preserve_set_cookie = false strips backend session cookies while keeping persistent ones
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/sap/bc/adt/discovery"))
            .respond_with(
                ResponseTemplate::new(200)
                    .append_header("set-cookie", "SAP_SESSIONID_PLG_100=ephemeral; Path=/")
                    .append_header("set-cookie", "ui_theme=dark; Path=/; Max-Age=3600")
                    .set_body_string("<discovery/>"),
            )
            .expect(1)
            .mount(&upstream)
            .await;

        let app_strip_cookie = XsRouter::new(
            XsAppConfig::from_json_str(FULL_TEST_XS_APP).unwrap(),
            tmp.path(),
        )
        .unwrap()
        .with_destination_url("srv-mcp-abap-api", upstream.uri())
        .unwrap()
        .with_passthrough_proxies(&[pt_cfg])
        .unwrap()
        .into_axum_router()
        .unwrap();

        let r_ok = app_strip_cookie
            .oneshot(
                Request::get("/sap/bc/adt/discovery")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);
        let cookies: Vec<&str> = r_ok
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(cookies, vec!["ui_theme=dark; Path=/; Max-Age=3600"]);
    }

    #[tokio::test]
    async fn stateless_routes_handle_search_sitemap_and_security_txt_while_delegating_unhandled() {
        let tmp = tempfile::tempdir().unwrap();
        let static_dir = tmp.path().join("static");
        std::fs::create_dir_all(&static_dir).unwrap();
        std::fs::write(static_dir.join("sitemap.xml"), "<urlset/>").unwrap();

        let node_fallback = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/mcp.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"mcp":true}"#))
            .expect(1)
            .mount(&node_fallback)
            .await;
        Mock::given(method("GET"))
            .and(path("/search/tutorials"))
            .and(query_param("q", "cap"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"items":[]}"#))
            .expect(1)
            .mount(&node_fallback)
            .await;

        let sec_body = "Contact: https://www.sap.com/report-a-vulnerability\nExpires: 2028-01-31T18:29:00.000Z\n";
        let stateless_cfg = StatelessRoutesConfig {
            search_redirect: Some(SearchRedirectConfig {
                enabled: true,
                path: "/search".into(),
                target: "/tutorial-navigator/".into(),
                status_code: 301,
            }),
            sitemap_index_redirect: Some(SitemapIndexRedirectConfig {
                enabled: true,
                prefix: "/sitemap_".into(),
                target: "/sitemap.xml".into(),
                status_code: 301,
            }),
            security_txt: Some(SecurityTxtConfig {
                enabled: true,
                path: "/.well-known/security.txt".into(),
                body: Some(sec_body.into()),
                file: None,
                cache_control: None,
            }),
        };

        let app = XsRouter::new(
            XsAppConfig::from_json_str(FULL_TEST_XS_APP).unwrap(),
            tmp.path(),
        )
        .unwrap()
        .with_stateless_routes(&stateless_cfg)
        .unwrap()
        .with_delegate_prefixes(vec!["/.well-known/mcp*".into(), "/search".into()])
        .with_node_backend(NodeBackend::Tcp(*node_fallback.address()))
        .into_axum_router()
        .unwrap();

        // 1. Exact /search?q=cap -> 301 /tutorial-navigator/?q=cap directly in Rust
        let r_search = app
            .clone()
            .oneshot(Request::get("/search?q=cap").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_search.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            r_search.headers().get(LOCATION).unwrap(),
            "/tutorial-navigator/?q=cap"
        );

        // 2. Deeper /search/tutorials?q=cap is NOT hijacked -> delegates to Node
        let r_search_api = app
            .clone()
            .oneshot(
                Request::get("/search/tutorials?q=cap")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_search_api.status(), StatusCode::OK);
        assert_eq!(
            &r_search_api.into_body().collect().await.unwrap().to_bytes()[..],
            br#"{"items":[]}"#
        );

        // 3. Legacy /sitemap_index.xml and /sitemap_2.xml -> 301 /sitemap.xml (dropping query)
        let r_sm = app
            .clone()
            .oneshot(
                Request::get("/sitemap_2.xml?bot=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_sm.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(r_sm.headers().get(LOCATION).unwrap(), "/sitemap.xml");

        // 4. Canonical /sitemap.xml still served normally (not redirected)
        let r_sm_live = app
            .clone()
            .oneshot(Request::get("/sitemap.xml").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_sm_live.status(), StatusCode::OK);
        assert_eq!(
            &r_sm_live.into_body().collect().await.unwrap().to_bytes()[..],
            b"<urlset/>"
        );

        // 5. /.well-known/security.txt served directly with text/plain; charset=utf-8
        let r_sec = app
            .clone()
            .oneshot(
                Request::get("/.well-known/security.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_sec.status(), StatusCode::OK);
        assert_eq!(
            r_sec.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            r_sec.headers().get(CACHE_CONTROL).unwrap(),
            "public, max-age=3600"
        );
        assert_eq!(
            &r_sec.into_body().collect().await.unwrap().to_bytes()[..],
            sec_body.as_bytes()
        );

        // 6. /.well-known/mcp.json continues delegating transparently to Node
        let r_mcp = app
            .oneshot(
                Request::get("/.well-known/mcp.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_mcp.status(), StatusCode::OK);
        assert_eq!(
            &r_mcp.into_body().collect().await.unwrap().to_bytes()[..],
            br#"{"mcp":true}"#
        );
    }

    #[tokio::test]
    async fn disabled_stateless_routes_and_missing_passthrough_dest_delegate_to_node_and_timeout_returns_502()
     {
        let tmp = tempfile::tempdir().unwrap();
        let static_dir = tmp.path().join("static");
        std::fs::create_dir_all(&static_dir).unwrap();
        std::fs::write(static_dir.join("502.html"), "<h1>Custom 502</h1>").unwrap();

        let slow_upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/sap/bc/adt/slow"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_secs(3))
                    .set_body_string("too-late"),
            )
            .mount(&slow_upstream)
            .await;

        let node_fallback = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search"))
            .respond_with(ResponseTemplate::new(200).set_body_string("node-search"))
            .expect(1)
            .mount(&node_fallback)
            .await;
        Mock::given(method("GET"))
            .and(path("/.well-known/security.txt"))
            .respond_with(ResponseTemplate::new(200).set_body_string("node-sec"))
            .expect(1)
            .mount(&node_fallback)
            .await;
        Mock::given(method("GET"))
            .and(path("/sap/bc/missing-dest/ping"))
            .respond_with(ResponseTemplate::new(200).set_body_string("node-missing-dest"))
            .expect(1)
            .mount(&node_fallback)
            .await;
        Mock::given(method("GET"))
            .and(path("/login"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "https://uaa/login"))
            .expect(1)
            .mount(&node_fallback)
            .await;

        let pt_configs = vec![
            PassthroughProxyConfig {
                path_prefixes: vec!["/sap/bc/adt".into()],
                exclude_paths: vec![],
                destination: "srv-slow-abap".into(),
                preserve_set_cookie: true,
                strip_header_prefixes: vec![],
                max_body_bytes: DEFAULT_PASSTHROUGH_MAX_BODY_BYTES,
                timeout_secs: 1,
                hmac_secret_env: None,
                virtualhost_path: None,
            },
            PassthroughProxyConfig {
                path_prefixes: vec!["/sap/bc/missing-dest".into(), "/login".into()],
                exclude_paths: vec![],
                destination: "unregistered-dest".into(),
                preserve_set_cookie: true,
                strip_header_prefixes: vec![],
                max_body_bytes: DEFAULT_PASSTHROUGH_MAX_BODY_BYTES,
                timeout_secs: 5,
                hmac_secret_env: None,
                virtualhost_path: None,
            },
        ];

        let disabled_stateless = StatelessRoutesConfig {
            search_redirect: Some(SearchRedirectConfig {
                enabled: false,
                ..Default::default()
            }),
            sitemap_index_redirect: Some(SitemapIndexRedirectConfig {
                enabled: false,
                ..Default::default()
            }),
            security_txt: Some(SecurityTxtConfig {
                enabled: false,
                ..Default::default()
            }),
        };

        let app = XsRouter::new(
            XsAppConfig::from_json_str(FULL_TEST_XS_APP).unwrap(),
            tmp.path(),
        )
        .unwrap()
        .with_destination_url("srv-slow-abap", slow_upstream.uri())
        .unwrap()
        .with_passthrough_proxies(&pt_configs)
        .unwrap()
        .with_stateless_routes(&disabled_stateless)
        .unwrap()
        .with_delegate_prefixes(vec!["/search".into(), "/.well-known/security.txt".into()])
        .with_node_backend(NodeBackend::Tcp(*node_fallback.address()))
        .into_axum_router()
        .unwrap();

        // 1. Upstream timeout returns 502 Bad Gateway
        let r_timeout = app
            .clone()
            .oneshot(
                Request::get("/sap/bc/adt/slow")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_timeout.status(), StatusCode::BAD_GATEWAY);

        // 2. Unregistered destination fails closed to Node when Node backend is present
        let r_missing = app
            .clone()
            .oneshot(
                Request::get("/sap/bc/missing-dest/ping")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_missing.status(), StatusCode::OK);
        assert_eq!(
            &r_missing.into_body().collect().await.unwrap().to_bytes()[..],
            b"node-missing-dest"
        );

        // 3. Reserved /login path is NEVER hijacked by a misconfigured passthrough proxy
        let r_login = app
            .clone()
            .oneshot(Request::get("/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_login.status(), StatusCode::FOUND);

        // 4. Disabled stateless routes delegate transparently to Node
        let r_search = app
            .clone()
            .oneshot(Request::get("/search").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            &r_search.into_body().collect().await.unwrap().to_bytes()[..],
            b"node-search"
        );
        let r_sec = app
            .oneshot(
                Request::get("/.well-known/security.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            &r_sec.into_body().collect().await.unwrap().to_bytes()[..],
            b"node-sec"
        );
    }
}
