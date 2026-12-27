//! Linear-time `xs-app.json` route compiler, matcher, and fail-closed classifier.

use http::Method;
use regex::{Captures, Regex, RegexSet};
use tracing::warn;

use crate::config::{AuthenticationMethod, XsAppConfig, XsRoute};
use crate::error::{Result, XsRouterError};

/// Built-in auth/OAuth/OIDC shim paths that MUST ALWAYS fail closed to Node `@sap/approuter`.
const RESERVED_AUTH_SEGMENTS: &[&str] = &[
    "/login",
    "/logout",
    "/backchannel-logout",
    "/github-oidc",
    "/sap-oauth",
];

/// Built-in `.well-known` OAuth/OIDC discovery prefixes that MUST ALWAYS fail closed to Node.
const RESERVED_AUTH_PREFIXES: &[&str] = &["/.well-known/oauth-", "/.well-known/openid-"];

/// Result of matching a request path against compiled `xs-app.json` routes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedRoute {
    /// Zero-based index of the matched route in `xs-app.json` `routes`.
    pub index: usize,
    /// Original incoming path and query string.
    pub original_path_and_query: String,
    /// Path rewritten through `route.target` capture-group substitution (or original path if `target` is unset).
    pub rewritten_path: String,
    /// Clone of the matched [`XsRoute`] definition.
    pub route: XsRoute,
    /// True when the route's regex used a non-linear JS feature (such as lookaround)
    /// and therefore must fail closed to Node `@sap/approuter`.
    pub delegate_only: bool,
}

/// Classification of how `sap-xs-router` should handle a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAction {
    /// Serve a static asset directly from `localDir` (only when effective auth is `"none"`).
    StaticLocal {
        /// Configured `localDir` relative to the approuter base directory.
        local_dir: String,
        /// Target path after capture-group rewriting.
        rewritten_path: String,
        /// Optional `Cache-Control` header configured on the route.
        cache_control: Option<String>,
    },
    /// Reverse-proxy directly to a configured destination (only when effective auth is `"none"`
    /// AND either `csrfProtection == Some(false)` or the HTTP method is safe `GET`/`HEAD`/`OPTIONS`).
    ProxyDestination {
        /// Logical destination name from `xs-app.json`.
        destination_name: String,
        /// Target path (and query) after capture-group rewriting.
        rewritten_path: String,
    },
    /// Fail-closed delegation to the supervised Node `@sap/approuter` process.
    DelegateToNode,
    /// Reject ambiguous / path-traversal request paths with `400 Bad Request` before routing.
    RejectBadRequest,
}

#[derive(Debug)]
struct CompiledRoute {
    route: XsRoute,
    regex: Option<Regex>,
    delegate_only: bool,
}

/// Compiled linear-time (`RegexSet`) matcher for an `xs-app.json` route table.
#[derive(Debug)]
pub struct RouteMatcher {
    authentication_method: AuthenticationMethod,
    regex_set: RegexSet,
    routes: Vec<CompiledRoute>,
    configured_auth_paths: Vec<String>,
    delegate_prefixes: Vec<String>,
}

impl RouteMatcher {
    /// Compile all `routes[].source` patterns from `config` into a single linear-time [`RegexSet`]
    /// plus per-route [`Regex`] instances for capture-group `$1`/`$2` rewriting.
    ///
    /// Routes using JavaScript-only lookaround assertions (e.g. `(?!...)`) cannot be evaluated
    /// in Rust's linear-time `regex` engine; rather than failing startup on valid production
    /// `xs-app.json` files, they are compiled as a conservative prefix superset marked
    /// `delegate_only = true` so every matching request fails closed to Node `@sap/approuter`
    /// while preserving exact top-to-bottom precedence.
    pub fn compile(config: &XsAppConfig) -> Result<Self> {
        let mut set_patterns = Vec::with_capacity(config.routes.len());
        let mut compiled_routes = Vec::with_capacity(config.routes.len());

        for (index, route) in config.routes.iter().enumerate() {
            match Regex::new(&route.source) {
                Ok(re) => {
                    set_patterns.push(route.source.clone());
                    compiled_routes.push(CompiledRoute {
                        route: route.clone(),
                        regex: Some(re),
                        delegate_only: false,
                    });
                }
                Err(_) if uses_unsupported_js_regex_feature(&route.source) => {
                    let fallback = conservative_prefix_pattern(&route.source);
                    warn!(
                        route_index = index,
                        source = %route.source,
                        fallback_pattern = %fallback,
                        "xs-app.json route uses JS-only regex construct (e.g. lookaround); compiling conservative superset and delegating to Node"
                    );
                    set_patterns.push(fallback);
                    compiled_routes.push(CompiledRoute {
                        route: route.clone(),
                        regex: None,
                        delegate_only: true,
                    });
                }
                Err(source) => {
                    return Err(XsRouterError::InvalidRouteRegex {
                        index,
                        pattern: route.source.clone(),
                        source,
                    });
                }
            }
        }

        let regex_set =
            RegexSet::new(&set_patterns).map_err(|source| XsRouterError::InvalidRouteRegex {
                index: 0,
                pattern: "<RegexSet>".into(),
                source,
            })?;

        let mut configured_auth_paths = Vec::new();
        if let Some(login) = &config.login
            && !login.callback_endpoint.is_empty()
        {
            configured_auth_paths.push(login.callback_endpoint.clone());
        }
        if let Some(logout) = &config.logout {
            if !logout.logout_endpoint.is_empty() {
                configured_auth_paths.push(logout.logout_endpoint.clone());
            }
            if let Some(bc) = &logout.back_channel_logout_endpoint
                && !bc.is_empty()
            {
                configured_auth_paths.push(bc.clone());
            }
        }

        Ok(Self {
            authentication_method: config.authentication_method,
            regex_set,
            routes: compiled_routes,
            configured_auth_paths,
            delegate_prefixes: Vec::new(),
        })
    }

    /// Register additional path prefixes that MUST always fail closed to the supervised
    /// Node `@sap/approuter` process (for example custom `insertMiddleware.first` handlers
    /// registered in an application's `server.js` such as `/.well-known/mcp*`, `/search`,
    /// or `/sitemap_index.xml`).
    ///
    /// Matching rules:
    /// - Entries ending with `*` (e.g. `"/.well-known/mcp*"`) match any path starting with
    ///   the prefix before `*`.
    /// - All other entries match either the exact path or a path segment boundary
    ///   (`"/search"` matches `"/search"` and `"/search/foo"`, but not `"/search-results"`).
    #[must_use]
    pub fn with_delegate_prefixes(mut self, prefixes: impl IntoIterator<Item = String>) -> Self {
        for raw in prefixes {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && trimmed.starts_with('/') {
                self.delegate_prefixes.push(trimmed.to_string());
            }
        }
        self
    }

    /// Returns `true` if `path_and_query` matches any configured `delegate_prefixes` entry.
    #[must_use]
    pub fn is_delegated_prefix(&self, path_and_query: &str) -> bool {
        if self.delegate_prefixes.is_empty() {
            return false;
        }
        let pathname = strip_query_and_fragment(path_and_query);
        self.delegate_prefixes.iter().any(|prefix| {
            if let Some(stem) = prefix.strip_suffix('*') {
                pathname.starts_with(stem)
            } else {
                matches_path_segment(pathname, prefix)
            }
        })
    }

    /// Match `path_and_query` against the compiled route table, returning the **lowest matching index**
    /// (preserving exact `xs-app.json` top-to-bottom precedence).
    #[must_use]
    pub fn match_route(&self, path_and_query: &str) -> Option<MatchedRoute> {
        let idx = self.regex_set.matches(path_and_query).into_iter().next()?;
        Some(self.build_matched(idx, path_and_query))
    }

    /// Match `path_and_query` for a specific HTTP `method`, respecting route-level `httpMethods`
    /// filters while picking the **lowest matching index**.
    #[must_use]
    pub fn match_route_for_method(
        &self,
        method: &Method,
        path_and_query: &str,
    ) -> Option<MatchedRoute> {
        let idx = self
            .regex_set
            .matches(path_and_query)
            .into_iter()
            .find(|&i| self.routes[i].route.allows_method(method))?;
        Some(self.build_matched(idx, path_and_query))
    }

    /// Returns `true` if `path_and_query` targets a login, logout, back-channel logout,
    /// OAuth shim, or `.well-known` OAuth/OIDC endpoint that must always delegate to Node.
    #[must_use]
    pub fn is_reserved_auth_path(&self, path_and_query: &str) -> bool {
        let pathname = strip_query_and_fragment(path_and_query);

        for configured in &self.configured_auth_paths {
            if matches_path_segment(pathname, configured) {
                return true;
            }
        }

        for reserved in RESERVED_AUTH_SEGMENTS {
            if matches_path_segment(pathname, reserved) {
                return true;
            }
        }

        for prefix in RESERVED_AUTH_PREFIXES {
            if pathname.starts_with(prefix) {
                return true;
            }
        }

        false
    }

    /// Match and classify an incoming HTTP request into a [`RouteAction`].
    ///
    /// Always fails closed to [`RouteAction::DelegateToNode`] for:
    /// - Reserved auth / login / logout / OAuth shim / `.well-known/oauth-` / `.well-known/openid-` paths
    /// - Unmatched routes or routes with JS-only regex features
    /// - Routes with effective authentication other than `"none"` (`"xsuaa"`, `"ias"`, `"basic"`, etc.)
    /// - Any `service` route
    /// - Any mutating HTTP method (anything other than `GET`, `HEAD`, `OPTIONS`) when `csrfProtection != Some(false)`
    #[must_use]
    pub fn classify(&self, method: &Method, path_and_query: &str) -> RouteAction {
        if validate_pathname(path_and_query).is_err() {
            return RouteAction::RejectBadRequest;
        }
        if self.is_delegated_prefix(path_and_query) || self.is_reserved_auth_path(path_and_query) {
            return RouteAction::DelegateToNode;
        }
        let Some(matched) = self.match_route_for_method(method, path_and_query) else {
            return RouteAction::DelegateToNode;
        };
        self.classify_matched(method, &matched)
    }

    /// Classify an already-matched route for the given HTTP `method`.
    #[must_use]
    pub fn classify_matched(&self, method: &Method, matched: &MatchedRoute) -> RouteAction {
        if validate_pathname(&matched.original_path_and_query).is_err()
            || validate_pathname(&matched.rewritten_path).is_err()
        {
            return RouteAction::RejectBadRequest;
        }
        if self.is_delegated_prefix(&matched.original_path_and_query)
            || self.is_reserved_auth_path(&matched.original_path_and_query)
        {
            return RouteAction::DelegateToNode;
        }
        if matched.delegate_only {
            return RouteAction::DelegateToNode;
        }
        if matched.route.service.is_some() {
            return RouteAction::DelegateToNode;
        }

        let effective_auth = matched.route.effective_auth(self.authentication_method);
        if !effective_auth.eq_ignore_ascii_case("none") {
            return RouteAction::DelegateToNode;
        }

        let is_safe_method = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
        let csrf_explicitly_disabled = matched.route.csrf_protection == Some(false);
        if !is_safe_method && !csrf_explicitly_disabled {
            return RouteAction::DelegateToNode;
        }

        if let Some(local_dir) = &matched.route.local_dir {
            return RouteAction::StaticLocal {
                local_dir: local_dir.clone(),
                rewritten_path: matched.rewritten_path.clone(),
                cache_control: matched.route.cache_control.clone(),
            };
        }

        if let Some(destination_name) = &matched.route.destination {
            return RouteAction::ProxyDestination {
                destination_name: destination_name.clone(),
                rewritten_path: matched.rewritten_path.clone(),
            };
        }

        RouteAction::DelegateToNode
    }

    /// Number of compiled routes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// Returns `true` if the route table is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    fn build_matched(&self, idx: usize, path_and_query: &str) -> MatchedRoute {
        let entry = &self.routes[idx];
        let rewritten_path = match (&entry.route.target, &entry.regex) {
            (Some(target), Some(re)) => match re.captures(path_and_query) {
                Some(caps) => expand_target(target, &caps),
                None => target.clone(),
            },
            (Some(target), None) => target.clone(),
            (None, _) => path_and_query.to_string(),
        };

        MatchedRoute {
            index: idx,
            original_path_and_query: path_and_query.to_string(),
            rewritten_path,
            route: entry.route.clone(),
            delegate_only: entry.delegate_only,
        }
    }
}

/// Expand JS / `@sap/approuter`-style `$1`, `$2`, ..., `${1}`, and `$$` capture-group
/// placeholders in a route `target` template.
///
/// Unmatched optional capture groups expand to the empty string `""`, matching
/// JavaScript `String.prototype.replace` and `@sap/approuter`.
#[must_use]
pub fn expand_target(template: &str, caps: &Captures<'_>) -> String {
    let bytes = template.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(template.len() + 16);
    let mut i = 0;

    while i < len {
        if bytes[i] == b'$' && i + 1 < len {
            let next = bytes[i + 1];
            if next == b'$' {
                out.push('$');
                i += 2;
                continue;
            }
            if next == b'{'
                && let Some(close_rel) = template[i + 2..].find('}')
            {
                let inner = &template[i + 2..i + 2 + close_rel];
                if !inner.is_empty()
                    && inner.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(group_idx) = inner.parse::<usize>()
                    && group_idx < caps.len()
                {
                    if let Some(m) = caps.get(group_idx) {
                        out.push_str(m.as_str());
                    }
                    i += 2 + close_rel + 1;
                    continue;
                }
            }
            if next.is_ascii_digit() {
                // JS String.prototype.replace supports 1- or 2-digit group references ($1..$99).
                // Prefer 2 digits if within capture count, else fall back to 1 digit.
                let mut consumed = 0usize;
                let mut chosen: Option<usize> = None;

                if i + 2 < len
                    && bytes[i + 2].is_ascii_digit()
                    && let Ok(two_digit) = template[i + 1..i + 3].parse::<usize>()
                    && two_digit > 0
                    && two_digit < caps.len()
                {
                    chosen = Some(two_digit);
                    consumed = 3;
                }

                if chosen.is_none()
                    && let Ok(one_digit) = template[i + 1..i + 2].parse::<usize>()
                    && one_digit < caps.len()
                {
                    chosen = Some(one_digit);
                    consumed = 2;
                }

                if let Some(group_idx) = chosen {
                    if let Some(m) = caps.get(group_idx) {
                        out.push_str(m.as_str());
                    }
                    i += consumed;
                    continue;
                }
            }
        }

        // Advance by one full UTF-8 character.
        let ch = template[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Maximum iterative percent-decode passes when validating request pathnames
/// (matches `@sap/approuter` `url-utils.js` `MAX_DECODE_ITERATIONS = 5`).
const MAX_PATHNAME_DECODE_ITERATIONS: usize = 5;

/// Validate the pathname component of `path_and_query` before route matching or proxying.
///
/// Mirrors `@sap/approuter` `url-utils.js#validatePathname` and rejects with
/// [`XsRouterError::PathTraversal`] any path (raw or iteratively percent-decoded up to 5 passes)
/// that contains:
/// - dot segments (`"."` or `".."`, raw or percent-encoded such as `%2e` / `%252e`)
/// - backslash separators (`\` or `%5c` / `%5C`)
/// - NUL bytes (`\0` or `%00`)
/// - percent-encoded forward slashes (`%2f` / `%2F`)
/// - malformed percent escapes on the raw wire path or invalid UTF-8 sequences
/// - more than 5 nested percent-encoding layers
pub fn validate_pathname(path_and_query: &str) -> Result<()> {
    let pathname = strip_query_and_fragment(path_and_query);
    if pathname.is_empty() || !pathname.starts_with('/') {
        return Err(XsRouterError::PathTraversal(path_and_query.to_string()));
    }

    let mut current = pathname.to_string();
    let mut iterations = 0usize;

    loop {
        if has_forbidden_pathname_tokens(&current) {
            return Err(XsRouterError::PathTraversal(path_and_query.to_string()));
        }

        let strict_hex = iterations == 0;
        let Some(decoded) = decode_pathname_once(&current, strict_hex) else {
            return Err(XsRouterError::PathTraversal(path_and_query.to_string()));
        };

        if decoded == current {
            return Ok(());
        }

        iterations += 1;
        if iterations > MAX_PATHNAME_DECODE_ITERATIONS {
            return Err(XsRouterError::PathTraversal(path_and_query.to_string()));
        }

        current = decoded;
    }
}

fn has_forbidden_pathname_tokens(pathname: &str) -> bool {
    if pathname.contains('\0') || pathname.contains('\\') {
        return true;
    }

    let bytes = pathname.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            let b = (hi << 4) | lo;
            // Reject encoded NUL (%00), encoded forward slash (%2f/%2F), and encoded backslash (%5c/%5C).
            if b == 0 || b == b'/' || b == b'\\' {
                return true;
            }
            i += 3;
            continue;
        }
        i += 1;
    }

    pathname.split('/').any(|seg| seg == "." || seg == "..")
}

fn decode_pathname_once(input: &str, strict_hex: bool) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
            {
                let b = (hi << 4) | lo;
                if b == 0 {
                    return None;
                }
                out.push(b);
                i += 3;
                continue;
            }
            if strict_hex {
                return None;
            }
            // Subsequent decode passes treat bare `%` (from a prior `%25` decode) literally,
            // matching `@sap/approuter` `decodedPath.replace(/%(?![0-9A-Fa-f]{2})/g, '%25')`.
            out.push(b'%');
            i += 1;
        } else {
            if bytes[i] == 0 {
                return None;
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_query_and_fragment(path_and_query: &str) -> &str {
    let end = path_and_query
        .find(['?', '#'])
        .unwrap_or(path_and_query.len());
    &path_and_query[..end]
}

fn matches_path_segment(pathname: &str, segment: &str) -> bool {
    let trimmed = segment.trim_end_matches('/');
    if trimmed.is_empty() {
        return pathname == "/";
    }
    pathname == trimmed
        || pathname
            .strip_prefix(trimmed)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn uses_unsupported_js_regex_feature(pattern: &str) -> bool {
    pattern.contains("(?!")
        || pattern.contains("(?=")
        || pattern.contains("(?<!")
        || pattern.contains("(?<=")
        || (1..=9).any(|d| pattern.contains(&format!("\\{d}")))
}

fn conservative_prefix_pattern(pattern: &str) -> String {
    let cut = ["(?!", "(?=", "(?<!", "(?<="]
        .iter()
        .filter_map(|needle| pattern.find(needle))
        .min();

    if let Some(pos) = cut {
        let candidate = format!("{}.*", &pattern[..pos]);
        if Regex::new(&candidate).is_ok() {
            return candidate;
        }
    }
    "^".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const REALISTIC_XS_APP: &str = r#"{
        "authenticationMethod": "route",
        "websockets": { "enabled": true },
        "login": { "callbackEndpoint": "/login/callback" },
        "logout": {
            "logoutEndpoint": "/logout",
            "logoutPage": "/",
            "backChannelLogoutEndpoint": "/backchannel-logout"
        },
        "routes": [
            {
                "source": "^/sap-oauth/complete(\\?.*)?$",
                "authenticationType": "xsuaa",
                "identityProvider": "sap.default",
                "dynamicIdentityProvider": false,
                "target": "/login-redirect.html",
                "localDir": "static"
            },
            {
                "source": "^/admin-ui/(.*)$",
                "target": "/admin-ui/$1",
                "localDir": "static",
                "authenticationType": "xsuaa",
                "scope": "$XSAPPNAME.Admin"
            },
            {
                "source": "^/ontology/?(\\?.*)?$",
                "target": "/ontology-ui/index.html$1",
                "localDir": "static",
                "authenticationType": "none"
            },
            {
                "source": "^/content/media-public/(image|attachment)-source(\\?.*)?$",
                "target": "/content/media-public/$1-source$2",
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
                "source": "^/gameboard/refreshGameboardCache(.*)$",
                "target": "/gameboard/refreshGameboardCache$1",
                "destination": "gameboard-auth-api",
                "authenticationType": "xsuaa",
                "httpMethods": ["POST"]
            },
            {
                "source": "^/gameboard/(.*)$",
                "target": "/gameboard/$1",
                "destination": "gameboard-api",
                "authenticationType": "none",
                "httpMethods": ["GET", "HEAD", "OPTIONS"]
            },
            {
                "source": "^/html5-svc/(.*)$",
                "target": "/$1",
                "service": "html5-apps-repo-rt",
                "authenticationType": "none"
            },
            {
                "source": "^/channels/(?!health(?:/|$)|atlas(?:/|$))([^/?]+)/?(\\?.*)?$",
                "target": "/content/channel-detail/$1",
                "destination": "srv-api",
                "authenticationType": "none"
            },
            {
                "source": "^/((?:css|js|img|fonts|vendor)/.*)$",
                "target": "/$1",
                "localDir": "static",
                "authenticationType": "none",
                "cacheControl": "public, max-age=3600"
            },
            {
                "source": "^(.*)$",
                "localDir": "static",
                "authenticationType": "none",
                "cacheControl": "public, max-age=60"
            }
        ]
    }"#;

    #[test]
    fn parses_realistic_xs_app_and_preserves_precedence() {
        let config = XsAppConfig::from_json_str(REALISTIC_XS_APP).unwrap();
        let matcher = RouteMatcher::compile(&config).unwrap();

        // /css/app.css matches route #9 BEFORE catch-all #10
        let matched = matcher.match_route("/css/app.css").unwrap();
        assert_eq!(matched.index, 9);
        assert_eq!(matched.rewritten_path, "/css/app.css");
        assert_eq!(
            matcher.classify(&Method::GET, "/css/app.css"),
            RouteAction::StaticLocal {
                local_dir: "static".into(),
                rewritten_path: "/css/app.css".into(),
                cache_control: Some("public, max-age=3600".into()),
            }
        );

        // Catch-all route #10 handles /about.html without target
        let fallback = matcher.match_route("/about.html").unwrap();
        assert_eq!(fallback.index, 10);
        assert_eq!(fallback.rewritten_path, "/about.html");
    }

    #[test]
    fn capture_group_rewriting_handles_present_and_optional_groups() {
        let config = XsAppConfig::from_json_str(REALISTIC_XS_APP).unwrap();
        let matcher = RouteMatcher::compile(&config).unwrap();

        // Both $1 and $2 matched
        let m1 = matcher
            .match_route("/content/media-public/image-source?id=42")
            .unwrap();
        assert_eq!(m1.index, 3);
        assert_eq!(
            m1.rewritten_path,
            "/content/media-public/image-source?id=42"
        );

        // Optional $2 omitted -> expands to empty string, not "$2"
        let m2 = matcher
            .match_route("/content/media-public/attachment-source")
            .unwrap();
        assert_eq!(m2.rewritten_path, "/content/media-public/attachment-source");

        // Optional $1 on static local route
        let m3 = matcher.match_route("/ontology").unwrap();
        assert_eq!(m3.rewritten_path, "/ontology-ui/index.html");
        let m4 = matcher.match_route("/ontology?tab=graph").unwrap();
        assert_eq!(m4.rewritten_path, "/ontology-ui/index.html?tab=graph");
    }

    #[test]
    fn fails_closed_for_xsuaa_auth_paths_service_and_csrf_protected_mutations() {
        let config = XsAppConfig::from_json_str(REALISTIC_XS_APP).unwrap();
        let matcher = RouteMatcher::compile(&config).unwrap();

        // xsuaa routes ALWAYS delegate
        assert_eq!(
            matcher.classify(&Method::GET, "/admin-ui/index.html"),
            RouteAction::DelegateToNode
        );

        // Reserved auth / OAuth / shim paths ALWAYS delegate (even if catch-all has auth=none!)
        for auth_path in [
            "/login",
            "/login?idp=sap.default",
            "/login/callback?code=abc",
            "/logout",
            "/backchannel-logout",
            "/github-oidc/authorize",
            "/sap-oauth/start",
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
        ] {
            assert_eq!(
                matcher.classify(&Method::GET, auth_path),
                RouteAction::DelegateToNode,
                "expected DelegateToNode for {auth_path}"
            );
        }

        // service routes ALWAYS delegate even if auth=none
        assert_eq!(
            matcher.classify(&Method::GET, "/html5-svc/index.html"),
            RouteAction::DelegateToNode
        );

        // JS negative lookahead route fails closed to Node rather than misrouting
        assert_eq!(
            matcher.classify(&Method::GET, "/channels/cap-dev"),
            RouteAction::DelegateToNode
        );

        // Destination route with auth=none: GET fast-paths, POST without csrfProtection:false delegates!
        assert_eq!(
            matcher.classify(&Method::GET, "/content/media-public/image-source"),
            RouteAction::ProxyDestination {
                destination_name: "srv-api".into(),
                rewritten_path: "/content/media-public/image-source".into(),
            }
        );
        assert_eq!(
            matcher.classify(&Method::POST, "/content/media-public/image-source"),
            RouteAction::DelegateToNode
        );

        // Destination route with auth=none AND csrfProtection: false allows POST fast-path!
        assert_eq!(
            matcher.classify(&Method::POST, "/mcp/search"),
            RouteAction::ProxyDestination {
                destination_name: "srv-api".into(),
                rewritten_path: "/mcp/search".into(),
            }
        );

        // httpMethods filtering: POST hits xsuaa route #5 (DelegateToNode), GET hits public route #6
        assert_eq!(
            matcher.classify(&Method::POST, "/gameboard/refreshGameboardCache"),
            RouteAction::DelegateToNode
        );
        assert_eq!(
            matcher.classify(&Method::GET, "/gameboard/refreshGameboardCache"),
            RouteAction::ProxyDestination {
                destination_name: "gameboard-api".into(),
                rewritten_path: "/gameboard/refreshGameboardCache".into(),
            }
        );
    }

    #[test]
    fn rejects_genuinely_invalid_regex() {
        let bad = r#"{ "routes": [{ "source": "^/[unclosed", "localDir": "static", "authenticationType": "none" }] }"#;
        let config = XsAppConfig::from_json_str(bad).unwrap();
        let err = RouteMatcher::compile(&config).unwrap_err();
        assert!(matches!(
            err,
            XsRouterError::InvalidRouteRegex { index: 0, .. }
        ));
    }

    #[test]
    fn delegate_prefixes_force_node_delegation_with_segment_and_wildcard_semantics() {
        let config = XsAppConfig::from_json_str(REALISTIC_XS_APP).unwrap();
        let matcher = RouteMatcher::compile(&config)
            .unwrap()
            .with_delegate_prefixes(vec![
                "/.well-known/mcp*".into(),
                "/.well-known/security.txt".into(),
                "/sitemap_index.xml".into(),
                "/search".into(),
                "/mcp-auth/".into(),
            ]);

        // Wildcard prefix /.well-known/mcp* matches /.well-known/mcp and /.well-known/mcp.json
        assert_eq!(
            matcher.classify(&Method::GET, "/.well-known/mcp"),
            RouteAction::DelegateToNode
        );
        assert_eq!(
            matcher.classify(&Method::GET, "/.well-known/mcp.json?v=1"),
            RouteAction::DelegateToNode
        );
        // Exact file & segment matches
        assert_eq!(
            matcher.classify(&Method::GET, "/.well-known/security.txt"),
            RouteAction::DelegateToNode
        );
        assert_eq!(
            matcher.classify(&Method::GET, "/sitemap_index.xml"),
            RouteAction::DelegateToNode
        );
        assert_eq!(
            matcher.classify(&Method::GET, "/search?q=cap"),
            RouteAction::DelegateToNode
        );
        assert_eq!(
            matcher.classify(&Method::GET, "/search/tutorials"),
            RouteAction::DelegateToNode
        );
        assert_eq!(
            matcher.classify(&Method::GET, "/mcp-auth/token"),
            RouteAction::DelegateToNode
        );

        // Segment safety: /search MUST NOT capture /search-results (which still hits static catch-all)
        assert!(matches!(
            matcher.classify(&Method::GET, "/search-results.html"),
            RouteAction::StaticLocal { .. }
        ));
    }

    #[test]
    fn rejects_dot_segments_backslashes_nul_and_encoded_slashes_before_matching() {
        let config = XsAppConfig::from_json_str(REALISTIC_XS_APP).unwrap();
        let matcher = RouteMatcher::compile(&config).unwrap();

        for bad in [
            "/.",
            "/..",
            "/./admin-ui/index.html",
            "/../etc/passwd",
            "/content/../admin-ui/index.html",
            "/mcp/%2e%2e/admin/x",
            "/mcp/.%2E/admin/x",
            "/mcp/%2e./admin/x",
            "/mcp/%252e%252e/admin/x",
            "/mcp/%2e/search",
            "/mcp/..%2fadmin",
            "/mcp/..%2Fadmin",
            "/mcp/a%2fb",
            "/mcp/%252fadmin",
            "/mcp\\admin",
            "/mcp/%5cadmin",
            "/mcp/%5Cadmin",
            "/mcp/foo\0bar",
            "/mcp/foo%00bar",
            "/mcp/%c0%afadmin",
            "/mcp/%GGbad",
        ] {
            assert!(
                validate_pathname(bad).is_err(),
                "expected validate_pathname to reject {bad:?}"
            );
            assert_eq!(
                matcher.classify(&Method::GET, bad),
                RouteAction::RejectBadRequest,
                "expected RejectBadRequest for {bad:?}"
            );
            assert_eq!(
                matcher.classify(&Method::POST, bad),
                RouteAction::RejectBadRequest,
                "expected RejectBadRequest on POST for {bad:?}"
            );
        }

        // Legitimate paths (including `.well-known`, file extensions, literal `%25`, and `%2F` in query string) pass.
        for good in [
            "/",
            "/.well-known/mcp.json",
            "/tutorials/cap-intro.model.json?v=2",
            "/files/100%25-pure.pdf",
            "/img-cdn?u=https%3A%2F%2Fraw.githubusercontent.com%2Fsap-tutorials%2FTutorials%2Fmain%2Fa.png&ref=..%2fx",
        ] {
            assert!(
                validate_pathname(good).is_ok(),
                "expected validate_pathname to accept {good:?}"
            );
        }
    }
}
