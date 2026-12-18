//! Global `xs-app.json` response headers and declarative route-scoped CSP splicing.

use http::HeaderMap;
use http::header::{CONTENT_SECURITY_POLICY, HeaderName, HeaderValue};

use crate::config::{ResponseHeader, XsAppConfig};
use crate::error::{Result, XsRouterError};

/// Action executed by a [`RouteHeaderRule`] when a request path matches its prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderRuleAction {
    /// Splice `token` (e.g. `'unsafe-eval'`) into a `Content-Security-Policy` directive
    /// (e.g. `script-src`) if that directive exists and does not already contain the exact token.
    /// Always emits strictly ONE `Content-Security-Policy` header.
    CspSpliceDirective {
        /// CSP directive name (e.g. `"script-src"`).
        directive: String,
        /// Token to splice into the directive (e.g. `"'unsafe-eval'"`).
        token: String,
    },
    /// Set (replace) a response header on matching routes.
    SetHeader {
        /// Header name.
        name: String,
        /// Header value.
        value: String,
    },
    /// Remove a response header on matching routes.
    RemoveHeader {
        /// Header name.
        name: String,
    },
}

/// Declarative route-scoped response header mutation rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteHeaderRule {
    /// Segment-aware path prefix (e.g. `"/devtoberfest"` matches `/devtoberfest`,
    /// `/devtoberfest/`, `/devtoberfest/selfie`, `/devtoberfest?x=1`, but NOT `/devtoberfest-2`).
    pub path_prefix: String,
    /// Action to perform when the request path matches `path_prefix`.
    pub action: HeaderRuleAction,
}

impl RouteHeaderRule {
    /// Create a rule that splices `token` into CSP `directive` on requests under `path_prefix`.
    #[must_use]
    pub fn csp_splice(
        path_prefix: impl Into<String>,
        directive: impl Into<String>,
        token: impl Into<String>,
    ) -> Self {
        Self {
            path_prefix: path_prefix.into(),
            action: HeaderRuleAction::CspSpliceDirective {
                directive: directive.into(),
                token: token.into(),
            },
        }
    }

    /// Create a rule that sets (replaces) a response header on requests under `path_prefix`.
    #[must_use]
    pub fn set_header(
        path_prefix: impl Into<String>,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        Self {
            path_prefix: path_prefix.into(),
            action: HeaderRuleAction::SetHeader {
                name: name.into(),
                value: value.into(),
            },
        }
    }

    /// Create a rule that removes a response header on requests under `path_prefix`.
    #[must_use]
    pub fn remove_header(path_prefix: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            path_prefix: path_prefix.into(),
            action: HeaderRuleAction::RemoveHeader { name: name.into() },
        }
    }
}

/// Pre-validated global header policy plus route-scoped overrides and CSP splices.
#[derive(Debug, Clone, Default)]
pub struct HeaderPolicy {
    global_headers: Vec<(HeaderName, HeaderValue)>,
    route_rules: Vec<RouteHeaderRule>,
}

impl HeaderPolicy {
    /// Build a [`HeaderPolicy`] from `xs-app.json` global `responseHeaders`.
    pub fn from_xs_app(config: &XsAppConfig) -> Result<Self> {
        Self::from_response_headers(&config.response_headers)
    }

    /// Build a [`HeaderPolicy`] from a slice of [`ResponseHeader`] entries.
    pub fn from_response_headers(headers: &[ResponseHeader]) -> Result<Self> {
        let mut parsed = Vec::with_capacity(headers.len());
        for entry in headers {
            let name = HeaderName::from_bytes(entry.name.trim().as_bytes()).map_err(|e| {
                XsRouterError::InvalidHeader {
                    name: entry.name.clone(),
                    reason: e.to_string(),
                }
            })?;
            let value =
                HeaderValue::from_str(&entry.value).map_err(|e| XsRouterError::InvalidHeader {
                    name: entry.name.clone(),
                    reason: e.to_string(),
                })?;
            parsed.push((name, value));
        }
        Ok(Self {
            global_headers: parsed,
            route_rules: Vec::new(),
        })
    }

    /// Append a declarative [`RouteHeaderRule`].
    #[must_use]
    pub fn with_rule(mut self, rule: RouteHeaderRule) -> Self {
        self.route_rules.push(rule);
        self
    }

    /// Append multiple declarative [`RouteHeaderRule`] entries.
    #[must_use]
    pub fn with_rules(mut self, rules: impl IntoIterator<Item = RouteHeaderRule>) -> Self {
        self.route_rules.extend(rules);
        self
    }

    /// Apply global `xs-app.json` headers and any matching route rules to `headers`.
    ///
    /// Guarantees that `Content-Security-Policy` is never duplicated (browser CSP intersection
    /// would otherwise defeat route-scoped grants such as `'unsafe-eval'`).
    pub fn apply(&self, request_path_and_query: &str, headers: &mut HeaderMap) {
        // 1. Apply global headers if not already set on the response.
        for (name, value) in &self.global_headers {
            if *name == CONTENT_SECURITY_POLICY {
                // Ensure strictly a single CSP header even if upstream sent multiple.
                if let Some(existing) = headers.get(&CONTENT_SECURITY_POLICY).cloned() {
                    headers.insert(CONTENT_SECURITY_POLICY, existing);
                } else {
                    headers.insert(CONTENT_SECURITY_POLICY, value.clone());
                }
            } else {
                headers.entry(name.clone()).or_insert_with(|| value.clone());
            }
        }

        // 2. Apply matching route-scoped rules.
        let pathname = request_path_and_query
            .split(['?', '#'])
            .next()
            .unwrap_or("/");

        for rule in &self.route_rules {
            if !path_matches_prefix(pathname, &rule.path_prefix) {
                continue;
            }
            match &rule.action {
                HeaderRuleAction::CspSpliceDirective { directive, token } => {
                    if let Some(existing) = headers
                        .get(&CONTENT_SECURITY_POLICY)
                        .and_then(|v| v.to_str().ok())
                        .map(ToString::to_string)
                    {
                        let spliced = splice_csp_directive(&existing, directive, token);
                        if let Ok(val) = HeaderValue::from_str(&spliced) {
                            // `insert` replaces all existing entries for this header name -> strictly 1 CSP header.
                            headers.insert(CONTENT_SECURITY_POLICY, val);
                        }
                    }
                }
                HeaderRuleAction::SetHeader { name, value } => {
                    if let (Ok(hname), Ok(hval)) = (
                        HeaderName::from_bytes(name.trim().as_bytes()),
                        HeaderValue::from_str(value),
                    ) {
                        headers.insert(hname, hval);
                    }
                }
                HeaderRuleAction::RemoveHeader { name } => {
                    if let Ok(hname) = HeaderName::from_bytes(name.trim().as_bytes()) {
                        headers.remove(hname);
                    }
                }
            }
        }
    }
}

/// Splice `token` into CSP `directive` if the directive is present and does not already
/// contain `token` as an exact whitespace-delimited source expression.
///
/// Exact token comparison guarantees that `'wasm-unsafe-eval'` does NOT suppress splicing
/// `'unsafe-eval'`.
#[must_use]
pub fn splice_csp_directive(csp: &str, directive: &str, token: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for raw_part in csp.split(';') {
        let trimmed = raw_part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        let Some(name) = tokens.next() else {
            continue;
        };
        if name.eq_ignore_ascii_case(directive) {
            let rest: Vec<&str> = tokens.collect();
            if rest.contains(&token) {
                parts.push(trimmed.to_string());
            } else if rest.is_empty() {
                parts.push(format!("{name} {token}"));
            } else {
                parts.push(format!("{name} {token} {}", rest.join(" ")));
            }
        } else {
            parts.push(trimmed.to_string());
        }
    }
    parts.join("; ")
}

fn path_matches_prefix(pathname: &str, prefix: &str) -> bool {
    let trimmed = prefix.trim_end_matches('/');
    if trimmed.is_empty() {
        return true;
    }
    pathname == trimmed
        || pathname
            .strip_prefix(trimmed)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' blob:; style-src 'self' 'unsafe-inline'";

    #[test]
    fn splices_unsafe_eval_only_on_devtoberfest_with_single_csp_header() {
        let policy = HeaderPolicy::from_response_headers(&[
            ResponseHeader {
                name: "Content-Security-Policy".into(),
                value: SAMPLE_CSP.into(),
            },
            ResponseHeader {
                name: "X-Content-Type-Options".into(),
                value: "nosniff".into(),
            },
        ])
        .unwrap()
        .with_rule(RouteHeaderRule::csp_splice(
            "/devtoberfest",
            "script-src",
            "'unsafe-eval'",
        ));

        // Root route: global CSP applied, NO 'unsafe-eval'
        let mut root_headers = HeaderMap::new();
        policy.apply("/", &mut root_headers);
        let root_csps: Vec<&str> = root_headers
            .get_all(CONTENT_SECURITY_POLICY)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(root_csps.len(), 1);
        assert!(!root_csps[0].contains("'unsafe-eval'"));
        assert!(root_csps[0].contains("'wasm-unsafe-eval'"));
        assert_eq!(
            root_headers.get("x-content-type-options").unwrap(),
            "nosniff"
        );

        // Segment lookalike `/devtoberfest-other`: must NOT match `/devtoberfest`
        let mut other_headers = HeaderMap::new();
        policy.apply("/devtoberfest-other/page", &mut other_headers);
        assert!(
            !other_headers
                .get(CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("'unsafe-eval'")
        );

        // `/devtoberfest` exact, `/devtoberfest/selfie`, and `/devtoberfest?tab=1`:
        // MUST splice 'unsafe-eval' AND emit strictly ONE Content-Security-Policy header!
        for path in [
            "/devtoberfest",
            "/devtoberfest/",
            "/devtoberfest/selfie",
            "/devtoberfest?tab=1",
        ] {
            let mut h = HeaderMap::new();
            policy.apply(path, &mut h);
            let csps: Vec<&str> = h
                .get_all(CONTENT_SECURITY_POLICY)
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect();
            assert_eq!(csps.len(), 1, "expected exactly 1 CSP header for {path}");
            assert!(
                csps[0]
                    .contains("script-src 'unsafe-eval' 'self' 'unsafe-inline' 'wasm-unsafe-eval'"),
                "unexpected CSP for {path}: {}",
                csps[0]
            );
        }

        // Idempotent: if upstream already emitted a CSP containing 'unsafe-eval', do not duplicate
        let mut already = HeaderMap::new();
        already.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'; script-src 'unsafe-eval' 'self'"),
        );
        policy.apply("/devtoberfest/selfie", &mut already);
        let csps: Vec<&str> = already
            .get_all(CONTENT_SECURITY_POLICY)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(csps.len(), 1);
        assert_eq!(csps[0].matches("'unsafe-eval'").count(), 1);
    }
}
