//! Declarative stateless public routes served directly from Rust without delegating to Node:
//! - `[stateless_routes.security_txt]` — RFC 9116 `/.well-known/security.txt` responder
//!   (mirrors `approuter/lib/security-txt.js`).
//! - `[stateless_routes.sitemap_index_redirect]` — legacy AEM `/sitemap_index.xml` and
//!   `/sitemap_<n>.xml` 301 redirect dropping query strings
//!   (mirrors `approuter/lib/sitemap-index-redirect.js`).
//! - `[stateless_routes.search_redirect]` — legacy exact `/search` / `/search/` 301 redirect
//!   preserving query strings while letting `/search/<subpath>` pass through
//!   (mirrors `approuter/lib/search-redirect.js`).

use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::response::Response;
use http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, LOCATION};
use http::{Method, StatusCode};
use url::Url;

use crate::config::{
    DEFAULT_STATELESS_REDIRECT_STATUS, SearchRedirectConfig, SecurityTxtConfig,
    SitemapIndexRedirectConfig, StatelessRoutesConfig,
};
use crate::error::{Result, XsRouterError};

/// Default `Cache-Control` header for `/.well-known/security.txt` (1 hour, matches `security-txt.js`).
pub const DEFAULT_SECURITY_TXT_CACHE_CONTROL: &str = "public, max-age=3600";

const REDIRECT_CACHE_CONTROL: &str = "public, max-age=86400";

#[derive(Debug, Clone)]
struct CompiledSearchRedirect {
    path_stem: String,
    target: String,
    status: StatusCode,
}

#[derive(Debug, Clone)]
struct CompiledSitemapIndexRedirect {
    prefix_lower: String,
    target: String,
    status: StatusCode,
}

#[derive(Debug, Clone)]
struct CompiledSecurityTxt {
    path: String,
    body: String,
    cache_control: HeaderValue,
}

/// Compiled stateless public routes evaluated for `GET`/`HEAD` requests ahead of `xs-app.json`
/// and `delegate_prefixes`.
#[derive(Debug, Clone, Default)]
pub struct StatelessRoutes {
    search_redirect: Option<CompiledSearchRedirect>,
    sitemap_index_redirect: Option<CompiledSitemapIndexRedirect>,
    security_txt: Option<CompiledSecurityTxt>,
}

impl StatelessRoutes {
    /// Validate and compile a [`StatelessRoutesConfig`], reading any `security_txt.file` once at
    /// startup relative to `base_dir`.
    pub fn compile(config: &StatelessRoutesConfig, base_dir: impl AsRef<Path>) -> Result<Self> {
        let search_redirect = match &config.search_redirect {
            Some(cfg) if cfg.enabled => Some(compile_search_redirect(cfg)?),
            _ => None,
        };

        let sitemap_index_redirect = match &config.sitemap_index_redirect {
            Some(cfg) if cfg.enabled => Some(compile_sitemap_index_redirect(cfg)?),
            _ => None,
        };

        let security_txt = match &config.security_txt {
            Some(cfg) if cfg.enabled => Some(compile_security_txt(cfg, base_dir.as_ref())?),
            _ => None,
        };

        Ok(Self {
            search_redirect,
            sitemap_index_redirect,
            security_txt,
        })
    }

    /// Returns `true` if no stateless public routes are enabled.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.search_redirect.is_none()
            && self.sitemap_index_redirect.is_none()
            && self.security_txt.is_none()
    }

    /// Evaluate the configured `search_redirect` rule against `path_and_query`.
    ///
    /// Returns `Some((status_code, location))` when `pathname` is exact `<path>` or `<path>/`,
    /// preserving any incoming query string. Returns `None` for deeper `<path>/<subpath>` URLs.
    #[must_use]
    pub fn match_search_redirect(&self, path_and_query: &str) -> Option<(StatusCode, String)> {
        let rule = self.search_redirect.as_ref()?;
        let (pathname, query) = split_path_and_query(path_and_query);
        let matched = if rule.path_stem == "/" {
            pathname == "/"
        } else {
            pathname == rule.path_stem
                || (pathname.len() == rule.path_stem.len() + 1
                    && pathname.starts_with(&rule.path_stem)
                    && pathname.ends_with('/'))
        };
        if !matched {
            return None;
        }
        let location = append_query(&rule.target, query);
        Some((rule.status, location))
    }

    /// Evaluate the configured `sitemap_index_redirect` rule against `path_and_query`.
    ///
    /// Matches `<prefix>(index|\d+).xml` case-insensitively and drops any query string,
    /// leaving canonical `/sitemap.xml` untouched.
    #[must_use]
    pub fn match_sitemap_index_redirect(
        &self,
        path_and_query: &str,
    ) -> Option<(StatusCode, String)> {
        let rule = self.sitemap_index_redirect.as_ref()?;
        let (pathname, _query) = split_path_and_query(path_and_query);
        let lower = pathname.to_ascii_lowercase();
        let rest = lower.strip_prefix(&rule.prefix_lower)?;
        let stem = rest.strip_suffix(".xml")?;
        let is_legacy_shard =
            stem == "index" || (!stem.is_empty() && stem.bytes().all(|b| b.is_ascii_digit()));
        if !is_legacy_shard {
            return None;
        }
        Some((rule.status, rule.target.clone()))
    }

    /// Evaluate the configured `security_txt` rule against `path_and_query`.
    #[must_use]
    pub fn match_security_txt(&self, path_and_query: &str) -> Option<(&str, &HeaderValue)> {
        let rule = self.security_txt.as_ref()?;
        let (pathname, _query) = split_path_and_query(path_and_query);
        if pathname != rule.path {
            return None;
        }
        Some((&rule.body, &rule.cache_control))
    }

    /// Handle an incoming HTTP request if it matches any enabled stateless route (`GET`/`HEAD` only).
    ///
    /// Evaluation order mirrors `approuter/server.js`:
    /// 1. `security_txt`
    /// 2. `sitemap_index_redirect`
    /// 3. `search_redirect`
    #[must_use]
    pub fn handle(&self, method: &Method, path_and_query: &str) -> Option<Response> {
        if *method != Method::GET && *method != Method::HEAD {
            return None;
        }

        if let Some((body_text, cache_control)) = self.match_security_txt(path_and_query) {
            let content_len = body_text.len();
            let body = if *method == Method::HEAD {
                Body::empty()
            } else {
                Body::from(body_text.to_string())
            };
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                .header(CACHE_CONTROL, cache_control.clone())
                .header(CONTENT_LENGTH, content_len.to_string())
                .body(body)
                .unwrap_or_else(|_| Response::new(Body::empty()));
            return Some(resp);
        }

        if let Some((status, location)) = self.match_sitemap_index_redirect(path_and_query) {
            return Some(build_redirect_response(status, &location));
        }

        if let Some((status, location)) = self.match_search_redirect(path_and_query) {
            return Some(build_redirect_response(status, &location));
        }

        None
    }
}

fn compile_search_redirect(cfg: &SearchRedirectConfig) -> Result<CompiledSearchRedirect> {
    let raw_path = cfg.path.trim();
    if raw_path.is_empty() || !raw_path.starts_with('/') {
        return Err(XsRouterError::InvalidConfig(format!(
            "stateless_routes.search_redirect.path {raw_path:?} must start with '/'"
        )));
    }
    let target = validate_redirect_target(&cfg.target, "stateless_routes.search_redirect.target")?;
    let status = validate_redirect_status(
        cfg.status_code,
        "stateless_routes.search_redirect.status_code",
    )?;
    let trimmed = raw_path.trim_end_matches('/');
    let path_stem = if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    };
    Ok(CompiledSearchRedirect {
        path_stem,
        target,
        status,
    })
}

fn compile_sitemap_index_redirect(
    cfg: &SitemapIndexRedirectConfig,
) -> Result<CompiledSitemapIndexRedirect> {
    let raw_prefix = cfg.prefix.trim();
    if raw_prefix.is_empty() || !raw_prefix.starts_with('/') {
        return Err(XsRouterError::InvalidConfig(format!(
            "stateless_routes.sitemap_index_redirect.prefix {raw_prefix:?} must start with '/'"
        )));
    }
    let target = validate_redirect_target(
        &cfg.target,
        "stateless_routes.sitemap_index_redirect.target",
    )?;
    let status = validate_redirect_status(
        cfg.status_code,
        "stateless_routes.sitemap_index_redirect.status_code",
    )?;
    Ok(CompiledSitemapIndexRedirect {
        prefix_lower: raw_prefix.to_ascii_lowercase(),
        target,
        status,
    })
}

fn compile_security_txt(cfg: &SecurityTxtConfig, base_dir: &Path) -> Result<CompiledSecurityTxt> {
    let raw_path = cfg.path.trim();
    if raw_path.is_empty() || !raw_path.starts_with('/') {
        return Err(XsRouterError::InvalidConfig(format!(
            "stateless_routes.security_txt.path {raw_path:?} must start with '/'"
        )));
    }

    let body = if let Some(inline) = &cfg.body {
        inline.clone()
    } else if let Some(file_raw) = cfg.file.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let file_path = PathBuf::from(file_raw);
        let resolved = if file_path.is_absolute() {
            file_path
        } else {
            base_dir.join(file_path)
        };
        std::fs::read_to_string(&resolved).map_err(|source| XsRouterError::Io {
            context: format!("reading security.txt from {}", resolved.display()),
            source,
        })?
    } else {
        return Err(XsRouterError::InvalidConfig(
            "stateless_routes.security_txt is enabled but neither `body` nor `file` is configured"
                .into(),
        ));
    };

    let cc_raw = cfg
        .cache_control
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SECURITY_TXT_CACHE_CONTROL);
    let cache_control =
        HeaderValue::from_str(cc_raw).map_err(|e| XsRouterError::InvalidHeader {
            name: "Cache-Control".into(),
            reason: e.to_string(),
        })?;

    Ok(CompiledSecurityTxt {
        path: raw_path.to_string(),
        body,
        cache_control,
    })
}

fn validate_redirect_target(raw: &str, field_name: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_control() || c == '\\')
        || trimmed.starts_with("//")
    {
        return Err(XsRouterError::InvalidConfig(format!(
            "{field_name} {trimmed:?} is not a safe redirect target"
        )));
    }
    if trimmed.starts_with('/') {
        return Ok(trimmed.to_string());
    }
    match Url::parse(trimmed) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => Ok(trimmed.to_string()),
        _ => Err(XsRouterError::InvalidConfig(format!(
            "{field_name} {trimmed:?} must be a relative '/...' path or http(s):// URL"
        ))),
    }
}

fn validate_redirect_status(code: u16, field_name: &str) -> Result<StatusCode> {
    let effective = if code == 0 {
        DEFAULT_STATELESS_REDIRECT_STATUS
    } else {
        code
    };
    let status = StatusCode::from_u16(effective).map_err(|_| {
        XsRouterError::InvalidConfig(format!(
            "{field_name} {effective} is not a valid HTTP status"
        ))
    })?;
    if !status.is_redirection() {
        return Err(XsRouterError::InvalidConfig(format!(
            "{field_name} {effective} must be a 3xx redirect status code"
        )));
    }
    Ok(status)
}

fn build_redirect_response(status: StatusCode, location: &str) -> Response {
    let mut builder = Response::builder()
        .status(status)
        .header(CACHE_CONTROL, REDIRECT_CACHE_CONTROL);
    if let Ok(loc) = HeaderValue::from_str(location) {
        builder = builder.header(LOCATION, loc);
    }
    builder
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn split_path_and_query(path_and_query: &str) -> (&str, &str) {
    let without_frag = match path_and_query.find('#') {
        Some(idx) => &path_and_query[..idx],
        None => path_and_query,
    };
    match without_frag.find('?') {
        Some(idx) => (&without_frag[..idx], &without_frag[idx..]),
        None => (without_frag, ""),
    }
}

fn append_query(target: &str, query: &str) -> String {
    if query.is_empty() {
        return target.to_string();
    }
    if target.contains('?') {
        format!("{target}&{}", &query[1..])
    } else {
        format!("{target}{query}")
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt as _;

    use super::*;

    #[tokio::test]
    async fn search_redirect_matches_exact_entry_and_preserves_query_only() {
        let cfg = StatelessRoutesConfig {
            search_redirect: Some(SearchRedirectConfig {
                enabled: true,
                path: "/search".into(),
                target: "/tutorial-navigator/".into(),
                status_code: 301,
            }),
            ..Default::default()
        };
        let routes = StatelessRoutes::compile(&cfg, ".").unwrap();

        for (req_url, expected_loc) in [
            ("/search", "/tutorial-navigator/"),
            ("/search/", "/tutorial-navigator/"),
            ("/search?q=cap", "/tutorial-navigator/?q=cap"),
            (
                "/search/?q=cap&level=beginner",
                "/tutorial-navigator/?q=cap&level=beginner",
            ),
        ] {
            let resp = routes.handle(&Method::GET, req_url).unwrap();
            assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
            assert_eq!(resp.headers().get(LOCATION).unwrap(), expected_loc);
            assert_eq!(
                resp.headers().get(CACHE_CONTROL).unwrap(),
                "public, max-age=86400"
            );
        }

        // HEAD is supported; POST is ignored
        assert!(routes.handle(&Method::HEAD, "/search?q=btp").is_some());
        assert!(routes.handle(&Method::POST, "/search?q=btp").is_none());

        // Deeper /search/<path> and lookalikes MUST NOT match
        assert!(routes.handle(&Method::GET, "/search/tutorials").is_none());
        assert!(routes.handle(&Method::GET, "/search/api?q=cap").is_none());
        assert!(routes.handle(&Method::GET, "/search-results").is_none());
    }

    #[tokio::test]
    async fn sitemap_index_redirect_matches_legacy_index_and_shards_dropping_query() {
        let cfg = StatelessRoutesConfig {
            sitemap_index_redirect: Some(SitemapIndexRedirectConfig {
                enabled: true,
                prefix: "/sitemap_".into(),
                target: "/sitemap.xml".into(),
                status_code: 301,
            }),
            ..Default::default()
        };
        let routes = StatelessRoutes::compile(&cfg, ".").unwrap();

        for legacy in [
            "/sitemap_index.xml",
            "/SITEMAP_INDEX.XML",
            "/sitemap_1.xml",
            "/sitemap_23.xml",
            "/sitemap_index.xml?crawler=1",
        ] {
            let resp = routes.handle(&Method::GET, legacy).unwrap();
            assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
            assert_eq!(resp.headers().get(LOCATION).unwrap(), "/sitemap.xml");
            assert_eq!(
                resp.headers().get(CACHE_CONTROL).unwrap(),
                "public, max-age=86400"
            );
        }

        // HEAD works; POST ignored
        assert!(routes.handle(&Method::HEAD, "/sitemap_index.xml").is_some());
        assert!(routes.handle(&Method::POST, "/sitemap_index.xml").is_none());

        // Live canonical /sitemap.xml and malformed names MUST NOT match
        for untouched in [
            "/sitemap.xml",
            "/sitemap_foo.xml",
            "/sitemap_.xml",
            "/sitemap_1.xml/extra",
            "/sub/sitemap_index.xml",
        ] {
            assert!(
                routes.handle(&Method::GET, untouched).is_none(),
                "expected {untouched} not to match sitemap_index_redirect"
            );
        }
    }

    #[tokio::test]
    async fn security_txt_serves_inline_body_and_file_for_get_and_head() {
        let body = "Contact: https://www.sap.com/report-a-vulnerability\nExpires: 2028-01-31T18:29:00.000Z\n";
        let cfg = StatelessRoutesConfig {
            security_txt: Some(SecurityTxtConfig {
                enabled: true,
                path: "/.well-known/security.txt".into(),
                body: Some(body.into()),
                file: None,
                cache_control: None,
            }),
            ..Default::default()
        };
        let routes = StatelessRoutes::compile(&cfg, ".").unwrap();

        // GET with query string stripped before matching
        let r_get = routes
            .handle(&Method::GET, "/.well-known/security.txt?v=1")
            .unwrap();
        assert_eq!(r_get.status(), StatusCode::OK);
        assert_eq!(
            r_get.headers().get(CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            r_get.headers().get(CACHE_CONTROL).unwrap(),
            "public, max-age=3600"
        );
        let bytes = r_get.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], body.as_bytes());

        // HEAD serves headers with empty body
        let r_head = routes
            .handle(&Method::HEAD, "/.well-known/security.txt")
            .unwrap();
        assert_eq!(r_head.status(), StatusCode::OK);
        assert_eq!(
            r_head.headers().get(CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        let head_bytes = r_head.into_body().collect().await.unwrap().to_bytes();
        assert!(head_bytes.is_empty());

        // POST and other .well-known paths pass through
        assert!(
            routes
                .handle(&Method::POST, "/.well-known/security.txt")
                .is_none()
        );
        assert!(
            routes
                .handle(&Method::GET, "/.well-known/mcp.json")
                .is_none()
        );

        // File-backed security.txt with custom cache_control
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("security.txt"),
            "Contact: mailto:sec@example.com\n",
        )
        .unwrap();
        let file_cfg = StatelessRoutesConfig {
            security_txt: Some(SecurityTxtConfig {
                enabled: true,
                path: "/.well-known/security.txt".into(),
                body: None,
                file: Some("security.txt".into()),
                cache_control: Some("public, max-age=7200".into()),
            }),
            ..Default::default()
        };
        let file_routes = StatelessRoutes::compile(&file_cfg, tmp.path()).unwrap();
        let r_file = file_routes
            .handle(&Method::GET, "/.well-known/security.txt")
            .unwrap();
        assert_eq!(
            r_file.headers().get(CACHE_CONTROL).unwrap(),
            "public, max-age=7200"
        );
        assert_eq!(
            &r_file.into_body().collect().await.unwrap().to_bytes()[..],
            b"Contact: mailto:sec@example.com\n"
        );
    }

    #[test]
    fn rejects_invalid_stateless_configs() {
        // Enabled security_txt with neither body nor file
        let missing_body = StatelessRoutesConfig {
            security_txt: Some(SecurityTxtConfig {
                enabled: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            StatelessRoutes::compile(&missing_body, "."),
            Err(XsRouterError::InvalidConfig(_))
        ));

        // Open-redirect protocol-relative target
        let evil_target = StatelessRoutesConfig {
            search_redirect: Some(SearchRedirectConfig {
                enabled: true,
                path: "/search".into(),
                target: "//evil.example/phish".into(),
                status_code: 301,
            }),
            ..Default::default()
        };
        assert!(matches!(
            StatelessRoutes::compile(&evil_target, "."),
            Err(XsRouterError::InvalidConfig(_))
        ));

        // Non-3xx status code
        let bad_status = StatelessRoutesConfig {
            sitemap_index_redirect: Some(SitemapIndexRedirectConfig {
                enabled: true,
                prefix: "/sitemap_".into(),
                target: "/sitemap.xml".into(),
                status_code: 200,
            }),
            ..Default::default()
        };
        assert!(matches!(
            StatelessRoutes::compile(&bad_status, "."),
            Err(XsRouterError::InvalidConfig(_))
        ));
    }
}
