//! Safe static asset server for `xs-app.json` `localDir` routes with canonical path-traversal
//! defense, MIME detection, `ETag` / `If-None-Match` (`304 Not Modified`), `Cache-Control`,
//! and custom `errorPage` responses.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

use axum::body::Body;
use axum::response::Response;
use http::header::{
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ETAG, HeaderValue, IF_NONE_MATCH, LOCATION,
};
use http::{HeaderMap, Method, StatusCode};

use crate::config::ErrorPage;
use crate::error::{Result, XsRouterError};

/// Static file server anchored to an approuter base directory.
#[derive(Debug, Clone)]
pub struct StaticFileServer {
    base_dir: PathBuf,
    error_pages: HashMap<u16, PathBuf>,
}

/// Internal resolution outcome for a static asset request.
enum ResolvedTarget {
    File(PathBuf),
    DirectoryRedirect(String),
}

impl StaticFileServer {
    /// Create a new [`StaticFileServer`] rooted at `base_dir` with optional `xs-app.json` error pages.
    #[must_use]
    pub fn new(base_dir: impl Into<PathBuf>, error_pages: &[ErrorPage]) -> Self {
        let base_dir = base_dir.into();
        let mut map = HashMap::with_capacity(error_pages.len());
        for ep in error_pages {
            let p = PathBuf::from(&ep.file);
            let resolved = if p.is_absolute() { p } else { base_dir.join(p) };
            map.insert(ep.status, resolved);
        }
        Self {
            base_dir,
            error_pages: map,
        }
    }

    /// Resolve `rewritten_path` beneath `base_dir/local_dir` while strictly rejecting
    /// path-traversal sequences (`..`, `%2e%2e`, backslashes, NUL bytes, and escaping symlinks).
    pub async fn resolve_safe_path(
        &self,
        local_dir: &str,
        rewritten_path: &str,
    ) -> Result<PathBuf> {
        match self
            .resolve_target(local_dir, rewritten_path, rewritten_path, false)
            .await?
        {
            ResolvedTarget::File(path) => Ok(path),
            ResolvedTarget::DirectoryRedirect(_) => {
                unreachable!("redirect_bare_dirs=false never returns DirectoryRedirect")
            }
        }
    }

    async fn resolve_target(
        &self,
        local_dir: &str,
        rewritten_path: &str,
        original_uri: &str,
        redirect_bare_dirs: bool,
    ) -> Result<ResolvedTarget> {
        let path_only = rewritten_path.split(['?', '#']).next().unwrap_or("/");

        let decoded = percent_decode_strict(path_only)
            .ok_or_else(|| XsRouterError::PathTraversal(rewritten_path.to_string()))?;

        if decoded.contains('\\') || decoded.contains('\0') {
            return Err(XsRouterError::PathTraversal(rewritten_path.to_string()));
        }

        let rel_path = Path::new(decoded.trim_start_matches('/'));
        let mut safe_segments = Vec::new();
        for comp in rel_path.components() {
            match comp {
                Component::Normal(seg) => {
                    let s = seg.to_string_lossy();
                    if s == ".." || s.contains('\\') || s.contains('\0') {
                        return Err(XsRouterError::PathTraversal(rewritten_path.to_string()));
                    }
                    safe_segments.push(seg.to_os_string());
                }
                Component::CurDir => {}
                Component::ParentDir | Component::Prefix(_) | Component::RootDir => {
                    return Err(XsRouterError::PathTraversal(rewritten_path.to_string()));
                }
            }
        }

        let raw_root = self.base_dir.join(local_dir);
        let canonical_root = tokio::fs::canonicalize(&raw_root).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                XsRouterError::NotFound(raw_root.clone())
            } else {
                XsRouterError::Io {
                    context: format!("canonicalizing localDir {}", raw_root.display()),
                    source: e,
                }
            }
        })?;

        let mut candidate = canonical_root.clone();
        for seg in safe_segments {
            candidate.push(seg);
        }

        // If the candidate is a directory:
        // - Verify canonical path stays inside `canonical_root` first (blocks escaping symlinks).
        // - Match Node `serve-static` (`@sap/approuter`): when a directory is requested without
        //   a trailing slash, issue a 301 redirect to `<original_path>/` instead of serving
        //   `<dir>/index.html` directly. That preserves relative `./` asset resolution AND
        //   prevents bare `/<protected-dir>` requests falling through to an anonymous static
        //   catch-all from bypassing `^/<protected-dir>/(.*)$` XSUAA routes.
        if let Ok(meta) = tokio::fs::metadata(&candidate).await
            && meta.is_dir()
        {
            let canonical_dir = tokio::fs::canonicalize(&candidate).await.map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    XsRouterError::NotFound(candidate.clone())
                } else {
                    XsRouterError::Io {
                        context: format!("canonicalizing static dir {}", candidate.display()),
                        source: e,
                    }
                }
            })?;
            if !canonical_dir.starts_with(&canonical_root) {
                return Err(XsRouterError::PathTraversal(rewritten_path.to_string()));
            }
            if redirect_bare_dirs && !path_only.ends_with('/') {
                let loc = canonical_dir_redirect_location(original_uri)
                    .ok_or_else(|| XsRouterError::PathTraversal(original_uri.to_string()))?;
                return Ok(ResolvedTarget::DirectoryRedirect(loc));
            }
            candidate.push("index.html");
        }

        let canonical_file = tokio::fs::canonicalize(&candidate).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                XsRouterError::NotFound(candidate.clone())
            } else {
                XsRouterError::Io {
                    context: format!("canonicalizing static file {}", candidate.display()),
                    source: e,
                }
            }
        })?;

        if !canonical_file.starts_with(&canonical_root) {
            return Err(XsRouterError::PathTraversal(rewritten_path.to_string()));
        }

        let meta = tokio::fs::metadata(&canonical_file).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                XsRouterError::NotFound(canonical_file.clone())
            } else {
                XsRouterError::Io {
                    context: format!("stat static file {}", canonical_file.display()),
                    source: e,
                }
            }
        })?;

        if !meta.is_file() {
            return Err(XsRouterError::NotFound(canonical_file));
        }

        Ok(ResolvedTarget::File(canonical_file))
    }

    /// Serve a static asset for `local_dir` and `rewritten_path`, handling trailing-slash
    /// directory redirects (`301 Moved Permanently`), `ETag`/`If-None-Match` (`304 Not Modified`),
    /// `Cache-Control`, `HEAD`, path-traversal rejection (`403 Forbidden`), and custom `404`
    /// `errorPage` fallback.
    pub async fn serve(
        &self,
        local_dir: &str,
        rewritten_path: &str,
        method: &Method,
        req_headers: &HeaderMap,
        cache_control: Option<&str>,
    ) -> Response {
        self.serve_with_original_uri(
            local_dir,
            rewritten_path,
            rewritten_path,
            method,
            req_headers,
            cache_control,
        )
        .await
    }

    /// Like [`Self::serve`], using `original_uri` (the client's pre-rewrite path and query)
    /// when constructing `301 Moved Permanently` trailing-slash directory redirects.
    pub async fn serve_with_original_uri(
        &self,
        local_dir: &str,
        rewritten_path: &str,
        original_uri: &str,
        method: &Method,
        req_headers: &HeaderMap,
        cache_control: Option<&str>,
    ) -> Response {
        let file_path = match self
            .resolve_target(local_dir, rewritten_path, original_uri, true)
            .await
        {
            Ok(ResolvedTarget::File(p)) => p,
            Ok(ResolvedTarget::DirectoryRedirect(location)) => {
                return directory_redirect_response(&location);
            }
            Err(XsRouterError::PathTraversal(_)) => {
                return plain_response(StatusCode::FORBIDDEN, "Forbidden");
            }
            Err(XsRouterError::NotFound(_)) => {
                return self.serve_error_page(StatusCode::NOT_FOUND).await;
            }
            Err(_) => {
                return self
                    .serve_error_page(StatusCode::INTERNAL_SERVER_ERROR)
                    .await;
            }
        };

        let meta = match tokio::fs::metadata(&file_path).await {
            Ok(m) => m,
            Err(_) => return self.serve_error_page(StatusCode::NOT_FOUND).await,
        };

        let etag = compute_etag(&meta);

        if let Some(inm) = req_headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok())
            && if_none_match_matches(inm, &etag)
        {
            let mut builder = Response::builder().status(StatusCode::NOT_MODIFIED);
            if let Ok(val) = HeaderValue::from_str(&etag) {
                builder = builder.header(ETAG, val);
            }
            if let Some(cc) = cache_control
                && let Ok(val) = HeaderValue::from_str(cc)
            {
                builder = builder.header(CACHE_CONTROL, val);
            }
            return builder
                .body(Body::empty())
                .unwrap_or_else(|_| plain_response(StatusCode::NOT_MODIFIED, ""));
        }

        let mime = mime_type_for_path(&file_path);
        let content_len = meta.len();

        let body = if *method == Method::HEAD {
            Body::empty()
        } else {
            match tokio::fs::read(&file_path).await {
                Ok(bytes) => Body::from(bytes),
                Err(_) => {
                    return self
                        .serve_error_page(StatusCode::INTERNAL_SERVER_ERROR)
                        .await;
                }
            }
        };

        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, mime)
            .header(CONTENT_LENGTH, content_len.to_string());

        if let Ok(val) = HeaderValue::from_str(&etag) {
            builder = builder.header(ETAG, val);
        }
        if let Some(cc) = cache_control
            && let Ok(val) = HeaderValue::from_str(cc)
        {
            builder = builder.header(CACHE_CONTROL, val);
        }

        builder
            .body(body)
            .unwrap_or_else(|_| plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Response error"))
    }

    /// Serve a custom error page configured in `xs-app.json` `errorPage` for `status`,
    /// falling back to a concise plain-text response if no page is configured or readable.
    pub async fn serve_error_page(&self, status: StatusCode) -> Response {
        if let Some(path) = self.error_pages.get(&status.as_u16())
            && let Ok(bytes) = tokio::fs::read(path).await
        {
            let mime = mime_type_for_path(path);
            if let Ok(resp) = Response::builder()
                .status(status)
                .header(CONTENT_TYPE, mime)
                .header(CONTENT_LENGTH, bytes.len().to_string())
                .body(Body::from(bytes))
            {
                return resp;
            }
        }
        plain_response(status, status.canonical_reason().unwrap_or("Error"))
    }
}

/// Detect the HTTP `Content-Type` header value for a static file path.
#[must_use]
pub fn mime_type_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    match ext.as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs" | "cjs") => "application/javascript; charset=utf-8",
        Some("json" | "map") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("ico") => "image/x-icon",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("ttf") => "font/ttf",
        Some("otf") => "font/otf",
        Some("eot") => "application/vnd.ms-fontobject",
        Some("xml") => "application/xml; charset=utf-8",
        Some("txt" | "log") => "text/plain; charset=utf-8",
        Some("md") => "text/markdown; charset=utf-8",
        Some("csv") => "text/csv; charset=utf-8",
        Some("pdf") => "application/pdf",
        Some("wasm") => "application/wasm",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("ics") => "text/calendar; charset=utf-8",
        Some("webmanifest") => "application/manifest+json; charset=utf-8",
        Some("yaml" | "yml") => "application/yaml; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn compute_etag(meta: &std::fs::Metadata) -> String {
    let len = meta.len();
    let (secs, nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
    format!("W/\"{len:x}-{secs:x}-{nanos:x}\"")
}

/// RFC 9110 §13.1.2 weak ETag comparison for `If-None-Match`.
#[must_use]
pub fn if_none_match_matches(header_value: &str, current_etag: &str) -> bool {
    let current_opaque = strip_weak_prefix(current_etag.trim());
    for candidate in header_value.split(',') {
        let trimmed = candidate.trim();
        if trimmed == "*" {
            return true;
        }
        if strip_weak_prefix(trimmed) == current_opaque {
            return true;
        }
    }
    false
}

fn strip_weak_prefix(tag: &str) -> &str {
    tag.strip_prefix("W/")
        .or_else(|| tag.strip_prefix("w/"))
        .unwrap_or(tag)
}

fn percent_decode_strict(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            let b = (hi << 4) | lo;
            if b == 0 {
                return None;
            }
            out.push(b);
            i += 3;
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

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn canonical_dir_redirect_location(original_uri: &str) -> Option<String> {
    let without_fragment = original_uri.split('#').next().unwrap_or("/");
    let (raw_path, query) = match without_fragment.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_fragment, None),
    };

    // Collapse leading slashes to a single `/` (matches `serve-static`'s
    // `collapseLeadingSlashes` and prevents protocol-relative `//host/` redirects).
    let trimmed = raw_path.trim_start_matches('/');
    let mut loc = String::with_capacity(trimmed.len() + 2 + query.map_or(0, |q| q.len() + 1));
    loc.push('/');
    loc.push_str(trimmed);
    if !loc.ends_with('/') {
        loc.push('/');
    }
    if let Some(q) = query {
        loc.push('?');
        loc.push_str(q);
    }

    // Reject control characters / CR / LF before building the Location header.
    HeaderValue::from_str(&loc).ok()?;
    Some(loc)
}

fn directory_redirect_response(location: &str) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::MOVED_PERMANENTLY)
        .header(CONTENT_LENGTH, "0");
    if let Ok(val) = HeaderValue::from_str(location) {
        builder = builder.header(LOCATION, val);
    }
    builder
        .body(Body::empty())
        .unwrap_or_else(|_| plain_response(StatusCode::MOVED_PERMANENTLY, ""))
}

fn plain_response(status: StatusCode, body: &str) -> Response {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(body.to_string()))
        .expect("static plain response")
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt as _;

    use super::*;

    #[tokio::test]
    async fn serves_static_file_with_etag_304_cache_control_and_custom_404() {
        let tmp = tempfile::tempdir().unwrap();
        let static_dir = tmp.path().join("static");
        std::fs::create_dir_all(static_dir.join("css")).unwrap();
        std::fs::write(
            static_dir.join("css").join("app.css"),
            "body { color: #000; }",
        )
        .unwrap();
        std::fs::write(static_dir.join("404.html"), "<h1>Custom 404</h1>").unwrap();

        let server = StaticFileServer::new(
            tmp.path(),
            &[ErrorPage {
                status: 404,
                file: "static/404.html".into(),
            }],
        );

        // Initial GET -> 200 OK + MIME + ETag + Cache-Control
        let resp = server
            .serve(
                "static",
                "/css/app.css?v=1",
                &Method::GET,
                &HeaderMap::new(),
                Some("public, max-age=3600"),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(CONTENT_TYPE).unwrap(),
            "text/css; charset=utf-8"
        );
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).unwrap(),
            "public, max-age=3600"
        );
        let etag = resp
            .headers()
            .get(ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"body { color: #000; }");

        // Conditional GET with matching If-None-Match -> 304 Not Modified
        let mut cond_headers = HeaderMap::new();
        cond_headers.insert(IF_NONE_MATCH, HeaderValue::from_str(&etag).unwrap());
        let not_mod = server
            .serve(
                "static",
                "/css/app.css",
                &Method::GET,
                &cond_headers,
                Some("public, max-age=3600"),
            )
            .await;
        assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);
        let empty = not_mod.into_body().collect().await.unwrap().to_bytes();
        assert!(empty.is_empty());

        // Missing file -> custom 404.html
        let missing = server
            .serve(
                "static",
                "/does-not-exist.js",
                &Method::GET,
                &HeaderMap::new(),
                None,
            )
            .await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let body_404 = missing.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body_404[..], b"<h1>Custom 404</h1>");
    }

    #[tokio::test]
    async fn rejects_path_traversal_variants() {
        let tmp = tempfile::tempdir().unwrap();
        let static_dir = tmp.path().join("static");
        std::fs::create_dir_all(&static_dir).unwrap();
        std::fs::write(tmp.path().join("secret.txt"), "top-secret").unwrap();

        let server = StaticFileServer::new(tmp.path(), &[]);

        for attack in [
            "/../../etc/passwd",
            "/../secret.txt",
            "/%2e%2e/secret.txt",
            "/%2e%2e%2fsecret.txt",
            "/..\\secret.txt",
            "/foo%00.html",
        ] {
            let resp = server
                .serve("static", attack, &Method::GET, &HeaderMap::new(), None)
                .await;
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "expected 403 Forbidden for traversal attempt {attack}"
            );
        }
    }

    #[tokio::test]
    async fn redirects_bare_directory_requests_to_trailing_slash_matching_serve_static() {
        let tmp = tempfile::tempdir().unwrap();
        let static_dir = tmp.path().join("static");
        std::fs::create_dir_all(static_dir.join("admin-ui")).unwrap();
        std::fs::write(static_dir.join("index.html"), "<h1>Root</h1>").unwrap();
        std::fs::write(
            static_dir.join("admin-ui").join("index.html"),
            "<h1>Admin Console</h1>",
        )
        .unwrap();

        let server = StaticFileServer::new(tmp.path(), &[]);

        // Bare directory -> 301 to /admin-ui/ (never leaks index.html or public Cache-Control)
        let bare = server
            .serve(
                "static",
                "/admin-ui",
                &Method::GET,
                &HeaderMap::new(),
                Some("public, max-age=60"),
            )
            .await;
        assert_eq!(bare.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(bare.headers().get(LOCATION).unwrap(), "/admin-ui/");
        assert!(bare.headers().get(CACHE_CONTROL).is_none());
        let bare_body = bare.into_body().collect().await.unwrap().to_bytes();
        assert!(bare_body.is_empty());

        // Bare directory with query string -> preserves query string
        let with_query = server
            .serve(
                "static",
                "/admin-ui?from=bookmark",
                &Method::GET,
                &HeaderMap::new(),
                None,
            )
            .await;
        assert_eq!(with_query.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            with_query.headers().get(LOCATION).unwrap(),
            "/admin-ui/?from=bookmark"
        );

        // With trailing slash -> 200 OK serving index.html
        let slashed = server
            .serve(
                "static",
                "/admin-ui/",
                &Method::GET,
                &HeaderMap::new(),
                None,
            )
            .await;
        assert_eq!(slashed.status(), StatusCode::OK);
        let body = slashed.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"<h1>Admin Console</h1>");

        // Root `/` already ends with `/` -> 200 OK serving root index.html
        let root = server
            .serve("static", "/", &Method::GET, &HeaderMap::new(), None)
            .await;
        assert_eq!(root.status(), StatusCode::OK);

        // Explicit file rewrite (e.g. /ontology -> /admin-ui/index.html) -> 200 OK, no redirect
        let rewritten_file = server
            .serve_with_original_uri(
                "static",
                "/admin-ui/index.html",
                "/ontology",
                &Method::GET,
                &HeaderMap::new(),
                None,
            )
            .await;
        assert_eq!(rewritten_file.status(), StatusCode::OK);

        // Leading multiple slashes are collapsed so Location can never be protocol-relative
        assert_eq!(
            canonical_dir_redirect_location("//admin-ui?x=1").as_deref(),
            Some("/admin-ui/?x=1")
        );
    }
}
