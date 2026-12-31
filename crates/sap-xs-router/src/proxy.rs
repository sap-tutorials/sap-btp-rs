//! Pooled HTTP reverse proxy, Node `@sap/approuter` delegate proxy (TCP loopback & Unix
//! domain sockets), and bidirectional WebSocket upgrade splicer.

use std::env;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::path::PathBuf;
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use http::header::{
    CONNECTION, CONTENT_LENGTH, COOKIE, HOST, HeaderName, HeaderValue, PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION, SET_COOKIE, TE, TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt as _;
use hyper_util::rt::TokioIo;
use reqwest::redirect::Policy;
use sap_btp_env::ensure_rustls_ring_provider;
use tracing::{debug, warn};
use url::Url;
use uuid::Uuid;

use crate::error::{Result, XsRouterError};
use crate::matcher::validate_pathname;
use crate::passthrough::{CompiledPassthroughProxy, payload_too_large_response};

/// Default upstream HTTP proxy request timeout.
pub const DEFAULT_PROXY_TIMEOUT: Duration = Duration::from_secs(60);

/// Default AppRouter session cookie name (matches `@sap/approuter` `cookie-utils.js`).
pub const DEFAULT_SESSION_COOKIE_NAME: &str = "JSESSIONID";

/// Default Cloud Foundry platform affinity cookie name (matches `@sap/approuter` `cookie-utils.js`).
pub const DEFAULT_PLATFORM_COOKIE_NAME: &str = "__VCAP_ID__";

const HEADER_KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
const HEADER_X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const HEADER_X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const HEADER_X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const HEADER_X_CORRELATION_ID: HeaderName = HeaderName::from_static("x-correlationid");
const HEADER_X_CORRELATION_ID_ALT: HeaderName = HeaderName::from_static("x-correlation-id");

/// Backend address of the supervised Node `@sap/approuter` child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeBackend {
    /// Loopback TCP socket (`127.0.0.1:<port>`), supported on all platforms (Linux, macOS, Windows).
    Tcp(SocketAddr),
    /// Unix domain socket path, supported on Unix targets.
    #[cfg(unix)]
    UnixSocket(PathBuf),
}

/// Upstream target for [`ReverseProxy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyTarget {
    /// HTTP or HTTPS base URL (e.g. `https://srv-api.cfapps.eu10-005.hana.ondemand.com`).
    Http(Url),
    /// Local Unix domain socket (Unix only).
    #[cfg(unix)]
    UnixSocket(PathBuf),
}

/// Pooled reverse proxy supporting streaming HTTP bodies, bidirectional WebSocket splicing,
/// and Node `@sap/approuter` delegation over TCP or Unix domain sockets.
#[derive(Clone)]
pub struct ReverseProxy {
    /// Pooled HTTP client built via [`sap_btp_oauth::build_http_client`].
    http_client: reqwest::Client,
    /// No-redirect pooled HTTP client for Node delegation (preserves 302 OAuth login redirects).
    delegate_client: reqwest::Client,
    /// Dedicated HTTP/1.1-only client for `http://` and `https://` WebSocket `101` upgrades.
    ws_http1_client: reqwest::Client,
    /// Configured AppRouter session cookie name (defaults to `$SESSION_COOKIE_NAME` or `"JSESSIONID"`).
    session_cookie_name: String,
    /// Configured Cloud Foundry platform cookie name (defaults to `$PLATFORM_COOKIE_NAME` or `"__VCAP_ID__"`).
    platform_cookie_name: String,
}

impl ReverseProxy {
    /// Build a new [`ReverseProxy`] with pooled pure-Rust (`rustls`/`ring`) HTTP clients.
    ///
    /// Both `http_client` and `delegate_client` disable automatic redirect following and automatic
    /// gzip decompression so reverse-proxied `301`/`302` redirects and `Content-Encoding: gzip`
    /// payloads pass through end-to-end with zero re-compression.
    pub fn new(timeout: Duration) -> Result<Self> {
        ensure_rustls_ring_provider();
        let http_client = reqwest::Client::builder()
            .use_rustls_tls()
            .no_gzip()
            .redirect(Policy::none())
            .timeout(timeout)
            .pool_idle_timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| {
                XsRouterError::ProxyTransport(format!("proxy client build failed: {e}"))
            })?;
        let delegate_client = reqwest::Client::builder()
            .use_rustls_tls()
            .no_gzip()
            .redirect(Policy::none())
            .timeout(timeout)
            .pool_idle_timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| {
                XsRouterError::ProxyTransport(format!("delegate client build failed: {e}"))
            })?;
        let ws_http1_client = reqwest::Client::builder()
            .use_rustls_tls()
            .http1_only()
            .redirect(Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|e| XsRouterError::ProxyTransport(format!("ws client build failed: {e}")))?;

        let session_cookie_name = env::var("SESSION_COOKIE_NAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_SESSION_COOKIE_NAME.to_string());
        let platform_cookie_name = env::var("PLATFORM_COOKIE_NAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_PLATFORM_COOKIE_NAME.to_string());

        Ok(Self {
            http_client,
            delegate_client,
            ws_http1_client,
            session_cookie_name,
            platform_cookie_name,
        })
    }

    /// Override the AppRouter session cookie name stripped on direct backend destination egress
    /// and protected from backend `Set-Cookie` clobbering.
    #[must_use]
    pub fn with_session_cookie_name(mut self, name: impl Into<String>) -> Self {
        let trimmed = name.into();
        let trimmed = trimmed.trim();
        if !trimmed.is_empty() {
            self.session_cookie_name = trimmed.to_string();
        }
        self
    }

    /// Returns `true` if `headers` represent a WebSocket HTTP/1.1 upgrade request.
    #[must_use]
    pub fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
        let has_upgrade_conn = headers
            .get_all(CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| {
                v.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            });
        let has_ws_upgrade = headers
            .get(UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
        has_upgrade_conn && has_ws_upgrade
    }

    /// Proxy a request to a direct `xs-app.json` destination URL with rewritten target path.
    pub async fn proxy_destination(
        &self,
        destination_base: &Url,
        rewritten_path: &str,
        req: Request<Body>,
        peer_ip: Option<IpAddr>,
        websockets_enabled: bool,
    ) -> Result<Response> {
        let target_url = build_target_url(destination_base, rewritten_path)?;
        if websockets_enabled && Self::is_websocket_upgrade(req.headers()) {
            return self
                .proxy_websocket_http(target_url, req, peer_ip, false)
                .await;
        }
        self.proxy_http(&self.http_client, target_url, req, peer_ip, false)
            .await
    }

    /// Transparently reverse-proxy a request for a [`CompiledPassthroughProxy`] route (e.g. SAP ADT).
    ///
    /// Preserves multi-value `Set-Cookie` headers when `rule.preserve_set_cookie()` is `true`,
    /// never follows `3xx` redirects, strips hop-by-hop and configured untrusted header prefixes,
    /// enforces `rule.max_body_bytes()` with `413 Payload Too Large`, optionally attaches
    /// HMAC-SHA256 service-auth headers (`x-abap-auth-ts` / `x-abap-auth-sig`), and streams the
    /// upstream response body without buffering.
    pub async fn proxy_passthrough(
        &self,
        destination_base: &Url,
        rule: &CompiledPassthroughProxy,
        req: Request<Body>,
        peer_ip: Option<IpAddr>,
    ) -> Result<Response> {
        let (parts, mut body) = req.into_parts();
        let original_pq = parts
            .uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str)
            .to_string();
        let target_url = build_target_url(destination_base, &original_pq)?;

        let max_body_bytes = rule.max_body_bytes();
        if let Some(cl_val) = parts.headers.get(CONTENT_LENGTH)
            && let Ok(cl_str) = cl_val.to_str()
            && let Ok(cl) = cl_str.trim().parse::<usize>()
            && cl > max_body_bytes
        {
            return Ok(payload_too_large_response(max_body_bytes));
        }

        let mut raw_body = Vec::new();
        while let Some(frame_res) = body.frame().await {
            let frame = frame_res.map_err(|e| {
                XsRouterError::ProxyTransport(format!("passthrough request body read failed: {e}"))
            })?;
            if let Ok(data) = frame.into_data() {
                if raw_body.len().saturating_add(data.len()) > max_body_bytes {
                    return Ok(payload_too_large_response(max_body_bytes));
                }
                raw_body.extend_from_slice(&data);
            }
        }

        let mut forward_headers = filter_hop_by_hop_headers(&parts.headers, false);
        forward_headers.remove(CONTENT_LENGTH);
        rule.strip_untrusted_request_headers(&mut forward_headers);
        inject_forwarded_headers(&mut forward_headers, &parts.headers, &parts.uri, peer_ip);
        rule.sign_outbound_headers(&mut forward_headers, &parts.method, &original_pq, &raw_body);

        let mut req_builder = self
            .delegate_client
            .request(parts.method, target_url)
            .timeout(rule.timeout())
            .headers(forward_headers);
        if !raw_body.is_empty() {
            req_builder = req_builder.body(raw_body);
        }

        let upstream_res = req_builder
            .send()
            .await
            .map_err(|e| XsRouterError::ProxyTransport(e.to_string()))?;

        let status = upstream_res.status();
        let mut resp_headers = filter_hop_by_hop_headers(upstream_res.headers(), false);
        if !rule.preserve_set_cookie() {
            sanitize_destination_response_headers(
                &mut resp_headers,
                &self.session_cookie_name,
                &self.platform_cookie_name,
            );
        }

        let mut builder = Response::builder().status(status);
        if let Some(map) = builder.headers_mut() {
            for (name, value) in &resp_headers {
                map.append(name.clone(), value.clone());
            }
        }

        builder
            .body(Body::from_stream(upstream_res.bytes_stream()))
            .map_err(|e| XsRouterError::ProxyTransport(format!("failed to build response: {e}")))
    }

    /// Delegate a request verbatim (preserving original path & query, session cookies, and 302 redirects)
    /// to the supervised Node `@sap/approuter` backend.
    pub async fn proxy_to_node(
        &self,
        backend: &NodeBackend,
        req: Request<Body>,
        peer_ip: Option<IpAddr>,
        websockets_enabled: bool,
    ) -> Result<Response> {
        let original_pq = req
            .uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str)
            .to_string();

        match backend {
            NodeBackend::Tcp(addr) => {
                let base_str = format!("http://{addr}");
                let base_url =
                    Url::parse(&base_str).map_err(|source| XsRouterError::InvalidUrl {
                        url: base_str,
                        source,
                    })?;
                let target_url = build_target_url_unchecked(&base_url, &original_pq)?;
                if websockets_enabled && Self::is_websocket_upgrade(req.headers()) {
                    self.proxy_websocket_http(target_url, req, peer_ip, true)
                        .await
                } else {
                    self.proxy_http(&self.delegate_client, target_url, req, peer_ip, true)
                        .await
                }
            }
            #[cfg(unix)]
            NodeBackend::UnixSocket(sock_path) => {
                if websockets_enabled && Self::is_websocket_upgrade(req.headers()) {
                    self.proxy_websocket_unix(sock_path, &original_pq, req, peer_ip, true)
                        .await
                } else {
                    self.proxy_http_unix(sock_path, &original_pq, req, peer_ip, true)
                        .await
                }
            }
        }
    }

    /// Proxy a request to a generic [`ProxyTarget`] (HTTP/HTTPS URL or Unix socket).
    pub async fn proxy_target(
        &self,
        target: &ProxyTarget,
        rewritten_path: &str,
        req: Request<Body>,
        peer_ip: Option<IpAddr>,
        websockets_enabled: bool,
    ) -> Result<Response> {
        match target {
            ProxyTarget::Http(url) => {
                self.proxy_destination(url, rewritten_path, req, peer_ip, websockets_enabled)
                    .await
            }
            #[cfg(unix)]
            ProxyTarget::UnixSocket(sock_path) => {
                validate_pathname(rewritten_path)?;
                if websockets_enabled && Self::is_websocket_upgrade(req.headers()) {
                    self.proxy_websocket_unix(sock_path, rewritten_path, req, peer_ip, false)
                        .await
                } else {
                    self.proxy_http_unix(sock_path, rewritten_path, req, peer_ip, false)
                        .await
                }
            }
        }
    }

    fn prepare_outbound_headers(
        &self,
        incoming: &HeaderMap,
        uri: &http::Uri,
        peer_ip: Option<IpAddr>,
        preserve_upgrade: bool,
        is_node_delegate: bool,
    ) -> HeaderMap {
        let mut forward_headers = filter_hop_by_hop_headers(incoming, preserve_upgrade);
        if !is_node_delegate {
            sanitize_destination_request_headers(
                &mut forward_headers,
                &self.session_cookie_name,
                &self.platform_cookie_name,
                preserve_upgrade,
            );
        }
        inject_forwarded_headers(&mut forward_headers, incoming, uri, peer_ip);
        forward_headers
    }

    fn filter_inbound_response_headers(
        &self,
        upstream_headers: &HeaderMap,
        preserve_upgrade: bool,
        is_node_delegate: bool,
    ) -> HeaderMap {
        let mut resp_headers = filter_hop_by_hop_headers(upstream_headers, preserve_upgrade);
        if !is_node_delegate {
            sanitize_destination_response_headers(
                &mut resp_headers,
                &self.session_cookie_name,
                &self.platform_cookie_name,
            );
        }
        resp_headers
    }

    async fn proxy_http(
        &self,
        client: &reqwest::Client,
        target_url: Url,
        req: Request<Body>,
        peer_ip: Option<IpAddr>,
        is_node_delegate: bool,
    ) -> Result<Response> {
        let (parts, body) = req.into_parts();
        let forward_headers = self.prepare_outbound_headers(
            &parts.headers,
            &parts.uri,
            peer_ip,
            false,
            is_node_delegate,
        );

        let stream_body = reqwest::Body::wrap_stream(body.into_data_stream());
        let upstream_res = client
            .request(parts.method, target_url)
            .headers(forward_headers)
            .body(stream_body)
            .send()
            .await
            .map_err(|e| XsRouterError::ProxyTransport(e.to_string()))?;

        let status = upstream_res.status();
        let resp_headers =
            self.filter_inbound_response_headers(upstream_res.headers(), false, is_node_delegate);

        let mut builder = Response::builder().status(status);
        if let Some(map) = builder.headers_mut() {
            for (name, value) in &resp_headers {
                map.append(name.clone(), value.clone());
            }
        }

        builder
            .body(Body::from_stream(upstream_res.bytes_stream()))
            .map_err(|e| XsRouterError::ProxyTransport(format!("failed to build response: {e}")))
    }

    async fn proxy_websocket_http(
        &self,
        target_url: Url,
        mut req: Request<Body>,
        peer_ip: Option<IpAddr>,
        is_node_delegate: bool,
    ) -> Result<Response> {
        let client_on_upgrade = hyper::upgrade::on(&mut req);
        let (parts, _body) = req.into_parts();

        let forward_headers = self.prepare_outbound_headers(
            &parts.headers,
            &parts.uri,
            peer_ip,
            true,
            is_node_delegate,
        );

        let upstream_res = self
            .ws_http1_client
            .request(parts.method, target_url)
            .headers(forward_headers)
            .send()
            .await
            .map_err(|e| {
                XsRouterError::ProxyTransport(format!("ws upstream connect failed: {e}"))
            })?;

        let status = upstream_res.status();
        if status != StatusCode::SWITCHING_PROTOCOLS {
            let resp_headers = self.filter_inbound_response_headers(
                upstream_res.headers(),
                false,
                is_node_delegate,
            );
            let mut builder = Response::builder().status(status);
            if let Some(map) = builder.headers_mut() {
                for (name, value) in &resp_headers {
                    map.append(name.clone(), value.clone());
                }
            }
            return builder
                .body(Body::from_stream(upstream_res.bytes_stream()))
                .map_err(|e| XsRouterError::ProxyTransport(e.to_string()));
        }

        let resp_headers =
            self.filter_inbound_response_headers(upstream_res.headers(), true, is_node_delegate);
        let mut builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
        if let Some(map) = builder.headers_mut() {
            for (name, value) in &resp_headers {
                map.append(name.clone(), value.clone());
            }
        }

        tokio::spawn(async move {
            let joined = tokio::try_join!(
                async {
                    client_on_upgrade
                        .await
                        .map(TokioIo::new)
                        .map_err(|e| format!("client websocket upgrade error: {e}"))
                },
                async {
                    upstream_res
                        .upgrade()
                        .await
                        .map_err(|e| format!("upstream websocket upgrade error: {e}"))
                }
            );
            match joined {
                Ok((mut client_io, mut upstream_io)) => {
                    if let Err(err) =
                        tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await
                    {
                        debug!(error = %err, "websocket splice terminated");
                    }
                }
                Err(err) => {
                    warn!(error = %err, "websocket upgrade failed");
                }
            }
        });

        builder
            .body(Body::empty())
            .map_err(|e| XsRouterError::ProxyTransport(e.to_string()))
    }

    #[cfg(unix)]
    async fn proxy_http_unix(
        &self,
        sock_path: &std::path::Path,
        target_path_and_query: &str,
        req: Request<Body>,
        peer_ip: Option<IpAddr>,
        is_node_delegate: bool,
    ) -> Result<Response> {
        let stream = tokio::net::UnixStream::connect(sock_path)
            .await
            .map_err(|e| {
                XsRouterError::ProxyTransport(format!(
                    "unix socket connect {} failed: {e}",
                    sock_path.display()
                ))
            })?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| XsRouterError::ProxyTransport(format!("unix http1 handshake: {e}")))?;

        tokio::spawn(async move {
            if let Err(err) = conn.await {
                debug!(error = %err, "unix upstream connection closed");
            }
        });

        let (parts, body) = req.into_parts();
        let mut forward_headers = self.prepare_outbound_headers(
            &parts.headers,
            &parts.uri,
            peer_ip,
            false,
            is_node_delegate,
        );
        if !forward_headers.contains_key(HOST) {
            forward_headers.insert(HOST, HeaderValue::from_static("localhost"));
        }

        let mut upstream_req = Request::builder()
            .method(parts.method)
            .uri(target_path_and_query)
            .body(body)
            .map_err(|e| XsRouterError::ProxyTransport(e.to_string()))?;
        *upstream_req.headers_mut() = forward_headers;

        let upstream_res = sender
            .send_request(upstream_req)
            .await
            .map_err(|e| XsRouterError::ProxyTransport(format!("unix upstream request: {e}")))?;

        let (res_parts, res_body) = upstream_res.into_parts();
        let resp_headers =
            self.filter_inbound_response_headers(&res_parts.headers, false, is_node_delegate);
        let mut builder = Response::builder().status(res_parts.status);
        if let Some(map) = builder.headers_mut() {
            for (name, value) in &resp_headers {
                map.append(name.clone(), value.clone());
            }
        }

        builder
            .body(Body::new(res_body))
            .map_err(|e| XsRouterError::ProxyTransport(e.to_string()))
    }

    #[cfg(unix)]
    async fn proxy_websocket_unix(
        &self,
        sock_path: &std::path::Path,
        target_path_and_query: &str,
        mut req: Request<Body>,
        peer_ip: Option<IpAddr>,
        is_node_delegate: bool,
    ) -> Result<Response> {
        let client_on_upgrade = hyper::upgrade::on(&mut req);
        let stream = tokio::net::UnixStream::connect(sock_path)
            .await
            .map_err(|e| {
                XsRouterError::ProxyTransport(format!(
                    "unix socket ws connect {} failed: {e}",
                    sock_path.display()
                ))
            })?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| XsRouterError::ProxyTransport(format!("unix ws handshake: {e}")))?;

        tokio::spawn(async move {
            if let Err(err) = conn.with_upgrades().await {
                debug!(error = %err, "unix ws upstream connection closed");
            }
        });

        let (parts, _body) = req.into_parts();
        let mut forward_headers = self.prepare_outbound_headers(
            &parts.headers,
            &parts.uri,
            peer_ip,
            true,
            is_node_delegate,
        );
        if !forward_headers.contains_key(HOST) {
            forward_headers.insert(HOST, HeaderValue::from_static("localhost"));
        }

        let mut upstream_req = Request::builder()
            .method(parts.method)
            .uri(target_path_and_query)
            .body(Body::empty())
            .map_err(|e| XsRouterError::ProxyTransport(e.to_string()))?;
        *upstream_req.headers_mut() = forward_headers;

        let mut upstream_res = sender
            .send_request(upstream_req)
            .await
            .map_err(|e| XsRouterError::ProxyTransport(format!("unix ws send: {e}")))?;

        if upstream_res.status() != StatusCode::SWITCHING_PROTOCOLS {
            let (res_parts, res_body) = upstream_res.into_parts();
            let resp_headers =
                self.filter_inbound_response_headers(&res_parts.headers, false, is_node_delegate);
            let mut builder = Response::builder().status(res_parts.status);
            if let Some(map) = builder.headers_mut() {
                for (name, value) in &resp_headers {
                    map.append(name.clone(), value.clone());
                }
            }
            return builder
                .body(Body::new(res_body))
                .map_err(|e| XsRouterError::ProxyTransport(e.to_string()));
        }

        let upstream_on_upgrade = hyper::upgrade::on(&mut upstream_res);
        let resp_headers =
            self.filter_inbound_response_headers(upstream_res.headers(), true, is_node_delegate);
        let mut builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
        if let Some(map) = builder.headers_mut() {
            for (name, value) in &resp_headers {
                map.append(name.clone(), value.clone());
            }
        }

        tokio::spawn(async move {
            let joined = tokio::try_join!(
                async {
                    client_on_upgrade
                        .await
                        .map(TokioIo::new)
                        .map_err(|e| format!("client ws upgrade: {e}"))
                },
                async {
                    upstream_on_upgrade
                        .await
                        .map(TokioIo::new)
                        .map_err(|e| format!("unix upstream ws upgrade: {e}"))
                }
            );
            match joined {
                Ok((mut client_io, mut upstream_io)) => {
                    if let Err(err) =
                        tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await
                    {
                        debug!(error = %err, "unix websocket splice terminated");
                    }
                }
                Err(err) => {
                    warn!(error = %err, "unix websocket upgrade failed");
                }
            }
        });

        builder
            .body(Body::empty())
            .map_err(|e| XsRouterError::ProxyTransport(e.to_string()))
    }
}

/// Join a destination base URL with a rewritten `path_and_query` cleanly without double slashes,
/// rejecting dot-segments, backslashes, NUL bytes, and encoded slashes before `Url::parse`.
pub fn build_target_url(base: &Url, rewritten_path: &str) -> Result<Url> {
    validate_pathname(rewritten_path)?;
    build_target_url_unchecked(base, rewritten_path)
}

fn build_target_url_unchecked(base: &Url, rewritten_path: &str) -> Result<Url> {
    let (req_path, req_query) = match rewritten_path.find('?') {
        Some(idx) => (&rewritten_path[..idx], Some(&rewritten_path[idx..])),
        None => (rewritten_path, None),
    };

    let base_path = base.path().trim_end_matches('/');
    let rel_path = req_path.trim_start_matches('/');
    let combined_path = if base_path.is_empty() && rel_path.is_empty() {
        "/".to_string()
    } else if base_path.is_empty() {
        format!("/{rel_path}")
    } else if rel_path.is_empty() {
        format!("{base_path}/")
    } else {
        format!("{base_path}/{rel_path}")
    };

    let origin = base.origin().ascii_serialization();
    let full = format!("{origin}{combined_path}{}", req_query.unwrap_or(""));
    Url::parse(&full).map_err(|source| XsRouterError::InvalidUrl { url: full, source })
}

/// Strip AppRouter-internal security headers and frontend session/VCAP cookies before
/// forwarding a request directly to an external backend destination (matching `@sap/approuter`
/// `lib/backend-request/headers.js` and `lib/middleware/strip-client-cookies.js`).
pub fn sanitize_destination_request_headers(
    headers: &mut HeaderMap,
    session_cookie_name: &str,
    platform_cookie_name: &str,
    preserve_upgrade: bool,
) {
    let names_to_remove: Vec<HeaderName> = headers
        .keys()
        .filter(|name| is_internal_approuter_request_header(name.as_str(), preserve_upgrade))
        .cloned()
        .collect();
    for name in names_to_remove {
        headers.remove(name);
    }

    if headers.contains_key(COOKIE) {
        let mut kept_pairs: Vec<String> = Vec::new();
        for val in headers.get_all(COOKIE) {
            let Ok(raw) = val.to_str() else {
                // Drop non-ASCII / opaque Cookie headers rather than leaking unparsed session tokens.
                continue;
            };
            for part in raw.split(';') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Some((raw_name, _)) = trimmed.split_once('=') else {
                    continue;
                };
                let cookie_name = raw_name.trim();
                if cookie_name.is_empty()
                    || should_strip_client_cookie(
                        cookie_name,
                        session_cookie_name,
                        platform_cookie_name,
                    )
                {
                    continue;
                }
                kept_pairs.push(trimmed.to_string());
            }
        }
        headers.remove(COOKIE);
        if !kept_pairs.is_empty()
            && let Ok(val) = HeaderValue::from_str(&kept_pairs.join("; "))
        {
            headers.insert(COOKIE, val);
        }
    }
}

/// Strip backend `Set-Cookie` headers that either clash with AppRouter/platform cookies
/// (`JSESSIONID`, `SESSION_COOKIE_NAME`, `__VCAP_ID__`, `sapextlb*`, `AR-*`) OR are backend
/// session cookies without explicit `Expires`/`Max-Age` (matching `@sap/approuter`
/// `lib/backend-response/cookie-handler.js`).
pub fn sanitize_destination_response_headers(
    headers: &mut HeaderMap,
    session_cookie_name: &str,
    platform_cookie_name: &str,
) {
    if !headers.contains_key(SET_COOKIE) {
        return;
    }

    let kept: Vec<HeaderValue> = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter(|val| {
            let Ok(raw) = val.to_str() else {
                return false;
            };
            !should_drop_backend_set_cookie(raw, session_cookie_name, platform_cookie_name)
        })
        .cloned()
        .collect();

    headers.remove(SET_COOKIE);
    for val in kept {
        headers.append(SET_COOKIE, val);
    }
}

fn is_internal_approuter_request_header(lower_name: &str, preserve_upgrade: bool) -> bool {
    if lower_name.starts_with("x-approuter-") {
        return true;
    }
    if matches!(
        lower_name,
        "x-ias-token"
            | "x-custom-host"
            | "sap-connectivity-authentication"
            | "sap-connectivity-scc-location_id"
            | "public"
    ) {
        return true;
    }
    if !preserve_upgrade && lower_name == "sec-websocket-key" {
        return true;
    }
    false
}

fn should_strip_client_cookie(
    cookie_name: &str,
    session_cookie_name: &str,
    platform_cookie_name: &str,
) -> bool {
    cookie_name.eq_ignore_ascii_case(session_cookie_name)
        || cookie_name.eq_ignore_ascii_case(DEFAULT_SESSION_COOKIE_NAME)
        || cookie_name.eq_ignore_ascii_case("JSESSIONID_STATE")
        || cookie_name
            .strip_suffix("_STATE")
            .is_some_and(|stem| stem.eq_ignore_ascii_case(session_cookie_name))
        || cookie_name.eq_ignore_ascii_case(platform_cookie_name)
        || cookie_name.eq_ignore_ascii_case(DEFAULT_PLATFORM_COOKIE_NAME)
        || cookie_name.to_ascii_lowercase().starts_with("sapextlb")
        || cookie_name.starts_with("AR-")
        || cookie_name.starts_with("ARLOC-")
        || cookie_name.starts_with("ARFRG-")
        || cookie_name.starts_with("ARBE")
        || cookie_name == "locationAfterLogin"
        || cookie_name == "fragmentAfterLogin"
}

fn should_drop_backend_set_cookie(
    raw_set_cookie: &str,
    session_cookie_name: &str,
    platform_cookie_name: &str,
) -> bool {
    let mut segments = raw_set_cookie.split(';');
    let Some(first) = segments.next() else {
        return true;
    };
    let Some((raw_name, _)) = first.split_once('=') else {
        return true;
    };
    let cookie_name = raw_name.trim();
    if cookie_name.is_empty()
        || should_strip_client_cookie(cookie_name, session_cookie_name, platform_cookie_name)
    {
        return true;
    }

    // Mirrors `@sap/approuter` `cookie-handler.js#isSessionCookie`: backend session cookies
    // (those without finite `Expires` or `Max-Age`) are never forwarded directly to the browser.
    let mut has_finite_lifetime = false;
    for attr in segments {
        if let Some((attr_name, attr_val)) = attr.split_once('=') {
            let k = attr_name.trim();
            let v = attr_val.trim();
            if (k.eq_ignore_ascii_case("expires") || k.eq_ignore_ascii_case("max-age"))
                && !v.is_empty()
                && !v.eq_ignore_ascii_case("infinity")
            {
                has_finite_lifetime = true;
                break;
            }
        }
    }
    !has_finite_lifetime
}

/// Strip RFC 9110 §7.6.1 hop-by-hop headers (plus any header names listed in `Connection`).
///
/// When `preserve_upgrade` is `true`, `Connection` and `Upgrade` are retained for WebSocket `101`
/// handshakes.
#[must_use]
pub fn filter_hop_by_hop_headers(headers: &HeaderMap, preserve_upgrade: bool) -> HeaderMap {
    let mut dynamic_hop_headers: Vec<String> = Vec::new();
    for val in headers.get_all(CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() && !(preserve_upgrade && t == "upgrade") {
                    dynamic_hop_headers.push(t);
                }
            }
        }
    }

    let mut out = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        if is_hop_by_hop(name, preserve_upgrade, &dynamic_hop_headers) {
            continue;
        }
        // Strip incoming `Host` so upstream TLS/HTTP sets the target destination host.
        if *name == HOST {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

fn is_hop_by_hop(name: &HeaderName, preserve_upgrade: bool, dynamic: &[String]) -> bool {
    if !preserve_upgrade && (*name == CONNECTION || *name == UPGRADE) {
        return true;
    }
    if *name == HEADER_KEEP_ALIVE
        || *name == PROXY_AUTHENTICATE
        || *name == PROXY_AUTHORIZATION
        || *name == TE
        || *name == TRAILER
        || *name == TRANSFER_ENCODING
    {
        return true;
    }
    dynamic
        .iter()
        .any(|d| name.as_str().eq_ignore_ascii_case(d))
}

fn inject_forwarded_headers(
    out: &mut HeaderMap,
    incoming: &HeaderMap,
    uri: &http::Uri,
    peer_ip: Option<IpAddr>,
) {
    if !out.contains_key(&HEADER_X_FORWARDED_PROTO) {
        let proto = match uri.scheme_str() {
            Some("https" | "wss") => "https",
            _ => "http",
        };
        out.insert(HEADER_X_FORWARDED_PROTO, HeaderValue::from_static(proto));
    }

    if !out.contains_key(&HEADER_X_FORWARDED_HOST)
        && let Some(host) = incoming.get(HOST)
    {
        out.insert(HEADER_X_FORWARDED_HOST, host.clone());
    }

    if let Some(ip) = peer_ip {
        let updated = match out
            .get(&HEADER_X_FORWARDED_FOR)
            .and_then(|v| v.to_str().ok())
        {
            Some(existing) if !existing.is_empty() => format!("{existing}, {ip}"),
            _ => ip.to_string(),
        };
        if let Ok(val) = HeaderValue::from_str(&updated) {
            out.insert(HEADER_X_FORWARDED_FOR, val);
        }
    }

    if !out.contains_key(&HEADER_X_CORRELATION_ID)
        && !out.contains_key(&HEADER_X_CORRELATION_ID_ALT)
        && let Ok(val) = HeaderValue::from_str(&Uuid::new_v4().to_string())
    {
        out.insert(HEADER_X_CORRELATION_ID, val);
    }
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::{header, header_exists, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[tokio::test]
    async fn proxies_destination_and_strips_hop_by_hop_and_injects_forwarded_headers() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/content/tutorials/cap-intro"))
            .and(query_param("lang", "en"))
            .and(header("x-forwarded-proto", "http"))
            .and(header("x-forwarded-host", "developers.sap.com"))
            .and(header_exists("x-correlationid"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-backend", "cap-srv")
                    .set_body_string("tutorial-body"),
            )
            .expect(1)
            .mount(&upstream)
            .await;

        let proxy = ReverseProxy::new(Duration::from_secs(5)).unwrap();
        let req = Request::builder()
            .method("GET")
            .uri("/tutorials/cap-intro?lang=en")
            .header("host", "developers.sap.com")
            .header("connection", "keep-alive, x-secret-hop")
            .header("x-secret-hop", "must-strip")
            .body(Body::empty())
            .unwrap();

        let base = Url::parse(&upstream.uri()).unwrap();
        let resp = proxy
            .proxy_destination(
                &base,
                "/content/tutorials/cap-intro?lang=en",
                req,
                Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 5))),
                true,
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("x-backend").unwrap(), "cap-srv");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"tutorial-body");
    }

    #[tokio::test]
    async fn node_delegate_preserves_302_redirects_and_original_path() {
        let node_mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/admin-ui/index.html"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "https://auth.example/oauth/authorize"),
            )
            .expect(1)
            .mount(&node_mock)
            .await;

        let proxy = ReverseProxy::new(Duration::from_secs(5)).unwrap();
        let req = Request::builder()
            .method("GET")
            .uri("/admin-ui/index.html")
            .body(Body::empty())
            .unwrap();

        let backend = NodeBackend::Tcp(*node_mock.address());
        let resp = proxy
            .proxy_to_node(&backend, req, None, true)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers().get("location").unwrap(),
            "https://auth.example/oauth/authorize"
        );
    }

    #[tokio::test]
    async fn destination_proxy_strips_session_cookies_internal_headers_and_clashing_set_cookie() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/gameboard/leaderboard"))
            .and(header("cookie", "theme=dark; lang=en"))
            .respond_with(
                ResponseTemplate::new(200)
                    .append_header("set-cookie", "JSESSIONID=socket-io-sid; Path=/; HttpOnly")
                    .append_header(
                        "set-cookie",
                        "JSESSIONID=persistent-clobber; Path=/; Max-Age=3600",
                    )
                    .append_header("set-cookie", "backend_ephemeral=1; Path=/; HttpOnly")
                    .append_header(
                        "set-cookie",
                        "ui_prefs=compact; Path=/; Max-Age=86400; SameSite=Lax",
                    )
                    .set_body_string("ok"),
            )
            .expect(1)
            .mount(&upstream)
            .await;

        let proxy = ReverseProxy::new(Duration::from_secs(5))
            .unwrap()
            .with_session_cookie_name("MY_APR_SESSION");

        let req = Request::builder()
            .method("GET")
            .uri("/gameboard/leaderboard")
            .header(
                "cookie",
                "JSESSIONID=apr-s1; MY_APR_SESSION=apr-s2; MY_APR_SESSION_STATE=st1; __VCAP_ID__=vcap-1; sapextlb_prod=lb1; AR-123=ar1; theme=dark; lang=en",
            )
            .header("x-approuter-authorization", "Bearer internal-svc")
            .header("x-approuter-ext-session-id", "ext-1")
            .header("x-approuter-ext-session-expiry", "9999999999")
            .header("x-approuter-ext-session-id-sig", "sig-1")
            .header("x-ias-token", "ias-jwt")
            .header("x-custom-host", "evil.example.com")
            .header("sap-connectivity-authentication", "Bearer scc")
            .header("sap-connectivity-scc-location_id", "loc1")
            .header("public", "1")
            .body(Body::empty())
            .unwrap();

        let base = Url::parse(&upstream.uri()).unwrap();
        let resp = proxy
            .proxy_destination(&base, "/gameboard/leaderboard", req, None, true)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);

        let received = upstream.received_requests().await.unwrap();
        assert_eq!(received.len(), 1);
        let up_hdrs = &received[0].headers;
        assert_eq!(
            up_hdrs.get("cookie").unwrap().to_str().unwrap(),
            "theme=dark; lang=en"
        );
        for forbidden in [
            "x-approuter-authorization",
            "x-approuter-ext-session-id",
            "x-approuter-ext-session-expiry",
            "x-approuter-ext-session-id-sig",
            "x-ias-token",
            "x-custom-host",
            "sap-connectivity-authentication",
            "sap-connectivity-scc-location_id",
            "public",
        ] {
            assert!(
                up_hdrs.get(forbidden).is_none(),
                "expected destination request to strip {forbidden}"
            );
        }

        // Only the persistent non-clashing application cookie reaches the browser.
        let set_cookies: Vec<&str> = resp
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(
            set_cookies,
            vec!["ui_prefs=compact; Path=/; Max-Age=86400; SameSite=Lax"]
        );
    }

    #[tokio::test]
    async fn destination_proxy_removes_cookie_header_entirely_when_only_session_cookies_present() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/mcp/search"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .expect(1)
            .mount(&upstream)
            .await;

        let proxy = ReverseProxy::new(Duration::from_secs(5)).unwrap();
        let req = Request::builder()
            .method("GET")
            .uri("/mcp/search")
            .header("cookie", "JSESSIONID=secret-session; __VCAP_ID__=vcap-node")
            .body(Body::empty())
            .unwrap();

        let base = Url::parse(&upstream.uri()).unwrap();
        let resp = proxy
            .proxy_destination(&base, "/mcp/search", req, None, true)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let received = upstream.received_requests().await.unwrap();
        assert!(received[0].headers.get("cookie").is_none());
    }

    #[tokio::test]
    async fn node_delegate_preserves_session_cookies_in_both_directions_for_login_and_csrf() {
        let node_mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/odata/v4/AuthorService/rebuildContent"))
            .and(header(
                "cookie",
                "JSESSIONID=apr-live-session; __VCAP_ID__=vcap-1",
            ))
            .and(header("x-csrf-token", "csrf-123"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "set-cookie",
                        "JSESSIONID=apr-rotated-session; Path=/; HttpOnly; Secure",
                    )
                    .set_body_string("delegated-ok"),
            )
            .expect(1)
            .mount(&node_mock)
            .await;

        let proxy = ReverseProxy::new(Duration::from_secs(5)).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri("/odata/v4/AuthorService/rebuildContent")
            .header("cookie", "JSESSIONID=apr-live-session; __VCAP_ID__=vcap-1")
            .header("x-csrf-token", "csrf-123")
            .body(Body::empty())
            .unwrap();

        let backend = NodeBackend::Tcp(*node_mock.address());
        let resp = proxy
            .proxy_to_node(&backend, req, None, true)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(SET_COOKIE).unwrap().to_str().unwrap(),
            "JSESSIONID=apr-rotated-session; Path=/; HttpOnly; Secure"
        );
    }

    #[test]
    fn build_target_url_rejects_traversal_and_encoded_separators() {
        let base = Url::parse("https://srv-api.cfapps.eu10.hana.ondemand.com").unwrap();
        for bad in [
            "/content/%2e%2e/admin",
            "/content/../admin",
            "/content/..%2fadmin",
            "/content/%5cadmin",
            "/content/foo%00bar",
        ] {
            assert!(
                matches!(
                    build_target_url(&base, bad),
                    Err(XsRouterError::PathTraversal(_))
                ),
                "expected PathTraversal error for {bad:?}"
            );
        }
    }
}
