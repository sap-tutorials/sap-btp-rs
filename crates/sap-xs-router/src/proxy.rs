//! Pooled HTTP reverse proxy, Node `@sap/approuter` delegate proxy (TCP loopback & Unix
//! domain sockets), and bidirectional WebSocket upgrade splicer.

use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::path::PathBuf;
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use http::header::{
    CONNECTION, HOST, HeaderName, HeaderValue, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE,
    TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, Request, StatusCode};
use hyper_util::rt::TokioIo;
use reqwest::redirect::Policy;
use sap_btp_env::ensure_rustls_ring_provider;
use tracing::{debug, warn};
use url::Url;
use uuid::Uuid;

use crate::error::{Result, XsRouterError};

/// Default upstream HTTP proxy request timeout.
pub const DEFAULT_PROXY_TIMEOUT: Duration = Duration::from_secs(60);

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

        Ok(Self {
            http_client,
            delegate_client,
            ws_http1_client,
        })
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
        if websockets_enabled && Self::is_websocket_upgrade(req.headers()) {
            let target_url = build_target_url(destination_base, rewritten_path)?;
            return self.proxy_websocket_http(target_url, req, peer_ip).await;
        }
        let target_url = build_target_url(destination_base, rewritten_path)?;
        self.proxy_http(&self.http_client, target_url, req, peer_ip)
            .await
    }

    /// Delegate a request verbatim (preserving original path & query and 302 redirects)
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
                let target_url = build_target_url(&base_url, &original_pq)?;
                if websockets_enabled && Self::is_websocket_upgrade(req.headers()) {
                    self.proxy_websocket_http(target_url, req, peer_ip).await
                } else {
                    self.proxy_http(&self.delegate_client, target_url, req, peer_ip)
                        .await
                }
            }
            #[cfg(unix)]
            NodeBackend::UnixSocket(sock_path) => {
                if websockets_enabled && Self::is_websocket_upgrade(req.headers()) {
                    self.proxy_websocket_unix(sock_path, &original_pq, req, peer_ip)
                        .await
                } else {
                    self.proxy_http_unix(sock_path, &original_pq, req, peer_ip)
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
                if websockets_enabled && Self::is_websocket_upgrade(req.headers()) {
                    self.proxy_websocket_unix(sock_path, rewritten_path, req, peer_ip)
                        .await
                } else {
                    self.proxy_http_unix(sock_path, rewritten_path, req, peer_ip)
                        .await
                }
            }
        }
    }

    async fn proxy_http(
        &self,
        client: &reqwest::Client,
        target_url: Url,
        req: Request<Body>,
        peer_ip: Option<IpAddr>,
    ) -> Result<Response> {
        let (parts, body) = req.into_parts();
        let mut forward_headers = filter_hop_by_hop_headers(&parts.headers, false);
        inject_forwarded_headers(&mut forward_headers, &parts.headers, &parts.uri, peer_ip);

        let stream_body = reqwest::Body::wrap_stream(body.into_data_stream());
        let upstream_res = client
            .request(parts.method, target_url)
            .headers(forward_headers)
            .body(stream_body)
            .send()
            .await
            .map_err(|e| XsRouterError::ProxyTransport(e.to_string()))?;

        let status = upstream_res.status();
        let resp_headers = filter_hop_by_hop_headers(upstream_res.headers(), false);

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
    ) -> Result<Response> {
        let client_on_upgrade = hyper::upgrade::on(&mut req);
        let (parts, _body) = req.into_parts();

        let mut forward_headers = filter_hop_by_hop_headers(&parts.headers, true);
        inject_forwarded_headers(&mut forward_headers, &parts.headers, &parts.uri, peer_ip);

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
            let resp_headers = filter_hop_by_hop_headers(upstream_res.headers(), false);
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

        let resp_headers = filter_hop_by_hop_headers(upstream_res.headers(), true);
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
        let mut forward_headers = filter_hop_by_hop_headers(&parts.headers, false);
        inject_forwarded_headers(&mut forward_headers, &parts.headers, &parts.uri, peer_ip);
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
        let resp_headers = filter_hop_by_hop_headers(&res_parts.headers, false);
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
        let mut forward_headers = filter_hop_by_hop_headers(&parts.headers, true);
        inject_forwarded_headers(&mut forward_headers, &parts.headers, &parts.uri, peer_ip);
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
            let resp_headers = filter_hop_by_hop_headers(&res_parts.headers, false);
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
        let resp_headers = filter_hop_by_hop_headers(upstream_res.headers(), true);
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

/// Join a destination base URL with a rewritten `path_and_query` cleanly without double slashes.
pub fn build_target_url(base: &Url, rewritten_path: &str) -> Result<Url> {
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
    use http_body_util::BodyExt as _;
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
}
