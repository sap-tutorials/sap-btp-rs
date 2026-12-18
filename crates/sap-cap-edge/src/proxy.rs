//! Streaming reverse proxy forwarding non-BLOB requests (OData v4, AdminService,
//! Fiori Drafts, MCP, HCQL, GraphQL, WebSocket upgrades) to CAP `cds-serve`.

use std::net::IpAddr;
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, StatusCode, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use url::Url;

use crate::error::{CapEdgeError, Result};

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

/// Streaming HTTP/1.1 + WebSocket reverse proxy targeting a local CAP `cds-serve` upstream.
#[derive(Debug, Clone)]
pub struct CapUpstreamProxy {
    upstream_scheme: String,
    upstream_authority: String,
    upstream_base_path: String,
    client: Client<HttpConnector, Body>,
}

impl CapUpstreamProxy {
    /// Construct a [`CapUpstreamProxy`] targeting `upstream_url` (e.g. `"http://127.0.0.1:4004"`).
    pub fn new(upstream_url: &str) -> Result<Self> {
        let parsed = Url::parse(upstream_url).map_err(|e| {
            CapEdgeError::Config(format!("invalid upstream URL {upstream_url:?}: {e}"))
        })?;

        if parsed.scheme() != "http" {
            return Err(CapEdgeError::Config(format!(
                "CAP local upstream URL must use http:// scheme, got {:?}",
                parsed.scheme()
            )));
        }

        let host = parsed.host_str().ok_or_else(|| {
            CapEdgeError::Config(format!("upstream URL missing host: {upstream_url:?}"))
        })?;

        let authority = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };

        let base_path = parsed.path().trim_end_matches('/').to_string();

        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.enforce_http(true);

        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_timer(TokioTimer::new())
            .pool_max_idle_per_host(64)
            .build(connector);

        Ok(Self {
            upstream_scheme: parsed.scheme().to_string(),
            upstream_authority: authority,
            upstream_base_path: base_path,
            client,
        })
    }

    /// Return the resolved upstream base URL string (e.g. `"http://127.0.0.1:4004"`).
    #[must_use]
    pub fn upstream_base_url(&self) -> String {
        format!(
            "{}://{}{}",
            self.upstream_scheme, self.upstream_authority, self.upstream_base_path
        )
    }

    /// Forward an incoming Axum [`Request`] to the CAP upstream, streaming both request
    /// and response bodies and transparently tunneling WebSocket `101 Switching Protocols` upgrades.
    pub async fn forward(&self, mut req: Request, peer_ip: Option<IpAddr>) -> Response {
        let is_upgrade = is_upgrade_request(req.headers());
        let client_on_upgrade = if is_upgrade {
            Some(hyper::upgrade::on(&mut req))
        } else {
            None
        };

        let target_uri = match self.build_target_uri(req.uri()) {
            Ok(uri) => uri,
            Err(err) => {
                tracing::warn!(error = %err, uri = %req.uri(), "failed to construct upstream URI");
                return bad_gateway_response("invalid request URI for CAP upstream");
            }
        };

        let original_host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        let (mut parts, body) = req.into_parts();
        parts.uri = target_uri;

        sanitize_headers(&mut parts.headers, is_upgrade);

        // Preserve external host/proto hints for CAP OData `@odata.context` & redirect URLs.
        if let Some(host) = original_host
            && !parts.headers.contains_key("x-forwarded-host")
            && let Ok(val) = HeaderValue::from_str(&host)
        {
            parts
                .headers
                .insert(HeaderName::from_static("x-forwarded-host"), val);
        }
        if !parts.headers.contains_key("x-forwarded-proto") {
            parts.headers.insert(
                HeaderName::from_static("x-forwarded-proto"),
                HeaderValue::from_static("http"),
            );
        }
        if let Some(ip) = peer_ip {
            append_forwarded_for(&mut parts.headers, ip);
        }

        // Set upstream Host header matching target authority.
        if let Ok(host_val) = HeaderValue::from_str(&self.upstream_authority) {
            parts.headers.insert(header::HOST, host_val);
        }

        let upstream_req = http::Request::from_parts(parts, body);

        let mut upstream_resp = match self.client.request(upstream_req).await {
            Ok(resp) => resp,
            Err(err) => {
                tracing::warn!(
                    upstream = %self.upstream_authority,
                    error = %err,
                    "CAP upstream request failed"
                );
                return bad_gateway_response("CAP upstream unavailable");
            }
        };

        // Handle WebSocket / HTTP protocol upgrade (101 Switching Protocols).
        if upstream_resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            if let Some(client_upgrade) = client_on_upgrade {
                let server_upgrade = hyper::upgrade::on(&mut upstream_resp);
                tokio::spawn(async move {
                    match tokio::try_join!(client_upgrade, server_upgrade) {
                        Ok((client_upgraded, server_upgraded)) => {
                            let mut client_io = TokioIo::new(client_upgraded);
                            let mut server_io = TokioIo::new(server_upgraded);
                            if let Err(err) =
                                tokio::io::copy_bidirectional(&mut client_io, &mut server_io).await
                            {
                                tracing::debug!(
                                    error = %err,
                                    "WebSocket tunnel closed with I/O error"
                                );
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "WebSocket upgrade handshake failed");
                        }
                    }
                });
            }

            let (resp_parts, _body) = upstream_resp.into_parts();
            return Response::from_parts(resp_parts, Body::empty());
        }

        let (mut resp_parts, resp_body) = upstream_resp.into_parts();
        sanitize_headers(&mut resp_parts.headers, false);

        Response::from_parts(resp_parts, Body::new(resp_body))
    }

    fn build_target_uri(&self, incoming: &Uri) -> Result<Uri> {
        let path_and_query = incoming
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        let joined = if self.upstream_base_path.is_empty() {
            path_and_query.to_string()
        } else if path_and_query.starts_with('/') {
            format!("{}{}", self.upstream_base_path, path_and_query)
        } else {
            format!("{}/{}", self.upstream_base_path, path_and_query)
        };

        let full = format!(
            "{}://{}{}",
            self.upstream_scheme, self.upstream_authority, joined
        );
        full.parse::<Uri>()
            .map_err(|e| CapEdgeError::Upstream(e.to_string()))
    }
}

fn is_upgrade_request(headers: &HeaderMap) -> bool {
    if !headers.contains_key(header::UPGRADE) {
        return false;
    }
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|val| {
            val.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        })
}

fn sanitize_headers(headers: &mut HeaderMap, preserve_upgrade: bool) {
    // Collect any custom headers nominated by `Connection: foo, bar`.
    let dynamic_hop: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .filter(|name| !(preserve_upgrade && name.eq_ignore_ascii_case("upgrade")))
        .filter_map(|name| HeaderName::from_bytes(name.as_bytes()).ok())
        .collect();

    for name in dynamic_hop {
        headers.remove(&name);
    }

    for &hop in HOP_BY_HOP_HEADERS {
        if preserve_upgrade && (hop == "connection" || hop == "upgrade") {
            continue;
        }
        headers.remove(hop);
    }
}

fn append_forwarded_for(headers: &mut HeaderMap, peer_ip: IpAddr) {
    let header_name = HeaderName::from_static("x-forwarded-for");
    let next_value = match headers.get(&header_name).and_then(|v| v.to_str().ok()) {
        Some(existing) if !existing.trim().is_empty() => format!("{existing}, {peer_ip}"),
        _ => peer_ip.to_string(),
    };
    if let Ok(val) = HeaderValue::from_str(&next_value) {
        headers.insert(header_name, val);
    }
}

fn bad_gateway_response(message: &str) -> Response {
    let payload = serde_json::json!({ "error": message }).to_string();
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(payload))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}
