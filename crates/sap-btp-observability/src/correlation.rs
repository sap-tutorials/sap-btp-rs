//! Correlation-ID and W3C `traceparent` Axum/Tower middleware and request extractor.

use std::convert::Infallible;
use std::fmt;

use axum::extract::{FromRequestParts, Request};
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::Response;
use http::{HeaderMap, HeaderName, HeaderValue};
use tracing::Instrument;
use uuid::Uuid;

use crate::logging::active_app_metadata;

/// Standard SAP BTP correlation ID HTTP header.
pub const HEADER_CORRELATION_ID: &str = "x-correlationid";

/// Cloud Foundry Gorouter request ID HTTP header (used as fallback when `x-correlationid` is absent).
pub const HEADER_VCAP_REQUEST_ID: &str = "x-vcap-request-id";

/// W3C Trace Context `traceparent` HTTP header.
pub const HEADER_TRACEPARENT: &str = "traceparent";

/// Parsed W3C Trace Context `traceparent` header (`{version}-{trace-id}-{parent-id}-{trace-flags}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceParent {
    /// 2-hex-char version (e.g. `"00"`).
    pub version: String,
    /// 32-hex-char distributed trace ID.
    pub trace_id: String,
    /// 16-hex-char parent span ID.
    pub parent_id: String,
    /// 2-hex-char trace flags (bit 0 indicates sampled).
    pub trace_flags: String,
    /// Original preserved header value (trimmed).
    pub raw: String,
}

impl TraceParent {
    /// Parse and validate a W3C `traceparent` header value.
    ///
    /// Returns `None` if the value does not conform to the W3C Trace Context format
    /// (`version-traceid-parentid-flags` with non-zero trace/parent IDs and version != `"ff"`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let mut parts = trimmed.split('-');
        let version = parts.next()?;
        let trace_id = parts.next()?;
        let parent_id = parts.next()?;
        let trace_flags = parts.next()?;
        if parts.next().is_some() {
            return None;
        }

        if version.len() != 2 || !is_hex(version) || version.eq_ignore_ascii_case("ff") {
            return None;
        }
        if trace_id.len() != 32 || !is_hex(trace_id) || is_all_zero(trace_id) {
            return None;
        }
        if parent_id.len() != 16 || !is_hex(parent_id) || is_all_zero(parent_id) {
            return None;
        }
        if trace_flags.len() != 2 || !is_hex(trace_flags) {
            return None;
        }

        Some(Self {
            version: version.to_ascii_lowercase(),
            trace_id: trace_id.to_ascii_lowercase(),
            parent_id: parent_id.to_ascii_lowercase(),
            trace_flags: trace_flags.to_ascii_lowercase(),
            raw: trimmed.to_string(),
        })
    }

    /// Return `true` if the W3C sampled flag (bit `0x01`) is set.
    #[must_use]
    pub fn is_sampled(&self) -> bool {
        u8::from_str_radix(&self.trace_flags, 16).is_ok_and(|flags| flags & 0x01 != 0)
    }
}

impl fmt::Display for TraceParent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// Request correlation identity extracted from `x-correlationid`, `x-vcap-request-id`, or a generated UUIDv4,
/// optionally accompanied by a parsed W3C [`TraceParent`].
///
/// Implements [`axum::extract::FromRequestParts`] so handlers can accept `CorrelationId` directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationId {
    /// Correlation identifier value propagated via `x-correlationid`.
    pub id: String,
    /// Parsed W3C `traceparent` header if present and valid on the request.
    pub traceparent: Option<TraceParent>,
}

impl CorrelationId {
    /// Create a [`CorrelationId`] from an explicit identifier string.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            traceparent: None,
        }
    }

    /// Generate a fresh UUIDv4 [`CorrelationId`].
    #[must_use]
    pub fn generate() -> Self {
        Self::new(Uuid::new_v4().to_string())
    }

    /// Attach a parsed W3C [`TraceParent`].
    #[must_use]
    pub fn with_traceparent(mut self, traceparent: TraceParent) -> Self {
        self.traceparent = Some(traceparent);
        self
    }

    /// Borrow the correlation ID string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.id
    }

    /// Borrow the parsed W3C [`TraceParent`], if present.
    #[must_use]
    pub fn traceparent(&self) -> Option<&TraceParent> {
        self.traceparent.as_ref()
    }
}

impl fmt::Display for CorrelationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.id)
    }
}

impl<S> FromRequestParts<S> for CorrelationId
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> std::result::Result<Self, Self::Rejection> {
        if let Some(existing) = parts.extensions.get::<Self>() {
            return Ok(existing.clone());
        }
        let extracted = extract_correlation_id(&parts.headers);
        parts.extensions.insert(extracted.clone());
        Ok(extracted)
    }
}

/// Extract a [`CorrelationId`] from HTTP headers:
/// 1. `x-correlationid` if present and non-empty
/// 2. `x-vcap-request-id` if present and non-empty
/// 3. Fresh UUIDv4
///
/// Also parses `traceparent` if present and valid per W3C Trace Context.
#[must_use]
pub fn extract_correlation_id(headers: &HeaderMap) -> CorrelationId {
    let id = header_str(headers, HEADER_CORRELATION_ID)
        .or_else(|| header_str(headers, HEADER_VCAP_REQUEST_ID))
        .map(ToString::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let traceparent = header_str(headers, HEADER_TRACEPARENT).and_then(TraceParent::parse);

    CorrelationId { id, traceparent }
}

/// Axum middleware that resolves [`CorrelationId`], records it on the active `tracing::Span`,
/// attaches it to request extensions, and propagates `x-correlationid` (and valid `traceparent`)
/// onto the HTTP response.
///
/// Mount via `axum::middleware::from_fn(correlation_id_middleware)`.
pub async fn correlation_id_middleware(mut req: Request, next: Next) -> Response {
    let correlation = extract_correlation_id(req.headers());

    // Record onto any already-active outer span (e.g. tower_http::trace::TraceLayer).
    let current = tracing::Span::current();
    current.record("correlation_id", correlation.id.as_str());
    if let Some(tp) = &correlation.traceparent {
        current.record("trace_id", tp.trace_id.as_str());
        current.record("traceparent", tp.raw.as_str());
    }

    req.extensions_mut().insert(correlation.clone());

    let meta = active_app_metadata();
    let request_span = tracing::info_span!(
        "http_request",
        correlation_id = %correlation.id,
        trace_id = correlation.traceparent.as_ref().map(|t| t.trace_id.as_str()),
        traceparent = correlation.traceparent.as_ref().map(|t| t.raw.as_str()),
        app_name = meta.and_then(|m| m.app_name.as_deref()),
        space_name = meta.and_then(|m| m.space_name.as_deref()),
        instance_index = meta.and_then(|m| m.instance_index),
    );

    let mut response = next.run(req).instrument(request_span).await;

    if let Ok(header_val) = HeaderValue::from_str(&correlation.id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static(HEADER_CORRELATION_ID), header_val);
    }

    if let Some(tp) = &correlation.traceparent
        && !response.headers().contains_key(HEADER_TRACEPARENT)
        && let Ok(header_val) = HeaderValue::from_str(&tp.raw)
    {
        response
            .headers_mut()
            .insert(HeaderName::from_static(HEADER_TRACEPARENT), header_val);
    }

    response
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn is_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_all_zero(s: &str) -> bool {
    s.bytes().all(|b| b == b'0')
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::middleware;
    use axum::routing::get;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn echo_handler(cid: CorrelationId) -> String {
        match cid.traceparent() {
            Some(tp) => format!("{}|{}", cid.id, tp.trace_id),
            None => cid.id,
        }
    }

    fn test_router() -> Router {
        Router::new()
            .route("/ping", get(echo_handler))
            .layer(middleware::from_fn(correlation_id_middleware))
    }

    #[tokio::test]
    async fn preserves_incoming_correlation_id_and_traceparent() {
        let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let req = Request::builder()
            .uri("/ping")
            .header(HEADER_CORRELATION_ID, "corr-12345")
            .header(HEADER_VCAP_REQUEST_ID, "vcap-fallback")
            .header(HEADER_TRACEPARENT, traceparent)
            .body(Body::empty())
            .unwrap();

        let resp = test_router().oneshot(req).await.unwrap();
        assert_eq!(
            resp.headers().get(HEADER_CORRELATION_ID).unwrap(),
            "corr-12345"
        );
        assert_eq!(resp.headers().get(HEADER_TRACEPARENT).unwrap(), traceparent);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            String::from_utf8(body.to_vec()).unwrap(),
            "corr-12345|4bf92f3577b34da6a3ce929d0e0e4736"
        );
    }

    #[tokio::test]
    async fn falls_back_to_vcap_request_id() {
        let req = Request::builder()
            .uri("/ping")
            .header(HEADER_VCAP_REQUEST_ID, "vcap-req-9876")
            .body(Body::empty())
            .unwrap();

        let resp = test_router().oneshot(req).await.unwrap();
        assert_eq!(
            resp.headers().get(HEADER_CORRELATION_ID).unwrap(),
            "vcap-req-9876"
        );

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(String::from_utf8(body.to_vec()).unwrap(), "vcap-req-9876");
    }

    #[tokio::test]
    async fn generates_uuid_v4_when_no_headers_present() {
        let req = Request::builder().uri("/ping").body(Body::empty()).unwrap();

        let resp = test_router().oneshot(req).await.unwrap();
        let header_val = resp
            .headers()
            .get(HEADER_CORRELATION_ID)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(Uuid::parse_str(&header_val).is_ok());

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(String::from_utf8(body.to_vec()).unwrap(), header_val);
    }

    #[test]
    fn validates_w3c_traceparent() {
        let valid =
            TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
        assert_eq!(valid.version, "00");
        assert_eq!(valid.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(valid.parent_id, "00f067aa0ba902b7");
        assert_eq!(valid.trace_flags, "01");
        assert!(valid.is_sampled());

        let unsampled =
            TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00").unwrap();
        assert!(!unsampled.is_sampled());

        // All-zero trace ID is invalid per W3C spec
        assert!(
            TraceParent::parse("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none()
        );
        // All-zero parent ID is invalid
        assert!(
            TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01").is_none()
        );
        // Version ff is invalid
        assert!(
            TraceParent::parse("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none()
        );
        // Wrong segment count
        assert!(TraceParent::parse("not-a-traceparent").is_none());
    }
}
