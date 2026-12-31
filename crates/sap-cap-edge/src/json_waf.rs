//! Pre-V8 streaming JSON-shape WAF (`[json_waf]`).
//!
//! Enforces request body size ceilings (`Content-Length` pre-check + bounded stream buffering)
//! and validates JSON structural limits (nesting depth, total object keys, per-array element
//! length) using a **zero-DOM, single-pass, iterative byte scanner** — rejecting pathological
//! payloads with HTTP `413`/`400` BEFORE Node.js / V8 allocates a `serde_json::Value` or JS object.
//!
//! Mirrors `srv/lib/input-validation/{json-shape.js,register.js}` in `tutorials-ims`.

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{HeaderMap, Method, StatusCode};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::error::{CapEdgeError, Result};

/// Default maximum JSON request body size in bytes (256 KiB).
pub const DEFAULT_JSON_WAF_MAX_BODY_BYTES: usize = 262_144;

/// Default maximum container nesting depth (`{}` and `[]`, root container = depth 1).
pub const DEFAULT_JSON_WAF_MAX_DEPTH: usize = 16;

/// Default maximum total object key count across the entire JSON document.
pub const DEFAULT_JSON_WAF_MAX_KEYS: usize = 500;

/// Default maximum element count for any individual JSON array.
pub const DEFAULT_JSON_WAF_MAX_ARRAY_LEN: usize = 500;

/// Declarative configuration for the pre-V8 streaming JSON-shape WAF (`[json_waf]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonWafConfig {
    /// Master enable switch (default `false`).
    #[serde(default)]
    pub enabled: bool,

    /// URL path prefixes protected by JSON-shape inspection
    /// (e.g. `["/mcp", "/a2a", "/chat/stream"]`).
    #[serde(default)]
    pub path_prefixes: Vec<String>,

    /// Maximum accepted request body size in bytes (default `262144` / 256 KiB).
    #[serde(default = "default_json_waf_max_body_bytes")]
    pub max_body_bytes: usize,

    /// Maximum container nesting depth across `{}` and `[]` (default `16`).
    #[serde(default = "default_json_waf_max_depth")]
    pub max_depth: usize,

    /// Maximum total object key count across the entire JSON document (default `500`).
    #[serde(default = "default_json_waf_max_keys")]
    pub max_keys: usize,

    /// Maximum element count in any single JSON array (default `500`).
    #[serde(default = "default_json_waf_max_array_len")]
    pub max_array_len: usize,
}

impl Default for JsonWafConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path_prefixes: Vec::new(),
            max_body_bytes: DEFAULT_JSON_WAF_MAX_BODY_BYTES,
            max_depth: DEFAULT_JSON_WAF_MAX_DEPTH,
            max_keys: DEFAULT_JSON_WAF_MAX_KEYS,
            max_array_len: DEFAULT_JSON_WAF_MAX_ARRAY_LEN,
        }
    }
}

impl JsonWafConfig {
    /// Validate path prefixes and numeric ceilings.
    pub fn validate(&self) -> Result<()> {
        for prefix in &self.path_prefixes {
            if !prefix.starts_with('/') {
                return Err(CapEdgeError::Config(format!(
                    "json_waf.path_prefixes entries must start with '/': {prefix:?}"
                )));
            }
        }
        if self.max_body_bytes == 0 {
            return Err(CapEdgeError::Config(
                "json_waf.max_body_bytes must be greater than 0".into(),
            ));
        }
        if self.max_depth == 0 {
            return Err(CapEdgeError::Config(
                "json_waf.max_depth must be greater than 0".into(),
            ));
        }
        if self.max_keys == 0 {
            return Err(CapEdgeError::Config(
                "json_waf.max_keys must be greater than 0".into(),
            ));
        }
        if self.max_array_len == 0 {
            return Err(CapEdgeError::Config(
                "json_waf.max_array_len must be greater than 0".into(),
            ));
        }
        Ok(())
    }

    /// Return `true` when the WAF is enabled and `path` matches any configured prefix.
    #[must_use]
    pub fn matches_path(&self, path: &str) -> bool {
        self.enabled
            && self
                .path_prefixes
                .iter()
                .any(|prefix| path_matches_prefix(path, prefix))
    }
}

/// Violation returned by [`validate_json_bytes`] or the HTTP pre-check.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JsonWafViolation {
    /// Request body exceeded `max_body_bytes`.
    #[error("JSON payload exceeds maximum size of {max_body_bytes} bytes")]
    PayloadTooLarge {
        /// Configured byte ceiling.
        max_body_bytes: usize,
    },

    /// Container nesting depth (`{}` / `[]`) exceeded `max_depth`.
    #[error("JSON nesting depth exceeds maximum of {max_depth}")]
    MaxDepth {
        /// Configured depth ceiling.
        max_depth: usize,
    },

    /// Total object key count across the document exceeded `max_keys`.
    #[error("JSON total object key count exceeds maximum of {max_keys}")]
    MaxKeys {
        /// Configured total key ceiling.
        max_keys: usize,
    },

    /// An individual JSON array exceeded `max_array_len` elements.
    #[error("JSON array length exceeds maximum of {max_array_len}")]
    MaxArrayLen {
        /// Configured per-array element ceiling.
        max_array_len: usize,
    },

    /// Input bytes were not syntactically valid RFC 8259 UTF-8 JSON.
    #[error("malformed JSON payload: {0}")]
    InvalidJson(String),
}

impl JsonWafViolation {
    /// HTTP status code associated with this violation (`413` or `400`).
    #[must_use]
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::MaxDepth { .. }
            | Self::MaxKeys { .. }
            | Self::MaxArrayLen { .. }
            | Self::InvalidJson(_) => StatusCode::BAD_REQUEST,
        }
    }

    /// Machine-readable shape reason (`"depth"`, `"keys"`, or `"array"`), if applicable.
    #[must_use]
    pub const fn shape_reason(&self) -> Option<&'static str> {
        match self {
            Self::MaxDepth { .. } => Some("depth"),
            Self::MaxKeys { .. } => Some("keys"),
            Self::MaxArrayLen { .. } => Some("array"),
            Self::PayloadTooLarge { .. } | Self::InvalidJson(_) => None,
        }
    }

    /// Build the canonical JSON HTTP error response matching `tutorials-ims` input-validation.
    #[must_use]
    pub fn to_response(&self) -> Response {
        let payload = match self {
            Self::PayloadTooLarge { max_body_bytes } => serde_json::json!({
                "error": "payload_too_large",
                "maxBytes": max_body_bytes,
            }),
            Self::MaxDepth { .. } => serde_json::json!({
                "error": "invalid_body_shape",
                "reason": "depth",
            }),
            Self::MaxKeys { .. } => serde_json::json!({
                "error": "invalid_body_shape",
                "reason": "keys",
            }),
            Self::MaxArrayLen { .. } => serde_json::json!({
                "error": "invalid_body_shape",
                "reason": "array",
            }),
            Self::InvalidJson(_) => serde_json::json!({
                "error": "invalid_json",
            }),
        }
        .to_string();

        Response::builder()
            .status(self.status_code())
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(payload))
            .unwrap_or_else(|_| Response::new(Body::empty()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Container {
    Object,
    Array { len: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Value,
    AfterValue,
    ObjectKeyOrEnd,
    ObjectKey,
    ObjectColon,
    ArrayValueOrEnd,
    ArrayValue,
}

/// Zero-DOM, single-pass, iterative RFC 8259 JSON byte scanner.
///
/// Tracks:
/// - container nesting depth across both `{}` and `[]` (primitive root = depth 0, root container = depth 1),
/// - total object key count across the entire document, and
/// - per-array element count independently for each array frame on the stack.
///
/// Properly skips escaped string sequences (`\"`, `\\`, `\uXXXX`, etc.) and multi-byte UTF-8
/// without allocating a `serde_json::Value` DOM or copying any strings.
pub fn validate_json_bytes(
    bytes: &[u8],
    cfg: &JsonWafConfig,
) -> std::result::Result<(), JsonWafViolation> {
    if bytes.len() > cfg.max_body_bytes {
        return Err(JsonWafViolation::PayloadTooLarge {
            max_body_bytes: cfg.max_body_bytes,
        });
    }

    // RFC 8259 §8.1 mandates UTF-8 encoding. Validating UTF-8 once up-front (SIMD in std)
    // guarantees that no byte >= 0x80 can be confused with ASCII delimiters during scanning.
    if std::str::from_utf8(bytes).is_err() {
        return Err(JsonWafViolation::InvalidJson(
            "payload is not valid UTF-8".into(),
        ));
    }

    let len = bytes.len();
    let mut pos: usize = 0;
    let mut stack: Vec<Container> = Vec::with_capacity(cfg.max_depth.min(64));
    let mut total_keys: usize = 0;
    let mut expect = Expect::Value;

    loop {
        skip_json_ws(bytes, &mut pos);

        match expect {
            Expect::ArrayValueOrEnd => {
                if pos >= len {
                    return Err(JsonWafViolation::InvalidJson(
                        "unexpected end of JSON input inside array".into(),
                    ));
                }
                if bytes[pos] == b']' {
                    pos += 1;
                    stack.pop();
                    expect = Expect::AfterValue;
                    continue;
                }
                if let Some(Container::Array { len: arr_len }) = stack.last_mut() {
                    *arr_len += 1;
                    if *arr_len > cfg.max_array_len {
                        return Err(JsonWafViolation::MaxArrayLen {
                            max_array_len: cfg.max_array_len,
                        });
                    }
                }
                expect = Expect::Value;
            }
            Expect::ArrayValue => {
                if pos >= len {
                    return Err(JsonWafViolation::InvalidJson(
                        "unexpected end of JSON input after ',' in array".into(),
                    ));
                }
                if bytes[pos] == b']' {
                    return Err(JsonWafViolation::InvalidJson(
                        "trailing comma in JSON array".into(),
                    ));
                }
                if let Some(Container::Array { len: arr_len }) = stack.last_mut() {
                    *arr_len += 1;
                    if *arr_len > cfg.max_array_len {
                        return Err(JsonWafViolation::MaxArrayLen {
                            max_array_len: cfg.max_array_len,
                        });
                    }
                }
                expect = Expect::Value;
            }
            Expect::Value => {
                if pos >= len {
                    return Err(JsonWafViolation::InvalidJson(
                        "unexpected end of JSON input".into(),
                    ));
                }
                match bytes[pos] {
                    b'{' => {
                        if stack.len() >= cfg.max_depth {
                            return Err(JsonWafViolation::MaxDepth {
                                max_depth: cfg.max_depth,
                            });
                        }
                        stack.push(Container::Object);
                        pos += 1;
                        expect = Expect::ObjectKeyOrEnd;
                    }
                    b'[' => {
                        if stack.len() >= cfg.max_depth {
                            return Err(JsonWafViolation::MaxDepth {
                                max_depth: cfg.max_depth,
                            });
                        }
                        stack.push(Container::Array { len: 0 });
                        pos += 1;
                        expect = Expect::ArrayValueOrEnd;
                    }
                    b'"' => {
                        scan_json_string(bytes, &mut pos)?;
                        expect = Expect::AfterValue;
                    }
                    b't' => {
                        expect_literal(bytes, &mut pos, b"true")?;
                        expect = Expect::AfterValue;
                    }
                    b'f' => {
                        expect_literal(bytes, &mut pos, b"false")?;
                        expect = Expect::AfterValue;
                    }
                    b'n' => {
                        expect_literal(bytes, &mut pos, b"null")?;
                        expect = Expect::AfterValue;
                    }
                    b'-' | b'0'..=b'9' => {
                        scan_json_number(bytes, &mut pos)?;
                        expect = Expect::AfterValue;
                    }
                    _ => {
                        return Err(JsonWafViolation::InvalidJson(format!(
                            "unexpected byte 0x{:02x} at offset {pos}",
                            bytes[pos]
                        )));
                    }
                }
            }
            Expect::ObjectKeyOrEnd => {
                if pos >= len {
                    return Err(JsonWafViolation::InvalidJson(
                        "unexpected end of JSON input inside object".into(),
                    ));
                }
                match bytes[pos] {
                    b'}' => {
                        pos += 1;
                        stack.pop();
                        expect = Expect::AfterValue;
                    }
                    b'"' => {
                        scan_json_string(bytes, &mut pos)?;
                        total_keys += 1;
                        if total_keys > cfg.max_keys {
                            return Err(JsonWafViolation::MaxKeys {
                                max_keys: cfg.max_keys,
                            });
                        }
                        expect = Expect::ObjectColon;
                    }
                    _ => {
                        return Err(JsonWafViolation::InvalidJson(format!(
                            "expected object key or '}}' at offset {pos}"
                        )));
                    }
                }
            }
            Expect::ObjectKey => {
                if pos >= len {
                    return Err(JsonWafViolation::InvalidJson(
                        "unexpected end of JSON input after ',' in object".into(),
                    ));
                }
                if bytes[pos] != b'"' {
                    return Err(JsonWafViolation::InvalidJson(format!(
                        "expected object key string at offset {pos}"
                    )));
                }
                scan_json_string(bytes, &mut pos)?;
                total_keys += 1;
                if total_keys > cfg.max_keys {
                    return Err(JsonWafViolation::MaxKeys {
                        max_keys: cfg.max_keys,
                    });
                }
                expect = Expect::ObjectColon;
            }
            Expect::ObjectColon => {
                if pos >= len || bytes[pos] != b':' {
                    return Err(JsonWafViolation::InvalidJson(format!(
                        "expected ':' after object key at offset {pos}"
                    )));
                }
                pos += 1;
                expect = Expect::Value;
            }
            Expect::AfterValue => match stack.last() {
                None => {
                    if pos < len {
                        return Err(JsonWafViolation::InvalidJson(format!(
                            "trailing data at offset {pos}"
                        )));
                    }
                    return Ok(());
                }
                Some(Container::Object) => {
                    if pos >= len {
                        return Err(JsonWafViolation::InvalidJson("unclosed JSON object".into()));
                    }
                    match bytes[pos] {
                        b',' => {
                            pos += 1;
                            expect = Expect::ObjectKey;
                        }
                        b'}' => {
                            pos += 1;
                            stack.pop();
                            expect = Expect::AfterValue;
                        }
                        _ => {
                            return Err(JsonWafViolation::InvalidJson(format!(
                                "expected ',' or '}}' in object at offset {pos}"
                            )));
                        }
                    }
                }
                Some(Container::Array { .. }) => {
                    if pos >= len {
                        return Err(JsonWafViolation::InvalidJson("unclosed JSON array".into()));
                    }
                    match bytes[pos] {
                        b',' => {
                            pos += 1;
                            expect = Expect::ArrayValue;
                        }
                        b']' => {
                            pos += 1;
                            stack.pop();
                            expect = Expect::AfterValue;
                        }
                        _ => {
                            return Err(JsonWafViolation::InvalidJson(format!(
                                "expected ',' or ']' in array at offset {pos}"
                            )));
                        }
                    }
                }
            },
        }
    }
}

#[inline]
fn skip_json_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\n' | b'\r') {
        *pos += 1;
    }
}

fn expect_literal(
    bytes: &[u8],
    pos: &mut usize,
    lit: &[u8],
) -> std::result::Result<(), JsonWafViolation> {
    if bytes[*pos..].starts_with(lit) {
        *pos += lit.len();
        Ok(())
    } else {
        Err(JsonWafViolation::InvalidJson(format!(
            "invalid literal at offset {}",
            *pos
        )))
    }
}

fn scan_json_string(bytes: &[u8], pos: &mut usize) -> std::result::Result<(), JsonWafViolation> {
    debug_assert_eq!(bytes[*pos], b'"');
    *pos += 1;
    while *pos < bytes.len() {
        let b = bytes[*pos];
        match b {
            b'"' => {
                *pos += 1;
                return Ok(());
            }
            b'\\' => {
                *pos += 1;
                if *pos >= bytes.len() {
                    return Err(JsonWafViolation::InvalidJson(
                        "unterminated escape sequence in string".into(),
                    ));
                }
                match bytes[*pos] {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                        *pos += 1;
                    }
                    b'u' => {
                        *pos += 1;
                        if *pos + 4 > bytes.len()
                            || !bytes[*pos..*pos + 4].iter().all(u8::is_ascii_hexdigit)
                        {
                            return Err(JsonWafViolation::InvalidJson(format!(
                                "invalid \\uXXXX escape at offset {}",
                                *pos
                            )));
                        }
                        *pos += 4;
                    }
                    _ => {
                        return Err(JsonWafViolation::InvalidJson(format!(
                            "invalid escape character at offset {}",
                            *pos
                        )));
                    }
                }
            }
            0x00..=0x1f => {
                return Err(JsonWafViolation::InvalidJson(format!(
                    "unescaped control character 0x{b:02x} in string at offset {}",
                    *pos
                )));
            }
            _ => {
                // Valid ASCII or multi-byte UTF-8 byte (already validated up-front).
                *pos += 1;
            }
        }
    }
    Err(JsonWafViolation::InvalidJson(
        "unterminated JSON string".into(),
    ))
}

fn scan_json_number(bytes: &[u8], pos: &mut usize) -> std::result::Result<(), JsonWafViolation> {
    if *pos < bytes.len() && bytes[*pos] == b'-' {
        *pos += 1;
    }
    if *pos >= bytes.len() {
        return Err(JsonWafViolation::InvalidJson(
            "incomplete JSON number".into(),
        ));
    }
    match bytes[*pos] {
        b'0' => {
            *pos += 1;
            if *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
                return Err(JsonWafViolation::InvalidJson(format!(
                    "leading zero in JSON number at offset {}",
                    *pos
                )));
            }
        }
        b'1'..=b'9' => {
            *pos += 1;
            while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
                *pos += 1;
            }
        }
        _ => {
            return Err(JsonWafViolation::InvalidJson(format!(
                "invalid digit in JSON number at offset {}",
                *pos
            )));
        }
    }

    // Optional fraction `.digits`
    if *pos < bytes.len() && bytes[*pos] == b'.' {
        *pos += 1;
        if *pos >= bytes.len() || !bytes[*pos].is_ascii_digit() {
            return Err(JsonWafViolation::InvalidJson(format!(
                "expected digit after '.' in JSON number at offset {}",
                *pos
            )));
        }
        while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
            *pos += 1;
        }
    }

    // Optional exponent `[eE][+-]?digits`
    if *pos < bytes.len() && matches!(bytes[*pos], b'e' | b'E') {
        *pos += 1;
        if *pos < bytes.len() && matches!(bytes[*pos], b'+' | b'-') {
            *pos += 1;
        }
        if *pos >= bytes.len() || !bytes[*pos].is_ascii_digit() {
            return Err(JsonWafViolation::InvalidJson(format!(
                "expected digit in JSON number exponent at offset {}",
                *pos
            )));
        }
        while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
            *pos += 1;
        }
    }

    Ok(())
}

/// Return `true` if `path` matches `prefix` on a path-segment boundary.
///
/// - `"/"` matches any path starting with `'/'`.
/// - Trailing-slash prefixes (e.g. `"/mcp/"`) match via `starts_with`.
/// - Non-trailing-slash prefixes (e.g. `"/mcp"`) match `"/mcp"` and `"/mcp/..."`, without
///   falsely matching sibling prefixes such as `"/mcp2"`.
#[must_use]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    match path.strip_prefix(prefix) {
        Some("") => true,
        Some(rest) => rest.starts_with('/'),
        None => false,
    }
}

/// Return `true` when `Content-Type` matches `application/json` or `application/*+json`.
#[must_use]
pub fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let media = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media == "application/json" {
        return true;
    }
    if let Some(subtype) = media.strip_prefix("application/") {
        return subtype.ends_with("+json") && subtype.len() > "+json".len();
    }
    false
}

/// Parse the declared `Content-Length` header if present and valid.
#[must_use]
pub(crate) fn declared_content_length(headers: &HeaderMap) -> Option<usize> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
}

/// Failure modes when buffering an incoming HTTP body up to a strict byte ceiling.
#[derive(Debug)]
pub(crate) enum BoundedBodyError {
    TooLarge,
    ReadFailed(String),
}

/// Read an Axum [`Body`] frame-by-frame up to `max_bytes`, aborting immediately on overflow.
pub(crate) async fn read_bounded_body(
    mut body: Body,
    max_bytes: usize,
) -> std::result::Result<Bytes, BoundedBodyError> {
    let mut buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| BoundedBodyError::ReadFailed(e.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if buf.len().saturating_add(data.len()) > max_bytes {
                return Err(BoundedBodyError::TooLarge);
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(buf))
}

/// Reconstruct an Axum [`Request`] with exact buffered bytes and clean framing headers.
pub(crate) fn rebuild_buffered_request(mut parts: http::request::Parts, bytes: Bytes) -> Request {
    parts.headers.remove(header::TRANSFER_ENCODING);
    if let Ok(len_val) = HeaderValue::from_str(&bytes.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, len_val);
    }
    Request::from_parts(parts, Body::from(bytes))
}

/// Inspect an incoming request against [`JsonWafConfig`].
///
/// Returns `Ok(req)` (forwarding the exact buffered bytes when inspected) or `Err(response)`
/// with HTTP `413` / `400` when a ceiling or JSON syntax rule is violated.
pub(crate) async fn inspect_json_request(
    req: Request,
    cfg: &JsonWafConfig,
) -> std::result::Result<Request, Response> {
    if !matches!(*req.method(), Method::POST | Method::PUT | Method::PATCH) {
        return Ok(req);
    }
    if !cfg.matches_path(req.uri().path()) {
        return Ok(req);
    }
    if !is_json_content_type(req.headers()) {
        return Ok(req);
    }

    // 1. Cheap Content-Length pre-check before touching the body stream.
    if let Some(clen) = declared_content_length(req.headers())
        && clen > cfg.max_body_bytes
    {
        tracing::debug!(
            path = %req.uri().path(),
            content_length = clen,
            max_body_bytes = cfg.max_body_bytes,
            "JSON WAF rejected request on Content-Length pre-check"
        );
        return Err(JsonWafViolation::PayloadTooLarge {
            max_body_bytes: cfg.max_body_bytes,
        }
        .to_response());
    }

    // 2. Bounded stream buffer up to max_body_bytes.
    let (parts, body) = req.into_parts();
    let bytes = match read_bounded_body(body, cfg.max_body_bytes).await {
        Ok(b) => b,
        Err(BoundedBodyError::TooLarge) => {
            tracing::debug!(
                path = %parts.uri.path(),
                max_body_bytes = cfg.max_body_bytes,
                "JSON WAF rejected streaming body exceeding max_body_bytes"
            );
            return Err(JsonWafViolation::PayloadTooLarge {
                max_body_bytes: cfg.max_body_bytes,
            }
            .to_response());
        }
        Err(BoundedBodyError::ReadFailed(msg)) => {
            tracing::debug!(
                path = %parts.uri.path(),
                error = %msg,
                "JSON WAF failed to read request body"
            );
            return Err(JsonWafViolation::InvalidJson(msg).to_response());
        }
    };

    // 3. Zero-DOM streaming byte scan.
    if let Err(violation) = validate_json_bytes(&bytes, cfg) {
        tracing::debug!(
            path = %parts.uri.path(),
            violation = %violation,
            "JSON WAF rejected request body"
        );
        return Err(violation.to_response());
    }

    Ok(rebuild_buffered_request(parts, bytes))
}

const fn default_json_waf_max_body_bytes() -> usize {
    DEFAULT_JSON_WAF_MAX_BODY_BYTES
}

const fn default_json_waf_max_depth() -> usize {
    DEFAULT_JSON_WAF_MAX_DEPTH
}

const fn default_json_waf_max_keys() -> usize {
    DEFAULT_JSON_WAF_MAX_KEYS
}

const fn default_json_waf_max_array_len() -> usize {
    DEFAULT_JSON_WAF_MAX_ARRAY_LEN
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg() -> JsonWafConfig {
        JsonWafConfig {
            enabled: true,
            path_prefixes: vec!["/mcp".into(), "/a2a".into(), "/chat/stream".into()],
            max_body_bytes: 1024,
            max_depth: 4,
            max_keys: 10,
            max_array_len: 5,
        }
    }

    #[test]
    fn accepts_valid_json_objects_arrays_primitives_escapes_and_utf8() {
        let cfg = test_cfg();
        assert!(validate_json_bytes(b"null", &cfg).is_ok());
        assert!(validate_json_bytes(b"true", &cfg).is_ok());
        assert!(validate_json_bytes(b"false", &cfg).is_ok());
        assert!(validate_json_bytes(b"-42.5e+2", &cfg).is_ok());
        assert!(validate_json_bytes(br#""hello \"world\" \\ \u0041 \n""#, &cfg).is_ok());
        assert!(validate_json_bytes(b"{}", &cfg).is_ok());
        assert!(validate_json_bytes(b"[]", &cfg).is_ok());

        // Braces/brackets inside escaped strings and multi-byte UTF-8 must NOT count toward depth/keys/arrays.
        let tricky = format!(
            r#"{{"text": "[[[[[[[[[[[[[[[[[[[[ {{\"a\":1}} \"escaped\" \\\" {}", "arr": [1, 2, 3, 4, 5]}}"#,
            "日本語🚀Ümlaut"
        );
        assert!(validate_json_bytes(tricky.as_bytes(), &cfg).is_ok());

        // Exact boundary: depth 4 (outer=1, b=2, c=3, d=4)
        assert!(validate_json_bytes(br#"{"a":{"b":{"c":{"d":1}}}}"#, &cfg).is_ok());
        assert!(validate_json_bytes(b"[[[[]]]]", &cfg).is_ok());
    }

    #[test]
    fn rejects_excessive_nesting_depth_for_objects_and_arrays() {
        let cfg = test_cfg(); // max_depth = 4
        // Depth 5 object:
        assert_eq!(
            validate_json_bytes(br#"{"a":{"b":{"c":{"d":{"e":1}}}}}"#, &cfg),
            Err(JsonWafViolation::MaxDepth { max_depth: 4 })
        );
        // Depth 5 mixed object/array (1=[, 2={, 3=[, 4={, 5=[):
        assert_eq!(
            validate_json_bytes(br#"[{"a":[{"b":[1]}]}]"#, &cfg),
            Err(JsonWafViolation::MaxDepth { max_depth: 4 })
        );
        // Deep attack payload (10,000 nested brackets) must reject cleanly with zero stack overflow:
        let bomb_cfg = JsonWafConfig {
            max_body_bytes: 64 * 1024,
            max_depth: 16,
            ..Default::default()
        };
        let bomb = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        assert_eq!(
            validate_json_bytes(bomb.as_bytes(), &bomb_cfg),
            Err(JsonWafViolation::MaxDepth { max_depth: 16 })
        );
    }

    #[test]
    fn rejects_excessive_total_object_keys_across_nested_objects() {
        let cfg = test_cfg(); // max_keys = 10
        // 10 keys total across 2 nested objects -> allowed
        let ok_payload =
            br#"{"a":{"k1":1,"k2":2,"k3":3,"k4":4},"b":{"k5":5,"k6":6,"k7":7,"k8":8}}"#;
        assert!(validate_json_bytes(ok_payload, &cfg).is_ok());

        // 11 keys total -> rejected
        let bad_payload =
            br#"{"a":{"k1":1,"k2":2,"k3":3,"k4":4},"b":{"k5":5,"k6":6,"k7":7,"k8":8,"k9":9}}"#;
        assert_eq!(
            validate_json_bytes(bad_payload, &cfg),
            Err(JsonWafViolation::MaxKeys { max_keys: 10 })
        );
    }

    #[test]
    fn enforces_per_array_length_limit_independently() {
        let cfg = test_cfg(); // max_array_len = 5
        // Two sibling arrays of length 5 each (10 total elements) -> allowed (per-array limit!)
        let ok_payload = br#"{"a":[1,2,3,4,5],"b":[1,2,3,4,5]}"#;
        assert!(validate_json_bytes(ok_payload, &cfg).is_ok());

        // Single array with 6 elements -> rejected
        let bad_payload = br#"{"a":[1,2,3,4,5,6]}"#;
        assert_eq!(
            validate_json_bytes(bad_payload, &cfg),
            Err(JsonWafViolation::MaxArrayLen { max_array_len: 5 })
        );
    }

    #[test]
    fn rejects_payload_exceeding_max_body_bytes() {
        let cfg = test_cfg(); // max_body_bytes = 1024
        let oversized = format!(r#"{{"s":"{}"}}"#, "x".repeat(1024));
        assert_eq!(
            validate_json_bytes(oversized.as_bytes(), &cfg),
            Err(JsonWafViolation::PayloadTooLarge {
                max_body_bytes: 1024
            })
        );
    }

    #[test]
    fn rejects_malformed_json_and_invalid_utf8() {
        let cfg = test_cfg();
        let bad_cases: &[&[u8]] = &[
            b"",
            b"   ",
            b"{",
            b"[1, 2,]",
            br#"{"a": 1,}"#,
            br#"{"a" 1}"#,
            br#"{1: "a"}"#,
            b"[1, 2}",
            br#"{"a": 01}"#,
            br#"{"a": 1.}"#,
            br#"{"a": 1e}"#,
            br#"{"a": tru}"#,
            br#"{"a": "\x20"}"#,
            br#"{"a": "\u123"}"#,
            b"{\"a\": \"line\nbreak\"}",
            b"{} trailing",
            &[b'"', 0xff, 0xfe, b'"'],
        ];
        for bad in bad_cases {
            let err = validate_json_bytes(bad, &cfg).unwrap_err();
            assert!(
                matches!(err, JsonWafViolation::InvalidJson(_)),
                "expected InvalidJson for {bad:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn matches_json_content_types_accurately() {
        let check = |ct: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_str(ct).unwrap());
            is_json_content_type(&h)
        };
        assert!(check("application/json"));
        assert!(check("application/json; charset=utf-8"));
        assert!(check("APPLICATION/JSON; charset=UTF-8"));
        assert!(check("application/problem+json"));
        assert!(check("application/vnd.api+json; charset=utf-8"));
        assert!(check("application/json-rpc+json"));
        assert!(!check("application/+json"));
        assert!(!check("application/graphql"));
        assert!(!check("text/plain"));
        assert!(!is_json_content_type(&HeaderMap::new()));
    }

    #[test]
    fn matches_path_prefixes_on_segment_boundaries() {
        let cfg = test_cfg();
        assert!(cfg.matches_path("/mcp"));
        assert!(cfg.matches_path("/mcp/"));
        assert!(cfg.matches_path("/mcp/tools/call"));
        assert!(cfg.matches_path("/a2a"));
        assert!(cfg.matches_path("/chat/stream"));
        assert!(!cfg.matches_path("/mcp-other"));
        assert!(!cfg.matches_path("/odata/v4/Books"));
    }
}
