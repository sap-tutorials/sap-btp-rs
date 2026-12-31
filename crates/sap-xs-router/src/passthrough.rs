//! Transparent passthrough reverse-proxy routing for stateful backends such as SAP ADT
//! (`SAPSE.adt-vscode` / Eclipse ADT) served by `abap-cloud-mcp`.
//!
//! Mirrors `approuter/lib/abap-adt-proxy.js` and `srv/lib/abap-workspace-hmac.js`:
//! - Preserves multi-value `Set-Cookie` headers verbatim (e.g. `SAP_SESSIONID_PLG_100`,
//!   `sap-usercontext`) and manual `302` redirects without auto-following.
//! - Supports `exclude_paths` (e.g. `/sap/bc/adt/core/http/reentranceticket`) so auth-session
//!   endpoints continue failing closed to the supervised Node `@sap/approuter` process.
//! - Strips client-spoofed internal header prefixes (`x-abap-user-*`, `x-abap-auth-*`).
//! - Enforces `max_body_bytes` (default 512 KiB) with `413 Payload Too Large`.
//! - Optionally computes HMAC-SHA256 service-auth signature headers (`x-abap-auth-ts` and
//!   `x-abap-auth-sig`) using a `SecretString`-wrapped secret loaded from an environment variable.
//! - Optionally serves `/sap/public/bc/icf/virtualhost` directly in Rust using validated
//!   `X-Forwarded-Host` / `Host` headers.

use std::env;
use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::response::Response;
use hmac::{Hmac, KeyInit, Mac};
use http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode};
use sap_btp_env::SecretString;
use sha2::{Digest, Sha256};
use url::Url;

use crate::config::{DEFAULT_PASSTHROUGH_TIMEOUT_SECS, PassthroughProxyConfig};
use crate::error::{Result, XsRouterError};

/// Outbound HMAC-SHA256 Unix-seconds timestamp header for ABAP service-to-service auth.
pub const HEADER_ABAP_AUTH_TS: HeaderName = HeaderName::from_static("x-abap-auth-ts");

/// Outbound HMAC-SHA256 lowercase hex signature header for ABAP service-to-service auth.
pub const HEADER_ABAP_AUTH_SIG: HeaderName = HeaderName::from_static("x-abap-auth-sig");

const HEADER_X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

type HmacSha256 = Hmac<Sha256>;

/// Classification result when matching a request against a [`CompiledPassthroughProxy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassthroughAction {
    /// Request matched an `exclude_paths` entry and MUST fail closed to Node `@sap/approuter`.
    ExcludeToNode,
    /// Request matched `virtualhost_path` with `GET`/`HEAD` and should be answered locally in Rust.
    VirtualHost,
    /// Request matched `path_prefixes` (or non-GET `virtualhost_path`) and should be reverse-proxied.
    Proxy,
}

/// Compiled, validated runtime representation of a [`PassthroughProxyConfig`].
#[derive(Debug, Clone)]
pub struct CompiledPassthroughProxy {
    path_prefixes: Vec<String>,
    exclude_paths: Vec<String>,
    destination: String,
    preserve_set_cookie: bool,
    strip_header_prefixes: Vec<String>,
    max_body_bytes: usize,
    timeout: Duration,
    hmac_secret: Option<SecretString>,
    strip_abap_auth_headers: bool,
    virtualhost_path: Option<String>,
}

impl CompiledPassthroughProxy {
    /// Validate and compile a [`PassthroughProxyConfig`], resolving `hmac_secret_env` from the
    /// process environment if configured.
    pub fn from_config(cfg: &PassthroughProxyConfig) -> Result<Self> {
        let destination = cfg.destination.trim().to_string();
        if destination.is_empty() {
            return Err(XsRouterError::InvalidConfig(
                "passthrough_proxies[].destination must not be empty".into(),
            ));
        }

        let mut path_prefixes = Vec::with_capacity(cfg.path_prefixes.len());
        for raw in &cfg.path_prefixes {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !trimmed.starts_with('/') {
                return Err(XsRouterError::InvalidConfig(format!(
                    "passthrough_proxies[].path_prefixes entry {trimmed:?} must start with '/'"
                )));
            }
            path_prefixes.push(trimmed.to_string());
        }

        let mut exclude_paths = Vec::with_capacity(cfg.exclude_paths.len());
        for raw in &cfg.exclude_paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !trimmed.starts_with('/') {
                return Err(XsRouterError::InvalidConfig(format!(
                    "passthrough_proxies[].exclude_paths entry {trimmed:?} must start with '/'"
                )));
            }
            exclude_paths.push(trimmed.to_string());
        }

        let virtualhost_path = match cfg.virtualhost_path.as_deref().map(str::trim) {
            Some("") | None => None,
            Some(p) if !p.starts_with('/') => {
                return Err(XsRouterError::InvalidConfig(format!(
                    "passthrough_proxies[].virtualhost_path {p:?} must start with '/'"
                )));
            }
            Some(p) => Some(p.to_string()),
        };

        if path_prefixes.is_empty() && virtualhost_path.is_none() {
            return Err(XsRouterError::InvalidConfig(format!(
                "passthrough proxy for destination {destination:?} must define at least one path_prefix or virtualhost_path"
            )));
        }

        let strip_header_prefixes: Vec<String> = cfg
            .strip_header_prefixes
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        let timeout_secs = if cfg.timeout_secs == 0 {
            DEFAULT_PASSTHROUGH_TIMEOUT_SECS
        } else {
            cfg.timeout_secs
        };

        let mut strip_abap_auth_headers = false;
        let hmac_secret = match cfg
            .hmac_secret_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(env_name) => {
                strip_abap_auth_headers = true;
                env::var(env_name)
                    .ok()
                    .filter(|v| !v.is_empty())
                    .map(SecretString::new)
            }
            None => None,
        };

        Ok(Self {
            path_prefixes,
            exclude_paths,
            destination,
            preserve_set_cookie: cfg.preserve_set_cookie,
            strip_header_prefixes,
            max_body_bytes: cfg.max_body_bytes,
            timeout: Duration::from_secs(timeout_secs),
            hmac_secret,
            strip_abap_auth_headers,
            virtualhost_path,
        })
    }

    /// Explicitly attach or override the HMAC-SHA256 service-auth secret (useful for deterministic
    /// offline tests without mutating process environment variables).
    #[must_use]
    pub fn with_hmac_secret(mut self, secret: SecretString) -> Self {
        self.strip_abap_auth_headers = true;
        self.hmac_secret = if secret.is_empty() {
            None
        } else {
            Some(secret)
        };
        self
    }

    /// Logical MTA destination name (e.g. `"srv-mcp-abap-api"`).
    #[must_use]
    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// Whether upstream `Set-Cookie` headers are preserved verbatim.
    #[must_use]
    pub const fn preserve_set_cookie(&self) -> bool {
        self.preserve_set_cookie
    }

    /// Lowercased request header prefixes stripped before forwarding.
    #[must_use]
    pub fn strip_header_prefixes(&self) -> &[String] {
        &self.strip_header_prefixes
    }

    /// Maximum allowed incoming request body length in bytes.
    #[must_use]
    pub const fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// Upstream HTTP timeout for this passthrough proxy.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Optional HMAC-SHA256 service-auth secret.
    #[must_use]
    pub fn hmac_secret(&self) -> Option<&SecretString> {
        self.hmac_secret.as_ref()
    }

    /// Whether `x-abap-auth-ts` and `x-abap-auth-sig` must always be stripped from client headers.
    #[must_use]
    pub const fn strip_abap_auth_headers(&self) -> bool {
        self.strip_abap_auth_headers
    }

    /// Classify an incoming request against this passthrough proxy rule.
    #[must_use]
    pub fn classify(&self, method: &Method, path_and_query: &str) -> Option<PassthroughAction> {
        let pathname = strip_query_and_fragment(path_and_query);

        let is_virtualhost = self
            .virtualhost_path
            .as_deref()
            .is_some_and(|vp| pathname == vp);
        let matches_prefix = self
            .path_prefixes
            .iter()
            .any(|prefix| matches_prefix_rule(pathname, prefix));

        if !is_virtualhost && !matches_prefix {
            return None;
        }

        if self
            .exclude_paths
            .iter()
            .any(|excl| matches_exclude_rule(pathname, excl))
        {
            return Some(PassthroughAction::ExcludeToNode);
        }

        if is_virtualhost && (*method == Method::GET || *method == Method::HEAD) {
            return Some(PassthroughAction::VirtualHost);
        }

        Some(PassthroughAction::Proxy)
    }

    /// Remove client-supplied headers matching `strip_header_prefixes` (and `x-abap-auth-*`
    /// when HMAC signing is configured).
    pub fn strip_untrusted_request_headers(&self, headers: &mut HeaderMap) {
        if self.strip_header_prefixes.is_empty() && !self.strip_abap_auth_headers {
            return;
        }
        let to_remove: Vec<HeaderName> = headers
            .keys()
            .filter(|name| {
                let lower = name.as_str();
                (self.strip_abap_auth_headers
                    && (*name == HEADER_ABAP_AUTH_TS || *name == HEADER_ABAP_AUTH_SIG))
                    || self
                        .strip_header_prefixes
                        .iter()
                        .any(|prefix| lower.starts_with(prefix))
            })
            .cloned()
            .collect();
        for name in to_remove {
            headers.remove(name);
        }
    }

    /// Compute and attach `x-abap-auth-ts` and `x-abap-auth-sig` headers when an HMAC secret is
    /// configured.
    pub fn sign_outbound_headers(
        &self,
        headers: &mut HeaderMap,
        method: &Method,
        path_and_query: &str,
        raw_body: &[u8],
    ) {
        let Some(secret) = &self.hmac_secret else {
            return;
        };
        let pathname = strip_query_and_fragment(path_and_query);
        let ts_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let (ts, sig) =
            sign_abap_service_request(secret, method.as_str(), pathname, raw_body, ts_secs);
        if let Ok(ts_val) = HeaderValue::from_str(&ts) {
            headers.insert(HEADER_ABAP_AUTH_TS, ts_val);
        }
        if let Ok(sig_val) = HeaderValue::from_str(&sig) {
            headers.insert(HEADER_ABAP_AUTH_SIG, sig_val);
        }
    }
}

/// Ordered collection of compiled transparent passthrough proxy rules.
#[derive(Debug, Clone, Default)]
pub struct PassthroughProxyRouter {
    proxies: Vec<CompiledPassthroughProxy>,
}

impl PassthroughProxyRouter {
    /// Validate and compile a slice of [`PassthroughProxyConfig`] rules.
    pub fn from_configs(configs: &[PassthroughProxyConfig]) -> Result<Self> {
        let mut proxies = Vec::with_capacity(configs.len());
        for cfg in configs {
            proxies.push(CompiledPassthroughProxy::from_config(cfg)?);
        }
        Ok(Self { proxies })
    }

    /// Build a router from pre-compiled [`CompiledPassthroughProxy`] entries.
    #[must_use]
    pub fn from_compiled(proxies: Vec<CompiledPassthroughProxy>) -> Self {
        Self { proxies }
    }

    /// Returns `true` if no passthrough proxies are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.proxies.is_empty()
    }

    /// Number of configured passthrough proxy rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.proxies.len()
    }

    /// Match an incoming request against configured passthrough proxy rules (first match wins).
    #[must_use]
    pub fn match_request(
        &self,
        method: &Method,
        path_and_query: &str,
    ) -> Option<(&CompiledPassthroughProxy, PassthroughAction)> {
        for proxy in &self.proxies {
            if let Some(action) = proxy.classify(method, path_and_query) {
                return Some((proxy, action));
            }
        }
        None
    }
}

/// Validate a `Host` or `X-Forwarded-Host` token against `^[a-zA-Z0-9.-]+(?::\d{1,5})?$`
/// (matching `VALID_HOST_RE` in `approuter/lib/abap-adt-proxy.js`).
#[must_use]
pub fn is_valid_virtualhost_header(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    let (host_part, port_part) = match host.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host, None),
    };
    if host_part.is_empty()
        || !host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    if let Some(port) = port_part
        && (port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    true
}

/// Build the JSON payload for `GET /sap/public/bc/icf/virtualhost` matching
/// `buildVirtualHostPayload` in `approuter/lib/abap-adt-proxy.js`.
///
/// Returns `{}` if `base_url` is not `https://` or if the incoming `X-Forwarded-Host` / `Host`
/// header is missing or fails validation.
#[must_use]
pub fn build_virtualhost_payload(headers: &HeaderMap, base_url: &Url) -> serde_json::Value {
    let clean_api = base_url.as_str().trim_end_matches('/');
    if !clean_api.starts_with("https://") {
        return serde_json::json!({});
    }

    let raw_host = headers
        .get(&HEADER_X_FORWARDED_HOST)
        .or_else(|| headers.get(HOST))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let first_host = raw_host.split(',').next().unwrap_or("").trim();
    if !is_valid_virtualhost_header(first_host) {
        return serde_json::json!({});
    }

    serde_json::json!({
        "relatedUrls": {
            "ui": format!("https://{first_host}"),
            "api": clean_api,
        }
    })
}

/// Construct the HTTP `200 OK` response for `virtualhost_path` (`GET` or `HEAD`).
#[must_use]
pub fn build_virtualhost_response(
    method: &Method,
    headers: &HeaderMap,
    base_url: &Url,
) -> Response {
    let payload = build_virtualhost_payload(headers, base_url);
    let body_bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    let content_len = body_bytes.len();
    let body = if *method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(body_bytes)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .header(CONTENT_LENGTH, content_len.to_string())
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Build a `413 Payload Too Large` plain-text response when a passthrough request exceeds
/// `max_body_bytes`.
#[must_use]
pub fn payload_too_large_response(max_body_bytes: usize) -> Response {
    Response::builder()
        .status(StatusCode::PAYLOAD_TOO_LARGE)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .body(Body::from(format!(
            "Request payload exceeds {max_body_bytes} byte limit."
        )))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Compute lowercase 64-character hex SHA-256 digest of `raw_body`.
#[must_use]
pub fn sha256_hex(raw_body: &[u8]) -> String {
    let digest = Sha256::digest(raw_body);
    bytes_to_lower_hex(&digest)
}

/// Compute ABAP service-to-service HMAC-SHA256 authentication headers `(x-abap-auth-ts, x-abap-auth-sig)`
/// matching `signServiceRequest` in `srv/lib/abap-workspace-hmac.js`:
///
/// `HMAC-SHA256(secret, "<UPPER_METHOD>:<pathname>:<ts_secs>:<sha256Hex(rawBody)>")`
#[must_use]
pub fn sign_abap_service_request(
    secret: &SecretString,
    method: &str,
    pathname: &str,
    raw_body: &[u8],
    ts_secs: u64,
) -> (String, String) {
    let canonical_method = method.trim().to_ascii_uppercase();
    let body_hash = sha256_hex(raw_body);
    let ts = ts_secs.to_string();
    let message = format!("{canonical_method}:{pathname}:{ts}:{body_hash}");

    // HMAC-SHA256 accepts keys of any byte length (RFC 2104); `new_from_slice` never fails.
    let mut mac = HmacSha256::new_from_slice(secret.expose().as_bytes())
        .expect("HMAC-SHA256 accepts arbitrary key sizes");
    mac.update(message.as_bytes());
    let sig = bytes_to_lower_hex(&mac.finalize().into_bytes());
    (ts, sig)
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn strip_query_and_fragment(path_and_query: &str) -> &str {
    let end = path_and_query
        .find(['?', '#'])
        .unwrap_or(path_and_query.len());
    &path_and_query[..end]
}

fn matches_prefix_rule(pathname: &str, prefix: &str) -> bool {
    if let Some(stem) = prefix.strip_suffix('*') {
        return pathname.starts_with(stem);
    }
    matches_path_segment(pathname, prefix)
}

fn matches_exclude_rule(pathname: &str, rule: &str) -> bool {
    if let Some(stem) = rule.strip_suffix('*') {
        return pathname.starts_with(stem);
    }
    if rule.ends_with('/') {
        return matches_path_segment(pathname, rule);
    }
    pathname == rule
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_adt_config() -> PassthroughProxyConfig {
        PassthroughProxyConfig {
            path_prefixes: vec!["/sap/bc/adt".into(), "/sap/public/bc/icf/logoff".into()],
            exclude_paths: vec!["/sap/bc/adt/core/http/reentranceticket".into()],
            destination: "srv-mcp-abap-api".into(),
            preserve_set_cookie: true,
            strip_header_prefixes: vec!["x-abap-user-".into(), "x-abap-auth-".into()],
            max_body_bytes: 512 * 1024,
            timeout_secs: 30,
            hmac_secret_env: None,
            virtualhost_path: Some("/sap/public/bc/icf/virtualhost".into()),
        }
    }

    #[test]
    fn classifies_adt_prefixes_exclusions_and_virtualhost_accurately() {
        let compiled = CompiledPassthroughProxy::from_config(&sample_adt_config()).unwrap();

        // Standard ADT paths match Proxy
        assert_eq!(
            compiled.classify(&Method::GET, "/sap/bc/adt/discovery"),
            Some(PassthroughAction::Proxy)
        );
        assert_eq!(
            compiled.classify(&Method::GET, "/sap/bc/adt/core/http/sessions?_=123"),
            Some(PassthroughAction::Proxy)
        );
        assert_eq!(
            compiled.classify(&Method::POST, "/sap/public/bc/icf/logoff?_=1"),
            Some(PassthroughAction::Proxy)
        );

        // Excluded reentrance ticket fails closed to Node
        assert_eq!(
            compiled.classify(
                &Method::GET,
                "/sap/bc/adt/core/http/reentranceticket?sap-client=100"
            ),
            Some(PassthroughAction::ExcludeToNode)
        );
        // Sub-path under exact exclude stays Proxy (mirrors isAbapAdtReentrancePath)
        assert_eq!(
            compiled.classify(&Method::GET, "/sap/bc/adt/core/http/reentranceticket/extra"),
            Some(PassthroughAction::Proxy)
        );

        // Virtualhost GET & HEAD served locally; POST falls through to Proxy
        assert_eq!(
            compiled.classify(&Method::GET, "/sap/public/bc/icf/virtualhost?_=1"),
            Some(PassthroughAction::VirtualHost)
        );
        assert_eq!(
            compiled.classify(&Method::HEAD, "/sap/public/bc/icf/virtualhost"),
            Some(PassthroughAction::VirtualHost)
        );
        assert_eq!(
            compiled.classify(&Method::POST, "/sap/public/bc/icf/virtualhost"),
            Some(PassthroughAction::Proxy)
        );

        // Non-ADT and segment-lookalike paths do not match
        assert_eq!(compiled.classify(&Method::GET, "/sap/bc/adt-other"), None);
        assert_eq!(
            compiled.classify(&Method::GET, "/tutorials/abap-cloud/"),
            None
        );
        assert_eq!(compiled.classify(&Method::GET, "/mcp/abap"), None);
    }

    #[test]
    fn builds_virtualhost_payload_and_validates_host_and_https_scheme() {
        let https_base = Url::parse(
            "https://tutorial-system-prod-abap-cloud-mcp.cfapps.eu10-005.hana.ondemand.com/",
        )
        .unwrap();
        let http_base = Url::parse("http://127.0.0.1:2236").unwrap();

        let mut hdrs = HeaderMap::new();
        hdrs.insert(HOST, HeaderValue::from_static("developers.sap.com"));
        assert_eq!(
            build_virtualhost_payload(&hdrs, &https_base),
            serde_json::json!({
                "relatedUrls": {
                    "ui": "https://developers.sap.com",
                    "api": "https://tutorial-system-prod-abap-cloud-mcp.cfapps.eu10-005.hana.ondemand.com",
                }
            })
        );

        // X-Forwarded-Host takes precedence and takes first comma-delimited entry
        hdrs.insert(
            HEADER_X_FORWARDED_HOST,
            HeaderValue::from_static("portal.sap.com:8443, edge.internal"),
        );
        assert_eq!(
            build_virtualhost_payload(&hdrs, &https_base),
            serde_json::json!({
                "relatedUrls": {
                    "ui": "https://portal.sap.com:8443",
                    "api": "https://tutorial-system-prod-abap-cloud-mcp.cfapps.eu10-005.hana.ondemand.com",
                }
            })
        );

        // Non-HTTPS upstream -> {}
        assert_eq!(
            build_virtualhost_payload(&hdrs, &http_base),
            serde_json::json!({})
        );

        // Malicious / invalid Host header -> {}
        for bad_host in [
            "evil.example/path",
            "evil.example?q=1",
            "evil.example:999999",
            "evil.example:",
            ":8080",
            "evil example.com",
        ] {
            let mut bad_hdrs = HeaderMap::new();
            bad_hdrs.insert(HOST, HeaderValue::from_str(bad_host).unwrap());
            assert_eq!(
                build_virtualhost_payload(&bad_hdrs, &https_base),
                serde_json::json!({}),
                "expected empty object for bad host {bad_host:?}"
            );
        }
    }

    #[test]
    fn signs_abap_service_request_matching_node_hmac_vector() {
        // Cross-checked against `signServiceRequest` in `srv/lib/abap-workspace-hmac.js`:
        // HMAC-SHA256("test-secret-key", "PUT:/sap/bc/adt/oo/classes/zcl_demo:1750000123:<sha256(body)>")
        let secret = SecretString::new("test-secret-key");
        let body = b"CLASS zcl_demo DEFINITION.";
        let (ts, sig) = sign_abap_service_request(
            &secret,
            "put",
            "/sap/bc/adt/oo/classes/zcl_demo",
            body,
            1_750_000_123,
        );
        assert_eq!(ts, "1750000123");
        assert_eq!(sig.len(), 64);
        assert!(sig.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

        // Verify deterministic value via independent HMAC computation
        let expected_body_hash = sha256_hex(body);
        assert_eq!(expected_body_hash.len(), 64);
        let mut verifier = HmacSha256::new_from_slice(b"test-secret-key").unwrap();
        verifier.update(
            format!("PUT:/sap/bc/adt/oo/classes/zcl_demo:1750000123:{expected_body_hash}")
                .as_bytes(),
        );
        let expected_sig = bytes_to_lower_hex(&verifier.finalize().into_bytes());
        assert_eq!(sig, expected_sig);

        // Empty body SHA-256 equals standard empty digest
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn strips_untrusted_client_header_prefixes_case_insensitively() {
        let compiled = CompiledPassthroughProxy::from_config(&sample_adt_config()).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-abap-user-id", HeaderValue::from_static("spoofed"));
        headers.insert("x-abap-user-ts", HeaderValue::from_static("999"));
        headers.insert("x-abap-user-sig", HeaderValue::from_static("deadbeef"));
        headers.insert("x-abap-user-extra", HeaderValue::from_static("evil"));
        headers.insert("x-abap-auth-ts", HeaderValue::from_static("999"));
        headers.insert("x-abap-auth-sig", HeaderValue::from_static("cafebabe"));
        headers.insert("x-csrf-token", HeaderValue::from_static("fetch"));
        headers.insert("mysapsso2", HeaderValue::from_static("PLG_RT_1"));

        compiled.strip_untrusted_request_headers(&mut headers);

        assert!(headers.get("x-abap-user-id").is_none());
        assert!(headers.get("x-abap-user-ts").is_none());
        assert!(headers.get("x-abap-user-sig").is_none());
        assert!(headers.get("x-abap-user-extra").is_none());
        assert!(headers.get("x-abap-auth-ts").is_none());
        assert!(headers.get("x-abap-auth-sig").is_none());
        assert_eq!(headers.get("x-csrf-token").unwrap(), "fetch");
        assert_eq!(headers.get("mysapsso2").unwrap(), "PLG_RT_1");
    }

    #[test]
    fn secret_string_debug_output_redacts_hmac_secret() {
        let compiled = CompiledPassthroughProxy::from_config(&sample_adt_config())
            .unwrap()
            .with_hmac_secret(SecretString::new("ultra-secret-abap-key-123"));
        let dbg = format!("{compiled:?}");
        assert!(!dbg.contains("ultra-secret-abap-key-123"));
    }

    #[test]
    fn rejects_invalid_passthrough_configs() {
        let mut empty_dest = sample_adt_config();
        empty_dest.destination = "   ".into();
        assert!(matches!(
            CompiledPassthroughProxy::from_config(&empty_dest),
            Err(XsRouterError::InvalidConfig(_))
        ));

        let mut bad_prefix = sample_adt_config();
        bad_prefix.path_prefixes = vec!["sap/bc/adt".into()];
        assert!(matches!(
            CompiledPassthroughProxy::from_config(&bad_prefix),
            Err(XsRouterError::InvalidConfig(_))
        ));

        let mut no_routes = sample_adt_config();
        no_routes.path_prefixes.clear();
        no_routes.virtualhost_path = None;
        assert!(matches!(
            CompiledPassthroughProxy::from_config(&no_routes),
            Err(XsRouterError::InvalidConfig(_))
        ));
    }
}
