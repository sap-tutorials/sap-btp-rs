//! DNS-pinning, SSRF-hardened outbound HTTP client.
//!
//! Ports `packages/core/safe-fetch.js` and hardens it further against TOCTOU DNS rebinding:
//!
//! - Canonical [`is_private_ip`] / [`is_private_ip_address`] blocking IPv4 RFC1918, link-local
//!   (IMDS `169.254.169.254`), loopback, CGNAT, unspecified, multicast, broadcast, documentation,
//!   benchmarking, and reserved ranges, plus IPv6 loopback, unspecified, ULA, link-local,
//!   multicast, documentation, NAT64, and IPv4-mapped IPv6 addresses (both dotted
//!   `::ffff:127.0.0.1` and hex `::ffff:7f00:1`).
//! - Per-hop DNS resolution via `tokio::net::lookup_host`, rejecting the hop if **any** returned
//!   address is private/non-global.
//! - Custom [`reqwest::dns::Resolve`] implementation (`PinnedDnsResolver`) that pins the exact
//!   validated `SocketAddr` list into `reqwest` so the TCP connect phase **never** re-resolves DNS.
//! - Manual redirect handling (`reqwest::redirect::Policy::none()`) that re-validates every `3xx`
//!   `Location` hop against protocol allowlist, host allowlist, and pinned DNS checks.
//! - Bounded streaming response body read (`max_body_bytes`, default 10 MiB) and per-request
//!   timeout (`timeout_ms`, default 10,000 ms).

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Method;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Default maximum number of HTTP redirects followed by [`safe_fetch_url`].
pub const DEFAULT_MAX_REDIRECTS: u32 = 3;

/// Default request timeout in milliseconds for [`safe_fetch_url`].
pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;

/// Default maximum response body size in bytes (10 MiB) for [`safe_fetch_url`].
pub const DEFAULT_MAX_BODY_BYTES: usize = 10 * 1024 * 1024;

/// Errors returned by [`safe_fetch_url`].
#[derive(Debug, Error)]
pub enum SafeFetchError {
    /// Request blocked by SSRF policy (invalid URL, disallowed scheme/host, credentials, or
    /// private/non-global IP literal or DNS resolution).
    #[error("safe-fetch SSRF blocked: {0}")]
    SsrfBlocked(String),

    /// Redirect chain exceeded `max_redirects`.
    #[error("safe-fetch exceeded maximum redirects ({0})")]
    TooManyRedirects(u32),

    /// Response body exceeded `max_body_bytes`.
    #[error("safe-fetch response body exceeded limit of {limit} bytes")]
    BodyTooLarge {
        /// Configured byte limit.
        limit: usize,
    },

    /// Transport, TLS, timeout, or HTTP client error.
    #[error("safe-fetch HTTP error: {0}")]
    HttpError(String),
}

impl SafeFetchError {
    /// Stable machine-readable error code (`"SSRF_BLOCKED"`, `"TOO_MANY_REDIRECTS"`,
    /// `"BODY_TOO_LARGE"`, `"HTTP_ERROR"`).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::SsrfBlocked(_) => "SSRF_BLOCKED",
            Self::TooManyRedirects(_) => "TOO_MANY_REDIRECTS",
            Self::BodyTooLarge { .. } => "BODY_TOO_LARGE",
            Self::HttpError(_) => "HTTP_ERROR",
        }
    }
}

/// Configuration options for [`safe_fetch_url`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeFetchOptions {
    /// Allowed URL protocols (default: `["https:"]`). Both `"https:"` and `"https"` forms are
    /// accepted case-insensitively.
    pub allowed_protocols: Vec<String>,
    /// Optional case-insensitive hostname allowlist. When `None`, any non-private host is
    /// permitted.
    pub allowed_hosts: Option<Vec<String>>,
    /// Maximum number of `3xx` redirects to follow (default: [`DEFAULT_MAX_REDIRECTS`] = 3).
    pub max_redirects: u32,
    /// Per-hop request timeout in milliseconds (default: [`DEFAULT_TIMEOUT_MS`] = 10,000).
    pub timeout_ms: u64,
    /// Maximum response body size in bytes (default: [`DEFAULT_MAX_BODY_BYTES`] = 10 MiB).
    pub max_body_bytes: usize,
    /// HTTP method (default: `"GET"`).
    pub method: String,
    /// Optional request headers (`(name, value)` pairs).
    pub headers: Vec<(String, String)>,
    /// Optional request body bytes.
    pub body: Option<Vec<u8>>,
}

impl Default for SafeFetchOptions {
    fn default() -> Self {
        Self {
            allowed_protocols: vec!["https:".to_string()],
            allowed_hosts: None,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            method: "GET".to_string(),
            headers: Vec::new(),
            body: None,
        }
    }
}

/// Response returned by [`safe_fetch_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeFetchResponse {
    /// HTTP status code (e.g. `200`).
    pub status: u16,
    /// Final URL after following any validated redirects.
    pub final_url: String,
    /// Lowercased response headers (multi-value headers joined with `", "`).
    pub headers: BTreeMap<String, String>,
    /// Bounded response body bytes.
    pub body: Vec<u8>,
}

/// Returns `true` if an IPv4 address belongs to a private, loopback, link-local, CGNAT,
/// unspecified, multicast, broadcast, documentation, benchmarking, or reserved range.
#[must_use]
pub fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();

    // 0.0.0.0/8 ("this network", includes 0.0.0.0 unspecified)
    if a == 0 {
        return true;
    }
    // 127.0.0.0/8 loopback
    if ip.is_loopback() {
        return true;
    }
    // RFC1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if ip.is_private() {
        return true;
    }
    // 169.254.0.0/16 link-local (includes cloud IMDS 169.254.169.254)
    if ip.is_link_local() {
        return true;
    }
    // 100.64.0.0/10 CGNAT / Shared Address Space (RFC 6598)
    if a == 100 && (b & 0b1100_0000) == 64 {
        return true;
    }
    // 192.0.0.0/24 IETF protocol assignments
    if a == 192 && b == 0 && c == 0 {
        return true;
    }
    // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 documentation ranges
    if ip.is_documentation() {
        return true;
    }
    // 198.18.0.0/15 benchmarking (RFC 2544)
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, 255.255.255.255 broadcast
    if ip.is_multicast() || ip.is_broadcast() || a >= 240 {
        return true;
    }

    false
}

/// Returns `true` if an IPv6 address belongs to a private, loopback, unspecified, ULA,
/// link-local, multicast, documentation, discard, or embedded private IPv4 range
/// (including IPv4-mapped `::ffff:a.b.c.d` / `::ffff:7f00:1`, deprecated IPv4-compatible,
/// NAT64 `64:ff9b::/96`, and RFC 2765 IPv4-translated addresses).
#[must_use]
pub fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }

    // IPv4-mapped IPv6 (catches both `::ffff:127.0.0.1` and hex `::ffff:7f00:1`)
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_ipv4(v4);
    }

    // Deprecated IPv4-compatible (`::127.0.0.1`)
    if let Some(v4) = ip.to_ipv4() {
        return is_private_ipv4(v4);
    }

    let segs = ip.segments();

    // ULA fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Deprecated site-local fec0::/10
    if (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052)
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_private_ipv4(v4);
    }
    // IPv4-translated ::ffff:0:a.b.c.d (RFC 2765)
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_private_ipv4(v4);
    }
    // 2001:db8::/32 documentation
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    // 100::/64 discard-only (RFC 6666)
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return true;
    }

    false
}

/// Returns `true` if `ip` belongs to a private or non-global address range unsafe for outbound
/// SSRF-guarded HTTP fetches.
#[must_use]
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

fn strip_ipv6_brackets_and_zone(host: &str) -> &str {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    // Strip optional IPv6 scope/zone identifier (e.g. `fe80::1%eth0` or `fe80::1%25eth0`).
    unbracketed.split('%').next().unwrap_or(unbracketed)
}

/// Returns `true` if `host` is a literal IPv4 or IPv6 address (optionally wrapped in `[...]`)
/// belonging to a private or non-global range. Returns `false` for public IPs and non-IP hostnames.
#[must_use]
pub fn is_private_ip_address(host: &str) -> bool {
    if host.trim().is_empty() {
        return false;
    }
    let bare = strip_ipv6_brackets_and_zone(host);
    bare.parse::<IpAddr>().is_ok_and(is_private_ip)
}

/// Custom `reqwest` DNS resolver that serves only pre-validated, pinned [`SocketAddr`] entries
/// for a single expected host, guaranteeing `reqwest` never performs a second DNS lookup on
/// TCP connect (eliminating TOCTOU DNS rebinding).
struct PinnedDnsResolver {
    expected_host: String,
    addrs: Vec<SocketAddr>,
}

impl Resolve for PinnedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let requested = name.as_str().trim_end_matches('.').to_ascii_lowercase();
        if requested == self.expected_host {
            let addrs = self.addrs.clone();
            Box::pin(async move {
                let iter: Addrs = Box::new(addrs.into_iter());
                Ok(iter)
            })
        } else {
            let expected = self.expected_host.clone();
            Box::pin(async move {
                let err: Box<dyn std::error::Error + Send + Sync> = format!(
                    "DNS pinning mismatch: reqwest requested '{requested}', pinned host is '{expected}'"
                )
                .into();
                Err(err)
            })
        }
    }
}

fn protocol_allowed(scheme: &str, allowed: &[String]) -> bool {
    let scheme_with_colon = format!("{scheme}:");
    allowed.iter().any(|entry| {
        let norm = entry.trim().to_ascii_lowercase();
        norm == scheme || norm == scheme_with_colon
    })
}

fn host_allowed(bare_host: &str, allowed_hosts: Option<&[String]>) -> bool {
    let Some(list) = allowed_hosts else {
        return true;
    };
    list.iter().any(|allowed| {
        let allowed_bare = strip_ipv6_brackets_and_zone(allowed);
        bare_host.eq_ignore_ascii_case(allowed_bare)
    })
}

async fn system_lookup_host(host: String, port: u16) -> Result<Vec<SocketAddr>, String> {
    let iter = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("dns-lookup-failed for '{host}': {e}"))?;
    Ok(iter.collect())
}

fn build_request_headers(raw: &[(String, String)]) -> Result<HeaderMap, SafeFetchError> {
    let mut map = HeaderMap::new();
    for (k, v) in raw {
        let name = HeaderName::from_str(k.trim())
            .map_err(|e| SafeFetchError::HttpError(format!("invalid header name '{k}': {e}")))?;
        let val = HeaderValue::from_str(v).map_err(|e| {
            SafeFetchError::HttpError(format!("invalid header value for '{k}': {e}"))
        })?;
        map.append(name, val);
    }
    Ok(map)
}

fn collect_response_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for (name, val) in headers {
        let key = name.as_str().to_ascii_lowercase();
        let value_str = val.to_str().unwrap_or("").to_string();
        out.entry(key)
            .and_modify(|existing| {
                existing.push_str(", ");
                existing.push_str(&value_str);
            })
            .or_insert(value_str);
    }
    out
}

async fn safe_fetch_url_inner<F, Fut>(
    url: &str,
    opts: &SafeFetchOptions,
    resolve_host: F,
    enforce_private_ip: bool,
) -> Result<SafeFetchResponse, SafeFetchError>
where
    F: Fn(String, u16) -> Fut,
    Fut: Future<Output = Result<Vec<SocketAddr>, String>>,
{
    sap_btp_env::ensure_rustls_ring_provider();

    let method = Method::from_str(opts.method.trim()).map_err(|e| {
        SafeFetchError::HttpError(format!("invalid HTTP method '{}': {e}", opts.method))
    })?;
    let req_headers = build_request_headers(&opts.headers)?;
    let timeout = Duration::from_millis(opts.timeout_ms.max(1));

    let mut current = url.to_string();

    for _hop in 0..=opts.max_redirects {
        let target = Url::parse(current.trim())
            .map_err(|e| SafeFetchError::SsrfBlocked(format!("invalid URL '{current}': {e}")))?;

        if !target.username().is_empty() || target.password().is_some() {
            return Err(SafeFetchError::SsrfBlocked(
                "embedded credentials in URL are not allowed".to_string(),
            ));
        }

        if !protocol_allowed(target.scheme(), &opts.allowed_protocols) {
            return Err(SafeFetchError::SsrfBlocked(format!(
                "protocol '{}:' is not allowed",
                target.scheme()
            )));
        }

        let host = target
            .host_str()
            .ok_or_else(|| SafeFetchError::SsrfBlocked("URL is missing host".to_string()))?;
        let bare_host = strip_ipv6_brackets_and_zone(host);

        if !host_allowed(bare_host, opts.allowed_hosts.as_deref()) {
            return Err(SafeFetchError::SsrfBlocked(format!(
                "host '{host}' is not in allowed_hosts"
            )));
        }

        let port = target.port_or_known_default().unwrap_or(443);

        // Resolve & validate every address before building the pinned HTTP client.
        let pinned_addrs: Vec<SocketAddr> = if let Ok(ip) = bare_host.parse::<IpAddr>() {
            if enforce_private_ip && is_private_ip(ip) {
                return Err(SafeFetchError::SsrfBlocked(format!(
                    "private literal IP: {ip}"
                )));
            }
            vec![SocketAddr::new(ip, port)]
        } else {
            let resolved = resolve_host(bare_host.to_string(), port)
                .await
                .map_err(SafeFetchError::SsrfBlocked)?;
            if resolved.is_empty() {
                return Err(SafeFetchError::SsrfBlocked(format!(
                    "DNS lookup returned no addresses for '{host}'"
                )));
            }
            if enforce_private_ip {
                for addr in &resolved {
                    if is_private_ip(addr.ip()) {
                        return Err(SafeFetchError::SsrfBlocked(format!(
                            "host '{host}' resolved to private/non-global IP '{}'",
                            addr.ip()
                        )));
                    }
                }
            }
            resolved
        };

        let resolver = Arc::new(PinnedDnsResolver {
            expected_host: bare_host.trim_end_matches('.').to_ascii_lowercase(),
            addrs: pinned_addrs,
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(timeout)
            .dns_resolver(resolver)
            .build()
            .map_err(|e| SafeFetchError::HttpError(format!("failed to build HTTP client: {e}")))?;

        let mut req = client
            .request(method.clone(), target.clone())
            .headers(req_headers.clone());
        if let Some(body) = &opts.body {
            req = req.body(body.clone());
        }

        let mut res = req.send().await.map_err(|e| {
            SafeFetchError::HttpError(format!("request to '{current}' failed: {e}"))
        })?;

        let status = res.status().as_u16();
        let headers = collect_response_headers(res.headers());

        if (300..400).contains(&status)
            && let Some(loc) = headers.get("location")
        {
            let next_url = target.join(loc).map_err(|e| {
                SafeFetchError::SsrfBlocked(format!("invalid redirect target '{loc}': {e}"))
            })?;
            current = next_url.to_string();
            continue;
        }

        // Enforce max_body_bytes before and during streaming.
        if let Some(cl) = res.content_length()
            && cl > opts.max_body_bytes as u64
        {
            return Err(SafeFetchError::BodyTooLarge {
                limit: opts.max_body_bytes,
            });
        }

        let mut body = Vec::new();
        while let Some(chunk) = res
            .chunk()
            .await
            .map_err(|e| SafeFetchError::HttpError(format!("failed reading body: {e}")))?
        {
            if body.len().saturating_add(chunk.len()) > opts.max_body_bytes {
                return Err(SafeFetchError::BodyTooLarge {
                    limit: opts.max_body_bytes,
                });
            }
            body.extend_from_slice(&chunk);
        }

        return Ok(SafeFetchResponse {
            status,
            final_url: current,
            headers,
            body,
        });
    }

    Err(SafeFetchError::TooManyRedirects(opts.max_redirects))
}

/// Perform an SSRF-hardened, DNS-pinning outbound HTTP request.
///
/// Validates URL scheme, absence of embedded credentials, optional hostname allowlist, and
/// every resolved DNS A/AAAA record before connecting via a custom pinned [`reqwest::dns::Resolve`]
/// resolver (eliminating TOCTOU DNS rebinding). Re-applies all checks on every `3xx` redirect hop.
pub async fn safe_fetch_url(
    url: &str,
    opts: &SafeFetchOptions,
) -> Result<SafeFetchResponse, SafeFetchError> {
    safe_fetch_url_inner(url, opts, system_lookup_host, true).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn detects_all_private_and_non_global_ips() {
        let blocked = [
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.255.254",
            "169.254.169.254",
            "169.254.0.1",
            "127.0.0.1",
            "127.255.255.254",
            "100.64.0.1",
            "100.127.255.254",
            "0.0.0.0",
            "0.1.2.3",
            "192.0.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "[::1]",
            "[::]",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "[fe80::1%eth0]",
            "ff02::1",
            "2001:db8::1",
            "100::1",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
            "::ffff:7f00:1",
            "[::ffff:7f00:1]",
            "::ffff:169.254.169.254",
            "::ffff:a9fe:a9fe",
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.1",
            "64:ff9b::169.254.169.254",
        ];

        for addr in blocked {
            assert!(
                is_private_ip_address(addr),
                "expected '{addr}' to be classified as private"
            );
        }
    }

    #[test]
    fn allows_public_ips_and_non_ip_hostnames() {
        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "172.15.255.255",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "185.199.108.133",
            "2606:4700:4700::1111",
            "[2606:4700:4700::1111]",
            "::ffff:185.199.108.133",
            "developers.sap.com",
            "",
        ];

        for addr in allowed {
            assert!(
                !is_private_ip_address(addr),
                "expected '{addr}' NOT to be classified as private"
            );
        }
    }

    #[tokio::test]
    async fn safe_fetch_url_blocks_ssrf_protocols_hosts_and_private_literals() {
        let opts = SafeFetchOptions::default();

        // Disallowed protocol (http when default is https-only)
        let err = safe_fetch_url("http://developers.sap.com/", &opts)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "SSRF_BLOCKED");

        // file:// protocol blocked
        let err = safe_fetch_url("file:///etc/passwd", &opts)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "SSRF_BLOCKED");

        // Embedded credentials blocked
        let err = safe_fetch_url("https://user:pass@developers.sap.com/", &opts)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "SSRF_BLOCKED");

        // Host allowlist enforcement (case-insensitive)
        let restricted = SafeFetchOptions {
            allowed_hosts: Some(vec!["developers.sap.com".into()]),
            ..SafeFetchOptions::default()
        };
        let err = safe_fetch_url("https://evil.example.com/secret", &restricted)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "SSRF_BLOCKED");

        // Cloud IMDS literal blocked
        let err = safe_fetch_url("https://169.254.169.254/latest/meta-data/", &opts)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "SSRF_BLOCKED");

        // IPv4-mapped hex literal blocked
        let err = safe_fetch_url("https://[::ffff:7f00:1]/admin", &opts)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "SSRF_BLOCKED");

        // localhost DNS resolves to loopback -> blocked
        let err = safe_fetch_url("https://localhost/admin", &opts)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "SSRF_BLOCKED");
    }

    #[tokio::test]
    async fn blocks_mixed_public_and_private_dns_answers() {
        let opts = SafeFetchOptions {
            allowed_protocols: vec!["http:".into()],
            ..SafeFetchOptions::default()
        };
        let err = safe_fetch_url_inner(
            "http://rebinding.sap.test/data",
            &opts,
            |_host, port| async move {
                Ok(vec![
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), port),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), port),
                ])
            },
            true,
        )
        .await
        .unwrap_err();

        assert_eq!(err.code(), "SSRF_BLOCKED");
        assert!(err.to_string().contains("169.254.169.254"));
    }

    #[tokio::test]
    async fn pinned_dns_resolver_fetches_and_follows_validated_redirects_via_wiremock() {
        let server = MockServer::start().await;
        let server_addr = *server.address();
        let port = server_addr.port();

        Mock::given(method("GET"))
            .and(path("/start"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/final"))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/final"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-custom", "ok")
                    .set_body_string("hello-pinned"),
            )
            .mount(&server)
            .await;

        let opts = SafeFetchOptions {
            allowed_protocols: vec!["http:".into()],
            allowed_hosts: Some(vec!["MOCK.SAP.TEST".into()]),
            max_redirects: 3,
            timeout_ms: 5_000,
            max_body_bytes: 1024,
            ..SafeFetchOptions::default()
        };

        // `mock.sap.test` does NOT exist in OS DNS — success proves reqwest used PinnedDnsResolver!
        let url = format!("http://mock.sap.test:{port}/start");
        let res = safe_fetch_url_inner(
            &url,
            &opts,
            move |_host, _p| async move { Ok(vec![server_addr]) },
            false,
        )
        .await
        .expect("pinned fetch should succeed");

        assert_eq!(res.status, 200);
        assert_eq!(res.final_url, format!("http://mock.sap.test:{port}/final"));
        assert_eq!(res.headers.get("x-custom").map(String::as_str), Some("ok"));
        assert_eq!(res.body, b"hello-pinned");
    }

    #[tokio::test]
    async fn rejects_redirect_to_disallowed_host_or_excess_redirects_and_oversized_body() {
        let server = MockServer::start().await;
        let server_addr = *server.address();
        let port = server_addr.port();

        Mock::given(method("GET"))
            .and(path("/evil-redir"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "http://169.254.169.254/latest/meta-data/"),
            )
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/loop"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/loop"))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/huge"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 2048]))
            .mount(&server)
            .await;

        let opts = SafeFetchOptions {
            allowed_protocols: vec!["http:".into()],
            allowed_hosts: Some(vec!["mock.sap.test".into()]),
            max_redirects: 2,
            timeout_ms: 5_000,
            max_body_bytes: 512,
            ..SafeFetchOptions::default()
        };

        // 1. Redirect to private IP / non-allowlisted host blocked
        let err = safe_fetch_url_inner(
            &format!("http://mock.sap.test:{port}/evil-redir"),
            &opts,
            move |_h, _p| async move { Ok(vec![server_addr]) },
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "SSRF_BLOCKED");

        // 2. Redirect loop exceeds max_redirects
        let err = safe_fetch_url_inner(
            &format!("http://mock.sap.test:{port}/loop"),
            &opts,
            move |_h, _p| async move { Ok(vec![server_addr]) },
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "TOO_MANY_REDIRECTS");

        // 3. Oversized body rejected
        let err = safe_fetch_url_inner(
            &format!("http://mock.sap.test:{port}/huge"),
            &opts,
            move |_h, _p| async move { Ok(vec![server_addr]) },
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "BODY_TOO_LARGE");
    }

    #[tokio::test]
    async fn handles_redirect_without_location_custom_headers_post_and_timeout() {
        let server = MockServer::start().await;
        let server_addr = *server.address();
        let port = server_addr.port();

        Mock::given(method("GET"))
            .and(path("/302-no-loc"))
            .respond_with(ResponseTemplate::new(302).set_body_string("no-location"))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/echo"))
            .respond_with(ResponseTemplate::new(201).set_body_string("created"))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/slow"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(300))
                    .set_body_string("late"),
            )
            .mount(&server)
            .await;

        let base_opts = SafeFetchOptions {
            allowed_protocols: vec!["http".into()], // without trailing colon also accepted
            allowed_hosts: Some(vec!["mock.sap.test".into()]),
            timeout_ms: 5_000,
            ..SafeFetchOptions::default()
        };

        // 302 with no Location returns 302 directly.
        let r302 = safe_fetch_url_inner(
            &format!("http://mock.sap.test:{port}/302-no-loc"),
            &base_opts,
            move |_h, _p| async move { Ok(vec![server_addr]) },
            false,
        )
        .await
        .expect("302 without location should return response");
        assert_eq!(r302.status, 302);
        assert_eq!(r302.body, b"no-location");

        // POST with custom header and body.
        let post_opts = SafeFetchOptions {
            method: "POST".into(),
            headers: vec![("x-test-header".into(), "1".into())],
            body: Some(b"{\"ok\":true}".to_vec()),
            ..base_opts.clone()
        };
        let rpost = safe_fetch_url_inner(
            &format!("http://mock.sap.test:{port}/echo"),
            &post_opts,
            move |_h, _p| async move { Ok(vec![server_addr]) },
            false,
        )
        .await
        .expect("POST should succeed");
        assert_eq!(rpost.status, 201);
        assert_eq!(rpost.body, b"created");

        // Timeout triggers HTTP_ERROR.
        let fast_timeout = SafeFetchOptions {
            timeout_ms: 50,
            ..base_opts
        };
        let err = safe_fetch_url_inner(
            &format!("http://mock.sap.test:{port}/slow"),
            &fast_timeout,
            move |_h, _p| async move { Ok(vec![server_addr]) },
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "HTTP_ERROR");
    }
}
