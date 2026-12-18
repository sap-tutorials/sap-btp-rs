//! Pre-V8 per-IP rate limiting backed by `governor`.
//!
//! Enforces per-route request quotas keyed by `(rule_index, client_ip)` BEFORE
//! requests touch the BLOB cache, HANA pool, or CAP Node.js upstream.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;

use axum::body::Body;
use axum::response::Response;
use governor::clock::{Clock, DefaultClock};
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use http::{HeaderMap, HeaderValue, StatusCode, header};

use crate::config::RateLimitRule;
use crate::error::{CapEdgeError, Result};

type KeyedLimiter =
    RateLimiter<(usize, IpAddr), DefaultKeyedStateStore<(usize, IpAddr)>, DefaultClock>;

#[derive(Debug)]
struct CompiledRule {
    rule_index: usize,
    path_prefix: String,
    limiter: KeyedLimiter,
}

/// Outcome of checking an incoming request against [`EdgeRateLimiter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitDecision {
    /// Request is within quota and may proceed.
    Allowed,
    /// Request exceeded the matching rule's burst/sustained quota.
    Limited {
        /// Recommended `Retry-After` delay in whole seconds (>= 1).
        retry_after_secs: u64,
        /// The `path_prefix` of the rule that rejected the request.
        rule_prefix: String,
    },
}

/// Pre-V8 per-IP rate limiter enforcing [`RateLimitRule`] entries using `governor`.
///
/// Keyed by `(rule_index, client_ip)` where `client_ip` is extracted from the leftmost
/// valid address in `X-Forwarded-For` with fallback to the TCP peer IP.
#[derive(Debug, Clone, Default)]
pub struct EdgeRateLimiter {
    rules: Arc<Vec<CompiledRule>>,
}

impl EdgeRateLimiter {
    /// Build an [`EdgeRateLimiter`] from configured [`RateLimitRule`] entries.
    ///
    /// Rules are sorted by descending `path_prefix` length (preserving config order on ties)
    /// so the most specific prefix always matches first.
    pub fn new(rules: &[RateLimitRule]) -> Result<Self> {
        let mut compiled = Vec::with_capacity(rules.len());
        for (rule_index, rule) in rules.iter().enumerate() {
            rule.validate()?;
            let rpm = NonZeroU32::new(rule.requests_per_minute).ok_or_else(|| {
                CapEdgeError::Config("rate limit requests_per_minute must be > 0".into())
            })?;
            let burst = NonZeroU32::new(rule.effective_burst())
                .ok_or_else(|| CapEdgeError::Config("rate limit burst must be > 0".into()))?;

            let quota = Quota::per_minute(rpm).allow_burst(burst);
            compiled.push(CompiledRule {
                rule_index,
                path_prefix: rule.path_prefix.clone(),
                limiter: RateLimiter::keyed(quota),
            });
        }

        // Longest prefix wins; stable sort preserves declaration order on equal lengths.
        compiled.sort_by_key(|a| std::cmp::Reverse(a.path_prefix.len()));

        Ok(Self {
            rules: Arc::new(compiled),
        })
    }

    /// Return `true` if no rate limit rules are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Return the number of configured rate limit rules.
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Evaluate a request path + headers + optional peer IP against configured rate limits.
    #[must_use]
    pub fn check(
        &self,
        path: &str,
        headers: &HeaderMap,
        peer_ip: Option<IpAddr>,
    ) -> RateLimitDecision {
        let Some(entry) = self.rules.iter().find(|r| path.starts_with(&r.path_prefix)) else {
            return RateLimitDecision::Allowed;
        };

        let client_ip = extract_client_ip(headers, peer_ip);
        let key = (entry.rule_index, client_ip);

        match entry.limiter.check_key(&key) {
            Ok(()) => RateLimitDecision::Allowed,
            Err(not_until) => {
                let wait = not_until.wait_time_from(entry.limiter.clock().now());
                let retry_after_secs = if wait.subsec_nanos() > 0 {
                    wait.as_secs().saturating_add(1)
                } else {
                    wait.as_secs().max(1)
                };
                RateLimitDecision::Limited {
                    retry_after_secs,
                    rule_prefix: entry.path_prefix.clone(),
                }
            }
        }
    }

    /// Evict stale IP keys across all rule state stores to bound memory usage.
    pub fn retain_recent(&self) {
        for entry in self.rules.iter() {
            entry.limiter.retain_recent();
            entry.limiter.shrink_to_fit();
        }
    }
}

/// Extract the client [`IpAddr`] from the leftmost entry in `X-Forwarded-For`,
/// falling back to `peer_ip` and finally `127.0.0.1`.
#[must_use]
pub fn extract_client_ip(headers: &HeaderMap, peer_ip: Option<IpAddr>) -> IpAddr {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(leftmost) = xff.split(',').next()
        && let Some(parsed) = parse_ip_token(leftmost)
    {
        return parsed;
    }

    peer_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn parse_ip_token(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    // Strip brackets around bare IPv6 literals like "[::1]"
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<IpAddr>().ok();
    }
    None
}

/// Build a standard `429 Too Many Requests` response with `Retry-After` and `Cache-Control: no-store`.
#[must_use]
pub fn too_many_requests_response(retry_after_secs: u64) -> Response {
    let body = serde_json::json!({
        "error": "Too many requests",
        "retry_after": retry_after_secs,
    })
    .to_string();

    let mut resp = Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()));

    if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }

    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_leftmost_x_forwarded_for_and_falls_back_to_peer_ip() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.10, 10.0.0.1, 10.0.0.2"),
        );
        assert_eq!(
            extract_client_ip(&headers, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))
        );

        let mut ipv6_headers = HeaderMap::new();
        ipv6_headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("[2001:db8::42]:54321, 10.0.0.1"),
        );
        assert_eq!(
            extract_client_ip(&ipv6_headers, None),
            "2001:db8::42".parse::<IpAddr>().unwrap()
        );

        let empty = HeaderMap::new();
        assert_eq!(
            extract_client_ip(&empty, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))
        );
    }

    #[test]
    fn enforces_burst_per_ip_independently() {
        let limiter = EdgeRateLimiter::new(&[RateLimitRule::new("/api/", 6, 2)]).unwrap();

        let mut h_a = HeaderMap::new();
        h_a.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.1"));

        let mut h_b = HeaderMap::new();
        h_b.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.2"));

        assert_eq!(
            limiter.check("/api/items", &h_a, None),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check("/api/items", &h_a, None),
            RateLimitDecision::Allowed
        );
        assert!(matches!(
            limiter.check("/api/items", &h_a, None),
            RateLimitDecision::Limited { retry_after_secs, .. } if retry_after_secs >= 1
        ));

        // Different client IP still has its own fresh bucket.
        assert_eq!(
            limiter.check("/api/items", &h_b, None),
            RateLimitDecision::Allowed
        );

        // Non-matching path is unaffected.
        assert_eq!(
            limiter.check("/health/ready", &h_a, None),
            RateLimitDecision::Allowed
        );
    }
}
