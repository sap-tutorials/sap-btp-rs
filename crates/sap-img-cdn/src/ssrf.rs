//! SSRF defense: URL scheme & allowlist enforcement, DNS resolution, and private IP rejection.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::Url;

use crate::error::{ImgCdnError, Result};

/// Maximum URL length accepted by `/img-cdn?u=...`.
const MAX_URL_LEN: usize = 2048;

/// Returns `true` if `ip` belongs to a non-global, private, loopback, link-local,
/// CGNAT, ULA, multicast, unspecified, documentation, or reserved address range.
///
/// IPv4-mapped IPv6 addresses (e.g. `::ffff:169.254.169.254`), deprecated IPv4-compatible
/// addresses (`::127.0.0.1`), and NAT64 well-known prefix addresses (`64:ff9b::/96`) are
/// unwrapped and checked against the IPv4 rules as well.
#[must_use]
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

/// Returns `true` if an IPv4 address is non-global / unsafe for outbound proxy fetches.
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
    // 169.254.0.0/16 link-local (includes AWS/GCP/Azure IMDS 169.254.169.254)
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

/// Returns `true` if an IPv6 address is non-global / unsafe for outbound proxy fetches.
#[must_use]
pub fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    // :: unspecified & ::1 loopback & ff00::/8 multicast
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }

    // IPv4-mapped (::ffff:a.b.c.d) — unwrap and apply IPv4 checks
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_ipv4(v4);
    }

    // Deprecated IPv4-compatible (::a.b.c.d) — unwrap and apply IPv4 checks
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
    // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052) — check embedded IPv4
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

/// Strip surrounding `[` and `]` brackets from IPv6 literal host strings.
fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

/// Validate URL syntax, scheme, absence of embedded credentials, and host allowlist.
///
/// Does not perform DNS resolution yet; call [`verify_dns`] before sending an
/// outbound HTTP request to the upstream host.
pub fn validate_url(
    raw_url: &str,
    allowed_hosts: &[String],
    allow_private_ips: bool,
) -> Result<Url> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_LEN {
        return Err(ImgCdnError::InvalidUrl(
            "URL is empty or exceeds maximum length".into(),
        ));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|e| ImgCdnError::InvalidUrl(format!("failed to parse URL: {e}")))?;

    // Reject embedded userinfo (`https://user:pass@host/...`) to avoid parser confusion.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ImgCdnError::SsrfBlocked(
            "credentials in image URL are not allowed".into(),
        ));
    }

    // Scheme check: HTTPS only in production; HTTP permitted only in test mode.
    match parsed.scheme() {
        "https" => {}
        "http" if allow_private_ips => {}
        other => {
            return Err(ImgCdnError::SsrfBlocked(format!(
                "disallowed URL scheme: {other}"
            )));
        }
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| ImgCdnError::InvalidUrl("URL is missing host".into()))?;
    let bare_host = strip_ipv6_brackets(host);

    let host_allowed = allowed_hosts.iter().any(|allowed| {
        let allowed_bare = strip_ipv6_brackets(allowed.trim());
        bare_host.eq_ignore_ascii_case(allowed_bare)
    });
    if !host_allowed {
        return Err(ImgCdnError::SsrfBlocked(format!(
            "host '{host}' is not in allowed_hosts"
        )));
    }

    // Immediate literal IP check when private IPs are forbidden.
    if !allow_private_ips
        && let Ok(ip) = bare_host.parse::<IpAddr>()
        && is_private_ip(ip)
    {
        return Err(ImgCdnError::SsrfBlocked(format!(
            "literal IP '{ip}' is private or non-global"
        )));
    }

    Ok(parsed)
}

/// Resolve the host of `url` via `tokio::net::lookup_host` and reject if any resolved
/// IP address is private / non-global.
///
/// When `allow_private_ips` is `true` (test-only), DNS checks are bypassed.
pub async fn verify_dns(url: &Url, allow_private_ips: bool) -> Result<Vec<IpAddr>> {
    if allow_private_ips {
        return Ok(Vec::new());
    }

    let host = url
        .host_str()
        .ok_or_else(|| ImgCdnError::InvalidUrl("URL is missing host".into()))?;
    let bare_host = strip_ipv6_brackets(host);
    let port = url.port_or_known_default().unwrap_or(443);

    // Check literal IP before consulting OS resolver.
    if let Ok(ip) = bare_host.parse::<IpAddr>() {
        if is_private_ip(ip) {
            return Err(ImgCdnError::SsrfBlocked(format!(
                "literal IP '{ip}' is private or non-global"
            )));
        }
        return Ok(vec![ip]);
    }

    let addrs = tokio::net::lookup_host((bare_host, port))
        .await
        .map_err(|e| ImgCdnError::SsrfBlocked(format!("DNS lookup failed for '{host}': {e}")))?;

    let mut resolved = Vec::new();
    for sock_addr in addrs {
        let ip = sock_addr.ip();
        if is_private_ip(ip) {
            return Err(ImgCdnError::SsrfBlocked(format!(
                "host '{host}' resolved to private/non-global IP '{ip}'"
            )));
        }
        resolved.push(ip);
    }

    if resolved.is_empty() {
        return Err(ImgCdnError::SsrfBlocked(format!(
            "DNS lookup returned no addresses for '{host}'"
        )));
    }

    Ok(resolved)
}

/// Validate URL syntax, scheme, host allowlist, and DNS resolution in one step.
pub async fn validate_and_resolve_url(
    raw_url: &str,
    allowed_hosts: &[String],
    allow_private_ips: bool,
) -> Result<Url> {
    let url = validate_url(raw_url, allowed_hosts, allow_private_ips)?;
    verify_dns(&url, allow_private_ips).await?;
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_private_and_non_global_ips() {
        let blocked = [
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "169.254.0.1",
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "192.168.0.0",
            "100.64.0.1",
            "100.127.255.254",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "febf::1234",
            "fc00::1",
            "fd12:3456:789a::1",
            "ff02::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.1",
            "::ffff:100.64.0.1",
            "64:ff9b::169.254.169.254",
        ];

        for addr in blocked {
            let ip: IpAddr = addr.parse().expect("valid IP literal");
            assert!(is_private_ip(ip), "expected {addr} to be blocked");
        }
    }

    #[test]
    fn allows_public_global_ips() {
        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "185.199.108.133",
            "172.15.255.255",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "2606:50c0:8000::154",
            "::ffff:185.199.108.133",
        ];

        for addr in allowed {
            let ip: IpAddr = addr.parse().expect("valid IP literal");
            assert!(!is_private_ip(ip), "expected {addr} to be allowed");
        }
    }

    #[test]
    fn validates_scheme_and_allowlist() {
        let allowlist = vec!["raw.githubusercontent.com".to_string()];

        // Valid HTTPS on allowed host
        assert!(
            validate_url(
                "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/img.png",
                &allowlist,
                false
            )
            .is_ok()
        );

        // HTTP rejected when allow_private_ips is false
        assert!(matches!(
            validate_url(
                "http://raw.githubusercontent.com/sap-tutorials/Tutorials/master/img.png",
                &allowlist,
                false
            ),
            Err(ImgCdnError::SsrfBlocked(_))
        ));

        // Disallowed host rejected
        assert!(matches!(
            validate_url("https://evil.example.com/img.png", &allowlist, false),
            Err(ImgCdnError::SsrfBlocked(_))
        ));

        // Embedded credentials rejected
        assert!(matches!(
            validate_url(
                "https://user:pass@raw.githubusercontent.com/img.png",
                &allowlist,
                false
            ),
            Err(ImgCdnError::SsrfBlocked(_))
        ));

        // Even if a private IP were placed in allowlist, private IP check still rejects it
        let ip_allowlist = vec!["169.254.169.254".to_string()];
        assert!(matches!(
            validate_url(
                "https://169.254.169.254/latest/meta-data/",
                &ip_allowlist,
                false
            ),
            Err(ImgCdnError::SsrfBlocked(_))
        ));
    }

    #[tokio::test]
    async fn verify_dns_rejects_localhost_resolution() {
        let allowlist = vec!["localhost".to_string()];
        let url = validate_url("https://localhost/test.png", &allowlist, false).unwrap();
        let res = verify_dns(&url, false).await;
        assert!(
            matches!(res, Err(ImgCdnError::SsrfBlocked(_))),
            "localhost must resolve to loopback and be rejected, got: {res:?}"
        );
    }
}
