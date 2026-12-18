//! SSRF-hardened JWKS & OIDC discovery fetcher and `moka` cache.

use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{Jwk, JwkSet, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey};
use moka::future::Cache;
use reqwest::Client;
use reqwest::redirect::Policy;
use sap_btp_env::ensure_rustls_ring_provider;
use serde::Deserialize;
use tracing::{debug, warn};
use url::Url;

use crate::error::{Result, XssecError};

/// Default TTL for cached JWKS key sets and OIDC discovery metadata (15 minutes).
pub const DEFAULT_JWKS_TTL: Duration = Duration::from_secs(15 * 60);

/// Default minimum cooldown between forced JWKS refreshes triggered by an unknown `kid`.
pub const DEFAULT_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

/// Default HTTP timeout for JWKS and OIDC discovery calls.
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct CachedJwks {
    set: JwkSet,
    fetched_at: Instant,
}

#[derive(Debug, Deserialize)]
struct OidcDiscoveryDocument {
    jwks_uri: String,
}

/// Thread-safe JWKS & OIDC discovery cache with strict SSRF validation and refresh cooldown.
#[derive(Clone, Debug)]
pub(crate) struct JwksCache {
    http: Client,
    jwks: Cache<String, Arc<CachedJwks>>,
    oidc: Cache<String, String>,
    refresh_cooldown: Duration,
}

impl JwksCache {
    pub(crate) fn new(ttl: Duration, refresh_cooldown: Duration) -> Result<Self> {
        ensure_rustls_ring_provider();
        let http = Client::builder()
            .use_rustls_tls()
            .timeout(DEFAULT_HTTP_TIMEOUT)
            // Never follow HTTP redirects for JWKS / OIDC fetches to prevent SSRF redirect bypasses.
            .redirect(Policy::none())
            .build()
            .map_err(|e| XssecError::Config(format!("failed to build JWKS HTTP client: {e}")))?;

        let jwks = Cache::builder().max_capacity(256).time_to_live(ttl).build();
        let oidc = Cache::builder().max_capacity(256).time_to_live(ttl).build();

        Ok(Self {
            http,
            jwks,
            oidc,
            refresh_cooldown,
        })
    }

    /// Resolve and SSRF-validate the `jwks_uri` for an IAS issuer via
    /// `{issuer}/.well-known/openid-configuration`, caching the result in `moka`.
    pub(crate) async fn resolve_ias_jwks_uri(
        &self,
        issuer_url: &Url,
        trusted_domains: &[String],
        allow_insecure_http: bool,
    ) -> Result<Url> {
        let issuer_key = issuer_url.as_str().trim_end_matches('/').to_string();

        if let Some(cached_uri) = self.oidc.get(&issuer_key).await {
            return validate_ias_jwks_uri(&cached_uri, trusted_domains, allow_insecure_http);
        }

        let discovery_raw = format!("{issuer_key}/.well-known/openid-configuration");
        let discovery_url = Url::parse(&discovery_raw).map_err(|e| {
            XssecError::Unauthorized(format!("invalid OIDC discovery URL '{discovery_raw}': {e}"))
        })?;

        debug!(url = %discovery_url, "fetching IAS OIDC discovery document");
        let resp = self
            .http
            .get(discovery_url.clone())
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| {
                XssecError::JwksFetch(format!(
                    "OIDC discovery request to {discovery_url} failed: {e}"
                ))
            })?;

        let status = resp.status();
        if !status.is_success() {
            return Err(XssecError::JwksFetch(format!(
                "OIDC discovery endpoint {discovery_url} returned HTTP {status}"
            )));
        }

        let doc: OidcDiscoveryDocument = resp.json().await.map_err(|e| {
            XssecError::JwksFetch(format!(
                "invalid OIDC discovery JSON from {discovery_url}: {e}"
            ))
        })?;

        let validated_uri =
            validate_ias_jwks_uri(&doc.jwks_uri, trusted_domains, allow_insecure_http)?;
        self.oidc
            .insert(issuer_key, validated_uri.as_str().to_string())
            .await;
        Ok(validated_uri)
    }

    /// Retrieve a [`DecodingKey`] for `(jwks_url, kid, alg)` from cache, refreshing once
    /// if `kid` is unknown and the refresh cooldown has elapsed.
    pub(crate) async fn get_decoding_key(
        &self,
        jwks_url: &Url,
        kid: Option<&str>,
        alg: Algorithm,
    ) -> Result<DecodingKey> {
        let cache_key = jwks_url.as_str().to_string();

        if let Some(cached) = self.jwks.get(&cache_key).await {
            if let Some(key) = select_decoding_key(&cached.set, kid, alg)? {
                return Ok(key);
            }

            if cached.fetched_at.elapsed() >= self.refresh_cooldown {
                debug!(
                    url = %jwks_url,
                    kid = ?kid,
                    "unknown kid in cached JWKS; refreshing key set"
                );
                let fresh = self.fetch_jwks(jwks_url).await?;
                let found = select_decoding_key(&fresh.set, kid, alg)?;
                self.jwks.insert(cache_key, fresh).await;
                if let Some(key) = found {
                    return Ok(key);
                }
            } else {
                warn!(
                    url = %jwks_url,
                    kid = ?kid,
                    "unknown kid in cached JWKS; skipping refresh due to cooldown"
                );
            }

            return Err(XssecError::Unauthorized(format!(
                "signing key not found in JWKS (kid={kid:?})"
            )));
        }

        let fresh = self.fetch_jwks(jwks_url).await?;
        let found = select_decoding_key(&fresh.set, kid, alg)?;
        self.jwks.insert(cache_key, fresh).await;

        found.ok_or_else(|| {
            XssecError::Unauthorized(format!("signing key not found in JWKS (kid={kid:?})"))
        })
    }

    async fn fetch_jwks(&self, jwks_url: &Url) -> Result<Arc<CachedJwks>> {
        debug!(url = %jwks_url, "fetching JWKS");
        let resp = self
            .http
            .get(jwks_url.clone())
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| {
                XssecError::JwksFetch(format!("JWKS request to {jwks_url} failed: {e}"))
            })?;

        let status = resp.status();
        if !status.is_success() {
            return Err(XssecError::JwksFetch(format!(
                "JWKS endpoint {jwks_url} returned HTTP {status}"
            )));
        }

        let set: JwkSet = resp.json().await.map_err(|e| {
            XssecError::JwksFetch(format!("invalid JWKS JSON from {jwks_url}: {e}"))
        })?;

        Ok(Arc::new(CachedJwks {
            set,
            fetched_at: Instant::now(),
        }))
    }
}

/// Validate that `url`'s host matches `domain` (exact match or subdomain `.{domain}`).
pub(crate) fn host_matches_domain(url: &Url, domain: &str) -> bool {
    let domain = domain.trim().trim_start_matches('.').to_ascii_lowercase();
    if domain.is_empty()
        || domain.ends_with('.')
        || domain.contains('/')
        || domain.contains(char::is_whitespace)
    {
        return false;
    }

    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    if host.is_empty() || host.ends_with('.') {
        return false;
    }

    if domain.contains(':') {
        return url
            .port()
            .is_some_and(|port| format!("{host}:{port}") == domain);
    }

    host == domain || host.ends_with(&format!(".{domain}"))
}

/// Parse and enforce scheme, userinfo, and path-traversal invariants on a URL string.
fn parse_and_validate_base_url(raw: &str, allow_insecure_http: bool, label: &str) -> Result<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(XssecError::Unauthorized(format!("empty {label} URL")));
    }

    // Reject path traversal sequences, backslashes, encoded slashes/dots, and control chars
    // before URL normalization could mask them.
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.chars().any(char::is_control)
        || lower.contains("..")
        || lower.contains('\\')
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return Err(XssecError::Unauthorized(format!(
            "suspicious {label} URL rejected: '{trimmed}'"
        )));
    }

    let url = Url::parse(trimmed)
        .map_err(|e| XssecError::Unauthorized(format!("invalid {label} URL '{trimmed}': {e}")))?;

    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" if allow_insecure_http => true,
        _ => false,
    };
    if !scheme_ok {
        return Err(XssecError::Unauthorized(format!(
            "disallowed {label} URL scheme '{}'",
            url.scheme()
        )));
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(XssecError::Unauthorized(format!(
            "{label} URL must not contain userinfo"
        )));
    }

    if url.host_str().is_none() {
        return Err(XssecError::Unauthorized(format!(
            "{label} URL missing host"
        )));
    }

    if let Some(segments) = url.path_segments() {
        for seg in segments {
            if seg == "." || seg == ".." {
                return Err(XssecError::Unauthorized(format!(
                    "{label} URL contains dot path segment"
                )));
            }
        }
    }

    Ok(url)
}

/// Strictly validate an XSUAA `jku` header URL against SSRF and forged-JWKS attacks.
///
/// Enforces:
/// - `https://` scheme (or `http://` only when `allow_insecure_http` is `true`)
/// - No userinfo, query string, fragment, or `..` / encoded traversal
/// - Host equals `{uaa_domain}` or ends with `.{uaa_domain}`
/// - Path ends with `/token_keys`
pub(crate) fn validate_xsuaa_jku(
    raw_jku: &str,
    uaa_domain: &str,
    allow_insecure_http: bool,
) -> Result<Url> {
    let url = parse_and_validate_base_url(raw_jku, allow_insecure_http, "jku")?;

    if url.query().is_some() || url.fragment().is_some() {
        return Err(XssecError::Unauthorized(format!(
            "XSUAA jku must not contain query or fragment: '{raw_jku}'"
        )));
    }

    let path = url.path();
    if !(path == "/token_keys" || path.ends_with("/token_keys")) {
        return Err(XssecError::Unauthorized(format!(
            "XSUAA jku path must end with '/token_keys': '{raw_jku}'"
        )));
    }

    if !host_matches_domain(&url, uaa_domain) {
        return Err(XssecError::Unauthorized(format!(
            "XSUAA jku host '{}' is not within trusted uaadomain '{uaa_domain}'",
            url.host_str().unwrap_or_default()
        )));
    }

    Ok(url)
}

/// Strictly validate an IAS `iss` claim URL against configured trusted domains.
pub(crate) fn validate_ias_issuer(
    raw_iss: &str,
    trusted_domains: &[String],
    allow_insecure_http: bool,
) -> Result<Url> {
    let url = parse_and_validate_base_url(raw_iss, allow_insecure_http, "iss")?;

    if url.query().is_some() || url.fragment().is_some() {
        return Err(XssecError::Unauthorized(format!(
            "IAS issuer must not contain query or fragment: '{raw_iss}'"
        )));
    }

    if !trusted_domains
        .iter()
        .any(|domain| host_matches_domain(&url, domain))
    {
        return Err(XssecError::Unauthorized(format!(
            "IAS issuer host '{}' is not in trusted domains",
            url.host_str().unwrap_or_default()
        )));
    }

    Ok(url)
}

/// Strictly validate an IAS `jwks_uri` returned by OIDC discovery against trusted domains.
pub(crate) fn validate_ias_jwks_uri(
    raw_uri: &str,
    trusted_domains: &[String],
    allow_insecure_http: bool,
) -> Result<Url> {
    let url = parse_and_validate_base_url(raw_uri, allow_insecure_http, "jwks_uri")?;

    if !trusted_domains
        .iter()
        .any(|domain| host_matches_domain(&url, domain))
    {
        return Err(XssecError::Unauthorized(format!(
            "IAS jwks_uri host '{}' is not in trusted domains",
            url.host_str().unwrap_or_default()
        )));
    }

    Ok(url)
}

/// Parse a static XSUAA `verificationkey` (PEM or raw base64 SPKI) into a [`DecodingKey`].
pub(crate) fn decoding_key_from_pem(raw_key: &str, alg: Algorithm) -> Result<DecodingKey> {
    let trimmed = raw_key.trim().replace("\\n", "\n");
    let pem = if trimmed.contains("-----BEGIN ") {
        trimmed
    } else {
        format!("-----BEGIN PUBLIC KEY-----\n{trimmed}\n-----END PUBLIC KEY-----\n")
    };

    let key = match alg {
        Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 | Algorithm::PS256 => {
            DecodingKey::from_rsa_pem(pem.as_bytes())
        }
        Algorithm::ES256 | Algorithm::ES384 => DecodingKey::from_ec_pem(pem.as_bytes()),
        other => {
            return Err(XssecError::Unauthorized(format!(
                "unsupported JWT signing algorithm: {other:?}"
            )));
        }
    };

    key.map_err(|e| {
        XssecError::Unauthorized(format!("failed to parse XSUAA verificationkey PEM: {e}"))
    })
}

fn select_decoding_key(
    set: &JwkSet,
    kid: Option<&str>,
    alg: Algorithm,
) -> Result<Option<DecodingKey>> {
    let selected: Option<&Jwk> = match kid {
        Some(wanted_kid) => set
            .keys
            .iter()
            .find(|k| is_signing_jwk(k) && k.common.key_id.as_deref() == Some(wanted_kid)),
        None => {
            let sig_keys: Vec<&Jwk> = set.keys.iter().filter(|k| is_signing_jwk(k)).collect();
            if sig_keys.len() == 1 {
                Some(sig_keys[0])
            } else {
                sig_keys
                    .into_iter()
                    .find(|k| jwk_compatible_with_alg(k, alg))
            }
        }
    };

    match selected {
        Some(jwk) => {
            if !jwk_compatible_with_alg(jwk, alg) {
                return Err(XssecError::Unauthorized(format!(
                    "JWK key type is incompatible with token algorithm {alg:?}"
                )));
            }
            let key = DecodingKey::from_jwk(jwk)
                .map_err(|e| XssecError::Unauthorized(format!("invalid JWK key material: {e}")))?;
            Ok(Some(key))
        }
        None => Ok(None),
    }
}

fn is_signing_jwk(jwk: &Jwk) -> bool {
    match &jwk.common.public_key_use {
        None | Some(PublicKeyUse::Signature) => true,
        Some(_) => false,
    }
}

fn jwk_compatible_with_alg(jwk: &Jwk, alg: Algorithm) -> bool {
    use jsonwebtoken::jwk::AlgorithmParameters;
    matches!(
        (&jwk.algorithm, alg),
        (
            AlgorithmParameters::RSA(_),
            Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 | Algorithm::PS256,
        ) | (
            AlgorithmParameters::EllipticCurve(_),
            Algorithm::ES256 | Algorithm::ES384,
        )
    )
}
