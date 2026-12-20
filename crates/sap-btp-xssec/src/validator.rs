//! Core JWT validator supporting XSUAA, IAS (SAP Cloud Identity Services), and Hybrid mode.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use sap_btp_env::{BtpEnvironment, EnvError, IasCredentials, XsuaaCredentials};
use serde::Deserialize;
use serde_json::Value;
use tracing::debug;
use url::Url;

use crate::error::{Result, XssecError};
use crate::jwks::{
    DEFAULT_JWKS_TTL, DEFAULT_REFRESH_COOLDOWN, JwksCache, decoding_key_from_pem,
    host_matches_domain, validate_ias_issuer, validate_xsuaa_jku,
};
use crate::principal::{AuthProvider, AuthenticatedPrincipal};

/// Asymmetric JWT algorithms permitted for SAP BTP XSUAA / IAS verification.
/// Symmetric (`HS*`) and `none` algorithms are strictly forbidden.
const ALLOWED_ALGORITHMS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::PS256,
];

/// Default clock skew leeway for `exp` / `nbf` verification (in seconds).
const DEFAULT_LEEWAY_SECS: u64 = 60;

#[derive(Debug, Clone)]
struct XsuaaConfig {
    uaa_domain: Option<String>,
    xsappname: Option<String>,
    client_id: Option<String>,
    verification_key: Option<String>,
}

impl XsuaaConfig {
    fn from_credentials(creds: XsuaaCredentials) -> Result<Self> {
        let uaa_domain = if !creds.uaadomain.trim().is_empty() {
            Some(creds.uaadomain.trim().to_string())
        } else if !creds.url.trim().is_empty() {
            Url::parse(creds.url.trim())
                .ok()
                .and_then(|u| u.host_str().map(ToString::to_string))
        } else {
            None
        };

        let verification_key = creds
            .verificationkey
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());

        if uaa_domain.is_none() && verification_key.is_none() {
            return Err(XssecError::Config(
                "XSUAA credentials must provide at least 'uaadomain' (or 'url') or 'verificationkey'"
                    .into(),
            ));
        }

        Ok(Self {
            uaa_domain,
            xsappname: (!creds.xsappname.trim().is_empty())
                .then(|| creds.xsappname.trim().to_string()),
            client_id: (!creds.clientid.trim().is_empty())
                .then(|| creds.clientid.trim().to_string()),
            verification_key,
        })
    }
}

#[derive(Debug, Clone)]
struct IasConfig {
    trusted_domains: Vec<String>,
    client_id: Option<String>,
}

impl IasConfig {
    fn from_credentials(creds: IasCredentials) -> Result<Self> {
        let mut trusted_domains = Vec::new();
        if !creds.url.trim().is_empty() {
            let parsed = Url::parse(creds.url.trim())
                .map_err(|e| XssecError::Config(format!("invalid IAS url '{}': {e}", creds.url)))?;
            if let Some(host) = parsed.host_str() {
                trusted_domains.push(host.to_ascii_lowercase());
            }
        }
        for domain in creds.domains {
            let cleaned = domain.trim().trim_start_matches('.').to_ascii_lowercase();
            if !cleaned.is_empty() && !trusted_domains.contains(&cleaned) {
                trusted_domains.push(cleaned);
            }
        }

        if trusted_domains.is_empty() {
            return Err(XssecError::Config(
                "IAS credentials must provide a valid 'url' or at least one trusted domain".into(),
            ));
        }

        Ok(Self {
            trusted_domains,
            client_id: (!creds.clientid.trim().is_empty())
                .then(|| creds.clientid.trim().to_string()),
        })
    }
}

#[derive(Debug)]
struct ValidatorInner {
    xsuaa: Option<XsuaaConfig>,
    ias: Option<IasConfig>,
    jwks: JwksCache,
    allow_insecure_http: bool,
    leeway_secs: u64,
}

/// Thread-safe, `Clone`, `Arc`-backed JWT validator supporting XSUAA, IAS, and Hybrid modes.
#[derive(Clone, Debug)]
pub struct JwtValidator {
    inner: Arc<ValidatorInner>,
}

impl JwtValidator {
    /// Construct a validator configured for XSUAA tokens only.
    pub fn from_xsuaa(creds: XsuaaCredentials) -> Result<Self> {
        Self::hybrid(Some(creds), None)
    }

    /// Construct a validator configured for SAP Cloud Identity Services (IAS) tokens only.
    pub fn from_ias(creds: IasCredentials) -> Result<Self> {
        Self::hybrid(None, Some(creds))
    }

    /// Construct a validator supporting XSUAA, IAS, or **Hybrid XSUAA + IAS** tokens.
    ///
    /// Returns [`XssecError::Config`] if both `xsuaa` and `ias` are `None`.
    pub fn hybrid(xsuaa: Option<XsuaaCredentials>, ias: Option<IasCredentials>) -> Result<Self> {
        if xsuaa.is_none() && ias.is_none() {
            return Err(XssecError::Config(
                "at least one of XSUAA or IAS credentials must be configured".into(),
            ));
        }

        let xsuaa_cfg = xsuaa.map(XsuaaConfig::from_credentials).transpose()?;
        let ias_cfg = ias.map(IasConfig::from_credentials).transpose()?;
        let jwks = JwksCache::new(DEFAULT_JWKS_TTL, DEFAULT_REFRESH_COOLDOWN)?;

        Ok(Self {
            inner: Arc::new(ValidatorInner {
                xsuaa: xsuaa_cfg,
                ias: ias_cfg,
                jwks,
                allow_insecure_http: false,
                leeway_secs: DEFAULT_LEEWAY_SECS,
            }),
        })
    }

    /// Detect and configure XSUAA, IAS, or Hybrid XSUAA + IAS validation from [`BtpEnvironment`].
    pub fn from_env(env: &BtpEnvironment) -> Result<Self> {
        let xsuaa = match env.xsuaa() {
            Ok(creds) => Some(creds),
            Err(EnvError::ServiceNotFound(_)) => None,
            Err(err) => return Err(err.into()),
        };

        let ias = match env.ias() {
            Ok(creds) => Some(creds),
            Err(EnvError::ServiceNotFound(_)) => None,
            Err(err) => return Err(err.into()),
        };

        Self::hybrid(xsuaa, ias)
    }

    /// Allow `http://` (instead of requiring `https://`) for `jku`, `iss`, OIDC discovery,
    /// and `jwks_uri`.
    ///
    /// **Intended strictly for local unit tests** (e.g. `wiremock`). Host/domain and path
    /// checks remain strictly enforced even when enabled.
    #[must_use]
    pub fn with_allow_insecure_http(self, allow: bool) -> Self {
        let inner = ValidatorInner {
            xsuaa: self.inner.xsuaa.clone(),
            ias: self.inner.ias.clone(),
            jwks: self.inner.jwks.clone(),
            allow_insecure_http: allow,
            leeway_secs: self.inner.leeway_secs,
        };
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Override the `exp` / `nbf` clock-skew leeway in seconds (default: `60`).
    #[must_use]
    pub fn with_leeway(self, leeway_secs: u64) -> Self {
        let inner = ValidatorInner {
            xsuaa: self.inner.xsuaa.clone(),
            ias: self.inner.ias.clone(),
            jwks: self.inner.jwks.clone(),
            allow_insecure_http: self.inner.allow_insecure_http,
            leeway_secs,
        };
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Override JWKS / OIDC cache TTL and unknown-`kid` refresh cooldown.
    pub fn with_cache_timings(self, ttl: Duration, refresh_cooldown: Duration) -> Result<Self> {
        let jwks = JwksCache::new(ttl, refresh_cooldown)?;
        let inner = ValidatorInner {
            xsuaa: self.inner.xsuaa.clone(),
            ias: self.inner.ias.clone(),
            jwks,
            allow_insecure_http: self.inner.allow_insecure_http,
            leeway_secs: self.inner.leeway_secs,
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Validate a raw JWT (without the `"Bearer "` prefix) and return the
    /// [`AuthenticatedPrincipal`].
    pub async fn validate(&self, token: &str) -> Result<AuthenticatedPrincipal> {
        let token = token.trim();
        if token.is_empty() {
            return Err(XssecError::Unauthorized("empty bearer token".into()));
        }

        // 1. Parse header and enforce allowed asymmetric algorithms BEFORE any network call.
        let header = decode_header(token)
            .map_err(|e| XssecError::Unauthorized(format!("malformed JWT header: {e}")))?;

        if !ALLOWED_ALGORITHMS.contains(&header.alg) {
            return Err(XssecError::Unauthorized(format!(
                "disallowed JWT algorithm: {:?}",
                header.alg
            )));
        }

        // 2. Peek unverified claims (only `iss` / `ias_iss` for provider routing).
        let unverified = peek_unverified_claims(token)?;

        // 3. Determine provider (XSUAA vs IAS) and validate.
        let provider = self.select_provider(header.jku.as_deref(), unverified.iss.as_deref())?;
        debug!(provider = %provider, alg = ?header.alg, kid = ?header.kid, "validating JWT");

        match provider {
            AuthProvider::Xsuaa => self.validate_xsuaa(token, &header).await,
            AuthProvider::Ias => {
                self.validate_ias(token, &header, unverified.iss.as_deref())
                    .await
            }
        }
    }

    /// Validate an HTTP `Authorization` header value (`"Bearer <jwt>"`).
    pub async fn validate_authorization_header(
        &self,
        header_value: &str,
    ) -> Result<AuthenticatedPrincipal> {
        let token = extract_bearer_token(header_value)?;
        self.validate(token).await
    }

    fn select_provider(&self, jku: Option<&str>, iss: Option<&str>) -> Result<AuthProvider> {
        match (&self.inner.xsuaa, &self.inner.ias) {
            (Some(_), None) => Ok(AuthProvider::Xsuaa),
            (None, Some(_)) => Ok(AuthProvider::Ias),
            (Some(xsuaa), Some(ias)) => {
                // If `jku` is present and looks like XSUAA (`/token_keys` or matching uaadomain),
                // route to XSUAA (which performs full strict SSRF validation).
                if let Some(raw_jku) = jku {
                    if let Ok(parsed) = Url::parse(raw_jku) {
                        if let Some(domain) = xsuaa.uaa_domain.as_deref()
                            && host_matches_domain(&parsed, domain)
                        {
                            return Ok(AuthProvider::Xsuaa);
                        }
                        if ias
                            .trusted_domains
                            .iter()
                            .any(|d| host_matches_domain(&parsed, d))
                        {
                            return Ok(AuthProvider::Ias);
                        }
                    }
                    // Untrusted `jku` in hybrid mode: reject immediately before any network I/O.
                    return Err(XssecError::Unauthorized(format!(
                        "token jku '{raw_jku}' does not match configured XSUAA or IAS domains"
                    )));
                }

                // Without `jku`, inspect `iss` host against IAS and XSUAA trusted domains.
                if let Some(raw_iss) = iss
                    && let Ok(parsed_iss) = Url::parse(raw_iss)
                {
                    let matches_xsuaa = xsuaa
                        .uaa_domain
                        .as_deref()
                        .is_some_and(|d| host_matches_domain(&parsed_iss, d));
                    let matches_ias = ias
                        .trusted_domains
                        .iter()
                        .any(|d| host_matches_domain(&parsed_iss, d));

                    if matches_ias && !matches_xsuaa {
                        return Ok(AuthProvider::Ias);
                    }
                    if matches_xsuaa && !matches_ias {
                        return Ok(AuthProvider::Xsuaa);
                    }
                    if matches_ias && matches_xsuaa {
                        // Both share a host (e.g. local wiremock on 127.0.0.1);
                        // XSUAA tokens without `jku` only work if static verificationkey is set,
                        // whereas IAS tokens use OIDC discovery on `iss`.
                        if xsuaa.verification_key.is_some()
                            && parsed_iss.path().ends_with("/oauth/token")
                        {
                            return Ok(AuthProvider::Xsuaa);
                        }
                        return Ok(AuthProvider::Ias);
                    }
                }

                Err(XssecError::Unauthorized(
                    "token issuer does not match configured XSUAA or IAS domains".into(),
                ))
            }
            (None, None) => Err(XssecError::Config(
                "validator has neither XSUAA nor IAS configured".into(),
            )),
        }
    }

    async fn validate_xsuaa(
        &self,
        token: &str,
        header: &jsonwebtoken::Header,
    ) -> Result<AuthenticatedPrincipal> {
        let cfg = self
            .inner
            .xsuaa
            .as_ref()
            .ok_or_else(|| XssecError::Config("XSUAA validation not configured".into()))?;

        let decoding_key: DecodingKey = if let Some(raw_jku) = header.jku.as_deref() {
            let uaa_domain = cfg.uaa_domain.as_deref().ok_or_else(|| {
                XssecError::Unauthorized(
                    "XSUAA token specifies jku but no uaadomain is configured".into(),
                )
            })?;
            let jku_url = validate_xsuaa_jku(raw_jku, uaa_domain, self.inner.allow_insecure_http)?;
            self.inner
                .jwks
                .get_decoding_key(&jku_url, header.kid.as_deref(), header.alg)
                .await?
        } else if let Some(pem) = cfg.verification_key.as_deref() {
            decoding_key_from_pem(pem, header.alg)?
        } else {
            return Err(XssecError::Unauthorized(
                "XSUAA token missing jku header and no static verificationkey is configured".into(),
            ));
        };

        let claims = self.decode_verified_claims(token, &decoding_key, header.alg)?;

        // Defense-in-depth: if `uaadomain` is configured and `iss` is present, verify `iss` host.
        if let Some(uaa_domain) = cfg.uaa_domain.as_deref()
            && !claims.iss.is_empty()
        {
            let iss_url = Url::parse(&claims.iss).map_err(|e| {
                XssecError::Unauthorized(format!("invalid XSUAA iss '{}': {e}", claims.iss))
            })?;
            if !host_matches_domain(&iss_url, uaa_domain) {
                return Err(XssecError::Unauthorized(format!(
                    "XSUAA issuer host '{}' does not match uaadomain '{uaa_domain}'",
                    iss_url.host_str().unwrap_or_default()
                )));
            }
        }

        // Verify audience (`aud` / `cid`) against configured `xsappname` or `clientid`.
        verify_xsuaa_audience(&claims, cfg.xsappname.as_deref(), cfg.client_id.as_deref())?;

        Ok(AuthenticatedPrincipal {
            provider: AuthProvider::Xsuaa,
            subject: claims.sub,
            user_uuid: claims.user_uuid,
            user_name: claims.user_name.or(claims.preferred_username),
            email: claims.email,
            given_name: claims.given_name.or(claims.first_name),
            family_name: claims.family_name.or(claims.last_name),
            origin: claims.origin,
            zone_uuid: claims.zid.or(claims.app_tid),
            client_id: claims.cid.or(claims.azp),
            issuer: claims.iss,
            scopes: claims.scope,
            xsappname: cfg.xsappname.clone(),
        })
    }

    async fn validate_ias(
        &self,
        token: &str,
        header: &jsonwebtoken::Header,
        unverified_iss: Option<&str>,
    ) -> Result<AuthenticatedPrincipal> {
        let cfg = self
            .inner
            .ias
            .as_ref()
            .ok_or_else(|| XssecError::Config("IAS validation not configured".into()))?;

        let raw_iss = unverified_iss
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| XssecError::Unauthorized("IAS token missing 'iss' claim".into()))?;

        let issuer_url = validate_ias_issuer(
            raw_iss,
            &cfg.trusted_domains,
            self.inner.allow_insecure_http,
        )?;

        let jwks_url = self
            .inner
            .jwks
            .resolve_ias_jwks_uri(
                &issuer_url,
                &cfg.trusted_domains,
                self.inner.allow_insecure_http,
            )
            .await?;

        let decoding_key = self
            .inner
            .jwks
            .get_decoding_key(&jwks_url, header.kid.as_deref(), header.alg)
            .await?;

        let claims = self.decode_verified_claims(token, &decoding_key, header.alg)?;

        // Ensure signed `iss` matches the unverified `iss` we discovered JWKS from.
        if claims.iss.trim() != raw_iss.trim() {
            return Err(XssecError::Unauthorized(
                "signed IAS 'iss' claim mismatch".into(),
            ));
        }

        // Verify audience (`aud` / `azp` / `cid`) against configured IAS `clientid`.
        verify_ias_audience(&claims, cfg.client_id.as_deref())?;

        let origin = claims
            .ias_iss
            .or(claims.origin)
            .or_else(|| (!claims.iss.is_empty()).then(|| claims.iss.clone()));

        Ok(AuthenticatedPrincipal {
            provider: AuthProvider::Ias,
            subject: claims.sub,
            user_uuid: claims.user_uuid.or(claims.scim_id),
            user_name: claims.user_name.or(claims.preferred_username),
            email: claims.email,
            given_name: claims.given_name.or(claims.first_name),
            family_name: claims.family_name.or(claims.last_name),
            origin,
            zone_uuid: claims.app_tid.or(claims.zid),
            client_id: claims.azp.or(claims.cid),
            issuer: claims.iss,
            scopes: claims.scope,
            xsappname: self.inner.xsuaa.as_ref().and_then(|x| x.xsappname.clone()),
        })
    }

    fn decode_verified_claims(
        &self,
        token: &str,
        key: &DecodingKey,
        alg: Algorithm,
    ) -> Result<JwtClaims> {
        let mut validation = Validation::new(alg);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        // Audience is verified explicitly below so both XSUAA (`aud` + `cid` + `xsappname`)
        // and IAS (`aud` + `azp`) rules are enforced accurately.
        validation.validate_aud = false;
        validation.leeway = self.inner.leeway_secs;
        validation.set_required_spec_claims(&["exp", "sub"]);

        let data = decode::<JwtClaims>(token, key, &validation)
            .map_err(|e| XssecError::Unauthorized(format!("JWT verification failed: {e}")))?;
        Ok(data.claims)
    }
}

/// Extract the raw token from an HTTP `Authorization: Bearer <token>` header value.
pub fn extract_bearer_token(header_value: &str) -> Result<&str> {
    let trimmed = header_value.trim();
    let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace) else {
        return Err(XssecError::Unauthorized(
            "Authorization header must use Bearer scheme".into(),
        ));
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(XssecError::Unauthorized(format!(
            "unsupported Authorization scheme '{scheme}'"
        )));
    }
    let token = rest.trim();
    if token.is_empty() {
        return Err(XssecError::Unauthorized("empty Bearer token".into()));
    }
    Ok(token)
}

#[derive(Debug, Deserialize)]
struct UnverifiedPeek {
    #[serde(default)]
    iss: Option<String>,
}

fn peek_unverified_claims(token: &str) -> Result<UnverifiedPeek> {
    let mut parts = token.split('.');
    let _header = parts
        .next()
        .ok_or_else(|| XssecError::Unauthorized("malformed JWT".into()))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| XssecError::Unauthorized("malformed JWT: missing payload".into()))?;
    let _sig = parts
        .next()
        .ok_or_else(|| XssecError::Unauthorized("malformed JWT: missing signature".into()))?;
    if parts.next().is_some() {
        return Err(XssecError::Unauthorized(
            "malformed JWT: unexpected extra segments".into(),
        ));
    }

    let bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| XssecError::Unauthorized(format!("invalid JWT payload base64url: {e}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| XssecError::Unauthorized(format!("invalid JWT payload JSON: {e}")))
}

#[derive(Debug, Deserialize)]
struct JwtClaims {
    sub: String,
    #[serde(default)]
    iss: String,
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    aud: Vec<String>,
    #[serde(default)]
    cid: Option<String>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    user_uuid: Option<String>,
    #[serde(default)]
    scim_id: Option<String>,
    #[serde(default)]
    user_name: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    given_name: Option<String>,
    #[serde(default)]
    first_name: Option<String>,
    #[serde(default)]
    family_name: Option<String>,
    #[serde(default)]
    last_name: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    ias_iss: Option<String>,
    #[serde(default)]
    zid: Option<String>,
    #[serde(default)]
    app_tid: Option<String>,
    #[serde(default, deserialize_with = "deserialize_scopes")]
    scope: Vec<String>,
}

fn verify_xsuaa_audience(
    claims: &JwtClaims,
    xsappname: Option<&str>,
    client_id: Option<&str>,
) -> Result<()> {
    if xsappname.is_none() && client_id.is_none() {
        return Ok(());
    }

    let aud_matches = claims.aud.iter().any(|aud| {
        if let Some(app) = xsappname
            && (aud == app || aud.split_once('.').is_some_and(|(prefix, _)| prefix == app))
        {
            return true;
        }
        if let Some(cid) = client_id
            && aud == cid
        {
            return true;
        }
        false
    });

    let cid_matches = client_id.is_some_and(|cid| {
        claims.cid.as_deref() == Some(cid) || claims.azp.as_deref() == Some(cid)
    });

    if aud_matches || cid_matches {
        Ok(())
    } else {
        Err(XssecError::Unauthorized(
            "XSUAA token audience/client_id does not match bound xsappname or clientid".into(),
        ))
    }
}

fn verify_ias_audience(claims: &JwtClaims, client_id: Option<&str>) -> Result<()> {
    let Some(expected_cid) = client_id else {
        return Ok(());
    };

    if !claims.aud.is_empty() {
        if claims.aud.iter().any(|a| a == expected_cid) {
            return Ok(());
        }
        return Err(XssecError::Unauthorized(
            "IAS token 'aud' claim does not match configured clientid".into(),
        ));
    }

    if claims.azp.as_deref() == Some(expected_cid) || claims.cid.as_deref() == Some(expected_cid) {
        return Ok(());
    }

    Err(XssecError::Unauthorized(
        "IAS token missing matching 'aud'/'azp' claim for configured clientid".into(),
    ))
}

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(match val {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => vec![s],
        Some(Value::Array(arr)) => arr
            .into_iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect(),
        _ => Vec::new(),
    })
}

fn deserialize_scopes<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(match val {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => s.split_whitespace().map(ToString::to_string).collect(),
        Some(Value::Array(arr)) => arr
            .into_iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect(),
        _ => Vec::new(),
    })
}
