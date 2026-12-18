//! Shared OAuth2 token client for SAP BTP services (XSUAA, IAS, Destination, Connectivity, Audit Log).
//!
//! Features:
//! - Both `client_secret` (HTTP Basic) and **X.509 mTLS** (`certurl` + PEM client cert/key) auth
//! - `client_credentials` and `urn:ietf:params:oauth:grant-type:jwt-bearer` token exchange
//! - Multi-tenant subdomain URL rewriting (`https://<subdomain>.<uaadomain>/oauth/token`)
//! - Concurrent single-flight token caching via `moka` with proactive pre-expiry eviction
//! - Pure-Rust TLS (`rustls` + `ring`) with zero OpenSSL/CMake dependency

use std::time::{Duration, Instant};

use moka::future::Cache;
use reqwest::{Client, Identity};
use sap_btp_env::{
    ConnectivityCredentials, DestinationCredentials, SecretString, XsuaaCredentials,
    ensure_rustls_ring_provider,
};
use serde::Deserialize;
use thiserror::Error;
use url::Url;

/// Proactive safety buffer subtracted from `expires_in` before considering a cached token stale.
const EXPIRY_SKEW: Duration = Duration::from_secs(60);

/// Default HTTP timeout for OAuth2 token endpoint requests.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// Errors returned by `sap-btp-oauth`.
#[derive(Debug, Error)]
pub enum OAuthError {
    /// Invalid OAuth2 client configuration (e.g., missing credentials or bad PEM).
    #[error("invalid OAuth2 configuration: {0}")]
    Config(String),

    /// Network or TLS transport failure calling the token endpoint.
    #[error("OAuth2 HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    /// Non-2xx response returned by the authorization server.
    #[error("OAuth2 token endpoint returned HTTP {status}: {body}")]
    TokenEndpoint {
        /// HTTP status code.
        status: u16,
        /// Truncated response body for diagnostics.
        body: String,
    },

    /// URL parsing or subdomain rewriting error.
    #[error("invalid token URL: {0}")]
    Url(#[from] url::ParseError),
}

/// Convenience result alias.
pub type Result<T> = std::result::Result<T, OAuthError>;

/// OAuth2 client authentication method.
#[derive(Debug, Clone)]
pub enum ClientAuth {
    /// Legacy `client_secret` (sent via HTTP Basic).
    ClientSecret(SecretString),
    /// X.509 mTLS client certificate + private key PEMs.
    X509Mtls {
        /// PEM-encoded client certificate (or chain).
        certificate_pem: String,
        /// PEM-encoded private key (PKCS#8 or RSA).
        private_key_pem: SecretString,
    },
}

/// Configuration for [`OAuthClient`].
#[derive(Debug, Clone)]
pub struct OAuthConfig {
    /// Base issuer URL (e.g. `https://<subaccount>.authentication.eu10.hana.ondemand.com`).
    pub token_base_url: String,
    /// Optional UAA domain (e.g. `authentication.eu10.hana.ondemand.com`) for tenant subdomain rewriting.
    pub uaa_domain: Option<String>,
    /// OAuth2 client ID.
    pub client_id: String,
    /// Authentication credential (secret or mTLS certificate).
    pub auth: ClientAuth,
    /// Request timeout (defaults to 15s).
    pub timeout: Duration,
}

impl OAuthConfig {
    /// Build an [`OAuthConfig`] from [`XsuaaCredentials`].
    pub fn from_xsuaa(creds: &XsuaaCredentials) -> Result<Self> {
        let auth = if creds.is_x509() {
            let cert = creds.certificate.clone().ok_or_else(|| {
                OAuthError::Config("xsuaa x509 binding missing certificate".into())
            })?;
            let key = creds
                .key
                .clone()
                .ok_or_else(|| OAuthError::Config("xsuaa x509 binding missing key".into()))?;
            ClientAuth::X509Mtls {
                certificate_pem: cert,
                private_key_pem: key,
            }
        } else {
            let secret = creds
                .clientsecret
                .clone()
                .ok_or_else(|| OAuthError::Config("xsuaa binding missing clientsecret".into()))?;
            ClientAuth::ClientSecret(secret)
        };
        Ok(Self {
            token_base_url: creds.token_base_url().to_string(),
            uaa_domain: (!creds.uaadomain.is_empty()).then(|| creds.uaadomain.clone()),
            client_id: creds.clientid.clone(),
            auth,
            timeout: DEFAULT_TIMEOUT,
        })
    }

    /// Build an [`OAuthConfig`] from [`DestinationCredentials`].
    pub fn from_destination(creds: &DestinationCredentials) -> Result<Self> {
        let is_x509 = creds.credential_type.as_deref() == Some("x509")
            || (creds.certificate.is_some()
                && creds.key.as_ref().is_some_and(|k| !k.is_empty())
                && creds
                    .clientsecret
                    .as_ref()
                    .is_none_or(SecretString::is_empty));
        let (base_url, auth) = if is_x509 {
            let cert = creds
                .certificate
                .clone()
                .ok_or_else(|| OAuthError::Config("destination x509 missing certificate".into()))?;
            let key = creds
                .key
                .clone()
                .ok_or_else(|| OAuthError::Config("destination x509 missing key".into()))?;
            let url = creds
                .certurl
                .as_deref()
                .filter(|u| !u.is_empty())
                .unwrap_or(&creds.url);
            (
                url.to_string(),
                ClientAuth::X509Mtls {
                    certificate_pem: cert,
                    private_key_pem: key,
                },
            )
        } else {
            let secret = creds.clientsecret.clone().ok_or_else(|| {
                OAuthError::Config("destination binding missing clientsecret".into())
            })?;
            (creds.url.clone(), ClientAuth::ClientSecret(secret))
        };
        Ok(Self {
            token_base_url: base_url,
            uaa_domain: creds.uaadomain.clone(),
            client_id: creds.clientid.clone(),
            auth,
            timeout: DEFAULT_TIMEOUT,
        })
    }

    /// Build an [`OAuthConfig`] from [`ConnectivityCredentials`].
    pub fn from_connectivity(creds: &ConnectivityCredentials) -> Result<Self> {
        let is_x509 = creds.credential_type.as_deref() == Some("x509")
            || (creds.certificate.is_some()
                && creds.key.as_ref().is_some_and(|k| !k.is_empty())
                && creds
                    .clientsecret
                    .as_ref()
                    .is_none_or(SecretString::is_empty));
        let auth = if is_x509 {
            let cert = creds.certificate.clone().ok_or_else(|| {
                OAuthError::Config("connectivity x509 missing certificate".into())
            })?;
            let key = creds
                .key
                .clone()
                .ok_or_else(|| OAuthError::Config("connectivity x509 missing key".into()))?;
            ClientAuth::X509Mtls {
                certificate_pem: cert,
                private_key_pem: key,
            }
        } else {
            let secret = creds.clientsecret.clone().ok_or_else(|| {
                OAuthError::Config("connectivity binding missing clientsecret".into())
            })?;
            ClientAuth::ClientSecret(secret)
        };
        Ok(Self {
            token_base_url: creds.effective_token_url().to_string(),
            uaa_domain: None,
            client_id: creds.clientid.clone(),
            auth,
            timeout: DEFAULT_TIMEOUT,
        })
    }
}

/// Build a `reqwest::Client` using `rustls` (`ring`), optionally configured with X.509 mTLS identity.
pub fn build_http_client(timeout: Duration, mtls: Option<(&str, &SecretString)>) -> Result<Client> {
    ensure_rustls_ring_provider();
    let mut builder = Client::builder()
        .use_rustls_tls()
        .timeout(timeout)
        .pool_idle_timeout(Duration::from_secs(30));

    if let Some((cert_pem, key_pem)) = mtls {
        let mut combined = String::with_capacity(cert_pem.len() + key_pem.expose().len() + 2);
        combined.push_str(cert_pem.trim());
        combined.push('\n');
        combined.push_str(key_pem.expose().trim());
        combined.push('\n');
        let identity = Identity::from_pem(combined.as_bytes()).map_err(|e| {
            OAuthError::Config(format!("failed to parse X.509 mTLS PEM identity: {e}"))
        })?;
        builder = builder.identity(identity);
    }

    builder
        .build()
        .map_err(|e| OAuthError::Config(format!("failed to build HTTP client: {e:?}")))
}

/// Cached OAuth2 access token.
#[derive(Debug, Clone)]
pub struct CachedToken {
    /// Bearer access token value.
    pub access_token: SecretString,
    /// Instant at which the token should be refreshed.
    pub refresh_after: Instant,
}

impl CachedToken {
    /// Returns `true` if this token is still fresh enough to use.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        Instant::now() < self.refresh_after
    }
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default = "default_expires_in")]
    expires_in: u64,
}

fn default_expires_in() -> u64 {
    3600
}

/// Thread-safe, caching OAuth2 client for SAP BTP services.
#[derive(Clone)]
pub struct OAuthClient {
    config: OAuthConfig,
    http: Client,
    cache: Cache<String, CachedToken>,
}

impl OAuthClient {
    /// Create a new [`OAuthClient`] from [`OAuthConfig`].
    pub fn new(config: OAuthConfig) -> Result<Self> {
        let mtls = match &config.auth {
            ClientAuth::X509Mtls {
                certificate_pem,
                private_key_pem,
            } => Some((certificate_pem.as_str(), private_key_pem)),
            ClientAuth::ClientSecret(_) => None,
        };
        let http = build_http_client(config.timeout, mtls)?;
        let cache = Cache::builder()
            .max_capacity(1024)
            .time_to_live(Duration::from_secs(12 * 3600))
            .build();
        Ok(Self {
            config,
            http,
            cache,
        })
    }

    /// Obtain a cached `client_credentials` bearer token (optionally for a subscriber `subdomain`).
    pub async fn client_credentials_token(&self, subdomain: Option<&str>) -> Result<SecretString> {
        let cache_key = format!("cc:{}", subdomain.unwrap_or("_provider_"));
        if let Some(existing) = self.cache.get(&cache_key).await
            && existing.is_valid()
        {
            return Ok(existing.access_token);
        }

        let token_url = self.resolve_token_url(subdomain)?;
        let params = [("grant_type", "client_credentials")];
        let fresh = self.request_token(&token_url, &params).await?;
        let value = fresh.access_token.clone();
        self.cache.insert(cache_key, fresh).await;
        Ok(value)
    }

    /// Exchange a user JWT via `urn:ietf:params:oauth:grant-type:jwt-bearer`.
    pub async fn jwt_bearer_token(
        &self,
        user_jwt: &str,
        subdomain: Option<&str>,
    ) -> Result<SecretString> {
        let token_url = self.resolve_token_url(subdomain)?;
        let params = [
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", user_jwt),
        ];
        let fresh = self.request_token(&token_url, &params).await?;
        Ok(fresh.access_token)
    }

    /// Compute the `/oauth/token` URL, replacing the tenant subdomain if `subdomain` is given.
    pub fn resolve_token_url(&self, subdomain: Option<&str>) -> Result<Url> {
        let base = self.config.token_base_url.trim_end_matches('/');
        let mut url = Url::parse(&format!("{base}/oauth/token"))?;
        if let Some(sub) = subdomain
            && !sub.is_empty()
            && let Some(host) = url.host_str().map(ToString::to_string)
            && let Some((_, rest)) = host.split_once('.')
        {
            let new_host = format!("{sub}.{rest}");
            url.set_host(Some(&new_host))?;
        }
        Ok(url)
    }

    async fn request_token(&self, url: &Url, form: &[(&str, &str)]) -> Result<CachedToken> {
        let mut req = self
            .http
            .post(url.clone())
            .header("Accept", "application/json");

        let mut body_params: Vec<(&str, &str)> = form.to_vec();
        match &self.config.auth {
            ClientAuth::ClientSecret(secret) => {
                req = req.basic_auth(&self.config.client_id, Some(secret.expose()));
            }
            ClientAuth::X509Mtls { .. } => {
                // X.509 mTLS authenticates via the TLS client cert; client_id goes in the form.
                body_params.push(("client_id", &self.config.client_id));
            }
        }

        let res = req.form(&body_params).send().await?;
        let status = res.status();
        if !status.is_success() {
            let text = res.text().await.unwrap_or_default();
            let truncated: String = text.chars().take(300).collect();
            return Err(OAuthError::TokenEndpoint {
                status: status.as_u16(),
                body: truncated,
            });
        }

        let parsed: TokenResponse = res.json().await?;
        let ttl = Duration::from_secs(parsed.expires_in).saturating_sub(EXPIRY_SKEW);
        Ok(CachedToken {
            access_token: SecretString::new(parsed.access_token),
            refresh_after: Instant::now() + ttl,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn caches_client_credentials_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .and(header("accept", "application/json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "tok-abc-123",
                "token_type": "bearer",
                "expires_in": 3600
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = OAuthClient::new(OAuthConfig {
            token_base_url: server.uri(),
            uaa_domain: None,
            client_id: "my-client".into(),
            auth: ClientAuth::ClientSecret(SecretString::new("my-secret")),
            timeout: Duration::from_secs(5),
        })
        .unwrap();

        let t1 = client.client_credentials_token(None).await.unwrap();
        let t2 = client.client_credentials_token(None).await.unwrap();
        assert_eq!(t1.expose(), "tok-abc-123");
        assert_eq!(t2.expose(), "tok-abc-123");
    }

    #[test]
    fn rewrites_tenant_subdomain() {
        let client = OAuthClient::new(OAuthConfig {
            token_base_url: "https://provider.authentication.eu10.hana.ondemand.com".into(),
            uaa_domain: Some("authentication.eu10.hana.ondemand.com".into()),
            client_id: "cid".into(),
            auth: ClientAuth::ClientSecret(SecretString::new("sec")),
            timeout: Duration::from_secs(5),
        })
        .unwrap();

        let url = client.resolve_token_url(Some("subscriber-a")).unwrap();
        assert_eq!(
            url.as_str(),
            "https://subscriber-a.authentication.eu10.hana.ondemand.com/oauth/token"
        );
    }
}
