//! Caching SAP BTP Destination Service client with MTA `destinations` fallback.

use std::sync::Arc;
use std::time::{Duration, Instant};

use moka::Expiry;
use moka::future::Cache;
use reqwest::{Client, StatusCode};
use sap_btp_env::{BtpEnvironment, DestinationCredentials, EnvError, MtaDestination};
use sap_btp_oauth::{OAuthClient, OAuthConfig, build_http_client};
use sha2::{Digest, Sha256};
use tracing::debug;
use url::Url;

use crate::error::{DestinationError, Result};
use crate::model::{Destination, DestinationServiceResponse};

/// Default HTTP timeout for Destination Service REST API requests.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum TTL for cached destinations (5 minutes per BTP best practices).
const DEFAULT_MAX_CACHE_TTL: Duration = Duration::from_secs(300);

/// Safety buffer subtracted from `authTokens[0].expires_in` when token lifetime exceeds 60s.
const EXPIRY_SKEW: Duration = Duration::from_secs(30);

/// Order in which [`DestinationClient`] checks destination sources.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ResolutionOrder {
    /// Check MTA `destinations` env var first, then fall back to BTP Destination Service REST API.
    #[default]
    MtaThenService,
    /// Check BTP Destination Service REST API first, then fall back to MTA `destinations` env var.
    ServiceThenMta,
    /// Resolve exclusively from the MTA `destinations` env var.
    MtaOnly,
    /// Resolve exclusively from the BTP Destination Service REST API.
    ServiceOnly,
}

/// Per-request resolution options for [`DestinationClient::get_with_options`].
#[derive(Debug, Clone, Default)]
pub struct DestinationOptions<'a> {
    /// Subscriber tenant subdomain for multi-tenant destination lookup.
    pub subdomain: Option<&'a str>,
    /// Caller JWT for `OAuth2JWTBearer` / `OAuth2SAMLBearerAssertion` / user token exchange.
    pub user_jwt: Option<&'a str>,
    /// When `true` and `user_jwt` is provided, exchange the user JWT via
    /// `urn:ietf:params:oauth:grant-type:jwt-bearer` instead of `client_credentials`.
    pub use_jwt_bearer: bool,
    /// Bypass the in-memory cache and fetch a fresh destination.
    pub skip_cache: bool,
}

impl<'a> DestinationOptions<'a> {
    /// Create default options (provider tenant, client credentials, cached).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolve the destination in the given subscriber tenant `subdomain`.
    #[must_use]
    pub fn with_subdomain(mut self, subdomain: &'a str) -> Self {
        self.subdomain = Some(subdomain);
        self
    }

    /// Attach a caller JWT and enable `jwt-bearer` token exchange with the Destination Service.
    #[must_use]
    pub fn with_user_jwt(mut self, user_jwt: &'a str) -> Self {
        self.user_jwt = Some(user_jwt);
        self.use_jwt_bearer = true;
        self
    }

    /// Explicitly control whether `user_jwt` is exchanged via `jwt-bearer` (`true`)
    /// or sent as `X-user-token` with a `client_credentials` token (`false`).
    #[must_use]
    pub fn with_jwt_bearer(mut self, enabled: bool) -> Self {
        self.use_jwt_bearer = enabled;
        self
    }

    /// Bypass the cache for this lookup.
    #[must_use]
    pub fn with_skip_cache(mut self, skip: bool) -> Self {
        self.skip_cache = skip;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    name: String,
    subdomain: Option<String>,
    user_hash: Option<[u8; 32]>,
}

impl CacheKey {
    fn new(name: &str, subdomain: Option<&str>, user_jwt: Option<&str>) -> Self {
        let user_hash: Option<[u8; 32]> = user_jwt
            .filter(|j| !j.is_empty())
            .map(|j| Sha256::digest(j.as_bytes()).into());
        Self {
            name: name.to_string(),
            subdomain: subdomain.filter(|s| !s.is_empty()).map(ToString::to_string),
            user_hash,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedDestination {
    destination: Destination,
    ttl: Duration,
    expires_at: Instant,
}

impl CachedDestination {
    fn is_valid(&self) -> bool {
        Instant::now() < self.expires_at
    }
}

struct DestinationExpiry;

impl Expiry<CacheKey, CachedDestination> for DestinationExpiry {
    fn expire_after_create(
        &self,
        _key: &CacheKey,
        value: &CachedDestination,
        _created_at: Instant,
    ) -> Option<Duration> {
        Some(value.ttl)
    }

    fn expire_after_update(
        &self,
        _key: &CacheKey,
        value: &CachedDestination,
        _updated_at: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(value.ttl)
    }
}

#[derive(Clone)]
struct DestinationServiceBackend {
    uri: String,
    oauth: OAuthClient,
    http: Client,
}

impl DestinationServiceBackend {
    fn from_credentials(creds: &DestinationCredentials, timeout: Duration) -> Result<Self> {
        if creds.uri.trim().is_empty() {
            return Err(DestinationError::Config(
                "destination service binding missing `uri`".into(),
            ));
        }
        let mut oauth_cfg = OAuthConfig::from_destination(creds)?;
        oauth_cfg.timeout = timeout;
        let oauth = OAuthClient::new(oauth_cfg)?;
        let http = build_http_client(timeout, None)?;
        Ok(Self {
            uri: creds.uri.clone(),
            oauth,
            http,
        })
    }

    fn destination_url(&self, name: &str) -> Result<Url> {
        let mut url = Url::parse(self.uri.trim_end_matches('/'))?;
        {
            let mut segments = url.path_segments_mut().map_err(|()| {
                DestinationError::Config("destination service URI cannot be a base URL".into())
            })?;
            segments.pop_if_empty();
            segments.push("destination-configuration");
            segments.push("v1");
            segments.push("destinations");
            segments.push(name);
        }
        Ok(url)
    }
}

/// Cloneable, `moka`-cached SAP BTP Destination resolver.
///
/// Resolves destinations from the MTA `destinations` environment variable and/or the
/// SAP BTP Destination Service REST API in a configurable [`ResolutionOrder`].
#[derive(Clone)]
pub struct DestinationClient {
    mta_destinations: Arc<Vec<MtaDestination>>,
    service: Option<DestinationServiceBackend>,
    resolution_order: ResolutionOrder,
    max_cache_ttl: Duration,
    cache: Cache<CacheKey, CachedDestination>,
}

impl DestinationClient {
    /// Build a [`DestinationClient`] from a loaded [`BtpEnvironment`].
    ///
    /// Captures MTA `destinations` (if any) and initializes the Destination Service REST backend
    /// when a `destination` service binding is present.
    pub fn from_env(env: &BtpEnvironment) -> Result<Self> {
        let service = match env.destination_service() {
            Ok(creds) => Some(DestinationServiceBackend::from_credentials(
                &creds,
                DEFAULT_TIMEOUT,
            )?),
            Err(EnvError::ServiceNotFound(_)) => None,
            Err(other) => {
                return Err(DestinationError::Config(format!(
                    "failed to load destination service binding: {other}"
                )));
            }
        };

        Ok(Self {
            mta_destinations: Arc::new(env.destinations().to_vec()),
            service,
            resolution_order: ResolutionOrder::default(),
            max_cache_ttl: DEFAULT_MAX_CACHE_TTL,
            cache: build_cache(),
        })
    }

    /// Build a [`DestinationClient`] directly from [`DestinationCredentials`].
    pub fn from_credentials(creds: &DestinationCredentials) -> Result<Self> {
        let service = DestinationServiceBackend::from_credentials(creds, DEFAULT_TIMEOUT)?;
        Ok(Self {
            mta_destinations: Arc::new(Vec::new()),
            service: Some(service),
            resolution_order: ResolutionOrder::default(),
            max_cache_ttl: DEFAULT_MAX_CACHE_TTL,
            cache: build_cache(),
        })
    }

    /// Build a [`DestinationClient`] backed solely by MTA `destinations` entries.
    #[must_use]
    pub fn from_mta_only(destinations: Vec<MtaDestination>) -> Self {
        Self {
            mta_destinations: Arc::new(destinations),
            service: None,
            resolution_order: ResolutionOrder::MtaOnly,
            max_cache_ttl: DEFAULT_MAX_CACHE_TTL,
            cache: build_cache(),
        }
    }

    /// Configure the source [`ResolutionOrder`].
    #[must_use]
    pub fn with_resolution_order(mut self, order: ResolutionOrder) -> Self {
        self.resolution_order = order;
        self
    }

    /// Attach or replace MTA `destinations` entries.
    #[must_use]
    pub fn with_mta_destinations(mut self, destinations: Vec<MtaDestination>) -> Self {
        self.mta_destinations = Arc::new(destinations);
        self
    }

    /// Override the maximum cache TTL cap (default: 5 minutes).
    #[must_use]
    pub fn with_max_cache_ttl(mut self, ttl: Duration) -> Self {
        self.max_cache_ttl = ttl;
        self
    }

    /// Resolve a destination by logical name using default options.
    pub async fn get(&self, name: &str) -> Result<Destination> {
        self.get_with_options(name, &DestinationOptions::default())
            .await
    }

    /// Resolve a destination by logical name with multi-tenant / user-token options.
    pub async fn get_with_options(
        &self,
        name: &str,
        opts: &DestinationOptions<'_>,
    ) -> Result<Destination> {
        match self.resolution_order {
            ResolutionOrder::MtaThenService => {
                if let Some(dest) = self.lookup_mta(name) {
                    debug!(destination = name, source = "mta", "resolved destination");
                    return Ok(dest);
                }
                if self.service.is_some() {
                    self.lookup_service(name, opts).await
                } else {
                    Err(DestinationError::NotFound(name.to_string()))
                }
            }
            ResolutionOrder::ServiceThenMta => {
                if self.service.is_some() {
                    match self.lookup_service(name, opts).await {
                        Ok(dest) => Ok(dest),
                        Err(DestinationError::NotFound(_)) => self
                            .lookup_mta(name)
                            .ok_or_else(|| DestinationError::NotFound(name.to_string())),
                        Err(err) => Err(err),
                    }
                } else {
                    self.lookup_mta(name)
                        .ok_or_else(|| DestinationError::NotFound(name.to_string()))
                }
            }
            ResolutionOrder::MtaOnly => self
                .lookup_mta(name)
                .ok_or_else(|| DestinationError::NotFound(name.to_string())),
            ResolutionOrder::ServiceOnly => self.lookup_service(name, opts).await,
        }
    }

    /// Evict a single destination entry from the cache.
    pub async fn invalidate(&self, name: &str, subdomain: Option<&str>, user_jwt: Option<&str>) {
        let key = CacheKey::new(name, subdomain, user_jwt);
        self.cache.invalidate(&key).await;
    }

    /// Evict all cached destination entries.
    pub fn invalidate_all(&self) {
        self.cache.invalidate_all();
    }

    fn lookup_mta(&self, name: &str) -> Option<Destination> {
        self.mta_destinations
            .iter()
            .find(|d| d.name == name)
            .map(Destination::from_mta)
    }

    async fn lookup_service(
        &self,
        name: &str,
        opts: &DestinationOptions<'_>,
    ) -> Result<Destination> {
        let backend = self.service.as_ref().ok_or_else(|| {
            DestinationError::Config("no BTP Destination Service binding configured".into())
        })?;

        let cache_key = CacheKey::new(name, opts.subdomain, opts.user_jwt);
        if !opts.skip_cache
            && let Some(cached) = self.cache.get(&cache_key).await
            && cached.is_valid()
        {
            debug!(destination = name, source = "cache", "resolved destination");
            return Ok(cached.destination);
        }

        let access_token = if opts.use_jwt_bearer
            && let Some(jwt) = opts.user_jwt
            && !jwt.is_empty()
        {
            backend.oauth.jwt_bearer_token(jwt, opts.subdomain).await?
        } else {
            backend
                .oauth
                .client_credentials_token(opts.subdomain)
                .await?
        };

        let url = backend.destination_url(name)?;
        let mut req = backend
            .http
            .get(url)
            .header("Accept", "application/json")
            .bearer_auth(access_token.expose());

        if !opts.use_jwt_bearer
            && let Some(jwt) = opts.user_jwt
            && !jwt.is_empty()
        {
            req = req.header("X-user-token", jwt);
        }

        let res = req.send().await?;
        let status = res.status();
        if status == StatusCode::NOT_FOUND {
            return Err(DestinationError::NotFound(name.to_string()));
        }
        if !status.is_success() {
            let text = res.text().await.unwrap_or_default();
            let truncated: String = text.chars().take(300).collect();
            return Err(DestinationError::ServiceError {
                status: status.as_u16(),
                body: truncated,
            });
        }

        let parsed: DestinationServiceResponse = res.json().await?;
        let dest = Destination::from_service_response(parsed, name)?;

        if let Some(ttl) = self.compute_cache_ttl(&dest) {
            let entry = CachedDestination {
                destination: dest.clone(),
                ttl,
                expires_at: Instant::now() + ttl,
            };
            self.cache.insert(cache_key, entry).await;
        }

        debug!(
            destination = name,
            source = "destination-service",
            "resolved destination"
        );
        Ok(dest)
    }

    fn compute_cache_ttl(&self, dest: &Destination) -> Option<Duration> {
        if dest.auth_tokens.first().is_some_and(|t| t.error.is_some()) {
            return None;
        }

        let raw_ttl = match dest.auth_tokens.first().and_then(|t| t.expires_in) {
            Some(secs) => {
                let dur = Duration::from_secs(secs);
                if dur > Duration::from_secs(60) {
                    dur.saturating_sub(EXPIRY_SKEW)
                } else {
                    dur
                }
            }
            None => self.max_cache_ttl,
        };

        let capped = raw_ttl.min(self.max_cache_ttl);
        (!capped.is_zero()).then_some(capped)
    }
}

fn build_cache() -> Cache<CacheKey, CachedDestination> {
    Cache::builder()
        .max_capacity(2048)
        .expire_after(DestinationExpiry)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AuthenticationType, DestinationAuthToken, ProxyType};
    use sap_btp_env::SecretString;
    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_credentials(server_uri: &str) -> DestinationCredentials {
        DestinationCredentials {
            uri: server_uri.to_string(),
            url: server_uri.to_string(),
            certurl: None,
            clientid: "dest-client".into(),
            clientsecret: Some(SecretString::new("dest-secret")),
            certificate: None,
            key: None,
            credential_type: None,
            uaadomain: None,
            tenantid: None,
        }
    }

    #[tokio::test]
    async fn resolves_mta_env_destination_without_service_call() {
        let env = BtpEnvironment::default().with_destinations(vec![MtaDestination {
            name: "srv-api".into(),
            url: "https://srv.cfapps.eu10.hana.ondemand.com".into(),
            forward_auth_token: true,
            strict_ssl: true,
            timeout: Some(30_000),
            extra: std::collections::HashMap::from([(
                "ProxyType".into(),
                serde_json::Value::String("Internet".into()),
            )]),
        }]);

        let client = DestinationClient::from_env(&env).unwrap();
        let dest = client.get("srv-api").await.unwrap();
        assert_eq!(dest.name, "srv-api");
        assert_eq!(dest.url, "https://srv.cfapps.eu10.hana.ondemand.com");
        assert_eq!(dest.proxy_type, ProxyType::Internet);
        assert_eq!(dest.authentication, AuthenticationType::NoAuthentication);
        assert!(dest.forward_auth_token);

        let missing = client.get("does-not-exist").await.unwrap_err();
        assert!(matches!(missing, DestinationError::NotFound(_)));
    }

    #[tokio::test]
    async fn resolves_destination_service_rest_and_caches_response() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .and(body_string_contains("grant_type=client_credentials"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "dest-svc-token",
                "token_type": "bearer",
                "expires_in": 3600
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/destination-configuration/v1/destinations/S4_API"))
            .and(header("authorization", "Bearer dest-svc-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "destinationConfiguration": {
                    "Name": "S4_API",
                    "Type": "HTTP",
                    "URL": "https://s4.example.com",
                    "Authentication": "OAuth2ClientCredentials",
                    "ProxyType": "Internet",
                    "sap-client": "100"
                },
                "authTokens": [{
                    "type": "Bearer",
                    "value": "target-bearer-xyz",
                    "expires_in": "1800"
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = DestinationClient::from_credentials(&test_credentials(&server.uri())).unwrap();

        let d1 = client.get("S4_API").await.unwrap();
        let d2 = client.get("S4_API").await.unwrap();

        assert_eq!(d1.name, "S4_API");
        assert_eq!(d1.url, "https://s4.example.com");
        assert_eq!(
            d1.authentication,
            AuthenticationType::OAuth2ClientCredentials
        );
        assert_eq!(d1.property("sap-client"), Some("100"));
        assert_eq!(d1.auth_tokens.len(), 1);
        assert_eq!(d1.auth_tokens[0].value.expose(), "target-bearer-xyz");
        assert_eq!(d1.auth_tokens[0].expires_in, Some(1800));
        assert_eq!(d1, d2);
    }

    #[tokio::test]
    async fn parses_on_premise_destination_with_location_id_and_jwt_bearer() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .and(body_string_contains(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer",
            ))
            .and(body_string_contains("assertion=user-jwt-abc"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "exchanged-dest-token",
                "token_type": "bearer",
                "expires_in": 600
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(
                "/destination-configuration/v1/destinations/ONPREM_ERP",
            ))
            .and(header("authorization", "Bearer exchanged-dest-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "destinationConfiguration": {
                    "Name": "ONPREM_ERP",
                    "URL": "http://erp.virtual:8000",
                    "ProxyType": "OnPremise",
                    "Authentication": "PrincipalPropagation",
                    "CloudConnectorLocationId": "PLANT_DE_01"
                },
                "authTokens": []
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = DestinationClient::from_credentials(&test_credentials(&server.uri())).unwrap();
        let opts = DestinationOptions::new().with_user_jwt("user-jwt-abc");
        let dest = client.get_with_options("ONPREM_ERP", &opts).await.unwrap();

        assert!(dest.is_on_premise());
        assert_eq!(dest.proxy_type, ProxyType::OnPremise);
        assert_eq!(
            dest.authentication,
            AuthenticationType::PrincipalPropagation
        );
        assert_eq!(
            dest.cloud_connector_location_id.as_deref(),
            Some("PLANT_DE_01")
        );
    }

    #[tokio::test]
    async fn applies_auth_headers_for_basic_bearer_forward_and_saml() {
        let http = build_http_client(Duration::from_secs(5), None).unwrap();

        // 1. Bearer from auth_tokens[0]
        let bearer_dest = Destination {
            name: "bearer".into(),
            url: "https://target.example".into(),
            proxy_type: ProxyType::Internet,
            authentication: AuthenticationType::OAuth2ClientCredentials,
            cloud_connector_location_id: None,
            forward_auth_token: false,
            auth_tokens: vec![DestinationAuthToken {
                token_type: "Bearer".into(),
                value: SecretString::new("tok-123"),
                expires_in: Some(300),
                error: None,
                http_header: None,
            }],
            properties: std::collections::HashMap::new(),
        };
        let req = bearer_dest
            .apply_auth_headers(http.get(&bearer_dest.url), None)
            .build()
            .unwrap();
        assert_eq!(
            req.headers().get("authorization").unwrap(),
            "Bearer tok-123"
        );

        // 2. Basic auth from properties fallback
        let basic_dest = Destination {
            name: "basic".into(),
            url: "https://target.example".into(),
            proxy_type: ProxyType::Internet,
            authentication: AuthenticationType::BasicAuthentication,
            cloud_connector_location_id: None,
            forward_auth_token: false,
            auth_tokens: Vec::new(),
            properties: std::collections::HashMap::from([
                ("User".into(), "alice".into()),
                ("Password".into(), "secret".into()),
            ]),
        };
        let req = basic_dest
            .apply_auth_headers(http.get(&basic_dest.url), None)
            .build()
            .unwrap();
        use base64::Engine as _;
        let expected_basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("alice:secret")
        );
        assert_eq!(
            req.headers().get("authorization").unwrap(),
            expected_basic.as_str()
        );

        // 3. Forward caller JWT
        let fwd_dest = Destination {
            name: "fwd".into(),
            url: "https://target.example".into(),
            proxy_type: ProxyType::Internet,
            authentication: AuthenticationType::NoAuthentication,
            cloud_connector_location_id: None,
            forward_auth_token: true,
            auth_tokens: Vec::new(),
            properties: std::collections::HashMap::new(),
        };
        let req = fwd_dest
            .apply_auth_headers(http.get(&fwd_dest.url), Some("caller-jwt-999"))
            .build()
            .unwrap();
        assert_eq!(
            req.headers().get("authorization").unwrap(),
            "Bearer caller-jwt-999"
        );

        // 4. OAuth2SAMLBearerAssertion adds x-sap-security-session: create + Bearer token
        let saml_dest = Destination {
            name: "saml".into(),
            url: "https://target.example".into(),
            proxy_type: ProxyType::Internet,
            authentication: AuthenticationType::OAuth2SAMLBearerAssertion,
            cloud_connector_location_id: None,
            forward_auth_token: false,
            auth_tokens: vec![DestinationAuthToken {
                token_type: "Bearer".into(),
                value: SecretString::new("saml-bearer-tok"),
                expires_in: Some(600),
                error: None,
                http_header: None,
            }],
            properties: std::collections::HashMap::new(),
        };
        let req = saml_dest
            .apply_auth_headers(http.get(&saml_dest.url), None)
            .build()
            .unwrap();
        assert_eq!(
            req.headers().get("authorization").unwrap(),
            "Bearer saml-bearer-tok"
        );
        assert_eq!(
            req.headers().get("x-sap-security-session").unwrap(),
            "create"
        );
    }

    #[tokio::test]
    async fn honors_service_then_mta_resolution_order() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "svc-tok",
                "expires_in": 3600
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/destination-configuration/v1/destinations/srv-api"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        let client = DestinationClient::from_credentials(&test_credentials(&server.uri()))
            .unwrap()
            .with_mta_destinations(vec![MtaDestination {
                name: "srv-api".into(),
                url: "http://localhost:4004".into(),
                forward_auth_token: false,
                strict_ssl: true,
                timeout: None,
                extra: std::collections::HashMap::new(),
            }])
            .with_resolution_order(ResolutionOrder::ServiceThenMta);

        let dest = client.get("srv-api").await.unwrap();
        assert_eq!(dest.url, "http://localhost:4004");
    }
}
