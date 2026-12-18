//! Pure-Rust SAP BTP Credential Store (`credstore`) client.
//!
//! Supports all three real-world SAP BTP Credential Store service binding variants:
//! 1. **Basic auth + JWE response decryption only** (`username:password`, `Content-Type: application/json` for POST)
//! 2. **mTLS + JWE response decryption only** (X.509 `certificate` + `key`, `Basic <base64(username:)>` header, `Content-Type: application/json` for POST)
//! 3. **Bidirectional JWE** (mTLS or Basic auth + `Content-Type: application/jose` for POST with protected header `{"alg":"RSA-OAEP-256","enc":"A256GCM","iat":<unix_secs>}`)
//!
//! All cryptographic operations (`RSA-OAEP-256` + `A256GCM`) and TLS (`rustls` + `ring`) are pure Rust
//! with `unsafe_code = "forbid"` and zero OpenSSL/CMake dependencies.

pub mod error;
pub mod jwe;
pub mod validation;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use moka::future::Cache;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Client, Response, StatusCode};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sap_btp_oauth::build_http_client;
use serde::{Deserialize, Serialize};
use tracing::debug;
use url::Url;
use zeroize::Zeroizing;

pub use error::{CredStoreError, Result};
pub use jwe::{
    JWE_ALG_RSA_OAEP_256, JWE_ENC_A256GCM, JweHeader, decrypt_jwe, encrypt_jwe, ensure_pem,
    parse_private_key, parse_public_key,
};
pub use sap_btp_env::{CredStoreCredentials, CredStoreEncryption, SecretString};
pub use validation::{
    MAX_IDENTIFIER_LEN, validate_alias, validate_namespace, validate_write_value,
};

/// Default TTL for cached Credential Store entries (5 minutes).
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(5 * 60);

/// Default maximum number of cached entries per [`CredStoreClient`].
pub const DEFAULT_CACHE_MAX_CAPACITY: u64 = 1024;

/// Default HTTP timeout for Credential Store REST API calls.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// HTTP header carrying the target SAP BTP Credential Store namespace.
pub const NAMESPACE_HEADER: &str = "sapcp-credstore-namespace";

const APPLICATION_JOSE: &str = "application/jose";
const APPLICATION_JSON: &str = "application/json";

/// Decrypted password or key record returned by SAP BTP Credential Store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRecord {
    /// Credential alias (`name`).
    #[serde(default)]
    pub name: String,
    /// Decrypted secret value (redacted in `Debug` output and zeroized on drop).
    pub value: SecretString,
    /// Optional associated username (or auxiliary field on key records).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Optional free-form metadata stored alongside the credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<String>,
    /// Optional key format (e.g. `"pem"`, `"jwk"`) for `/key` records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Optional server-assigned record identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Optional credential version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional last-modified timestamp (ISO 8601 / RFC 3339).
    #[serde(
        rename = "modifiedAt",
        alias = "modified_at",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub modified_at: Option<String>,
}

/// Configuration for [`CredStoreClient`].
#[derive(Debug, Clone)]
pub struct CredStoreConfig {
    /// Parsed SAP BTP `credstore` service binding credentials.
    pub credentials: CredStoreCredentials,
    /// Credential Store namespace sent in `sapcp-credstore-namespace`.
    pub namespace: String,
    /// Optional TTL cache duration (defaults to 5 minutes; `None` disables caching).
    pub cache_ttl: Option<Duration>,
    /// Maximum number of entries retained in the TTL cache.
    pub cache_max_capacity: u64,
    /// HTTP request timeout.
    pub timeout: Duration,
}

impl CredStoreConfig {
    /// Create a [`CredStoreConfig`] with default 5-minute TTL cache and 15-second HTTP timeout.
    #[must_use]
    pub fn new(credentials: CredStoreCredentials, namespace: impl Into<String>) -> Self {
        Self {
            credentials,
            namespace: namespace.into(),
            cache_ttl: Some(DEFAULT_CACHE_TTL),
            cache_max_capacity: DEFAULT_CACHE_MAX_CAPACITY,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Override or disable (`None`) the TTL cache.
    #[must_use]
    pub fn with_cache_ttl(mut self, ttl: Option<Duration>) -> Self {
        self.cache_ttl = ttl;
        self
    }

    /// Override the maximum number of entries retained in the TTL cache.
    #[must_use]
    pub fn with_cache_max_capacity(mut self, capacity: u64) -> Self {
        self.cache_max_capacity = capacity;
        self
    }

    /// Override the HTTP request timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CacheKey {
    Password(String),
    Key(String),
}

#[derive(Debug, Clone, Copy)]
enum CredentialKind {
    Password,
    Key,
}

impl CredentialKind {
    fn path(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Key => "key",
        }
    }

    fn cache_key(self, alias: &str) -> CacheKey {
        match self {
            Self::Password => CacheKey::Password(alias.to_string()),
            Self::Key => CacheKey::Key(alias.to_string()),
        }
    }
}

#[derive(Serialize)]
struct WritePasswordBody<'a> {
    name: &'a str,
    value: &'a str,
}

/// Async, thread-safe SAP BTP Credential Store REST client with pure-Rust JWE and optional TTL cache.
#[derive(Clone)]
pub struct CredStoreClient {
    base_url: String,
    namespace: String,
    is_mtls: bool,
    auth_header: SecretString,
    http: Client,
    client_private_key: Arc<RsaPrivateKey>,
    server_public_key: Option<Arc<RsaPublicKey>>,
    cache: Option<Cache<CacheKey, SecretRecord>>,
}

impl fmt::Debug for CredStoreClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredStoreClient")
            .field("base_url", &self.base_url)
            .field("namespace", &self.namespace)
            .field("is_mtls", &self.is_mtls)
            .field(
                "payload_encryption_enabled",
                &self.server_public_key.is_some(),
            )
            .field("cache_enabled", &self.cache.is_some())
            .finish()
    }
}

impl CredStoreClient {
    /// Construct a [`CredStoreClient`] from binding credentials and a namespace using default settings
    /// (5-minute TTL cache, 15-second HTTP timeout).
    pub fn new(credentials: &CredStoreCredentials, namespace: impl Into<String>) -> Result<Self> {
        Self::from_config(CredStoreConfig::new(credentials.clone(), namespace))
    }

    /// Construct a [`CredStoreClient`] from an explicit [`CredStoreConfig`].
    pub fn from_config(config: CredStoreConfig) -> Result<Self> {
        validate_namespace(&config.namespace)?;

        let creds = &config.credentials;
        let base_url = creds.url.trim().trim_end_matches('/').to_string();
        if base_url.is_empty() {
            return Err(CredStoreError::Config(
                "credstore binding missing url".to_string(),
            ));
        }
        Url::parse(&base_url)?;

        if creds.username.trim().is_empty() {
            return Err(CredStoreError::Config(
                "credstore binding missing username".to_string(),
            ));
        }

        let is_mtls = creds.is_mtls();
        let (http, auth_header) = if is_mtls {
            let raw_cert = creds
                .certificate
                .as_deref()
                .filter(|c| !c.trim().is_empty())
                .ok_or_else(|| {
                    CredStoreError::Config("credstore mTLS binding missing certificate".to_string())
                })?;
            let raw_key = creds
                .key
                .as_ref()
                .filter(|k| !k.expose().trim().is_empty())
                .ok_or_else(|| {
                    CredStoreError::Config("credstore mTLS binding missing private key".to_string())
                })?;

            let cert_pem = ensure_pem(raw_cert, "CERTIFICATE");
            let key_pem = SecretString::new(ensure_pem(raw_key.expose(), "PRIVATE KEY"));
            let http =
                build_http_client(config.timeout, Some((&cert_pem, &key_pem))).map_err(|e| {
                    CredStoreError::Config(format!("failed to build mTLS HTTP client: {e}"))
                })?;
            let encoded = STANDARD.encode(format!("{}:", creds.username));
            (http, SecretString::new(format!("Basic {encoded}")))
        } else {
            let password = creds
                .password
                .as_ref()
                .filter(|p| !p.is_empty())
                .ok_or_else(|| {
                    CredStoreError::Config(
                        "credstore Basic auth binding missing password".to_string(),
                    )
                })?;
            let http = build_http_client(config.timeout, None)
                .map_err(|e| CredStoreError::Config(format!("failed to build HTTP client: {e}")))?;
            let encoded = STANDARD.encode(format!("{}:{}", creds.username, password.expose()));
            (http, SecretString::new(format!("Basic {encoded}")))
        };

        let raw_client_priv = creds
            .encryption
            .as_ref()
            .and_then(|e| e.client_private_key.as_ref())
            .filter(|k| !k.expose().trim().is_empty())
            .ok_or_else(|| {
                CredStoreError::Config(
                    "credstore binding missing encryption.client_private_key".to_string(),
                )
            })?;
        let client_private_key = Arc::new(parse_private_key(raw_client_priv.expose())?);

        let server_public_key = if creds.is_payload_encryption_enabled() {
            let raw_server_pub = creds
                .encryption
                .as_ref()
                .and_then(|e| e.server_public_key.as_deref())
                .filter(|k| !k.trim().is_empty())
                .ok_or_else(|| {
                    CredStoreError::Config(
                        "credstore payload encryption enabled but missing encryption.server_public_key"
                            .to_string(),
                    )
                })?;
            Some(Arc::new(parse_public_key(raw_server_pub)?))
        } else {
            None
        };

        let cache = config.cache_ttl.filter(|ttl| !ttl.is_zero()).map(|ttl| {
            Cache::builder()
                .max_capacity(config.cache_max_capacity)
                .time_to_live(ttl)
                .build()
        });

        Ok(Self {
            base_url,
            namespace: config.namespace,
            is_mtls,
            auth_header,
            http,
            client_private_key,
            server_public_key,
            cache,
        })
    }

    /// Return the configured Credential Store namespace.
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Return `true` if this client authenticates using X.509 mTLS.
    #[must_use]
    pub fn is_mtls(&self) -> bool {
        self.is_mtls
    }

    /// Return `true` if outgoing POST payloads are JWE-encrypted (`Content-Type: application/jose`).
    #[must_use]
    pub fn is_payload_encryption_enabled(&self) -> bool {
        self.server_public_key.is_some()
    }

    /// Read a password record (`GET {url}/password?name=<alias>`).
    ///
    /// Returns `Ok(None)` when the server responds with HTTP `404 Not Found`.
    pub async fn read_password(&self, alias: &str) -> Result<Option<SecretRecord>> {
        self.read_entry(CredentialKind::Password, alias).await
    }

    /// Read only the secret value of a password (`GET {url}/password?name=<alias>`).
    ///
    /// Returns `Ok(None)` when the server responds with HTTP `404 Not Found`.
    pub async fn read_password_value(&self, alias: &str) -> Result<Option<SecretString>> {
        Ok(self.read_password(alias).await?.map(|record| record.value))
    }

    /// Create or update a password (`POST {url}/password`).
    ///
    /// Sends `Content-Type: application/jose` with a compact JWE body when payload encryption is
    /// enabled, or `Content-Type: application/json` otherwise. Invalidates any cached entry for
    /// `alias` on success.
    pub async fn write_password(&self, alias: &str, value: &str) -> Result<()> {
        validate_alias(alias)?;
        validate_write_value(value)?;

        let url = self.endpoint_url(CredentialKind::Password.path(), None)?;
        let json_bytes = Zeroizing::new(serde_json::to_vec(&WritePasswordBody {
            name: alias,
            value,
        })?);

        let mut req = self
            .http
            .post(url)
            .header(AUTHORIZATION, self.auth_header.expose())
            .header(NAMESPACE_HEADER, &self.namespace)
            .header(ACCEPT, APPLICATION_JOSE);

        if let Some(server_pub) = &self.server_public_key {
            let jwe_body = encrypt_jwe(server_pub, &json_bytes)?;
            req = req.header(CONTENT_TYPE, APPLICATION_JOSE).body(jwe_body);
        } else {
            req = req
                .header(CONTENT_TYPE, APPLICATION_JSON)
                .body(json_bytes.to_vec());
        }

        let res = req.send().await?;
        let status = res.status();
        debug!(
            namespace = %self.namespace,
            alias = %alias,
            status = status.as_u16(),
            encrypted = self.server_public_key.is_some(),
            "credstore write_password completed"
        );
        if !status.is_success() {
            return Err(api_error(status, res).await);
        }

        if let Some(cache) = &self.cache {
            cache
                .invalidate(&CredentialKind::Password.cache_key(alias))
                .await;
        }
        Ok(())
    }

    /// Delete a password (`DELETE {url}/password?name=<alias>`).
    ///
    /// HTTP `404 Not Found` is treated as idempotent `Ok(())`. Invalidates any cached entry for
    /// `alias`.
    pub async fn delete_password(&self, alias: &str) -> Result<()> {
        self.delete_entry(CredentialKind::Password, alias).await
    }

    /// Read a key record (`GET {url}/key?name=<alias>`).
    ///
    /// Returns `Ok(None)` when the server responds with HTTP `404 Not Found`.
    pub async fn read_key(&self, alias: &str) -> Result<Option<SecretRecord>> {
        self.read_entry(CredentialKind::Key, alias).await
    }

    /// Delete a key (`DELETE {url}/key?name=<alias>`).
    ///
    /// HTTP `404 Not Found` is treated as idempotent `Ok(())`. Invalidates any cached entry for
    /// `alias`.
    pub async fn delete_key(&self, alias: &str) -> Result<()> {
        self.delete_entry(CredentialKind::Key, alias).await
    }

    /// Evict any cached password and key entries for `alias`.
    pub async fn invalidate(&self, alias: &str) {
        if let Some(cache) = &self.cache {
            cache
                .invalidate(&CacheKey::Password(alias.to_string()))
                .await;
            cache.invalidate(&CacheKey::Key(alias.to_string())).await;
        }
    }

    /// Evict all cached Credential Store entries.
    pub fn clear_cache(&self) {
        if let Some(cache) = &self.cache {
            cache.invalidate_all();
        }
    }

    fn endpoint_url(&self, resource: &str, alias: Option<&str>) -> Result<Url> {
        let mut url = Url::parse(&format!("{}/{resource}", self.base_url))?;
        if let Some(name) = alias {
            url.query_pairs_mut().append_pair("name", name);
        }
        Ok(url)
    }

    async fn read_entry(&self, kind: CredentialKind, alias: &str) -> Result<Option<SecretRecord>> {
        validate_alias(alias)?;

        let cache_key = kind.cache_key(alias);
        if let Some(cache) = &self.cache
            && let Some(hit) = cache.get(&cache_key).await
        {
            debug!(
                namespace = %self.namespace,
                kind = kind.path(),
                alias = %alias,
                "credstore cache hit"
            );
            return Ok(Some(hit));
        }

        let url = self.endpoint_url(kind.path(), Some(alias))?;
        let res = self
            .http
            .get(url)
            .header(AUTHORIZATION, self.auth_header.expose())
            .header(NAMESPACE_HEADER, &self.namespace)
            .header(ACCEPT, APPLICATION_JOSE)
            .send()
            .await?;

        let status = res.status();
        debug!(
            namespace = %self.namespace,
            kind = kind.path(),
            alias = %alias,
            status = status.as_u16(),
            "credstore read completed"
        );
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(api_error(status, res).await);
        }

        let jwe_body = res.text().await?;
        let plaintext = Zeroizing::new(decrypt_jwe(&self.client_private_key, &jwe_body)?);
        let mut record: SecretRecord = serde_json::from_slice(&plaintext)?;
        if record.name.is_empty() {
            record.name = alias.to_string();
        }

        if let Some(cache) = &self.cache {
            cache.insert(cache_key, record.clone()).await;
        }
        Ok(Some(record))
    }

    async fn delete_entry(&self, kind: CredentialKind, alias: &str) -> Result<()> {
        validate_alias(alias)?;

        let url = self.endpoint_url(kind.path(), Some(alias))?;
        let res = self
            .http
            .delete(url)
            .header(AUTHORIZATION, self.auth_header.expose())
            .header(NAMESPACE_HEADER, &self.namespace)
            .send()
            .await?;

        let status = res.status();
        debug!(
            namespace = %self.namespace,
            kind = kind.path(),
            alias = %alias,
            status = status.as_u16(),
            "credstore delete completed"
        );
        if status != StatusCode::NOT_FOUND && !status.is_success() {
            return Err(api_error(status, res).await);
        }

        if let Some(cache) = &self.cache {
            cache.invalidate(&kind.cache_key(alias)).await;
        }
        Ok(())
    }
}

async fn api_error(status: StatusCode, res: Response) -> CredStoreError {
    let text = res.text().await.unwrap_or_default();
    let truncated: String = text.chars().take(300).collect();
    CredStoreError::Api {
        status: status.as_u16(),
        body: truncated,
    }
}
