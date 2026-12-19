//! Strongly typed SAP BTP service binding and credential models.

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A secret string that redacts itself in `Debug` output and zeroes its buffer on drop.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    /// Wrap a raw secret string.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Expose the inner secret string slice.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Return `true` if the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            f.write_str("SecretString(<empty>)")
        } else {
            f.write_str("SecretString([REDACTED])")
        }
    }
}

/// Raw Cloud Foundry / Kyma service binding entry from `VCAP_SERVICES`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct VcapService {
    /// Service instance name (e.g. `tutorials-hana`).
    #[serde(default)]
    pub name: String,
    /// User-assigned or broker instance name (alias when different from `name`).
    #[serde(default)]
    pub instance_name: String,
    /// Service broker label (e.g. `hana`, `xsuaa`, `credstore`, `destination`).
    #[serde(default)]
    pub label: String,
    /// Service plan (e.g. `hdi-shared`, `application`, `standard`, `lite`).
    #[serde(default)]
    pub plan: String,
    /// Broker tags (e.g. `["hana"]`, `["xsuaa"]`, `["credstore"]`).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Raw JSON credentials object.
    #[serde(default)]
    pub credentials: Value,
}

impl VcapService {
    /// Deserialize the `credentials` JSON block into a strongly typed struct.
    pub fn parse_credentials<T: serde::de::DeserializeOwned>(&self) -> crate::Result<T> {
        serde_json::from_value(self.credentials.clone()).map_err(|source| crate::EnvError::Json {
            context: format!("credentials for service {:?}", self.name),
            source,
        })
    }
}

/// Cloud Foundry `VCAP_APPLICATION` metadata.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct VcapApplication {
    /// Application GUID.
    #[serde(default)]
    pub application_id: String,
    /// Application name.
    #[serde(default)]
    pub application_name: String,
    /// Application URIs bound by Gorouter.
    #[serde(default)]
    pub application_uris: Vec<String>,
    /// Cloud Foundry space name (e.g. `dev`, `qa`, `prod`).
    #[serde(default)]
    pub space_name: String,
    /// Cloud Foundry space GUID.
    #[serde(default)]
    pub space_id: String,
    /// Cloud Foundry organization name.
    #[serde(default)]
    pub organization_name: String,
    /// Cloud Foundry organization GUID.
    #[serde(default)]
    pub organization_id: String,
    /// Instance index (`CF_INSTANCE_INDEX` / `VCAP_APPLICATION.instance_index`).
    #[serde(default)]
    pub instance_index: Option<u32>,
    /// Process ID / CF instance GUID.
    #[serde(default)]
    pub instance_id: String,
}

/// An entry in the Cloud Foundry / MTA `destinations` JSON array environment variable.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MtaDestination {
    /// Logical destination name referenced by `xs-app.json` (e.g. `srv-api`).
    pub name: String,
    /// Target base URL (e.g. `https://...cfapps.eu10-005.hana.ondemand.com`).
    pub url: String,
    /// Whether the AppRouter should forward the caller's XSUAA/IAS bearer token.
    #[serde(default)]
    pub forward_auth_token: bool,
    /// Optional strict SSL verification flag (defaults to `true`).
    #[serde(default = "default_true")]
    pub strict_ssl: bool,
    /// Optional request timeout in milliseconds.
    #[serde(default)]
    pub timeout: Option<u64>,
    /// Any additional destination properties.
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

/// SAP HANA Cloud / HDI container credentials.
#[derive(Debug, Clone, Deserialize)]
pub struct HanaCredentials {
    #[serde(default)]
    pub host: String,
    #[serde(default, deserialize_with = "deserialize_u16_flexible")]
    pub port: u16,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub password: SecretString,
    #[serde(default)]
    pub schema: String,
    #[serde(default, deserialize_with = "deserialize_bool_flexible")]
    pub encrypt: bool,
    #[serde(default)]
    pub certificate: Option<String>,
    #[serde(
        rename = "sslValidateCertificate",
        default = "default_true",
        deserialize_with = "deserialize_bool_flexible_true"
    )]
    pub ssl_validate_certificate: bool,
    #[serde(default)]
    pub hdi_user: Option<String>,
    #[serde(default)]
    pub hdi_password: Option<SecretString>,
}

impl HanaCredentials {
    /// Returns whether TLS encryption should be enabled for this HANA binding.
    ///
    /// SAP HANA Cloud `hdi-shared` bindings on Cloud Foundry often omit the explicit `encrypt`
    /// key while providing `certificate` and/or port `443`. Matches `@sap/cds` / `@sap/hdbext`
    /// behavior by enabling TLS when `encrypt` is set, a PEM `certificate` is present, or `port == 443`.
    #[must_use]
    pub fn effective_encrypt(&self) -> bool {
        self.encrypt
            || self.port == 443
            || self
                .certificate
                .as_deref()
                .is_some_and(|c| !c.trim().is_empty())
    }
}

/// SAP BTP XSUAA (`xsuaa`) service binding credentials.
#[derive(Debug, Clone, Deserialize)]
pub struct XsuaaCredentials {
    /// Token issuer base URL (for `client_secret` auth).
    #[serde(default)]
    pub url: String,
    /// Token issuer mTLS URL (for X.509 certificate auth).
    #[serde(default)]
    pub certurl: Option<String>,
    /// UAA domain (e.g. `authentication.eu10.hana.ondemand.com`) used to validate `jku`/`iss`.
    #[serde(default)]
    pub uaadomain: String,
    /// OAuth2 client ID.
    #[serde(default)]
    pub clientid: String,
    /// OAuth2 client secret (absent in X.509 mTLS bindings).
    #[serde(default)]
    pub clientsecret: Option<SecretString>,
    /// Client certificate PEM (present in X.509 mTLS bindings).
    #[serde(default)]
    pub certificate: Option<String>,
    /// Client private key PEM (present in X.509 mTLS bindings).
    #[serde(default)]
    pub key: Option<SecretString>,
    /// Application identifier prefix used to resolve `$XSAPPNAME.<Scope>`.
    #[serde(default)]
    pub xsappname: String,
    /// Static PEM verification key (legacy fallback; JWKS preferred).
    #[serde(default)]
    pub verificationkey: Option<String>,
    /// Credential type (`binding-secret`, `x509`, `instance-secret`).
    #[serde(rename = "credential-type", default)]
    pub credential_type: Option<String>,
    /// Tenant / identity zone GUID.
    #[serde(default)]
    pub tenantid: Option<String>,
    /// Subaccount subdomain.
    #[serde(default)]
    pub subaccountid: Option<String>,
    /// Optional trusted domains list.
    #[serde(default)]
    pub trustedclientidsuffix: Option<String>,
}

impl XsuaaCredentials {
    /// Returns `true` if this binding uses X.509 mTLS client certificates.
    #[must_use]
    pub fn is_x509(&self) -> bool {
        self.credential_type.as_deref() == Some("x509")
            || (self.certificate.is_some()
                && self.key.as_ref().is_some_and(|k| !k.is_empty())
                && self
                    .clientsecret
                    .as_ref()
                    .is_none_or(SecretString::is_empty))
    }

    /// Returns the token base URL (`certurl` for X.509 bindings, otherwise `url`).
    #[must_use]
    pub fn token_base_url(&self) -> &str {
        if self.is_x509()
            && let Some(certurl) = self.certurl.as_deref()
            && !certurl.is_empty()
        {
            return certurl;
        }
        &self.url
    }
}

/// SAP Cloud Identity Services (`identity` / IAS) service binding credentials.
#[derive(Debug, Clone, Deserialize)]
pub struct IasCredentials {
    /// IAS tenant base URL (e.g. `https://<tenant>.accounts.ondemand.com`).
    #[serde(default)]
    pub url: String,
    /// OAuth2 client ID.
    #[serde(default)]
    pub clientid: String,
    /// Optional client secret (when not using X.509 mTLS).
    #[serde(default)]
    pub clientsecret: Option<SecretString>,
    /// Client certificate PEM (default for IAS bindings).
    #[serde(default)]
    pub certificate: Option<String>,
    /// Client private key PEM.
    #[serde(default)]
    pub key: Option<SecretString>,
    /// Trusted IAS domains for `iss` / `jku` validation.
    #[serde(default)]
    pub domains: Vec<String>,
    /// IAS application GUID (`app_tid` / `authorization_enabled` metadata).
    #[serde(default)]
    pub app_tid: Option<String>,
    /// Credential type (`X509_GENERATED`, `X509_PROVIDED`, `SECRET`).
    #[serde(rename = "credential-type", default)]
    pub credential_type: Option<String>,
}

/// Encryption key material inside a BTP Credential Store binding.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CredStoreEncryption {
    /// Client RSA PKCS#8 private key (PEM or raw base64 DER) used to decrypt JWE responses.
    #[serde(default)]
    pub client_private_key: Option<SecretString>,
    /// Server RSA SPKI public key (PEM or raw base64 DER) used to JWE-encrypt write bodies.
    #[serde(default)]
    pub server_public_key: Option<String>,
}

/// Optional nested `parameters` block surfaced on newer BTP Credential Store bindings.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CredStoreParameters {
    #[serde(default)]
    pub authentication: Option<CredStoreAuthParam>,
    #[serde(default)]
    pub encryption: Option<CredStoreEncryptionParam>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CredStoreAuthParam {
    #[serde(rename = "type", default)]
    pub auth_type: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CredStoreEncryptionParam {
    #[serde(default)]
    pub payload: Option<String>,
}

/// SAP BTP Credential Store (`credstore`) service binding credentials.
///
/// Supports all three BTP subaccount binding shapes:
/// 1. Basic auth, payload encryption disabled
/// 2. mTLS auth, payload encryption disabled
/// 3. mTLS auth, payload encryption enabled (new BTP subaccount default)
#[derive(Debug, Clone, Deserialize)]
pub struct CredStoreCredentials {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: Option<SecretString>,
    #[serde(default)]
    pub certificate: Option<String>,
    #[serde(default)]
    pub key: Option<SecretString>,
    #[serde(default)]
    pub encryption: Option<CredStoreEncryption>,
    #[serde(default)]
    pub parameters: Option<CredStoreParameters>,
}

impl CredStoreCredentials {
    /// Detect whether this binding uses mTLS authentication.
    #[must_use]
    pub fn is_mtls(&self) -> bool {
        if let Some(auth_type) = self
            .parameters
            .as_ref()
            .and_then(|p| p.authentication.as_ref())
            .and_then(|a| a.auth_type.as_deref())
        {
            return auth_type.eq_ignore_ascii_case("mtls");
        }
        self.password.as_ref().is_none_or(SecretString::is_empty)
    }

    /// Detect whether POST/PUT bodies must be JWE-encrypted (`Content-Type: application/jose`).
    #[must_use]
    pub fn is_payload_encryption_enabled(&self) -> bool {
        if let Some(payload) = self
            .parameters
            .as_ref()
            .and_then(|p| p.encryption.as_ref())
            .and_then(|e| e.payload.as_deref())
        {
            if payload.eq_ignore_ascii_case("enabled") {
                return true;
            }
            if payload.eq_ignore_ascii_case("disabled") {
                return false;
            }
        }
        self.encryption
            .as_ref()
            .and_then(|e| e.server_public_key.as_deref())
            .is_some_and(|k| !k.trim().is_empty())
    }
}

/// SAP BTP Destination Service (`destination`) binding credentials.
#[derive(Debug, Clone, Deserialize)]
pub struct DestinationCredentials {
    /// Destination Service REST API base URI.
    #[serde(default)]
    pub uri: String,
    /// OAuth2 token issuer URL.
    #[serde(default)]
    pub url: String,
    /// Optional mTLS token issuer URL.
    #[serde(default)]
    pub certurl: Option<String>,
    #[serde(default)]
    pub clientid: String,
    #[serde(default)]
    pub clientsecret: Option<SecretString>,
    #[serde(default)]
    pub certificate: Option<String>,
    #[serde(default)]
    pub key: Option<SecretString>,
    #[serde(rename = "credential-type", default)]
    pub credential_type: Option<String>,
    #[serde(default)]
    pub uaadomain: Option<String>,
    #[serde(default)]
    pub tenantid: Option<String>,
}

/// SAP BTP Connectivity Service (`connectivity`) binding credentials for Cloud Connector.
#[derive(Debug, Clone, Deserialize)]
pub struct ConnectivityCredentials {
    /// On-premise proxy host inside the CF landscape.
    #[serde(default)]
    pub onpremise_proxy_host: String,
    /// HTTP proxy port (also aliased as `onpremise_proxy_port` in older bindings).
    #[serde(default, deserialize_with = "deserialize_opt_u16_flexible")]
    pub onpremise_proxy_http_port: Option<u16>,
    /// Legacy HTTP proxy port alias.
    #[serde(default, deserialize_with = "deserialize_opt_u16_flexible")]
    pub onpremise_proxy_port: Option<u16>,
    /// SOCKS5 proxy port for TCP / DB / RFC tunneling.
    #[serde(default, deserialize_with = "deserialize_opt_u16_flexible")]
    pub onpremise_socks5_proxy_port: Option<u16>,
    /// OAuth2 token service URL (often `token_service_url` or `url`).
    #[serde(default)]
    pub token_service_url: Option<String>,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub certurl: Option<String>,
    #[serde(default)]
    pub clientid: String,
    #[serde(default)]
    pub clientsecret: Option<SecretString>,
    #[serde(default)]
    pub certificate: Option<String>,
    #[serde(default)]
    pub key: Option<SecretString>,
    #[serde(rename = "credential-type", default)]
    pub credential_type: Option<String>,
}

impl ConnectivityCredentials {
    /// Effective HTTP proxy port (`onpremise_proxy_http_port` or fallback `onpremise_proxy_port`).
    #[must_use]
    pub fn http_proxy_port(&self) -> Option<u16> {
        self.onpremise_proxy_http_port.or(self.onpremise_proxy_port)
    }

    /// Effective OAuth2 token base URL.
    #[must_use]
    pub fn effective_token_url(&self) -> &str {
        if let Some(u) = self.certurl.as_deref()
            && !u.is_empty()
            && self.certificate.is_some()
        {
            return u;
        }
        if let Some(u) = self.token_service_url.as_deref()
            && !u.is_empty()
        {
            return u;
        }
        &self.url
    }
}

/// SAP BTP Redis (`redis-cache`) binding credentials.
#[derive(Debug, Clone, Deserialize)]
pub struct RedisCredentials {
    #[serde(default)]
    pub hostname: String,
    #[serde(default, deserialize_with = "deserialize_u16_flexible")]
    pub port: u16,
    #[serde(default)]
    pub password: SecretString,
    #[serde(default)]
    pub uri: Option<SecretString>,
    #[serde(default, deserialize_with = "deserialize_bool_flexible")]
    pub tls: bool,
    /// Whether the bound BTP Redis instance runs in Redis Cluster Mode (`cluster_mode: true`).
    #[serde(default, deserialize_with = "deserialize_bool_flexible")]
    pub cluster_mode: bool,
}

/// SAP BTP Cloud Logging (`cloud-logging`) binding credentials.
#[derive(Debug, Clone, Deserialize)]
pub struct CloudLoggingCredentials {
    #[serde(rename = "ingest-otlp-endpoint", default)]
    pub ingest_otlp_endpoint: Option<String>,
    #[serde(rename = "ingest-otlp-cert", default)]
    pub ingest_otlp_cert: Option<String>,
    #[serde(rename = "ingest-otlp-key", default)]
    pub ingest_otlp_key: Option<SecretString>,
    #[serde(rename = "server-ca", default)]
    pub server_ca: Option<String>,
    #[serde(rename = "dashboards-endpoint", default)]
    pub dashboards_endpoint: Option<String>,
}

/// SAP BTP Audit Log (`auditlog`) binding credentials.
#[derive(Debug, Clone, Deserialize)]
pub struct AuditLogCredentials {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub uaa: Option<XsuaaCredentials>,
}

/// SAP BTP Malware Scanning Service (`malware-scanner`) binding credentials.
#[derive(Debug, Clone, Deserialize)]
pub struct MalwareScannerCredentials {
    #[serde(default)]
    pub uri: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: SecretString,
}

fn default_true() -> bool {
    true
}

fn deserialize_u16_flexible<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    let v = Value::deserialize(d)?;
    match v {
        Value::Number(n) => n
            .as_u64()
            .and_then(|x| u16::try_from(x).ok())
            .ok_or_else(|| serde::de::Error::custom("port out of u16 range")),
        Value::String(s) if s.trim().is_empty() => Ok(0),
        Value::String(s) => s
            .trim()
            .parse::<u16>()
            .map_err(|_| serde::de::Error::custom(format!("invalid port: {s:?}"))),
        Value::Null => Ok(0),
        _ => Err(serde::de::Error::custom("expected integer or string port")),
    }
}

fn deserialize_opt_u16_flexible<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u16>, D::Error> {
    let v = Option::<Value>::deserialize(d)?;
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|x| u16::try_from(x).ok())
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom("port out of u16 range")),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => s
            .trim()
            .parse::<u16>()
            .map(Some)
            .map_err(|_| serde::de::Error::custom(format!("invalid port: {s:?}"))),
        _ => Err(serde::de::Error::custom("expected integer or string port")),
    }
}

fn deserialize_bool_flexible<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(value_to_bool(&v, false))
}

fn deserialize_bool_flexible_true<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(value_to_bool(&v, true))
}

fn value_to_bool(v: &Value, default: bool) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => true,
            "false" | "0" | "no" => false,
            _ => default,
        },
        Value::Number(n) => n.as_i64().map(|x| x != 0).unwrap_or(default),
        _ => default,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserializes_redis_credentials_cluster_mode_variants() {
        let bool_true: RedisCredentials = serde_json::from_str(
            r#"{"hostname":"redis.internal","port":6380,"tls":true,"cluster_mode":true}"#,
        )
        .unwrap();
        assert!(bool_true.cluster_mode);
        assert!(bool_true.tls);
        assert_eq!(bool_true.port, 6380);

        let str_true: RedisCredentials = serde_json::from_str(
            r#"{"hostname":"redis.internal","port":"6380","tls":"true","cluster_mode":"true"}"#,
        )
        .unwrap();
        assert!(str_true.cluster_mode);
        assert!(str_true.tls);

        let str_false: RedisCredentials = serde_json::from_str(
            r#"{"hostname":"redis.internal","port":6379,"cluster_mode":"false"}"#,
        )
        .unwrap();
        assert!(!str_false.cluster_mode);

        let absent: RedisCredentials =
            serde_json::from_str(r#"{"hostname":"redis.internal","port":6379}"#).unwrap();
        assert!(!absent.cluster_mode);
    }
}
