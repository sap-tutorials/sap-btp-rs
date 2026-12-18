//! SAP BTP Audit Log Service v2 async client and typed event builders.

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use reqwest::Client;
use sap_btp_env::AuditLogCredentials;
use sap_btp_oauth::{OAuthClient, OAuthConfig, build_http_client};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, ServiceError};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// Audited business object or configuration resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditObject {
    /// Logical object type (e.g. `"Order"`, `"ApplicationConfig"`).
    #[serde(rename = "type")]
    pub object_type: String,
    /// Key-value identifiers uniquely naming the object.
    pub id: BTreeMap<String, String>,
}

impl AuditObject {
    /// Create a new [`AuditObject`] of the given logical type.
    #[must_use]
    pub fn new(object_type: impl Into<String>) -> Self {
        Self {
            object_type: object_type.into(),
            id: BTreeMap::new(),
        }
    }

    /// Add an identifying key-value attribute to the object.
    #[must_use]
    pub fn with_id(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.id.insert(key.into(), value.into());
        self
    }
}

/// Personal data subject whose data was accessed or modified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataSubject {
    /// Logical data subject type (e.g. `"Customer"`, `"Employee"`).
    #[serde(rename = "type")]
    pub subject_type: String,
    /// Key-value identifiers for the data subject.
    pub id: BTreeMap<String, String>,
    /// Optional role of the data subject (e.g. `"Buyer"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

impl DataSubject {
    /// Create a new [`DataSubject`] of the given logical type.
    #[must_use]
    pub fn new(subject_type: impl Into<String>) -> Self {
        Self {
            subject_type: subject_type.into(),
            id: BTreeMap::new(),
            role: None,
        }
    }

    /// Add an identifying key-value attribute to the data subject.
    #[must_use]
    pub fn with_id(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.id.insert(key.into(), value.into());
        self
    }

    /// Set the data subject's role.
    #[must_use]
    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.role = Some(role.into());
        self
    }
}

/// An individual attribute accessed during a data-access event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessedAttribute {
    /// Attribute name (e.g. `"email"`, `"iban"`).
    pub name: String,
}

impl AccessedAttribute {
    /// Create a new [`AccessedAttribute`].
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }
}

/// An attribute changed during a data-modification or configuration-change event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModifiedAttribute {
    /// Attribute name.
    pub name: String,
    /// Previous attribute value before modification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old: Option<String>,
    /// New attribute value after modification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new: Option<String>,
}

impl ModifiedAttribute {
    /// Create a new [`ModifiedAttribute`] with optional `old` and `new` values.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        old: Option<impl Into<String>>,
        new: Option<impl Into<String>>,
    ) -> Self {
        Self {
            name: name.into(),
            old: old.map(Into::into),
            new: new.map(Into::into),
        }
    }

    /// Create a [`ModifiedAttribute`] representing a value change from `old` to `new`.
    #[must_use]
    pub fn changed(
        name: impl Into<String>,
        old: impl Into<String>,
        new: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            old: Some(old.into()),
            new: Some(new.into()),
        }
    }

    /// Create a [`ModifiedAttribute`] representing a newly set value (`old = None`).
    #[must_use]
    pub fn set(name: impl Into<String>, new: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            old: None,
            new: Some(new.into()),
        }
    }

    /// Create a [`ModifiedAttribute`] representing a cleared value (`new = None`).
    #[must_use]
    pub fn cleared(name: impl Into<String>, old: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            old: Some(old.into()),
            new: None,
        }
    }
}

/// Attachment reference included in a [`DataAccessEvent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditAttachment {
    /// Attachment identifier.
    pub id: String,
    /// Attachment display name or filename.
    pub name: String,
}

/// Audit Log v2 Data Access event (`POST /audit-log/v2/data-accesses`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataAccessEvent {
    /// Event UUIDv4 (auto-generated when `None` or empty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// Event UTC timestamp in RFC3339 format (auto-generated when `None` or empty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    /// Acting user identifier (or `"$USER"`).
    pub user: String,
    /// Optional tenant identifier (e.g. `"$PROVIDER"`, `"$SUBSCRIBER"`, or tenant GUID).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Business object accessed.
    pub object: AuditObject,
    /// Personal data subject whose data was read.
    pub data_subject: DataSubject,
    /// List of accessed personal data attributes.
    pub attributes: Vec<AccessedAttribute>,
    /// Optional access channel (e.g. `"UI"`, `"API"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// Optional accessed attachments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AuditAttachment>,
}

impl DataAccessEvent {
    /// Start building a [`DataAccessEvent`].
    #[must_use]
    pub fn builder(
        user: impl Into<String>,
        object: AuditObject,
        data_subject: DataSubject,
    ) -> DataAccessEventBuilder {
        DataAccessEventBuilder {
            event: Self {
                uuid: None,
                time: None,
                user: user.into(),
                tenant: None,
                object,
                data_subject,
                attributes: Vec::new(),
                channel: None,
                attachments: Vec::new(),
            },
        }
    }

    fn with_defaults(&self) -> Self {
        let mut copy = self.clone();
        copy.uuid = Some(ensure_uuid(&self.uuid));
        copy.time = Some(ensure_time(&self.time));
        copy
    }
}

/// Fluent builder for [`DataAccessEvent`].
#[derive(Debug, Clone)]
pub struct DataAccessEventBuilder {
    event: DataAccessEvent,
}

impl DataAccessEventBuilder {
    /// Add an accessed attribute by name.
    #[must_use]
    pub fn attribute(mut self, name: impl Into<String>) -> Self {
        self.event.attributes.push(AccessedAttribute::new(name));
        self
    }

    /// Add multiple accessed attribute names.
    #[must_use]
    pub fn attributes<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.event
            .attributes
            .extend(names.into_iter().map(AccessedAttribute::new));
        self
    }

    /// Add an attachment reference.
    #[must_use]
    pub fn attachment(mut self, id: impl Into<String>, name: impl Into<String>) -> Self {
        self.event.attachments.push(AuditAttachment {
            id: id.into(),
            name: name.into(),
        });
        self
    }

    /// Set the access channel (e.g. `"API"`).
    #[must_use]
    pub fn channel(mut self, channel: impl Into<String>) -> Self {
        self.event.channel = Some(channel.into());
        self
    }

    /// Set the tenant identifier.
    #[must_use]
    pub fn tenant(mut self, tenant: impl Into<String>) -> Self {
        self.event.tenant = Some(tenant.into());
        self
    }

    /// Set an explicit event UUID.
    #[must_use]
    pub fn uuid(mut self, uuid: impl Into<String>) -> Self {
        self.event.uuid = Some(uuid.into());
        self
    }

    /// Set an explicit RFC3339 UTC timestamp.
    #[must_use]
    pub fn time(mut self, time: impl Into<String>) -> Self {
        self.event.time = Some(time.into());
        self
    }

    /// Finalize the [`DataAccessEvent`].
    #[must_use]
    pub fn build(self) -> DataAccessEvent {
        self.event
    }
}

/// Audit Log v2 Data Modification event (`POST /audit-log/v2/data-modifications`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataModificationEvent {
    /// Event UUIDv4 (auto-generated when `None` or empty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// Event UTC timestamp in RFC3339 format (auto-generated when `None` or empty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    /// Acting user identifier.
    pub user: String,
    /// Optional tenant identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Business object modified.
    pub object: AuditObject,
    /// Personal data subject affected by the modification.
    pub data_subject: DataSubject,
    /// Modified attributes with optional `old`/`new` values.
    pub attributes: Vec<ModifiedAttribute>,
    /// Optional outcome indicator (`true` for success, `false` for failure).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub success: Option<bool>,
}

impl DataModificationEvent {
    /// Start building a [`DataModificationEvent`].
    #[must_use]
    pub fn builder(
        user: impl Into<String>,
        object: AuditObject,
        data_subject: DataSubject,
    ) -> DataModificationEventBuilder {
        DataModificationEventBuilder {
            event: Self {
                uuid: None,
                time: None,
                user: user.into(),
                tenant: None,
                object,
                data_subject,
                attributes: Vec::new(),
                success: None,
            },
        }
    }

    fn with_defaults(&self) -> Self {
        let mut copy = self.clone();
        copy.uuid = Some(ensure_uuid(&self.uuid));
        copy.time = Some(ensure_time(&self.time));
        copy
    }
}

/// Fluent builder for [`DataModificationEvent`].
#[derive(Debug, Clone)]
pub struct DataModificationEventBuilder {
    event: DataModificationEvent,
}

impl DataModificationEventBuilder {
    /// Add a modified attribute with optional old and new values.
    #[must_use]
    pub fn attribute(
        mut self,
        name: impl Into<String>,
        old: Option<impl Into<String>>,
        new: Option<impl Into<String>>,
    ) -> Self {
        self.event
            .attributes
            .push(ModifiedAttribute::new(name, old, new));
        self
    }

    /// Add a pre-constructed [`ModifiedAttribute`].
    #[must_use]
    pub fn modified_attribute(mut self, attr: ModifiedAttribute) -> Self {
        self.event.attributes.push(attr);
        self
    }

    /// Record whether the modification succeeded.
    #[must_use]
    pub fn success(mut self, success: bool) -> Self {
        self.event.success = Some(success);
        self
    }

    /// Set the tenant identifier.
    #[must_use]
    pub fn tenant(mut self, tenant: impl Into<String>) -> Self {
        self.event.tenant = Some(tenant.into());
        self
    }

    /// Set an explicit event UUID.
    #[must_use]
    pub fn uuid(mut self, uuid: impl Into<String>) -> Self {
        self.event.uuid = Some(uuid.into());
        self
    }

    /// Set an explicit RFC3339 UTC timestamp.
    #[must_use]
    pub fn time(mut self, time: impl Into<String>) -> Self {
        self.event.time = Some(time.into());
        self
    }

    /// Finalize the [`DataModificationEvent`].
    #[must_use]
    pub fn build(self) -> DataModificationEvent {
        self.event
    }
}

/// Audit Log v2 Security Event (`POST /audit-log/v2/security-events`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEvent {
    /// Event UUIDv4 (auto-generated when `None` or empty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// Event UTC timestamp in RFC3339 format (auto-generated when `None` or empty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    /// Acting user identifier.
    pub user: String,
    /// Optional tenant identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Human-readable or structured description of the security event.
    pub data: String,
    /// Optional source IP address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
}

impl SecurityEvent {
    /// Start building a [`SecurityEvent`].
    #[must_use]
    pub fn builder(user: impl Into<String>, data: impl Into<String>) -> SecurityEventBuilder {
        SecurityEventBuilder {
            event: Self {
                uuid: None,
                time: None,
                user: user.into(),
                tenant: None,
                data: data.into(),
                ip: None,
            },
        }
    }

    fn with_defaults(&self) -> Self {
        let mut copy = self.clone();
        copy.uuid = Some(ensure_uuid(&self.uuid));
        copy.time = Some(ensure_time(&self.time));
        copy
    }
}

/// Fluent builder for [`SecurityEvent`].
#[derive(Debug, Clone)]
pub struct SecurityEventBuilder {
    event: SecurityEvent,
}

impl SecurityEventBuilder {
    /// Set the client source IP address.
    #[must_use]
    pub fn ip(mut self, ip: impl Into<String>) -> Self {
        self.event.ip = Some(ip.into());
        self
    }

    /// Set the tenant identifier.
    #[must_use]
    pub fn tenant(mut self, tenant: impl Into<String>) -> Self {
        self.event.tenant = Some(tenant.into());
        self
    }

    /// Set an explicit event UUID.
    #[must_use]
    pub fn uuid(mut self, uuid: impl Into<String>) -> Self {
        self.event.uuid = Some(uuid.into());
        self
    }

    /// Set an explicit RFC3339 UTC timestamp.
    #[must_use]
    pub fn time(mut self, time: impl Into<String>) -> Self {
        self.event.time = Some(time.into());
        self
    }

    /// Finalize the [`SecurityEvent`].
    #[must_use]
    pub fn build(self) -> SecurityEvent {
        self.event
    }
}

/// Audit Log v2 Configuration Change event (`POST /audit-log/v2/configuration-changes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigurationChangeEvent {
    /// Event UUIDv4 (auto-generated when `None` or empty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// Event UTC timestamp in RFC3339 format (auto-generated when `None` or empty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    /// Acting user identifier.
    pub user: String,
    /// Optional tenant identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Configuration object changed.
    pub object: AuditObject,
    /// Changed configuration attributes.
    pub attributes: Vec<ModifiedAttribute>,
    /// Optional outcome indicator (`true` for success, `false` for failure).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub success: Option<bool>,
}

impl ConfigurationChangeEvent {
    /// Start building a [`ConfigurationChangeEvent`].
    #[must_use]
    pub fn builder(
        user: impl Into<String>,
        object: AuditObject,
    ) -> ConfigurationChangeEventBuilder {
        ConfigurationChangeEventBuilder {
            event: Self {
                uuid: None,
                time: None,
                user: user.into(),
                tenant: None,
                object,
                attributes: Vec::new(),
                success: None,
            },
        }
    }

    fn with_defaults(&self) -> Self {
        let mut copy = self.clone();
        copy.uuid = Some(ensure_uuid(&self.uuid));
        copy.time = Some(ensure_time(&self.time));
        copy
    }
}

/// Fluent builder for [`ConfigurationChangeEvent`].
#[derive(Debug, Clone)]
pub struct ConfigurationChangeEventBuilder {
    event: ConfigurationChangeEvent,
}

impl ConfigurationChangeEventBuilder {
    /// Add a modified configuration attribute.
    #[must_use]
    pub fn attribute(
        mut self,
        name: impl Into<String>,
        old: Option<impl Into<String>>,
        new: Option<impl Into<String>>,
    ) -> Self {
        self.event
            .attributes
            .push(ModifiedAttribute::new(name, old, new));
        self
    }

    /// Add a pre-constructed [`ModifiedAttribute`].
    #[must_use]
    pub fn modified_attribute(mut self, attr: ModifiedAttribute) -> Self {
        self.event.attributes.push(attr);
        self
    }

    /// Record whether the configuration change succeeded.
    #[must_use]
    pub fn success(mut self, success: bool) -> Self {
        self.event.success = Some(success);
        self
    }

    /// Set the tenant identifier.
    #[must_use]
    pub fn tenant(mut self, tenant: impl Into<String>) -> Self {
        self.event.tenant = Some(tenant.into());
        self
    }

    /// Set an explicit event UUID.
    #[must_use]
    pub fn uuid(mut self, uuid: impl Into<String>) -> Self {
        self.event.uuid = Some(uuid.into());
        self
    }

    /// Set an explicit RFC3339 UTC timestamp.
    #[must_use]
    pub fn time(mut self, time: impl Into<String>) -> Self {
        self.event.time = Some(time.into());
        self
    }

    /// Finalize the [`ConfigurationChangeEvent`].
    #[must_use]
    pub fn build(self) -> ConfigurationChangeEvent {
        self.event
    }
}

/// Async client for the SAP BTP Audit Log Service v2 REST API.
#[derive(Clone)]
pub struct AuditLogClient {
    base_url: String,
    oauth: OAuthClient,
    http: Client,
    subdomain: Option<String>,
}

impl AuditLogClient {
    /// Construct an [`AuditLogClient`] from a BTP `auditlog` service binding.
    pub fn from_credentials(creds: &AuditLogCredentials) -> Result<Self> {
        Self::from_credentials_with_timeout(creds, DEFAULT_TIMEOUT)
    }

    /// Construct an [`AuditLogClient`] from a BTP `auditlog` service binding with a custom timeout.
    pub fn from_credentials_with_timeout(
        creds: &AuditLogCredentials,
        timeout: Duration,
    ) -> Result<Self> {
        let base_url = creds.url.trim().trim_end_matches('/').to_string();
        if base_url.is_empty() {
            return Err(ServiceError::Config(
                "auditlog credentials missing 'url'".into(),
            ));
        }

        let uaa = creds.uaa.as_ref().ok_or_else(|| {
            ServiceError::Config("auditlog credentials missing 'uaa' OAuth2 block".into())
        })?;
        let mut oauth_cfg = OAuthConfig::from_xsuaa(uaa)?;
        oauth_cfg.timeout = timeout;
        let oauth = OAuthClient::new(oauth_cfg)?;
        let http = build_http_client(timeout, None)?;

        Ok(Self {
            base_url,
            oauth,
            http,
            subdomain: None,
        })
    }

    /// Scope OAuth2 token acquisition to a specific subscriber tenant subdomain.
    #[must_use]
    pub fn with_subdomain(mut self, subdomain: impl Into<String>) -> Self {
        self.subdomain = Some(subdomain.into());
        self
    }

    /// Write a Data Access audit event (`POST {url}/audit-log/v2/data-accesses`).
    pub async fn log_data_access(&self, event: &DataAccessEvent) -> Result<()> {
        let payload = event.with_defaults();
        self.post_event("/audit-log/v2/data-accesses", &payload)
            .await
    }

    /// Write a Data Modification audit event (`POST {url}/audit-log/v2/data-modifications`).
    pub async fn log_data_modification(&self, event: &DataModificationEvent) -> Result<()> {
        let payload = event.with_defaults();
        self.post_event("/audit-log/v2/data-modifications", &payload)
            .await
    }

    /// Write a Security audit event (`POST {url}/audit-log/v2/security-events`).
    pub async fn log_security_event(&self, event: &SecurityEvent) -> Result<()> {
        let payload = event.with_defaults();
        self.post_event("/audit-log/v2/security-events", &payload)
            .await
    }

    /// Write a Configuration Change audit event (`POST {url}/audit-log/v2/configuration-changes`).
    pub async fn log_configuration_change(&self, event: &ConfigurationChangeEvent) -> Result<()> {
        let payload = event.with_defaults();
        self.post_event("/audit-log/v2/configuration-changes", &payload)
            .await
    }

    async fn post_event<T: Serialize>(&self, endpoint_path: &str, body: &T) -> Result<()> {
        let token = self
            .oauth
            .client_credentials_token(self.subdomain.as_deref())
            .await?;
        let url = format!("{}{}", self.base_url, endpoint_path);

        tracing::debug!(endpoint = endpoint_path, "sending BTP audit log v2 event");

        let resp = self
            .http
            .post(&url)
            .bearer_auth(token.expose())
            .header("Accept", "application/json")
            .json(body)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            let truncated: String = text.chars().take(300).collect();
            return Err(ServiceError::Api {
                service: "audit-log",
                status: status.as_u16(),
                body: truncated,
            });
        }

        Ok(())
    }
}

fn ensure_uuid(uuid: &Option<String>) -> String {
    match uuid.as_deref().map(str::trim) {
        Some(existing) if !existing.is_empty() => existing.to_string(),
        _ => Uuid::new_v4().to_string(),
    }
}

fn ensure_time(time: &Option<String>) -> String {
    match time.as_deref().map(str::trim) {
        Some(existing) if !existing.is_empty() => existing.to_string(),
        _ => Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::DateTime;
    use sap_btp_env::{SecretString, XsuaaCredentials};
    use serde_json::Value;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_credentials(server_uri: &str) -> AuditLogCredentials {
        AuditLogCredentials {
            url: server_uri.to_string(),
            uaa: Some(XsuaaCredentials {
                url: server_uri.to_string(),
                certurl: None,
                uaadomain: String::new(),
                clientid: "audit-client".into(),
                clientsecret: Some(SecretString::new("audit-secret")),
                certificate: None,
                key: None,
                xsappname: "audit!b1".into(),
                verificationkey: None,
                credential_type: Some("binding-secret".into()),
                tenantid: None,
                subaccountid: None,
                trustedclientidsuffix: None,
            }),
        }
    }

    async fn mount_oauth_mock(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "audit-tok-123",
                "token_type": "bearer",
                "expires_in": 3600
            })))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn posts_all_four_audit_log_v2_endpoints_with_auto_uuid_and_time() {
        let server = MockServer::start().await;
        mount_oauth_mock(&server).await;

        for ep in [
            "/audit-log/v2/data-accesses",
            "/audit-log/v2/data-modifications",
            "/audit-log/v2/security-events",
            "/audit-log/v2/configuration-changes",
        ] {
            Mock::given(method("POST"))
                .and(path(ep))
                .and(header("authorization", "Bearer audit-tok-123"))
                .respond_with(ResponseTemplate::new(201))
                .expect(1)
                .mount(&server)
                .await;
        }

        let client = AuditLogClient::from_credentials(&test_credentials(&server.uri())).unwrap();

        let access = DataAccessEvent::builder(
            "alice@example.com",
            AuditObject::new("Invoice").with_id("id", "INV-100"),
            DataSubject::new("Customer")
                .with_id("customerId", "C-42")
                .with_role("Buyer"),
        )
        .attributes(["email", "iban"])
        .channel("API")
        .tenant("$SUBSCRIBER")
        .build();
        client.log_data_access(&access).await.unwrap();

        let modification = DataModificationEvent::builder(
            "bob@example.com",
            AuditObject::new("Profile").with_id("id", "P-7"),
            DataSubject::new("Employee").with_id("empId", "E-7"),
        )
        .attribute("address", Some("Old St"), Some("New Ave"))
        .success(true)
        .build();
        client.log_data_modification(&modification).await.unwrap();

        let security = SecurityEvent::builder("charlie@example.com", "Failed login attempt")
            .ip("203.0.113.10")
            .uuid("11111111-2222-4333-8444-555555555555")
            .time("2026-01-01T00:00:00.000Z")
            .build();
        client.log_security_event(&security).await.unwrap();

        let config_change = ConfigurationChangeEvent::builder(
            "admin@example.com",
            AuditObject::new("FeatureFlag").with_id("name", "strict_csp"),
        )
        .attribute("enabled", Some("false"), Some("true"))
        .success(true)
        .build();
        client
            .log_configuration_change(&config_change)
            .await
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        let audit_reqs: Vec<_> = requests
            .iter()
            .filter(|r| r.url.path().starts_with("/audit-log/v2/"))
            .collect();
        assert_eq!(audit_reqs.len(), 4);

        // Verify auto-generated uuid & RFC3339 time on data-accesses
        let access_body: Value = serde_json::from_slice(&audit_reqs[0].body).unwrap();
        assert!(Uuid::parse_str(access_body["uuid"].as_str().unwrap()).is_ok());
        assert!(DateTime::parse_from_rfc3339(access_body["time"].as_str().unwrap()).is_ok());
        assert_eq!(access_body["object"]["type"], "Invoice");
        assert_eq!(access_body["data_subject"]["role"], "Buyer");

        // Verify explicit uuid & time preserved on security-events
        let sec_body: Value = serde_json::from_slice(&audit_reqs[2].body).unwrap();
        assert_eq!(sec_body["uuid"], "11111111-2222-4333-8444-555555555555");
        assert_eq!(sec_body["time"], "2026-01-01T00:00:00.000Z");
        assert_eq!(sec_body["ip"], "203.0.113.10");
    }

    #[tokio::test]
    async fn returns_api_error_on_non_2xx() {
        let server = MockServer::start().await;
        mount_oauth_mock(&server).await;

        Mock::given(method("POST"))
            .and(path("/audit-log/v2/security-events"))
            .respond_with(ResponseTemplate::new(400).set_body_string("malformed event"))
            .mount(&server)
            .await;

        let client = AuditLogClient::from_credentials(&test_credentials(&server.uri())).unwrap();
        let ev = SecurityEvent::builder("u", "test").build();
        let err = client.log_security_event(&ev).await.unwrap_err();
        match err {
            ServiceError::Api {
                service,
                status,
                body,
            } => {
                assert_eq!(service, "audit-log");
                assert_eq!(status, 400);
                assert!(body.contains("malformed event"));
            }
            other => panic!("expected ServiceError::Api, got {other:?}"),
        }
    }

    #[test]
    fn rejects_missing_uaa_or_url() {
        let no_uaa = AuditLogCredentials {
            url: "https://audit.example".into(),
            uaa: None,
        };
        assert!(matches!(
            AuditLogClient::from_credentials(&no_uaa),
            Err(ServiceError::Config(_))
        ));

        let no_url = AuditLogCredentials {
            url: String::new(),
            uaa: None,
        };
        assert!(matches!(
            AuditLogClient::from_credentials(&no_url),
            Err(ServiceError::Config(_))
        ));
    }
}
