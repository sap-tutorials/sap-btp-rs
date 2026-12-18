//! Strongly typed SAP BTP Destination model and HTTP auth header injection.

use std::collections::HashMap;

use reqwest::RequestBuilder;
use reqwest::header::AUTHORIZATION;
use sap_btp_env::{MtaDestination, SecretString};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::error::{DestinationError, Result};

/// Destination network reachability mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProxyType {
    /// Directly reachable over the public internet or BTP internal network.
    #[default]
    Internet,
    /// Reachable through SAP Cloud Connector and BTP Connectivity Service.
    OnPremise,
}

impl ProxyType {
    /// Parse a BTP `ProxyType` string (defaults to [`ProxyType::Internet`]).
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("OnPremise") {
            Self::OnPremise
        } else {
            Self::Internet
        }
    }
}

/// SAP BTP Destination authentication type.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthenticationType {
    /// No authentication credentials required.
    #[default]
    NoAuthentication,
    /// HTTP Basic authentication (`User` / `Password`).
    BasicAuthentication,
    /// OAuth2 client credentials flow.
    OAuth2ClientCredentials,
    /// OAuth2 JWT bearer user token exchange.
    OAuth2JWTBearer,
    /// OAuth2 SAML bearer assertion flow (`x-sap-security-session: create`).
    OAuth2SAMLBearerAssertion,
    /// SAP Cloud Connector Principal Propagation (`SAP-Connectivity-Authentication`).
    PrincipalPropagation,
    /// Mutual TLS client certificate authentication.
    ClientCertificateAuthentication,
    /// Any other SAP BTP authentication type (e.g. `SAMLAssertion`, `OAuth2UserTokenExchange`).
    Other(String),
}

impl AuthenticationType {
    /// Parse a BTP `Authentication` property string.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "" | "NoAuthentication" => Self::NoAuthentication,
            "BasicAuthentication" => Self::BasicAuthentication,
            "OAuth2ClientCredentials" => Self::OAuth2ClientCredentials,
            "OAuth2JWTBearer" => Self::OAuth2JWTBearer,
            "OAuth2SAMLBearerAssertion" => Self::OAuth2SAMLBearerAssertion,
            "PrincipalPropagation" => Self::PrincipalPropagation,
            "ClientCertificateAuthentication" => Self::ClientCertificateAuthentication,
            other => Self::Other(other.to_string()),
        }
    }

    /// Returns `true` if this destination uses SAML assertion authentication requiring
    /// `x-sap-security-session: create`.
    #[must_use]
    pub fn is_saml_assertion(&self) -> bool {
        matches!(self, Self::OAuth2SAMLBearerAssertion)
            || matches!(self, Self::Other(s) if s.eq_ignore_ascii_case("SAMLAssertion"))
    }
}

/// Pre-formatted HTTP authentication header returned inside `authTokens[*].http_header`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DestinationAuthHeader {
    /// HTTP header name (typically `Authorization`).
    #[serde(default)]
    pub key: String,
    /// HTTP header value (redacted in `Debug` output).
    #[serde(default)]
    pub value: SecretString,
}

/// An authentication token entry returned by the BTP Destination Service (`authTokens`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DestinationAuthToken {
    /// Token type (e.g. `"Bearer"`, `"Basic"`, `"SAML2.0"`).
    #[serde(rename = "type", default)]
    pub token_type: String,
    /// Secret token value.
    #[serde(default)]
    pub value: SecretString,
    /// Token lifetime in seconds (BTP returns either a JSON string or integer).
    #[serde(default, deserialize_with = "deserialize_opt_u64_flexible")]
    pub expires_in: Option<u64>,
    /// Optional error message populated by Destination Service if token retrieval failed.
    #[serde(default)]
    pub error: Option<String>,
    /// Optional pre-rendered HTTP header `{ key, value }` provided by Destination Service.
    #[serde(default)]
    pub http_header: Option<DestinationAuthHeader>,
}

impl DestinationAuthToken {
    /// Returns `true` when this token succeeded and holds a usable credential value.
    #[must_use]
    pub fn is_usable(&self) -> bool {
        self.error.is_none()
            && (!self.value.is_empty()
                || self
                    .http_header
                    .as_ref()
                    .is_some_and(|h| !h.key.is_empty() && !h.value.is_empty()))
    }
}

/// Resolved SAP BTP destination configuration and optional runtime auth tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// Logical destination name.
    pub name: String,
    /// Target base URL.
    pub url: String,
    /// Network reachability (`Internet` vs `OnPremise` via Cloud Connector).
    pub proxy_type: ProxyType,
    /// Configured authentication mechanism.
    pub authentication: AuthenticationType,
    /// Optional SAP Cloud Connector `LocationId` (`CloudConnectorLocationId`).
    pub cloud_connector_location_id: Option<String>,
    /// Whether the caller's bearer token should be forwarded to the target.
    pub forward_auth_token: bool,
    /// Resolved authentication tokens returned by the BTP Destination Service.
    pub auth_tokens: Vec<DestinationAuthToken>,
    /// All stringified destination configuration properties.
    pub properties: HashMap<String, String>,
}

impl Destination {
    /// Convert a Cloud Foundry / MTA `destinations` environment entry into a [`Destination`].
    #[must_use]
    pub fn from_mta(mta: &MtaDestination) -> Self {
        let mut properties = HashMap::new();
        for (k, v) in &mta.extra {
            if let Some(s) = json_value_to_string(v) {
                properties.insert(k.clone(), s);
            }
        }

        let proxy_type = find_prop_ci(&properties, &["ProxyType", "proxyType"])
            .map(ProxyType::parse)
            .unwrap_or_default();

        let authentication = find_prop_ci(&properties, &["Authentication", "authentication"])
            .map(AuthenticationType::parse)
            .unwrap_or_default();

        let cloud_connector_location_id = find_prop_ci(
            &properties,
            &[
                "CloudConnectorLocationId",
                "cloudConnectorLocationId",
                "LocationId",
                "locationId",
            ],
        )
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

        Self {
            name: mta.name.clone(),
            url: mta.url.clone(),
            proxy_type,
            authentication,
            cloud_connector_location_id,
            forward_auth_token: mta.forward_auth_token,
            auth_tokens: Vec::new(),
            properties,
        }
    }

    /// Construct a [`Destination`] from a raw BTP Destination Service REST API response.
    pub(crate) fn from_service_response(
        resp: DestinationServiceResponse,
        fallback_name: &str,
    ) -> Result<Self> {
        let mut properties = HashMap::with_capacity(resp.destination_configuration.len());
        for (k, v) in &resp.destination_configuration {
            if let Some(s) = json_value_to_string(v) {
                properties.insert(k.clone(), s);
            }
        }

        let url = find_prop_ci(&properties, &["URL", "url"])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DestinationError::Parse(format!(
                    "destination {fallback_name:?} missing required URL property"
                ))
            })?
            .to_string();

        let name = find_prop_ci(&properties, &["Name", "name"])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_name)
            .to_string();

        let proxy_type = find_prop_ci(&properties, &["ProxyType", "proxyType"])
            .map(ProxyType::parse)
            .unwrap_or_default();

        let authentication = find_prop_ci(&properties, &["Authentication", "authentication"])
            .map(AuthenticationType::parse)
            .unwrap_or_default();

        let cloud_connector_location_id = find_prop_ci(
            &properties,
            &[
                "CloudConnectorLocationId",
                "cloudConnectorLocationId",
                "LocationId",
                "locationId",
            ],
        )
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

        let forward_auth_token = find_prop_ci(
            &properties,
            &[
                "forwardAuthToken",
                "ForwardAuthToken",
                "HTML5.ForwardAuthToken",
            ],
        )
        .is_some_and(parse_bool_str);

        Ok(Self {
            name,
            url,
            proxy_type,
            authentication,
            cloud_connector_location_id,
            forward_auth_token,
            auth_tokens: resp.auth_tokens,
            properties,
        })
    }

    /// Returns `true` if this destination targets an on-premise system via Cloud Connector.
    #[must_use]
    pub fn is_on_premise(&self) -> bool {
        self.proxy_type == ProxyType::OnPremise
    }

    /// Look up an additional destination property by exact key.
    #[must_use]
    pub fn property(&self, key: &str) -> Option<&str> {
        self.properties.get(key).map(String::as_str)
    }

    /// Return the first usable authentication token from [`Destination::auth_tokens`], if any.
    #[must_use]
    pub fn primary_auth_token(&self) -> Option<&DestinationAuthToken> {
        self.auth_tokens.first().filter(|t| t.is_usable())
    }

    /// Inject authentication headers for this destination onto a [`reqwest::RequestBuilder`].
    ///
    /// Handles:
    /// - `x-sap-security-session: create` for `OAuth2SAMLBearerAssertion` / `SAMLAssertion`
    /// - Resolved `auth_tokens[0]` (`http_header`, `Basic`, or `Bearer`)
    /// - Fallback HTTP Basic auth from `User` / `Password` destination properties
    /// - Caller JWT forwarding when `forward_auth_token` is `true`
    pub fn apply_auth_headers(
        &self,
        mut req: RequestBuilder,
        user_jwt: Option<&str>,
    ) -> RequestBuilder {
        if self.authentication.is_saml_assertion() {
            req = req.header("x-sap-security-session", "create");
        }

        if let Some(token) = self.primary_auth_token() {
            if let Some(hdr) = &token.http_header
                && !hdr.key.is_empty()
                && !hdr.value.is_empty()
            {
                req = req.header(&hdr.key, hdr.value.expose());
            } else if token.token_type.eq_ignore_ascii_case("Basic") {
                req = req.header(AUTHORIZATION, format!("Basic {}", token.value.expose()));
            } else {
                req = req.bearer_auth(token.value.expose());
            }
        } else if self.authentication == AuthenticationType::BasicAuthentication
            && let Some(user) = find_prop_ci(&self.properties, &["User", "user", "username"])
        {
            let password = find_prop_ci(&self.properties, &["Password", "password"]);
            req = req.basic_auth(user, password);
        } else if self.forward_auth_token
            && let Some(jwt) = user_jwt
            && !jwt.is_empty()
        {
            req = req.bearer_auth(jwt);
        }

        req
    }
}

/// Raw JSON envelope returned by `GET /destination-configuration/v1/destinations/{name}`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DestinationServiceResponse {
    #[serde(default)]
    pub destination_configuration: HashMap<String, Value>,
    #[serde(default)]
    pub auth_tokens: Vec<DestinationAuthToken>,
}

fn find_prop_ci<'a>(props: &'a HashMap<String, String>, candidates: &[&str]) -> Option<&'a str> {
    for &key in candidates {
        if let Some(val) = props.get(key) {
            return Some(val.as_str());
        }
    }
    None
}

fn json_value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Null => None,
        Value::Array(_) | Value::Object(_) => Some(v.to_string()),
    }
}

fn parse_bool_str(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes"
    )
}

fn deserialize_opt_u64_flexible<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<u64>, D::Error> {
    let v = Option::<Value>::deserialize(d)?;
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom("expires_in out of u64 range")),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => s
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|_| serde::de::Error::custom(format!("invalid expires_in: {s:?}"))),
        _ => Err(serde::de::Error::custom(
            "expected integer or string expires_in",
        )),
    }
}
