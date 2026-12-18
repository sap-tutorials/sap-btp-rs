//! SAP BTP Cloud Logging OTLP ingestion configuration helper.

use sap_btp_env::{CloudLoggingCredentials, SecretString};
use url::Url;

use crate::error::{ObservabilityError, Result};

/// Parsed OTLP mTLS ingestion configuration derived from a SAP BTP `cloud-logging` service binding.
#[derive(Debug, Clone)]
pub struct OtlpConfig {
    /// Normalized OTLP base endpoint URL (e.g. `https://ingest-otlp-...:443`).
    pub endpoint: String,
    /// Parsed ingestion hostname.
    pub host: String,
    /// Parsed ingestion port (defaults to `443` for HTTPS).
    pub port: u16,
    /// Client mTLS certificate PEM (`ingest-otlp-cert`).
    pub client_cert_pem: String,
    /// Client mTLS private key PEM (`ingest-otlp-key`), redacted in `Debug` output.
    pub client_key_pem: SecretString,
    /// Optional server CA certificate PEM (`server-ca`) for verifying the ingestion endpoint.
    pub server_ca_pem: Option<String>,
    /// Optional OpenSearch Dashboards URL (`dashboards-endpoint`).
    pub dashboards_endpoint: Option<String>,
}

impl OtlpConfig {
    /// Parse and validate OTLP ingestion settings from [`CloudLoggingCredentials`].
    ///
    /// Normalizes bare `host:port` endpoints emitted by SAP BTP Cloud Logging bindings by
    /// prepending `https://` when no URL scheme is present.
    pub fn from_binding(creds: &CloudLoggingCredentials) -> Result<Self> {
        let raw_endpoint = creds
            .ingest_otlp_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ObservabilityError::Config(
                    "cloud-logging binding missing 'ingest-otlp-endpoint'".into(),
                )
            })?;

        let normalized = if raw_endpoint.contains("://") {
            raw_endpoint.to_string()
        } else {
            format!("https://{raw_endpoint}")
        };

        let parsed_url = Url::parse(&normalized)?;
        let host = parsed_url
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                ObservabilityError::Config(format!(
                    "cloud-logging 'ingest-otlp-endpoint' has no host: {raw_endpoint:?}"
                ))
            })?
            .to_string();
        let port = parsed_url.port_or_known_default().unwrap_or(443);
        let endpoint = parsed_url.as_str().trim_end_matches('/').to_string();

        let client_cert_pem = creds
            .ingest_otlp_cert
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ObservabilityError::Config(
                    "cloud-logging binding missing 'ingest-otlp-cert'".into(),
                )
            })?
            .to_string();

        let client_key_raw = creds
            .ingest_otlp_key
            .as_ref()
            .map(|k| k.expose().trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ObservabilityError::Config("cloud-logging binding missing 'ingest-otlp-key'".into())
            })?;

        let server_ca_pem = creds
            .server_ca
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let dashboards_endpoint = creds
            .dashboards_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        Ok(Self {
            endpoint,
            host,
            port,
            client_cert_pem,
            client_key_pem: SecretString::new(client_key_raw),
            server_ca_pem,
            dashboards_endpoint,
        })
    }

    /// Return the OTLP/HTTP traces ingestion URL (`{endpoint}/v1/traces`).
    #[must_use]
    pub fn traces_endpoint(&self) -> String {
        format!("{}/v1/traces", self.endpoint)
    }

    /// Return the OTLP/HTTP metrics ingestion URL (`{endpoint}/v1/metrics`).
    #[must_use]
    pub fn metrics_endpoint(&self) -> String {
        format!("{}/v1/metrics", self.endpoint)
    }

    /// Return the OTLP/HTTP logs ingestion URL (`{endpoint}/v1/logs`).
    #[must_use]
    pub fn logs_endpoint(&self) -> String {
        format!("{}/v1/logs", self.endpoint)
    }

    /// Return `true` if a custom `server-ca` PEM certificate is configured.
    #[must_use]
    pub fn has_server_ca(&self) -> bool {
        self.server_ca_pem.is_some()
    }

    /// Combine client certificate and private key PEMs into a single buffer suitable for mTLS HTTP clients.
    #[must_use]
    pub fn combined_identity_pem(&self) -> SecretString {
        let mut combined = String::with_capacity(
            self.client_cert_pem.len() + self.client_key_pem.expose().len() + 2,
        );
        combined.push_str(&self.client_cert_pem);
        combined.push('\n');
        combined.push_str(self.client_key_pem.expose());
        combined.push('\n');
        SecretString::new(combined)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_binding() -> CloudLoggingCredentials {
        CloudLoggingCredentials {
            ingest_otlp_endpoint: Some(
                "ingest-otlp-abc.cls-01.cfapps.eu10.hana.ondemand.com:443".into(),
            ),
            ingest_otlp_cert: Some(
                "-----BEGIN CERTIFICATE-----\nCLIENTCERT\n-----END CERTIFICATE-----".into(),
            ),
            ingest_otlp_key: Some(SecretString::new(
                "-----BEGIN PRIVATE KEY-----\nSUPERSECRETKEY\n-----END PRIVATE KEY-----",
            )),
            server_ca: Some(
                "-----BEGIN CERTIFICATE-----\nSERVERCA\n-----END CERTIFICATE-----".into(),
            ),
            dashboards_endpoint: Some(
                "https://dashboards-abc.cls-01.cfapps.eu10.hana.ondemand.com".into(),
            ),
        }
    }

    #[test]
    fn parses_btp_cloud_logging_binding_without_scheme() {
        let cfg = OtlpConfig::from_binding(&sample_binding()).unwrap();
        assert_eq!(
            cfg.endpoint,
            "https://ingest-otlp-abc.cls-01.cfapps.eu10.hana.ondemand.com"
        );
        assert_eq!(
            cfg.host,
            "ingest-otlp-abc.cls-01.cfapps.eu10.hana.ondemand.com"
        );
        assert_eq!(cfg.port, 443);
        assert!(cfg.has_server_ca());
        assert_eq!(
            cfg.traces_endpoint(),
            "https://ingest-otlp-abc.cls-01.cfapps.eu10.hana.ondemand.com/v1/traces"
        );
        assert_eq!(
            cfg.metrics_endpoint(),
            "https://ingest-otlp-abc.cls-01.cfapps.eu10.hana.ondemand.com/v1/metrics"
        );
        assert_eq!(
            cfg.logs_endpoint(),
            "https://ingest-otlp-abc.cls-01.cfapps.eu10.hana.ondemand.com/v1/logs"
        );

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("SUPERSECRETKEY"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn parses_explicit_scheme_and_custom_port_without_server_ca() {
        let mut creds = sample_binding();
        creds.ingest_otlp_endpoint = Some("https://otlp.internal.example:4318/".into());
        creds.server_ca = Some("   ".into());

        let cfg = OtlpConfig::from_binding(&creds).unwrap();
        assert_eq!(cfg.endpoint, "https://otlp.internal.example:4318");
        assert_eq!(cfg.host, "otlp.internal.example");
        assert_eq!(cfg.port, 4318);
        assert!(!cfg.has_server_ca());
        assert!(cfg.combined_identity_pem().expose().contains("CLIENTCERT"));
        assert!(
            cfg.combined_identity_pem()
                .expose()
                .contains("SUPERSECRETKEY")
        );
    }

    #[test]
    fn rejects_missing_required_fields() {
        let mut missing_ep = sample_binding();
        missing_ep.ingest_otlp_endpoint = None;
        assert!(matches!(
            OtlpConfig::from_binding(&missing_ep),
            Err(ObservabilityError::Config(_))
        ));

        let mut missing_cert = sample_binding();
        missing_cert.ingest_otlp_cert = Some(String::new());
        assert!(matches!(
            OtlpConfig::from_binding(&missing_cert),
            Err(ObservabilityError::Config(_))
        ));

        let mut missing_key = sample_binding();
        missing_key.ingest_otlp_key = None;
        assert!(matches!(
            OtlpConfig::from_binding(&missing_key),
            Err(ObservabilityError::Config(_))
        ));
    }
}
