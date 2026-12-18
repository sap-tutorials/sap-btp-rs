//! Environment loader for Cloud Foundry (`VCAP_SERVICES`), Kyma (`SERVICE_BINDING_ROOT`),
//! local `default-env.json`, `VCAP_APPLICATION`, and MTA `destinations`.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::bindings::{
    AuditLogCredentials, CloudLoggingCredentials, ConnectivityCredentials, CredStoreCredentials,
    DestinationCredentials, HanaCredentials, IasCredentials, MalwareScannerCredentials,
    MtaDestination, RedisCredentials, VcapApplication, VcapService, XsuaaCredentials,
};
use crate::error::{EnvError, Result};

/// Filter query for locating one or more service bindings.
#[derive(Debug, Clone, Default)]
pub struct ServiceQuery {
    /// Exact service instance name match (`name` or `instance_name`).
    pub name: Option<String>,
    /// Exact service broker label match (or map key in `VCAP_SERVICES`).
    pub label: Option<String>,
    /// Required tag in `service.tags`.
    pub tag: Option<String>,
    /// Required service plan in `service.plan`.
    pub plan: Option<String>,
}

impl ServiceQuery {
    /// Match a binding by exact instance name.
    #[must_use]
    pub fn by_name(name: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
            ..Self::default()
        }
    }

    /// Match a binding by broker label (e.g. `"xsuaa"`, `"credstore"`).
    #[must_use]
    pub fn by_label(label: impl Into<String>) -> Self {
        Self {
            label: Some(label.into()),
            ..Self::default()
        }
    }

    /// Match a binding by broker tag (e.g. `"hana"`, `"credstore"`).
    #[must_use]
    pub fn by_tag(tag: impl Into<String>) -> Self {
        Self {
            tag: Some(tag.into()),
            ..Self::default()
        }
    }

    /// Add a plan constraint.
    #[must_use]
    pub fn with_plan(mut self, plan: impl Into<String>) -> Self {
        self.plan = Some(plan.into());
        self
    }

    /// Add a tag constraint.
    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tag = Some(tag.into());
        self
    }

    /// Add a label constraint.
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    fn matches(&self, group_key: &str, svc: &VcapService) -> bool {
        if let Some(name) = &self.name
            && svc.name != *name
            && svc.instance_name != *name
        {
            return false;
        }
        if let Some(label) = &self.label
            && svc.label != *label
            && group_key != label
        {
            return false;
        }
        if let Some(tag) = &self.tag
            && !svc.tags.iter().any(|t| t == tag)
            && svc.label != *tag
            && group_key != tag
        {
            return false;
        }
        if let Some(plan) = &self.plan
            && svc.plan != *plan
        {
            return false;
        }
        true
    }

    fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(n) = &self.name {
            parts.push(format!("name={n:?}"));
        }
        if let Some(l) = &self.label {
            parts.push(format!("label={l:?}"));
        }
        if let Some(t) = &self.tag {
            parts.push(format!("tag={t:?}"));
        }
        if let Some(p) = &self.plan {
            parts.push(format!("plan={p:?}"));
        }
        if parts.is_empty() {
            "<any>".to_string()
        } else {
            parts.join(", ")
        }
    }
}

#[derive(Debug, Deserialize)]
struct EnvFileEnvelope {
    #[serde(rename = "VCAP_SERVICES", default)]
    vcap_services: Option<HashMap<String, Vec<VcapService>>>,
    #[serde(rename = "VCAP_APPLICATION", default)]
    vcap_application: Option<VcapApplication>,
    #[serde(default)]
    destinations: Option<Value>,
}

/// Snapshot of resolved SAP BTP runtime environment and service bindings.
#[derive(Debug, Clone, Default)]
pub struct BtpEnvironment {
    services: HashMap<String, Vec<VcapService>>,
    application: Option<VcapApplication>,
    destinations: Vec<MtaDestination>,
    port: u16,
}

impl BtpEnvironment {
    /// Load bindings from the current process environment, falling back to
    /// `SERVICE_BINDING_ROOT` (Kyma/Kubernetes) and then `./default-env.json` (local dev).
    pub fn load() -> Result<Self> {
        let port = env::var("PORT")
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .unwrap_or(8080);

        let mut env_state = Self {
            port,
            ..Self::default()
        };

        // 1. VCAP_APPLICATION
        if let Ok(raw) = env::var("VCAP_APPLICATION")
            && !raw.trim().is_empty()
        {
            env_state.application =
                Some(serde_json::from_str(&raw).map_err(|source| EnvError::Json {
                    context: "VCAP_APPLICATION".to_string(),
                    source,
                })?);
        }

        // 2. VCAP_SERVICES
        if let Ok(raw) = env::var("VCAP_SERVICES")
            && !raw.trim().is_empty()
        {
            env_state.services = serde_json::from_str(&raw).map_err(|source| EnvError::Json {
                context: "VCAP_SERVICES".to_string(),
                source,
            })?;
        } else if let Ok(root) = env::var("SERVICE_BINDING_ROOT")
            && !root.trim().is_empty()
        {
            env_state.services = load_service_binding_root(Path::new(&root))?;
        } else {
            let default_path = resolve_env_path(false);
            if default_path.exists() {
                env_state.merge_env_file(&default_path)?;
            }
        }

        // 3. MTA `destinations` env var (JSON array)
        if let Ok(raw) = env::var("destinations")
            && !raw.trim().is_empty()
        {
            env_state.destinations =
                serde_json::from_str(&raw).map_err(|source| EnvError::Json {
                    context: "destinations".to_string(),
                    source,
                })?;
        }

        Ok(env_state)
    }

    /// Construct a `BtpEnvironment` from a JSON string containing `VCAP_SERVICES`.
    pub fn from_vcap_json(vcap_services_json: &str) -> Result<Self> {
        let services: HashMap<String, Vec<VcapService>> = serde_json::from_str(vcap_services_json)
            .map_err(|source| EnvError::Json {
                context: "VCAP_SERVICES".to_string(),
                source,
            })?;
        Ok(Self {
            services,
            port: 8080,
            ..Self::default()
        })
    }

    /// Load a `BtpEnvironment` explicitly from a `default-env.json` file.
    pub fn from_env_file(path: impl AsRef<Path>) -> Result<Self> {
        let mut state = Self {
            port: 8080,
            ..Self::default()
        };
        state.merge_env_file(path.as_ref())?;
        Ok(state)
    }

    /// Load a `BtpEnvironment` explicitly from a Kubernetes `SERVICE_BINDING_ROOT` directory.
    pub fn from_service_binding_root(root: impl AsRef<Path>) -> Result<Self> {
        let services = load_service_binding_root(root.as_ref())?;
        Ok(Self {
            services,
            port: 8080,
            ..Self::default()
        })
    }

    /// Merge bindings from a `default-env.json` file into this environment.
    pub fn merge_env_file(&mut self, path: &Path) -> Result<()> {
        let raw = fs::read_to_string(path).map_err(|source| EnvError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let envelope: EnvFileEnvelope =
            serde_json::from_str(&raw).map_err(|source| EnvError::Json {
                context: path.display().to_string(),
                source,
            })?;

        if let Some(svcs) = envelope.vcap_services {
            for (k, v) in svcs {
                self.services.entry(k).or_default().extend(v);
            }
        }
        if self.application.is_none() {
            self.application = envelope.vcap_application;
        }
        if self.destinations.is_empty()
            && let Some(dest_val) = envelope.destinations
        {
            self.destinations = match dest_val {
                Value::Array(_) => {
                    serde_json::from_value(dest_val).map_err(|source| EnvError::Json {
                        context: format!("{}:destinations", path.display()),
                        source,
                    })?
                }
                Value::String(s) if !s.trim().is_empty() => {
                    serde_json::from_str(&s).map_err(|source| EnvError::Json {
                        context: format!("{}:destinations", path.display()),
                        source,
                    })?
                }
                _ => Vec::new(),
            };
        }
        Ok(())
    }

    /// Attach or replace MTA destinations (useful for tests or programmatic overrides).
    #[must_use]
    pub fn with_destinations(mut self, destinations: Vec<MtaDestination>) -> Self {
        self.destinations = destinations;
        self
    }

    /// Return the Cloud Foundry HTTP listen port (`PORT`, default `8080`).
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Return `VCAP_APPLICATION` metadata if running on Cloud Foundry.
    #[must_use]
    pub fn application(&self) -> Option<&VcapApplication> {
        self.application.as_ref()
    }

    /// Return `true` when running inside Cloud Foundry (`VCAP_APPLICATION` is present).
    #[must_use]
    pub fn is_cloud_foundry(&self) -> bool {
        self.application.is_some()
    }

    /// Return all parsed MTA destinations from the `destinations` environment variable.
    #[must_use]
    pub fn destinations(&self) -> &[MtaDestination] {
        &self.destinations
    }

    /// Look up an MTA destination by logical name (e.g. `"srv-api"`).
    #[must_use]
    pub fn destination(&self, name: &str) -> Option<&MtaDestination> {
        self.destinations.iter().find(|d| d.name == name)
    }

    /// Find all service bindings matching `query`.
    #[must_use]
    pub fn find_services(&self, query: &ServiceQuery) -> Vec<&VcapService> {
        let mut out = Vec::new();
        for (group_key, svcs) in &self.services {
            for svc in svcs {
                if query.matches(group_key, svc) {
                    out.push(svc);
                }
            }
        }
        out
    }

    /// Find a single service binding matching `query`.
    /// Returns [`EnvError::ServiceNotFound`] if none match or [`EnvError::AmbiguousService`] if >1 match.
    pub fn find_service(&self, query: &ServiceQuery) -> Result<&VcapService> {
        let matches = self.find_services(query);
        match matches.len() {
            0 => Err(EnvError::ServiceNotFound(query.describe())),
            1 => Ok(matches[0]),
            count => Err(EnvError::AmbiguousService {
                query: query.describe(),
                count,
            }),
        }
    }

    /// Find a single service binding and deserialize its `credentials` into `T`.
    pub fn service_credentials<T: serde::de::DeserializeOwned>(
        &self,
        query: &ServiceQuery,
    ) -> Result<T> {
        self.find_service(query)?.parse_credentials()
    }

    /// Resolve SAP HANA credentials (respecting `TARGET_CONTAINER` when `name` is `None`).
    pub fn hana(&self, name: Option<&str>) -> Result<HanaCredentials> {
        let target = name
            .map(ToString::to_string)
            .or_else(|| env::var("TARGET_CONTAINER").ok().filter(|s| !s.is_empty()));
        let query = match target {
            Some(n) => ServiceQuery::by_name(n),
            None => ServiceQuery::by_tag("hana"),
        };
        self.service_credentials(&query)
    }

    /// Resolve XSUAA (`xsuaa`) credentials.
    pub fn xsuaa(&self) -> Result<XsuaaCredentials> {
        self.service_credentials(&ServiceQuery::by_tag("xsuaa"))
    }

    /// Resolve SAP Cloud Identity Services (`identity` / IAS) credentials.
    pub fn ias(&self) -> Result<IasCredentials> {
        self.service_credentials(&ServiceQuery::by_label("identity"))
    }

    /// Resolve BTP Credential Store (`credstore`) credentials.
    pub fn credstore(&self) -> Result<CredStoreCredentials> {
        self.service_credentials(&ServiceQuery::by_tag("credstore"))
    }

    /// Resolve BTP Destination Service (`destination`) credentials.
    pub fn destination_service(&self) -> Result<DestinationCredentials> {
        self.service_credentials(&ServiceQuery::by_tag("destination"))
    }

    /// Resolve BTP Connectivity Service (`connectivity`) credentials.
    pub fn connectivity(&self) -> Result<ConnectivityCredentials> {
        self.service_credentials(&ServiceQuery::by_tag("connectivity"))
    }

    /// Resolve Redis (`redis-cache` / `redis`) credentials.
    pub fn redis(&self) -> Result<RedisCredentials> {
        self.service_credentials(&ServiceQuery::by_tag("redis"))
            .or_else(|_| self.service_credentials(&ServiceQuery::by_label("redis-cache")))
    }

    /// Resolve BTP Cloud Logging (`cloud-logging`) credentials.
    pub fn cloud_logging(&self) -> Result<CloudLoggingCredentials> {
        self.service_credentials(&ServiceQuery::by_label("cloud-logging"))
    }

    /// Resolve BTP Audit Log (`auditlog`) credentials.
    pub fn audit_log(&self) -> Result<AuditLogCredentials> {
        self.service_credentials(&ServiceQuery::by_tag("auditlog"))
    }

    /// Resolve BTP Malware Scanner (`malware-scanner`) credentials.
    pub fn malware_scanner(&self) -> Result<MalwareScannerCredentials> {
        self.service_credentials(&ServiceQuery::by_label("malware-scanner"))
    }
}

/// Resolve the path to `default-env.json` (or `default-env-admin.json`) in the current directory.
#[must_use]
pub fn resolve_env_path(admin: bool) -> PathBuf {
    let filename = if admin {
        "default-env-admin.json"
    } else {
        "default-env.json"
    };
    match env::current_dir() {
        Ok(cwd) => cwd.join(filename),
        Err(_) => PathBuf::from(filename),
    }
}

/// Load service bindings from a Kubernetes / Kyma `SERVICE_BINDING_ROOT` directory.
///
/// Each subdirectory represents one service binding; files inside become keys in `credentials`
/// (with `type`, `provider`, `plan`, and `tags` mapped onto `VcapService` metadata).
fn load_service_binding_root(root: &Path) -> Result<HashMap<String, Vec<VcapService>>> {
    let mut services: HashMap<String, Vec<VcapService>> = HashMap::new();
    let entries = fs::read_dir(root).map_err(|source| EnvError::Io {
        path: root.to_path_buf(),
        source,
    })?;

    for entry in entries {
        let entry = entry.map_err(|source| EnvError::Io {
            path: root.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        let mut creds = Map::new();
        let mut label = String::new();
        let mut plan = String::new();
        let mut tags = Vec::new();

        let files = fs::read_dir(&path).map_err(|source| EnvError::Io {
            path: path.clone(),
            source,
        })?;
        for file in files {
            let file = file.map_err(|source| EnvError::Io {
                path: path.clone(),
                source,
            })?;
            let fpath = file.path();
            if !fpath.is_file() {
                continue;
            }
            let key = file.file_name().to_string_lossy().into_owned();
            if key.starts_with('.') {
                continue;
            }
            let raw = fs::read_to_string(&fpath).map_err(|source| EnvError::Io {
                path: fpath,
                source,
            })?;
            let trimmed = raw.trim();
            match key.as_str() {
                "type" => label = trimmed.to_string(),
                "plan" => plan = trimmed.to_string(),
                "tags" => {
                    if let Ok(parsed) = serde_json::from_str::<Vec<String>>(trimmed) {
                        tags = parsed;
                    } else {
                        tags = trimmed
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                    }
                }
                _ => {
                    let val = serde_json::from_str::<Value>(trimmed)
                        .unwrap_or_else(|_| Value::String(trimmed.to_string()));
                    creds.insert(key, val);
                }
            }
        }

        if label.is_empty() {
            label = dir_name.clone();
        }
        if tags.is_empty() {
            tags.push(label.clone());
        }

        let svc = VcapService {
            name: dir_name.clone(),
            instance_name: dir_name,
            label: label.clone(),
            plan,
            tags,
            credentials: Value::Object(creds),
        };
        services.entry(label).or_default().push(svc);
    }

    Ok(services)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const SAMPLE_VCAP: &str = r#"{
      "hana": [{
        "name": "tutorials-hana",
        "label": "hana",
        "plan": "hdi-shared",
        "tags": ["hana", "database"],
        "credentials": {
          "host": "hana.example.com",
          "port": "443",
          "user": "RT_USER",
          "password": "super-secret-password",
          "schema": "TUTORIALS",
          "encrypt": "true"
        }
      }],
      "xsuaa": [{
        "name": "tutorials-xsuaa",
        "label": "xsuaa",
        "plan": "application",
        "tags": ["xsuaa"],
        "credentials": {
          "url": "https://sub.authentication.eu10.hana.ondemand.com",
          "certurl": "https://sub.authentication.cert.eu10.hana.ondemand.com",
          "uaadomain": "authentication.eu10.hana.ondemand.com",
          "clientid": "sb-tutorials!t1",
          "xsappname": "tutorials!t1",
          "credential-type": "x509",
          "certificate": "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----",
          "key": "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----"
        }
      }],
      "credstore": [{
        "name": "tutorials-credstore",
        "label": "credstore",
        "plan": "standard",
        "tags": ["credstore"],
        "credentials": {
          "url": "https://credstore.cfapps.eu10.hana.ondemand.com/api/v1/credentials",
          "username": "cred-user",
          "certificate": "CERT",
          "key": "KEY",
          "encryption": {
            "client_private_key": "RAWBASE64",
            "server_public_key": "RAWSPKI"
          }
        }
      }]
    }"#;

    #[test]
    fn resolves_typed_bindings_and_redacts_secrets() {
        let env = BtpEnvironment::from_vcap_json(SAMPLE_VCAP).unwrap();

        let hana = env.hana(None).unwrap();
        assert_eq!(hana.host, "hana.example.com");
        assert_eq!(hana.port, 443);
        assert!(hana.encrypt);
        assert!(hana.ssl_validate_certificate);
        assert_eq!(hana.password.expose(), "super-secret-password");
        assert!(!format!("{hana:?}").contains("super-secret-password"));
        assert!(format!("{hana:?}").contains("[REDACTED]"));

        let xsuaa = env.xsuaa().unwrap();
        assert!(xsuaa.is_x509());
        assert_eq!(
            xsuaa.token_base_url(),
            "https://sub.authentication.cert.eu10.hana.ondemand.com"
        );

        let cs = env.credstore().unwrap();
        assert!(cs.is_mtls());
        assert!(cs.is_payload_encryption_enabled());
    }

    #[test]
    fn loads_default_env_file_with_destinations() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("default-env.json");
        fs::write(
            &file,
            r#"{
              "VCAP_SERVICES": {
                "identity": [{
                  "name": "tutorials-identity",
                  "label": "identity",
                  "plan": "application",
                  "credentials": {
                    "url": "https://tenant.accounts.ondemand.com",
                    "clientid": "ias-client",
                    "domains": ["accounts.ondemand.com"]
                  }
                }]
              },
              "destinations": [
                { "name": "srv-api", "url": "http://localhost:4004", "forwardAuthToken": true }
              ]
            }"#,
        )
        .unwrap();

        let env = BtpEnvironment::from_env_file(&file).unwrap();
        let ias = env.ias().unwrap();
        assert_eq!(ias.clientid, "ias-client");
        assert_eq!(ias.domains, vec!["accounts.ondemand.com"]);

        let dest = env.destination("srv-api").unwrap();
        assert_eq!(dest.url, "http://localhost:4004");
        assert!(dest.forward_auth_token);
    }

    #[test]
    fn loads_kyma_service_binding_root() {
        let dir = tempdir().unwrap();
        let cs_dir = dir.path().join("tutorials-credstore");
        fs::create_dir(&cs_dir).unwrap();
        fs::write(cs_dir.join("type"), "credstore").unwrap();
        fs::write(cs_dir.join("plan"), "standard").unwrap();
        fs::write(cs_dir.join("url"), "https://credstore.example/api").unwrap();
        fs::write(cs_dir.join("username"), "u1").unwrap();
        fs::write(cs_dir.join("password"), "p1").unwrap();

        let env = BtpEnvironment::from_service_binding_root(dir.path()).unwrap();
        let cs = env.credstore().unwrap();
        assert_eq!(cs.url, "https://credstore.example/api");
        assert!(!cs.is_mtls());
        assert!(!cs.is_payload_encryption_enabled());
    }
}
