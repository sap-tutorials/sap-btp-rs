//! SAP BTP Cloud Foundry & Kyma service binding and environment resolver.
//!
//! Resolves service bindings from:
//! 1. `VCAP_SERVICES` environment variable (Cloud Foundry / `cds bind --exec`)
//! 2. `SERVICE_BINDING_ROOT` directory tree (Kyma / Kubernetes Service Binding Specification)
//! 3. `default-env.json` / `default-env-admin.json` local fallback files
//!
//! Also parses `VCAP_APPLICATION`, Cloud Foundry `PORT`, and MTA `destinations` JSON arrays,
//! and provides strongly typed credential structs with secret-redacting `Debug` implementations.

pub mod bindings;
pub mod error;
pub mod loader;
pub mod tls;

pub use bindings::{
    AuditLogCredentials, CloudLoggingCredentials, ConnectivityCredentials, CredStoreCredentials,
    CredStoreEncryption, DestinationCredentials, HanaCredentials, IasCredentials,
    MalwareScannerCredentials, MtaDestination, RedisCredentials, SecretString, VcapApplication,
    VcapService, XsuaaCredentials,
};
pub use error::{EnvError, Result};
pub use loader::{BtpEnvironment, ServiceQuery};
pub use tls::ensure_rustls_ring_provider;
