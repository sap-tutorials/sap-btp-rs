//! Typed async Rust clients for SAP BTP platform services:
//! - [`AuditLogClient`] — SAP BTP Audit Log Service v2 (`data-accesses`, `data-modifications`, `security-events`, `configuration-changes`)
//! - [`MalwareScannerClient`] — SAP BTP Malware Scanning Service (`/scan`, `/info`)

pub mod audit_log;
pub mod error;
pub mod malware_scanner;

pub use audit_log::{
    AccessedAttribute, AuditAttachment, AuditLogClient, AuditObject, ConfigurationChangeEvent,
    ConfigurationChangeEventBuilder, DataAccessEvent, DataAccessEventBuilder,
    DataModificationEvent, DataModificationEventBuilder, DataSubject, ModifiedAttribute,
    SecurityEvent, SecurityEventBuilder,
};
pub use error::{Result, ServiceError};
pub use malware_scanner::{MalwareScannerClient, ScanResult, ScannerInfo};
