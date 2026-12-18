//! SAP BTP observability primitives: structured Cloud Logging JSON stdout initialization,
//! Axum/Tower correlation-ID & W3C `traceparent` middleware, and OTLP binding configuration.

pub mod correlation;
pub mod error;
pub mod logging;
pub mod otlp;

pub use correlation::{
    CorrelationId, HEADER_CORRELATION_ID, HEADER_TRACEPARENT, HEADER_VCAP_REQUEST_ID, TraceParent,
    correlation_id_middleware, extract_correlation_id,
};
pub use error::{ObservabilityError, Result};
pub use logging::{
    AppMetadata, LogFormat, LoggingConfig, ResolvedLogFormat, active_app_metadata, init_logging,
    resolve_format_with,
};
pub use otlp::OtlpConfig;
