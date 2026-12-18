//! Structured BTP Cloud Logging JSON stdout and local pretty-format `tracing` initialization.

use std::env;
use std::sync::OnceLock;

use sap_btp_env::{BtpEnvironment, VcapApplication};
use serde::Serialize;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::error::{ObservabilityError, Result};

static ACTIVE_APP_METADATA: OnceLock<AppMetadata> = OnceLock::new();

/// Requested log output format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogFormat {
    /// Auto-detect: JSON when `VCAP_APPLICATION` is present (Cloud Foundry / BTP Cloud Logging),
    /// otherwise human-readable pretty format (overridable via `LOG_FORMAT=json|pretty`).
    #[default]
    Auto,
    /// Structured JSON lines on stdout (OpenSearch / SAP BTP Cloud Logging format).
    Json,
    /// Human-readable pretty-printed output for local development.
    Pretty,
}

impl LogFormat {
    /// Parse a format selector string such as `"json"` or `"pretty"`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Some(Self::Json),
            "pretty" | "text" | "human" => Some(Self::Pretty),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }
}

/// Concrete log output format after resolving [`LogFormat::Auto`] and environment variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedLogFormat {
    /// Structured JSON output for BTP Cloud Logging / OpenSearch.
    Json,
    /// Human-readable pretty output for local development.
    Pretty,
}

impl ResolvedLogFormat {
    /// Return a lowercase string representation (`"json"` or `"pretty"`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Pretty => "pretty",
        }
    }
}

/// Application identity metadata extracted from Cloud Foundry `VCAP_APPLICATION`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AppMetadata {
    /// Cloud Foundry application name (`VCAP_APPLICATION.application_name`).
    pub app_name: Option<String>,
    /// Cloud Foundry space name (`VCAP_APPLICATION.space_name`).
    pub space_name: Option<String>,
    /// Cloud Foundry instance index (`VCAP_APPLICATION.instance_index` or `CF_INSTANCE_INDEX`).
    pub instance_index: Option<u32>,
    /// Cloud Foundry organization name (`VCAP_APPLICATION.organization_name`).
    pub organization_name: Option<String>,
    /// Cloud Foundry application GUID (`VCAP_APPLICATION.application_id`).
    pub application_id: Option<String>,
}

impl AppMetadata {
    /// Extract [`AppMetadata`] from a parsed [`VcapApplication`].
    #[must_use]
    pub fn from_vcap(vcap: &VcapApplication) -> Self {
        let cf_index = env::var("CF_INSTANCE_INDEX")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        Self::from_vcap_with_fallback_index(vcap, cf_index)
    }

    /// Extract [`AppMetadata`] from a [`VcapApplication`] with an explicit fallback instance index.
    #[must_use]
    pub fn from_vcap_with_fallback_index(
        vcap: &VcapApplication,
        fallback_instance_index: Option<u32>,
    ) -> Self {
        Self {
            app_name: non_empty(&vcap.application_name),
            space_name: non_empty(&vcap.space_name),
            instance_index: vcap.instance_index.or(fallback_instance_index),
            organization_name: non_empty(&vcap.organization_name),
            application_id: non_empty(&vcap.application_id),
        }
    }

    /// Attempt to parse [`AppMetadata`] from the `VCAP_APPLICATION` and `CF_INSTANCE_INDEX` env vars.
    #[must_use]
    pub fn from_env() -> Self {
        let cf_index = env::var("CF_INSTANCE_INDEX")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());

        if let Ok(raw) = env::var("VCAP_APPLICATION")
            && !raw.trim().is_empty()
            && let Ok(vcap) = serde_json::from_str::<VcapApplication>(&raw)
        {
            return Self::from_vcap_with_fallback_index(&vcap, cf_index);
        }

        Self {
            instance_index: cf_index,
            ..Self::default()
        }
    }

    /// Create a root `tracing::Span` pre-populated with `app_name`, `space_name`, and `instance_index`.
    #[must_use]
    pub fn root_span(&self) -> tracing::Span {
        tracing::info_span!(
            "btp_app",
            app_name = self.app_name.as_deref(),
            space_name = self.space_name.as_deref(),
            instance_index = self.instance_index,
        )
    }
}

/// Configuration for [`init_logging`].
#[derive(Debug, Clone)]
pub struct LoggingConfig {
    /// Output format mode (`Auto`, `Json`, or `Pretty`).
    pub format: LogFormat,
    /// Fallback `RUST_LOG` filter directive when `RUST_LOG` is unset (default `"info"`).
    pub default_filter: String,
    /// Optional explicit `VCAP_APPLICATION` metadata (if `None`, read from `VCAP_APPLICATION` env var).
    pub vcap_application: Option<VcapApplication>,
    /// Include Rust module target paths in log events (default `true`).
    pub include_target: bool,
    /// Include source file and line numbers in log events (default `false`).
    pub include_file_line: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            format: LogFormat::Auto,
            default_filter: "info".to_string(),
            vcap_application: None,
            include_target: true,
            include_file_line: false,
        }
    }
}

impl LoggingConfig {
    /// Create a default [`LoggingConfig`] (`Auto` format, `"info"` filter).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Override the log output format.
    #[must_use]
    pub fn with_format(mut self, format: LogFormat) -> Self {
        self.format = format;
        self
    }

    /// Set the fallback filter directive used when `RUST_LOG` is not set.
    #[must_use]
    pub fn with_default_filter(mut self, filter: impl Into<String>) -> Self {
        self.default_filter = filter.into();
        self
    }

    /// Provide parsed [`VcapApplication`] metadata explicitly.
    #[must_use]
    pub fn with_vcap_application(mut self, vcap: VcapApplication) -> Self {
        self.vcap_application = Some(vcap);
        self
    }

    /// Populate [`VcapApplication`] metadata from a loaded [`BtpEnvironment`].
    #[must_use]
    pub fn with_btp_env(mut self, env: &BtpEnvironment) -> Self {
        if let Some(app) = env.application() {
            self.vcap_application = Some(app.clone());
        }
        self
    }

    /// Configure whether module targets are emitted.
    #[must_use]
    pub fn with_target(mut self, include: bool) -> Self {
        self.include_target = include;
        self
    }

    /// Configure whether source file and line numbers are emitted.
    #[must_use]
    pub fn with_file_line(mut self, include: bool) -> Self {
        self.include_file_line = include;
        self
    }

    /// Resolve the effective output format using this config, `LOG_FORMAT`, and `VCAP_APPLICATION`.
    #[must_use]
    pub fn resolve_format(&self) -> ResolvedLogFormat {
        let env_log_format = env::var("LOG_FORMAT").ok();
        let has_vcap = self.vcap_application.is_some()
            || env::var("VCAP_APPLICATION")
                .ok()
                .is_some_and(|v| !v.trim().is_empty());
        resolve_format_with(self.format, env_log_format.as_deref(), has_vcap)
    }

    /// Resolve [`AppMetadata`] from explicit [`Self::vcap_application`] or environment variables.
    #[must_use]
    pub fn resolve_app_metadata(&self) -> AppMetadata {
        match &self.vcap_application {
            Some(vcap) => AppMetadata::from_vcap(vcap),
            None => AppMetadata::from_env(),
        }
    }
}

/// Pure helper that resolves the concrete log format without reading process environment variables.
#[must_use]
pub fn resolve_format_with(
    explicit: LogFormat,
    env_log_format: Option<&str>,
    has_vcap_application: bool,
) -> ResolvedLogFormat {
    match explicit {
        LogFormat::Json => ResolvedLogFormat::Json,
        LogFormat::Pretty => ResolvedLogFormat::Pretty,
        LogFormat::Auto => {
            if let Some(raw) = env_log_format {
                match LogFormat::parse(raw) {
                    Some(LogFormat::Json) => return ResolvedLogFormat::Json,
                    Some(LogFormat::Pretty) => return ResolvedLogFormat::Pretty,
                    Some(LogFormat::Auto) | None => {}
                }
            }
            if has_vcap_application {
                ResolvedLogFormat::Json
            } else {
                ResolvedLogFormat::Pretty
            }
        }
    }
}

/// Return the [`AppMetadata`] registered when [`init_logging`] was called, if any.
#[must_use]
pub fn active_app_metadata() -> Option<&'static AppMetadata> {
    ACTIVE_APP_METADATA.get()
}

/// Initialize global `tracing` stdout logging for SAP BTP Cloud Logging or local development.
///
/// - On Cloud Foundry (`VCAP_APPLICATION` present), emits structured JSON lines to stdout suitable
///   for BTP Cloud Logging / OpenSearch ingestion.
/// - Locally, emits human-readable pretty logs.
/// - Respects `LOG_FORMAT=json|pretty` and `RUST_LOG` environment variables.
/// - Stores and emits `app_name`, `space_name`, and `instance_index` metadata from `VcapApplication`.
pub fn init_logging(config: &LoggingConfig) -> Result<AppMetadata> {
    let format = config.resolve_format();
    let metadata = config.resolve_app_metadata();
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(&config.default_filter));

    match format {
        ResolvedLogFormat::Json => {
            tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .json()
                        .flatten_event(true)
                        .with_current_span(true)
                        .with_span_list(false)
                        .with_target(config.include_target)
                        .with_file(config.include_file_line)
                        .with_line_number(config.include_file_line),
                )
                .try_init()
                .map_err(|e| ObservabilityError::SubscriberInit(e.to_string()))?;
        }
        ResolvedLogFormat::Pretty => {
            tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .pretty()
                        .with_target(config.include_target)
                        .with_file(config.include_file_line)
                        .with_line_number(config.include_file_line),
                )
                .try_init()
                .map_err(|e| ObservabilityError::SubscriberInit(e.to_string()))?;
        }
    }

    let _ = ACTIVE_APP_METADATA.set(metadata.clone());

    tracing::info!(
        log_format = format.as_str(),
        app_name = metadata.app_name.as_deref().unwrap_or("local"),
        space_name = metadata.space_name.as_deref().unwrap_or("local"),
        instance_index = metadata.instance_index.unwrap_or(0),
        "BTP structured logging initialized"
    );

    Ok(metadata)
}

fn non_empty(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_auto_format_for_cf_and_local() {
        assert_eq!(
            resolve_format_with(LogFormat::Auto, None, true),
            ResolvedLogFormat::Json
        );
        assert_eq!(
            resolve_format_with(LogFormat::Auto, None, false),
            ResolvedLogFormat::Pretty
        );
    }

    #[test]
    fn log_format_env_overrides_auto_detection() {
        assert_eq!(
            resolve_format_with(LogFormat::Auto, Some("json"), false),
            ResolvedLogFormat::Json
        );
        assert_eq!(
            resolve_format_with(LogFormat::Auto, Some("pretty"), true),
            ResolvedLogFormat::Pretty
        );
        assert_eq!(
            resolve_format_with(LogFormat::Auto, Some("HUMAN"), true),
            ResolvedLogFormat::Pretty
        );
    }

    #[test]
    fn explicit_config_format_wins_over_env() {
        assert_eq!(
            resolve_format_with(LogFormat::Json, Some("pretty"), false),
            ResolvedLogFormat::Json
        );
        assert_eq!(
            resolve_format_with(LogFormat::Pretty, Some("json"), true),
            ResolvedLogFormat::Pretty
        );
    }

    #[test]
    fn extracts_app_metadata_from_vcap_application() {
        let vcap = VcapApplication {
            application_id: "app-guid-1".into(),
            application_name: "btp-canary".into(),
            space_name: "dev".into(),
            organization_name: "sap-org".into(),
            instance_index: Some(2),
            ..VcapApplication::default()
        };

        let meta = AppMetadata::from_vcap_with_fallback_index(&vcap, Some(0));
        assert_eq!(meta.app_name.as_deref(), Some("btp-canary"));
        assert_eq!(meta.space_name.as_deref(), Some("dev"));
        assert_eq!(meta.instance_index, Some(2));
        assert_eq!(meta.organization_name.as_deref(), Some("sap-org"));
        assert_eq!(meta.application_id.as_deref(), Some("app-guid-1"));
    }

    #[test]
    fn falls_back_to_cf_instance_index_when_missing_in_vcap() {
        let vcap = VcapApplication {
            application_name: "btp-canary".into(),
            space_name: "prod".into(),
            instance_index: None,
            ..VcapApplication::default()
        };

        let meta = AppMetadata::from_vcap_with_fallback_index(&vcap, Some(3));
        assert_eq!(meta.instance_index, Some(3));
    }
}
