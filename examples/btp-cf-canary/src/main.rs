//! Cloud Foundry canary binary for `sap-btp-rs`.
//!
//! Validates pure-Rust execution on SAP BTP Cloud Foundry (`binary_buildpack` + static `musl`
//! binary on `cflinuxfs4`/`cflinuxfs5`):
//! - Resolves `VCAP_SERVICES`, `VCAP_APPLICATION`, `SERVICE_BINDING_ROOT`, `default-env.json`,
//!   and MTA `destinations` via [`sap_btp_env::BtpEnvironment`].
//! - Initializes BTP Cloud Logging JSON stdout and `x-correlationid` / W3C `traceparent`
//!   propagation via [`sap_btp_observability`].
//! - Serves HTTP liveness (`/health/live`), readiness (`/health/ready`), secret-free
//!   binding diagnostics (`/diagnostics`), and optional live service probes
//!   (`/probes/hana`, `/probes/credstore/{alias}`, `/probes/xssec`) on `$PORT` (default `8080`).
//! - Performs graceful shutdown on `SIGTERM` (CF stop/restart) and `SIGINT` (Ctrl+C).

use std::env;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use sap_btp_credstore::{CredStoreClient, CredStoreError};
use sap_btp_env::{BtpEnvironment, ServiceQuery, ensure_rustls_ring_provider};
use sap_btp_observability::{LoggingConfig, correlation_id_middleware, init_logging};
use sap_btp_xssec::{AuthProvider, JwtValidator, XssecError};
use sap_hdbhelper_pool::{HanaPool, HanaPoolConfig, PoolStatus};
use serde::Serialize;
use tokio::net::TcpListener;
use tracing::{error, info, warn};

const SERVICE_NAME: &str = "btp-cf-canary";
const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_LOG_FILTER: &str = "btp_cf_canary=info,sap_btp_env=info,sap_btp_observability=info,sap_hdbhelper_pool=info,sap_btp_credstore=info,sap_btp_xssec=info";

#[derive(Clone)]
struct AppState {
    env: BtpEnvironment,
    started_at: Instant,
    hana_pool: Option<HanaPool>,
    credstore: Option<CredStoreClient>,
    jwt_validator: Option<JwtValidator>,
}

impl AppState {
    fn from_env(btp_env: BtpEnvironment) -> Self {
        let hana_pool = match btp_env.hana(None) {
            Ok(_) => {
                let pool_cfg = HanaPoolConfig::new()
                    .with_max_size(4)
                    .with_create_timeout(Some(Duration::from_secs(5)))
                    .with_wait_timeout(Some(Duration::from_secs(5)));
                match HanaPool::from_btp_env(&btp_env, None, pool_cfg) {
                    Ok(pool) => Some(pool),
                    Err(err) => {
                        warn!(
                            error = %err,
                            "HANA binding found but pool initialization failed; /probes/hana disabled"
                        );
                        None
                    }
                }
            }
            Err(_) => None,
        };

        let credstore_namespace = env::var("CREDSTORE_NAMESPACE")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "default".to_string());

        let credstore = match btp_env.credstore() {
            Ok(creds) => match CredStoreClient::new(&creds, credstore_namespace) {
                Ok(client) => Some(client),
                Err(err) => {
                    warn!(
                        error = %err,
                        "credstore binding found but client initialization failed; /probes/credstore disabled"
                    );
                    None
                }
            },
            Err(_) => None,
        };

        let jwt_validator = if btp_env.xsuaa().is_ok() || btp_env.ias().is_ok() {
            match JwtValidator::from_env(&btp_env) {
                Ok(validator) => Some(validator),
                Err(err) => {
                    warn!(
                        error = %err,
                        "XSUAA/IAS binding found but JwtValidator initialization failed; /probes/xssec disabled"
                    );
                    None
                }
            }
        } else {
            None
        };

        Self {
            env: btp_env,
            started_at: Instant::now(),
            hana_pool,
            credstore,
            jwt_validator,
        }
    }
}

#[derive(Debug, Serialize)]
struct IndexResponse {
    service: &'static str,
    version: &'static str,
    endpoints: &'static [&'static str],
}

#[derive(Debug, Serialize)]
struct LivenessResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
    uptime_secs: u64,
}

#[derive(Debug, Serialize)]
struct ReadinessResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
    runtime: &'static str,
    bound_services: usize,
    uptime_secs: u64,
}

#[derive(Debug, Serialize)]
struct ApplicationSummary {
    application_name: String,
    space_name: String,
    organization_name: String,
    instance_index: Option<u32>,
    application_uris: Vec<String>,
}

/// Safe, secret-free summary of a bound Cloud Foundry / Kyma service.
///
/// Intentionally omits the `credentials` payload so secrets can never be exposed
/// via `/diagnostics`.
#[derive(Debug, Serialize, PartialEq, Eq)]
struct ServiceSummary {
    name: String,
    instance_name: String,
    label: String,
    plan: String,
    tags: Vec<String>,
}

#[derive(Debug, Serialize)]
struct TypedBindingStatus {
    bound: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

impl TypedBindingStatus {
    fn bound(detail: impl Into<String>) -> Self {
        Self {
            bound: true,
            detail: Some(detail.into()),
        }
    }

    fn unbound() -> Self {
        Self {
            bound: false,
            detail: None,
        }
    }
}

#[derive(Debug, Serialize)]
struct TypedBindingsSummary {
    hana: TypedBindingStatus,
    xsuaa: TypedBindingStatus,
    ias: TypedBindingStatus,
    credstore: TypedBindingStatus,
    destination: TypedBindingStatus,
    connectivity: TypedBindingStatus,
    cloud_logging: TypedBindingStatus,
    audit_log: TypedBindingStatus,
    malware_scanner: TypedBindingStatus,
    redis: TypedBindingStatus,
}

#[derive(Debug, Serialize)]
struct DestinationSummary {
    name: String,
    url: String,
    forward_auth_token: bool,
    strict_ssl: bool,
}

#[derive(Debug, Serialize)]
struct DiagnosticsResponse {
    service: &'static str,
    version: &'static str,
    runtime: &'static str,
    port: u16,
    uptime_secs: u64,
    application: Option<ApplicationSummary>,
    services: Vec<ServiceSummary>,
    typed_bindings: TypedBindingsSummary,
    mta_destinations: Vec<DestinationSummary>,
}

#[derive(Debug, Serialize)]
struct ProbeErrorResponse {
    error: &'static str,
    message: String,
}

#[derive(Debug, Serialize)]
struct HanaProbeResponse {
    ok: bool,
    pool_status: PoolStatus,
}

#[derive(Debug, Serialize)]
struct CredStoreProbeResponse {
    alias: String,
    exists: bool,
}

#[derive(Debug, Serialize)]
struct XssecProbeResponse {
    provider: AuthProvider,
    subject: String,
    user_name: Option<String>,
    scopes: Vec<String>,
}

#[tokio::main]
async fn main() {
    ensure_rustls_ring_provider();

    let btp_env = match BtpEnvironment::load() {
        Ok(env) => env,
        Err(err) => {
            let _ = init_logging(&LoggingConfig::new().with_default_filter(DEFAULT_LOG_FILTER));
            error!(error = %err, "failed to load SAP BTP environment");
            std::process::exit(1);
        }
    };

    let logging_cfg = LoggingConfig::new()
        .with_default_filter(DEFAULT_LOG_FILTER)
        .with_btp_env(&btp_env);
    if let Err(err) = init_logging(&logging_cfg) {
        eprintln!("failed to initialize structured logging: {err}");
    }

    let port = btp_env.port();
    let bound_count = btp_env.find_services(&ServiceQuery::default()).len();
    let space = btp_env
        .application()
        .map(|a| a.space_name.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("local")
        .to_string();
    let is_cloud_foundry = btp_env.is_cloud_foundry();
    let mta_destinations = btp_env.destinations().len();

    let state = Arc::new(AppState::from_env(btp_env));

    info!(
        service = SERVICE_NAME,
        version = SERVICE_VERSION,
        port,
        space,
        is_cloud_foundry,
        bound_services = bound_count,
        mta_destinations,
        hana_probe_ready = state.hana_pool.is_some(),
        credstore_probe_ready = state.credstore.is_some(),
        xssec_probe_ready = state.jwt_validator.is_some(),
        "starting btp-cf-canary"
    );

    let app = build_router(state);
    let addr = SocketAddr::from(([0, 0, 0, 0], port));

    let listener = match TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(err) => {
            error!(%addr, error = %err, "failed to bind TCP listener");
            std::process::exit(1);
        }
    };

    info!(%addr, "listening for HTTP traffic");

    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        error!(error = %err, "HTTP server exited with error");
        std::process::exit(1);
    }

    info!("graceful shutdown complete");
}

fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/health/live", get(liveness_handler))
        .route("/health/ready", get(readiness_handler))
        .route("/diagnostics", get(diagnostics_handler))
        .route("/probes/hana", get(hana_probe_handler))
        .route("/probes/credstore/{alias}", get(credstore_probe_handler))
        .route("/probes/xssec", get(xssec_probe_handler))
        .layer(middleware::from_fn(correlation_id_middleware))
        .with_state(state)
}

async fn index_handler() -> Json<IndexResponse> {
    Json(IndexResponse {
        service: SERVICE_NAME,
        version: SERVICE_VERSION,
        endpoints: &[
            "/health/live",
            "/health/ready",
            "/diagnostics",
            "/probes/hana",
            "/probes/credstore/{alias}",
            "/probes/xssec",
        ],
    })
}

async fn liveness_handler(
    State(state): State<Arc<AppState>>,
) -> (StatusCode, Json<LivenessResponse>) {
    (
        StatusCode::OK,
        Json(LivenessResponse {
            status: "ok",
            service: SERVICE_NAME,
            version: SERVICE_VERSION,
            uptime_secs: state.started_at.elapsed().as_secs(),
        }),
    )
}

async fn readiness_handler(
    State(state): State<Arc<AppState>>,
) -> (StatusCode, Json<ReadinessResponse>) {
    let bound_services = state.env.find_services(&ServiceQuery::default()).len();
    let runtime = if state.env.is_cloud_foundry() {
        "cloud-foundry"
    } else {
        "local"
    };

    (
        StatusCode::OK,
        Json(ReadinessResponse {
            status: "ready",
            service: SERVICE_NAME,
            version: SERVICE_VERSION,
            runtime,
            bound_services,
            uptime_secs: state.started_at.elapsed().as_secs(),
        }),
    )
}

async fn diagnostics_handler(State(state): State<Arc<AppState>>) -> Json<DiagnosticsResponse> {
    let env = &state.env;
    let runtime = if env.is_cloud_foundry() {
        "cloud-foundry"
    } else {
        "local"
    };

    let application = env.application().map(|app| ApplicationSummary {
        application_name: app.application_name.clone(),
        space_name: app.space_name.clone(),
        organization_name: app.organization_name.clone(),
        instance_index: app.instance_index,
        application_uris: app.application_uris.clone(),
    });

    let mut services: Vec<ServiceSummary> = env
        .find_services(&ServiceQuery::default())
        .into_iter()
        .map(|svc| ServiceSummary {
            name: svc.name.clone(),
            instance_name: svc.instance_name.clone(),
            label: svc.label.clone(),
            plan: svc.plan.clone(),
            tags: svc.tags.clone(),
        })
        .collect();
    services.sort_by(|a, b| a.label.cmp(&b.label).then_with(|| a.name.cmp(&b.name)));

    let typed_bindings = TypedBindingsSummary {
        hana: match env.hana(None) {
            Ok(h) => TypedBindingStatus::bound(format!(
                "encrypt={}, schema_configured={}",
                h.effective_encrypt(),
                !h.schema.is_empty()
            )),
            Err(_) => TypedBindingStatus::unbound(),
        },
        xsuaa: match env.xsuaa() {
            Ok(x) => TypedBindingStatus::bound(if x.is_x509() {
                "auth=x509"
            } else {
                "auth=client-secret"
            }),
            Err(_) => TypedBindingStatus::unbound(),
        },
        ias: match env.ias() {
            Ok(i) => TypedBindingStatus::bound(format!(
                "credential_type={}",
                i.credential_type.as_deref().unwrap_or("default")
            )),
            Err(_) => TypedBindingStatus::unbound(),
        },
        credstore: match env.credstore() {
            Ok(c) => TypedBindingStatus::bound(format!(
                "mtls={}, payload_encryption={}",
                c.is_mtls(),
                c.is_payload_encryption_enabled()
            )),
            Err(_) => TypedBindingStatus::unbound(),
        },
        destination: match env.destination_service() {
            Ok(d) => TypedBindingStatus::bound(format!(
                "credential_type={}",
                d.credential_type.as_deref().unwrap_or("default")
            )),
            Err(_) => TypedBindingStatus::unbound(),
        },
        connectivity: match env.connectivity() {
            Ok(c) => TypedBindingStatus::bound(format!(
                "http_proxy={}, socks5_proxy={}",
                c.http_proxy_port().is_some(),
                c.onpremise_socks5_proxy_port.is_some()
            )),
            Err(_) => TypedBindingStatus::unbound(),
        },
        cloud_logging: match env.cloud_logging() {
            Ok(cl) => TypedBindingStatus::bound(format!(
                "otlp_configured={}",
                cl.ingest_otlp_endpoint.is_some()
            )),
            Err(_) => TypedBindingStatus::unbound(),
        },
        audit_log: match env.audit_log() {
            Ok(_) => TypedBindingStatus::bound("configured"),
            Err(_) => TypedBindingStatus::unbound(),
        },
        malware_scanner: match env.malware_scanner() {
            Ok(_) => TypedBindingStatus::bound("configured"),
            Err(_) => TypedBindingStatus::unbound(),
        },
        redis: match env.redis() {
            Ok(r) => TypedBindingStatus::bound(format!("tls={}", r.tls)),
            Err(_) => TypedBindingStatus::unbound(),
        },
    };

    let mta_destinations = env
        .destinations()
        .iter()
        .map(|d| DestinationSummary {
            name: d.name.clone(),
            url: d.url.clone(),
            forward_auth_token: d.forward_auth_token,
            strict_ssl: d.strict_ssl,
        })
        .collect();

    Json(DiagnosticsResponse {
        service: SERVICE_NAME,
        version: SERVICE_VERSION,
        runtime,
        port: env.port(),
        uptime_secs: state.started_at.elapsed().as_secs(),
        application,
        services,
        typed_bindings,
        mta_destinations,
    })
}

async fn hana_probe_handler(State(state): State<Arc<AppState>>) -> Response {
    let Some(pool) = &state.hana_pool else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ProbeErrorResponse {
                error: "hana_unbound",
                message: "SAP HANA service is not bound".to_string(),
            }),
        )
            .into_response();
    };

    let ok = pool.ping().await;
    let pool_status = pool.status();
    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (status, Json(HanaProbeResponse { ok, pool_status })).into_response()
}

async fn credstore_probe_handler(
    State(state): State<Arc<AppState>>,
    Path(alias): Path<String>,
) -> Response {
    let Some(client) = &state.credstore else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ProbeErrorResponse {
                error: "credstore_unbound",
                message: "SAP BTP Credential Store service is not bound".to_string(),
            }),
        )
            .into_response();
    };

    match client.read_password(&alias).await {
        Ok(record) => {
            // Never expose or log the decrypted secret value — return existence only.
            let exists = record.is_some();
            (
                StatusCode::OK,
                Json(CredStoreProbeResponse { alias, exists }),
            )
                .into_response()
        }
        Err(CredStoreError::Validation(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(ProbeErrorResponse {
                error: "invalid_alias",
                message: msg,
            }),
        )
            .into_response(),
        Err(err) => {
            warn!(alias = %alias, error = %err, "credstore probe failed");
            (
                StatusCode::BAD_GATEWAY,
                Json(ProbeErrorResponse {
                    error: "credstore_error",
                    message: "Credential Store lookup failed".to_string(),
                }),
            )
                .into_response()
        }
    }
}

async fn xssec_probe_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let Some(validator) = &state.jwt_validator else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ProbeErrorResponse {
                error: "xssec_unbound",
                message: "neither XSUAA nor IAS service is bound".to_string(),
            }),
        )
            .into_response();
    };

    let Some(auth_header) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return XssecError::Unauthorized("missing Authorization header".to_string())
            .into_response();
    };

    match validator.validate_authorization_header(auth_header).await {
        Ok(principal) => (
            StatusCode::OK,
            Json(XssecProbeResponse {
                provider: principal.provider,
                subject: principal.subject,
                user_name: principal.user_name,
                scopes: principal.scopes,
            }),
        )
            .into_response(),
        Err(err) => err.into_response(),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            warn!(error = %err, "failed to install Ctrl+C signal handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(err) => {
                warn!(error = %err, "failed to install SIGTERM signal handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {
            info!("received SIGINT; draining in-flight requests");
        }
        () = terminate => {
            info!("received SIGTERM; draining in-flight requests");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http::Request;
    use http_body_util::BodyExt;
    use sap_btp_env::MtaDestination;
    use sap_btp_observability::HEADER_CORRELATION_ID;
    use serde_json::Value;
    use std::collections::HashMap;
    use tower::ServiceExt;

    const SAMPLE_VCAP: &str = r#"{
      "hana": [{
        "name": "tutorials-hana",
        "instance_name": "tutorials-hana",
        "label": "hana",
        "plan": "hdi-shared",
        "tags": ["hana", "database"],
        "credentials": {
          "host": "hana.internal.example",
          "port": "443",
          "user": "RT_USER",
          "password": "SUPER_SECRET_HANA_PASSWORD",
          "schema": "TUTORIALS",
          "encrypt": "true"
        }
      }],
      "xsuaa": [{
        "name": "tutorials-xsuaa",
        "instance_name": "tutorials-xsuaa",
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
          "certificate": "-----BEGIN CERTIFICATE-----\nCERT_DATA\n-----END CERTIFICATE-----",
          "key": "-----BEGIN PRIVATE KEY-----\nTOP_SECRET_PRIVATE_KEY\n-----END PRIVATE KEY-----"
        }
      }],
      "credstore": [{
        "name": "tutorials-credstore",
        "instance_name": "tutorials-credstore",
        "label": "credstore",
        "plan": "standard",
        "tags": ["credstore"],
        "credentials": {
          "url": "https://credstore.cfapps.eu10.hana.ondemand.com/api/v1/credentials",
          "username": "cred-user",
          "certificate": "CERT",
          "key": "CREDSTORE_SECRET_KEY",
          "encryption": {
            "client_private_key": "CLIENT_PRIVATE_KEY_SECRET",
            "server_public_key": "SERVER_PUBLIC_KEY"
          }
        }
      }]
    }"#;

    fn test_state() -> Arc<AppState> {
        let env = BtpEnvironment::from_vcap_json(SAMPLE_VCAP)
            .expect("valid sample VCAP_SERVICES")
            .with_destinations(vec![MtaDestination {
                name: "srv-api".to_string(),
                url: "https://srv.cfapps.eu10.hana.ondemand.com".to_string(),
                forward_auth_token: true,
                strict_ssl: true,
                timeout: None,
                extra: HashMap::new(),
            }]);

        Arc::new(AppState::from_env(env))
    }

    fn unbound_state() -> Arc<AppState> {
        let env = BtpEnvironment::from_vcap_json("{}").expect("empty VCAP_SERVICES");
        Arc::new(AppState::from_env(env))
    }

    #[tokio::test]
    async fn readiness_endpoint_reports_bound_service_count() {
        let app = build_router(test_state());
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "ready");
        assert_eq!(json["bound_services"], 3);
    }

    #[tokio::test]
    async fn diagnostics_lists_services_and_never_leaks_secrets() {
        let app = build_router(test_state());
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/diagnostics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let correlation_id = resp
            .headers()
            .get(HEADER_CORRELATION_ID)
            .expect("diagnostics response must include x-correlationid header")
            .to_str()
            .unwrap();
        assert!(
            !correlation_id.is_empty(),
            "x-correlationid header must not be empty"
        );

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let raw = std::str::from_utf8(&body).unwrap();

        // Zero secrets may appear anywhere in diagnostics output.
        for forbidden in [
            "SUPER_SECRET_HANA_PASSWORD",
            "TOP_SECRET_PRIVATE_KEY",
            "CREDSTORE_SECRET_KEY",
            "CLIENT_PRIVATE_KEY_SECRET",
            "BEGIN PRIVATE KEY",
            "RT_USER",
            "cred-user",
        ] {
            assert!(
                !raw.contains(forbidden),
                "diagnostics response leaked forbidden secret material: {forbidden}"
            );
        }

        let json: Value = serde_json::from_str(raw).unwrap();
        let services = json["services"].as_array().unwrap();
        assert_eq!(services.len(), 3);
        assert_eq!(services[0]["name"], "tutorials-credstore");
        assert_eq!(services[0]["plan"], "standard");
        assert_eq!(services[1]["name"], "tutorials-hana");
        assert_eq!(services[1]["plan"], "hdi-shared");
        assert_eq!(services[2]["name"], "tutorials-xsuaa");
        assert_eq!(services[2]["plan"], "application");

        assert_eq!(json["typed_bindings"]["hana"]["bound"], true);
        assert_eq!(json["typed_bindings"]["xsuaa"]["bound"], true);
        assert_eq!(json["typed_bindings"]["xsuaa"]["detail"], "auth=x509");
        assert_eq!(json["typed_bindings"]["credstore"]["bound"], true);
        assert_eq!(
            json["typed_bindings"]["credstore"]["detail"],
            "mtls=true, payload_encryption=true"
        );
        assert_eq!(json["typed_bindings"]["destination"]["bound"], false);
        assert_eq!(json["mta_destinations"][0]["name"], "srv-api");
    }

    #[tokio::test]
    async fn probes_return_503_when_services_are_unbound_and_propagate_correlation_id() {
        let app = build_router(unbound_state());

        let hana_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/probes/hana")
                    .header(HEADER_CORRELATION_ID, "canary-test-corr-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hana_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            hana_resp.headers().get(HEADER_CORRELATION_ID).unwrap(),
            "canary-test-corr-1"
        );
        let hana_body = hana_resp.into_body().collect().await.unwrap().to_bytes();
        let hana_json: Value = serde_json::from_slice(&hana_body).unwrap();
        assert_eq!(hana_json["error"], "hana_unbound");

        let cred_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/probes/credstore/my-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cred_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let xssec_resp = app
            .oneshot(
                Request::builder()
                    .uri("/probes/xssec")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(xssec_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn xssec_probe_returns_401_when_bound_without_bearer_header() {
        let app = build_router(test_state());
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/probes/xssec")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers()
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer")
        );
    }
}
