//! `cap-edge-rs` — Drop-in Rust CAP Data-Plane Edge Accelerator CLI.
//!
//! Binds Cloud Foundry's external `$PORT`, optionally supervises a CAP Node.js
//! (`cds-serve`) child process on `127.0.0.1:<internal_port>`, accelerates HANA
//! gzip-BLOB routes without V8 allocation or gunzipping, enforces pre-V8 per-IP
//! rate limiting and concurrency load shedding, and streams all other OData/CAP
//! traffic (including WebSocket upgrades) transparently to CAP.
//!
//! Instant kill-switch:
//!   `CAP_EDGE_RS_BYPASS=true` launches the child command directly on the original
//!   `$PORT` with zero rebuild or redeploy.

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axum::middleware;
use clap::Parser;
use sap_btp_env::{BtpEnvironment, ensure_rustls_ring_provider};
use sap_btp_observability::{LoggingConfig, correlation_id_middleware, init_logging};
use sap_cap_edge::{
    BlobStore, CapEdge, CapEdgeConfig, CapSupervisor, CapUpstreamProxy, CoherencePoller,
    DEFAULT_INTERNAL_PORT, DistributedRateLimitBackend, HanaBlobStore, HanaGenerationSource,
    HanaMediaAccessStore, MediaAccessStore, ReadinessProbe, RedisRateLimitBackend,
    SupervisorConfig, run_bypass_passthrough,
};
use sap_hdbhelper_pool::{HanaPool, HanaPoolConfig};
use tokio::net::TcpListener;
use tracing::{error, info, warn};

const SERVICE_NAME: &str = "cap-edge-rs";
const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// SAP CAP Data-Plane Edge Accelerator & Process Supervisor.
#[derive(Debug, Parser)]
#[command(
    name = "cap-edge-rs",
    version,
    about = "Generic Rust data-plane edge proxy, HANA BLOB fast-path, and process supervisor for SAP CAP applications"
)]
struct Cli {
    /// Path to declarative TOML configuration file (e.g. `cap-edge.toml`).
    /// If omitted, checks `./cap-edge.toml` if present, otherwise starts with default proxy-only config.
    #[arg(short, long, env = "CAP_EDGE_CONFIG")]
    config: Option<PathBuf>,

    /// External HTTP listen port (defaults to `$PORT` or `8080`).
    #[arg(short, long, env = "PORT")]
    port: Option<u16>,

    /// Explicit CAP upstream URL (e.g. `http://127.0.0.1:4004`).
    /// When omitted, defaults to `http://127.0.0.1:<internal_port>`.
    #[arg(long, env = "CAP_UPSTREAM_URL")]
    upstream_url: Option<String>,

    /// Internal loopback port assigned to the supervised CAP child process via `PORT`.
    #[arg(long, env = "CAP_INTERNAL_PORT", default_value_t = DEFAULT_INTERNAL_PORT)]
    internal_port: u16,

    /// Optional SAP HANA service instance name in `VCAP_SERVICES` / `default-env.json`.
    #[arg(long, env = "CAP_EDGE_HANA_SERVICE")]
    hana_service: Option<String>,

    /// Maximum SAP HANA connection pool size (defaults to `16`).
    #[arg(long, env = "CAP_EDGE_HANA_POOL_SIZE", default_value_t = sap_hdbhelper_pool::DEFAULT_MAX_SIZE)]
    hana_pool_size: usize,

    /// HTTP readiness probe path polled on the supervised CAP child before accepting traffic.
    #[arg(long, env = "CAP_READINESS_PATH", default_value = "/health/ready")]
    readiness_path: String,

    /// Maximum seconds to wait for the supervised CAP child process to become ready.
    #[arg(long, env = "CAP_READINESS_TIMEOUT_SECS", default_value_t = 60)]
    readiness_timeout_secs: u64,

    /// Disable automatic Redis-backed distributed rate limiting even when a BTP Redis
    /// service binding is present (falls back to local per-instance `governor` limiting).
    #[arg(
        long,
        env = "CAP_EDGE_DISABLE_REDIS_RATE_LIMIT",
        default_value_t = false
    )]
    disable_redis_rate_limit: bool,

    /// Instant kill-switch: when `true` (or `CAP_EDGE_RS_BYPASS=true`), runs the child command
    /// directly on `$PORT` without the Rust edge proxy.
    #[arg(long, default_value_t = false)]
    bypass: bool,

    /// Optional CAP child command to supervise (after `--`, e.g. `-- npx cds-serve`).
    #[arg(last = true)]
    child_command: Vec<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    ensure_rustls_ring_provider();

    let cli = Cli::parse();

    let btp_env = match BtpEnvironment::load() {
        Ok(env) => env,
        Err(err) => {
            eprintln!("failed to load SAP BTP environment: {err}");
            BtpEnvironment::default()
        }
    };

    let logging_cfg = LoggingConfig::new()
        .with_btp_env(&btp_env)
        .with_default_filter("cap_edge_rs=info,sap_cap_edge=info,sap_hdbhelper_pool=info");
    if let Err(err) = init_logging(&logging_cfg) {
        eprintln!("warning: failed to initialize BTP tracing subscriber: {err}");
    }

    // Instant operator kill-switch: CAP_EDGE_RS_BYPASS=true -> run child directly on external $PORT.
    if cli.bypass || is_bypass_env_enabled() {
        let Some((program, args)) = cli.child_command.split_first() else {
            error!("CAP_EDGE_RS_BYPASS is enabled, but no child command was passed after `--`");
            return ExitCode::from(2);
        };
        return match run_bypass_passthrough(program, args).await {
            Ok(status) => exit_code_from_status(status),
            Err(err) => {
                error!(error = %err, "bypass passthrough failed");
                ExitCode::from(1)
            }
        };
    }

    let edge_config = match load_edge_config(cli.config.as_deref()) {
        Ok(cfg) => cfg,
        Err(err) => {
            error!(error = %err, "failed to load CAP edge configuration");
            return ExitCode::from(1);
        }
    };

    // Resolve external listen port and internal upstream URL.
    let listen_port = cli.port.unwrap_or_else(|| btp_env.port());
    let mut internal_port = cli.internal_port;
    if internal_port == listen_port && cli.upstream_url.is_none() && !cli.child_command.is_empty() {
        // Avoid self-binding collision when $PORT happens to equal default CAP_INTERNAL_PORT (4004).
        internal_port = listen_port.saturating_add(1);
        warn!(
            listen_port,
            internal_port, "external PORT matched CAP_INTERNAL_PORT; shifted internal CAP port"
        );
    }

    // Optionally spawn and wait for supervised CAP child process.
    let mut supervisor = if let Some((program, args)) = cli.child_command.split_first() {
        let mut sup_cfg = SupervisorConfig::new(program.clone(), args.to_vec(), internal_port);
        sup_cfg.readiness_probe = ReadinessProbe::Http {
            path: cli.readiness_path.clone(),
            accept_404: true,
        };
        sup_cfg.readiness_timeout = Duration::from_secs(cli.readiness_timeout_secs);

        let mut sup = match CapSupervisor::spawn(sup_cfg) {
            Ok(sup) => sup,
            Err(err) => {
                error!(error = %err, "failed to spawn CAP child process");
                return ExitCode::from(1);
            }
        };

        if let Err(err) = sup.wait_ready().await {
            error!(error = %err, "CAP child process failed readiness probe");
            let _ = sup.shutdown().await;
            return ExitCode::from(1);
        }

        Some(sup)
    } else {
        None
    };

    let upstream_url = cli
        .upstream_url
        .clone()
        .or_else(|| supervisor.as_ref().map(CapSupervisor::upstream_url))
        .unwrap_or_else(|| format!("http://127.0.0.1:{internal_port}"));

    let proxy = match CapUpstreamProxy::new(&upstream_url) {
        Ok(proxy) => proxy,
        Err(err) => {
            error!(error = %err, upstream_url, "invalid CAP upstream URL");
            if let Some(sup) = supervisor.as_mut() {
                let _ = sup.shutdown().await;
            }
            return ExitCode::from(1);
        }
    };

    // Wire optional SAP HANA pool for BLOB fast-path and/or cache-generation coherence poller;
    // degrade gracefully to pure proxy + rate-limit edge if unbound.
    let media_access_enabled = edge_config.media_access.as_ref().is_some_and(|m| m.enabled);
    let needs_hana = !edge_config.blob_routes.is_empty()
        || edge_config.coherence.enabled
        || media_access_enabled;
    let hana_pool: Option<HanaPool> = if needs_hana {
        let pool_cfg = HanaPoolConfig::new().with_max_size(cli.hana_pool_size);
        match HanaPool::from_btp_env(&btp_env, cli.hana_service.as_deref(), pool_cfg) {
            Ok(pool) => Some(pool),
            Err(err) => {
                warn!(
                    error = %err,
                    "SAP HANA binding unavailable; degrading gracefully to rate-limit + streaming proxy mode"
                );
                None
            }
        }
    } else {
        None
    };

    let blob_store: Option<Arc<dyn BlobStore>> = if edge_config.blob_routes.is_empty() {
        None
    } else if let Some(pool) = hana_pool.clone() {
        info!(
            blob_routes = edge_config.blob_routes.len(),
            hana_pool_size = cli.hana_pool_size,
            "SAP HANA BLOB fast-path store enabled"
        );
        Some(Arc::new(HanaBlobStore::new(pool)))
    } else {
        None
    };

    // Wire optional Redis distributed rate-limiting fail-open at boot when rate_limits are configured.
    let redis_backend: Option<Arc<dyn DistributedRateLimitBackend>> = if !edge_config
        .rate_limits
        .is_empty()
        && !cli.disable_redis_rate_limit
    {
        match btp_env.redis() {
            Ok(creds) => match RedisRateLimitBackend::from_btp_credentials(&creds).await {
                Ok(backend) => {
                    let mode = if backend.is_cluster() {
                        "cluster"
                    } else {
                        "standalone"
                    };
                    info!(mode, "Redis distributed rate-limit backend connected");
                    Some(Arc::new(backend))
                }
                Err(err) => {
                    warn!(
                        error = %err,
                        "failed to connect Redis rate-limit backend at boot; failing open to local governor limiter"
                    );
                    None
                }
            },
            Err(_) => None,
        }
    } else {
        None
    };

    let media_access_store: Option<Arc<dyn MediaAccessStore>> = if media_access_enabled {
        if let Some(pool) = hana_pool.clone() {
            info!(
                path = %edge_config.media_access.as_ref().unwrap().normalized_path(),
                "SAP HANA native /content/media-access fast-path enabled"
            );
            Some(Arc::new(HanaMediaAccessStore::new(pool)))
        } else {
            None
        }
    } else {
        None
    };

    let mut edge = match CapEdge::new(edge_config, blob_store, proxy) {
        Ok(edge) => edge,
        Err(err) => {
            error!(error = %err, "failed to initialize CAP edge");
            if let Some(sup) = supervisor.as_mut() {
                let _ = sup.shutdown().await;
            }
            return ExitCode::from(1);
        }
    };

    if let Some(ma_store) = media_access_store {
        edge = edge.with_media_access_store(ma_store);
    }

    if let Some(backend) = redis_backend {
        edge = edge.with_distributed_rate_limiter(backend);
    }

    // Start HANA cache-generation coherence poller when enabled and HANA pool is available.
    let coherence_poller: Option<CoherencePoller> = if edge.config().coherence.enabled {
        if let Some(pool) = hana_pool {
            match HanaGenerationSource::new(pool, &edge.config().coherence) {
                Ok(source) => {
                    let poll_interval =
                        Duration::from_secs(edge.config().coherence.poll_interval_secs);
                    info!(
                        table = %edge.config().coherence.table,
                        generation_key = %edge.config().coherence.generation_key,
                        poll_interval_secs = edge.config().coherence.poll_interval_secs,
                        "started HANA cache-generation coherence poller"
                    );
                    Some(CoherencePoller::spawn(
                        edge.clone(),
                        Arc::new(source),
                        poll_interval,
                    ))
                }
                Err(err) => {
                    warn!(
                        error = %err,
                        "failed to initialize HANA cache-generation coherence source; continuing without poller"
                    );
                    None
                }
            }
        } else {
            warn!(
                "coherence.enabled = true, but SAP HANA binding is unavailable; continuing without coherence poller"
            );
            None
        }
    } else {
        None
    };

    // Periodic housekeeping for per-IP rate-limiter state stores.
    let gc_limiter = edge.rate_limiter().clone();
    let gc_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await;
        loop {
            interval.tick().await;
            gc_limiter.retain_recent();
        }
    });

    let app = edge
        .router()
        .layer(middleware::from_fn(correlation_id_middleware));

    let addr = SocketAddr::from(([0, 0, 0, 0], listen_port));
    let listener = match TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(err) => {
            error!(%addr, error = %err, "failed to bind CAP edge TCP listener");
            gc_task.abort();
            if let Some(poller) = &coherence_poller {
                poller.abort();
            }
            if let Some(sup) = supervisor.as_mut() {
                let _ = sup.shutdown().await;
            }
            return ExitCode::from(1);
        }
    };

    let stats = edge.stats();
    info!(
        service = SERVICE_NAME,
        version = SERVICE_VERSION,
        %addr,
        upstream_url = %upstream_url,
        blob_store_enabled = stats.blob_store_enabled,
        blob_routes = stats.blob_routes,
        rate_limit_rules = stats.rate_limit_rules,
        distributed_rate_limit_enabled = stats.distributed_rate_limit_enabled,
        json_waf_enabled = stats.json_waf_enabled,
        graphql_guard_enabled = stats.graphql_guard_enabled,
        coherence_poller_enabled = coherence_poller.is_some(),
        max_concurrent_db_reads = stats.max_concurrent_db_reads,
        "CAP data-plane edge listening"
    );

    let mut child_crashed_code: Option<ExitCode> = None;

    let serve_result = {
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = std::future::IntoFuture::into_future(
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            }),
        );
        tokio::pin!(server);

        let child_wait = async {
            match supervisor.as_mut() {
                Some(sup) => Some(sup.wait().await),
                None => std::future::pending().await,
            }
        };
        tokio::pin!(child_wait);

        tokio::select! {
            res = &mut server => res,
            () = shutdown_signal() => {
                let _ = shutdown_tx.send(());
                server.await
            }
            exit_res = &mut child_wait => {
                match exit_res {
                    Some(Ok(status)) => {
                        error!(
                            %status,
                            "supervised CAP child process exited unexpectedly; stopping CAP edge so orchestrator replaces this instance"
                        );
                        child_crashed_code = Some(unexpected_child_exit_code(status));
                    }
                    Some(Err(err)) => {
                        error!(
                            error = %err,
                            "error monitoring supervised CAP child process; stopping CAP edge"
                        );
                        child_crashed_code = Some(ExitCode::from(1));
                    }
                    None => {}
                }
                let _ = shutdown_tx.send(());
                server.await
            }
        }
    };

    gc_task.abort();
    if let Some(poller) = &coherence_poller {
        poller.abort();
    }

    if child_crashed_code.is_none()
        && let Some(sup) = supervisor.as_mut()
        && let Err(err) = sup.shutdown().await
    {
        warn!(error = %err, "error while draining supervised CAP child process");
    }

    if let Some(code) = child_crashed_code {
        return code;
    }

    match serve_result {
        Ok(()) => {
            info!("cap-edge-rs graceful shutdown complete");
            ExitCode::SUCCESS
        }
        Err(err) => {
            error!(error = %err, "CAP edge HTTP server exited with error");
            ExitCode::from(1)
        }
    }
}

fn load_edge_config(
    explicit_path: Option<&std::path::Path>,
) -> sap_cap_edge::Result<CapEdgeConfig> {
    if let Some(path) = explicit_path {
        info!(path = %path.display(), "loading CAP edge config");
        return CapEdgeConfig::from_toml_file(path);
    }

    let default_path = PathBuf::from("cap-edge.toml");
    if default_path.exists() {
        info!(path = %default_path.display(), "auto-detected CAP edge config");
        return CapEdgeConfig::from_toml_file(default_path);
    }

    info!("no cap-edge.toml provided; starting with default proxy configuration");
    Ok(CapEdgeConfig::default())
}

fn is_bypass_env_enabled() -> bool {
    env::var("CAP_EDGE_RS_BYPASS")
        .ok()
        .is_some_and(|raw| parse_truthy(&raw))
}

fn parse_truthy(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "on"
    )
}

fn exit_code_from_status(status: std::process::ExitStatus) -> ExitCode {
    match status.code() {
        Some(0) => ExitCode::SUCCESS,
        Some(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        None => ExitCode::from(1),
    }
}

/// Convert an unexpected exit of the supervised CAP child into a strictly non-zero
/// `ExitCode` so Cloud Foundry / Kubernetes immediately restarts the container instead
/// of treating an unexpected child exit as clean termination.
fn unexpected_child_exit_code(status: std::process::ExitStatus) -> ExitCode {
    match status.code() {
        Some(0) | None => ExitCode::from(1),
        Some(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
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
            info!("received SIGINT; draining in-flight CAP edge requests");
        }
        () = terminate => {
            info!("received SIGTERM; draining in-flight CAP edge requests");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn parses_cli_flags_and_child_command() {
        let cli = Cli::try_parse_from([
            "cap-edge-rs",
            "--config",
            "cap-edge.toml",
            "--port",
            "8080",
            "--upstream-url",
            "http://127.0.0.1:4004",
            "--",
            "npx",
            "cds-serve",
        ])
        .expect("valid CLI args");

        assert_eq!(
            cli.config.as_deref(),
            Some(std::path::Path::new("cap-edge.toml"))
        );
        assert_eq!(cli.port, Some(8080));
        assert_eq!(cli.upstream_url.as_deref(), Some("http://127.0.0.1:4004"));
        assert_eq!(cli.child_command, vec!["npx", "cds-serve"]);
        assert!(!cli.bypass);
        assert!(!cli.disable_redis_rate_limit);

        let cli_no_redis =
            Cli::try_parse_from(["cap-edge-rs", "--disable-redis-rate-limit"]).unwrap();
        assert!(cli_no_redis.disable_redis_rate_limit);
    }

    #[test]
    fn loads_explicit_toml_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cap-edge.toml");
        fs::write(
            &path,
            r#"
cache_max_bytes = 16777216
[[blob_routes]]
path_prefix = "/content/pages/"
table = "MY_PAGES"
"#,
        )
        .unwrap();

        let cfg = load_edge_config(Some(&path)).unwrap();
        assert_eq!(cfg.cache_max_bytes, 16_777_216);
        assert_eq!(cfg.blob_routes.len(), 1);
        assert_eq!(cfg.blob_routes[0].table, "MY_PAGES");
    }

    #[test]
    fn parses_bypass_truthy_values() {
        assert!(parse_truthy("true"));
        assert!(parse_truthy("TRUE"));
        assert!(parse_truthy("1"));
        assert!(parse_truthy("yes"));
        assert!(!parse_truthy("false"));
        assert!(!parse_truthy("0"));
        assert!(!parse_truthy(""));
    }
}
