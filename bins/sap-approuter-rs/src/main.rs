//! Drop-in Rust AppRouter accelerator binary (`approuter-rs`).
//!
//! Sits on Cloud Foundry's `$PORT` in front of an unmodified `@sap/approuter` child process:
//! - Compiles `xs-app.json` into a single-pass linear-time `RegexSet` (`sap-xs-router`).
//! - Serves `authenticationType: "none"` static assets (`localDir`), redirects (ReDoS-safe),
//!   anonymous destination proxies + bidirectional WebSocket upgrades, and `/img-cdn`
//!   (`sap-img-cdn`) directly in Rust with zero V8 allocation.
//! - Fails closed to delegating all `xsuaa`/`ias` routes, `/login*`, `/logout*`, `/github-oidc/*`,
//!   and CSRF-protected mutations to the supervised Node `@sap/approuter` child.
//! - Honors `APPROUTER_RS_BYPASS=true` as an instant zero-redeploy kill-switch.

use std::env;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axum::middleware;
use axum::routing::get;
use clap::Parser;
use sap_btp_env::{BtpEnvironment, ensure_rustls_ring_provider};
use sap_btp_observability::{LoggingConfig, correlation_id_middleware, init_logging};
use sap_img_cdn::{ImgCdnConfig, ImgCdnService, img_cdn_handler};
use sap_xs_router::{
    NodeBackend, NodeSupervisor, RedirectEngine, RouteHeaderRule, StaticDirIndex, SupervisorConfig,
    XsAppConfig, XsRouter, pick_free_loopback_port,
};
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::process::Command;
use tracing::{error, info, warn};

const SERVICE_NAME: &str = "approuter-rs";
const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// CLI arguments for `approuter-rs`.
#[derive(Debug, Parser)]
#[command(name = "approuter-rs", version, about)]
struct Cli {
    /// Path to `xs-app.json`.
    #[arg(long, default_value = "xs-app.json", env = "XS_APP_JSON")]
    xs_app: PathBuf,

    /// Optional TOML configuration file (`approuter-rs.toml`).
    #[arg(long, env = "APPROUTER_RS_CONFIG")]
    config: Option<PathBuf>,

    /// Base working directory containing `localDir` folders (defaults to `xs-app.json`'s parent).
    #[arg(long)]
    base_dir: Option<PathBuf>,

    /// External listen port (defaults to `$PORT` or `8080`).
    #[arg(long, env = "PORT")]
    port: Option<u16>,

    /// Internal loopback port for the supervised `@sap/approuter` child (`0` = ephemeral).
    #[arg(long, default_value_t = 0, env = "APPROUTER_RS_INTERNAL_PORT")]
    internal_port: u16,

    /// External upstream `@sap/approuter` URL (skips spawning a child process when set).
    #[arg(long, env = "APPROUTER_RS_NODE_URL")]
    node_url: Option<String>,

    /// Mount path for the native Rust `/img-cdn` handler (set empty to disable).
    #[arg(long, default_value = "/img-cdn", env = "APPROUTER_RS_IMG_CDN_PATH")]
    img_cdn_path: String,

    /// Disable the native Rust `/img-cdn` handler.
    #[arg(long, default_value_t = false, env = "APPROUTER_RS_DISABLE_IMG_CDN")]
    disable_img_cdn: bool,

    /// Readiness wait timeout for the supervised `@sap/approuter` child (seconds).
    #[arg(
        long,
        default_value_t = 30,
        env = "APPROUTER_RS_READINESS_TIMEOUT_SECS"
    )]
    readiness_timeout_secs: u64,

    /// Instant kill-switch: bypass Rust proxy and exec the Node child directly on `$PORT`.
    #[arg(long, default_value_t = false)]
    bypass: bool,

    /// Child command to supervise after `--` (e.g. `-- node server.js`).
    #[arg(last = true)]
    child_command: Vec<String>,
}

/// Optional declarative `approuter-rs.toml` configuration.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct WrapperTomlConfig {
    /// Additional allowed redirect origins (relative paths are always allowed).
    pub allowed_redirect_origins: Vec<String>,
    /// Declarative route-scoped CSP `script-src` splices (`prefix` -> `token`).
    pub csp_splices: Vec<CspSpliceConfig>,
    /// Optional `/img-cdn` tuning.
    pub img_cdn: Option<ImgCdnTomlConfig>,
}

#[derive(Debug, Deserialize)]
struct CspSpliceConfig {
    pub path_prefix: String,
    pub directive: String,
    pub token: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ImgCdnTomlConfig {
    pub enabled: Option<bool>,
    pub allowed_hosts: Option<Vec<String>>,
    pub max_width: Option<u32>,
    pub cache_max_bytes: Option<u64>,
    pub store_destination: Option<String>,
    pub heal_enabled: Option<bool>,
}

fn is_truthy_env(name: &str) -> bool {
    env::var(name).ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn load_wrapper_toml(path: Option<&Path>) -> Result<WrapperTomlConfig, String> {
    let candidate = match path {
        Some(p) => Some(p.to_path_buf()),
        None => {
            let default = PathBuf::from("approuter-rs.toml");
            default.exists().then_some(default)
        }
    };
    let Some(file) = candidate else {
        return Ok(WrapperTomlConfig::default());
    };
    let raw = std::fs::read_to_string(&file)
        .map_err(|e| format!("failed to read {}: {e}", file.display()))?;
    toml::from_str(&raw).map_err(|e| format!("invalid TOML in {}: {e}", file.display()))
}

async fn run_bypass(child_cmd: &[String]) -> ExitCode {
    let cmd: Vec<String> = if child_cmd.is_empty() {
        vec!["node".to_string(), "server.js".to_string()]
    } else {
        child_cmd.to_vec()
    };
    let status = Command::new(&cmd[0]).args(&cmd[1..]).status().await;
    match status {
        Ok(s) => ExitCode::from(s.code().unwrap_or(1) as u8),
        Err(err) => {
            eprintln!(
                "[{SERVICE_NAME}] bypass failed to spawn {:?}: {err}",
                cmd[0]
            );
            ExitCode::FAILURE
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    ensure_rustls_ring_provider();
    let cli = Cli::parse();

    if cli.bypass || is_truthy_env("APPROUTER_RS_BYPASS") {
        eprintln!("[{SERVICE_NAME}] APPROUTER_RS_BYPASS enabled — delegating directly to child");
        return run_bypass(&cli.child_command).await;
    }

    let btp_env = match BtpEnvironment::load() {
        Ok(env) => env,
        Err(err) => {
            eprintln!("[{SERVICE_NAME}] failed to load SAP BTP environment: {err}");
            return ExitCode::FAILURE;
        }
    };

    let _ = init_logging(
        &LoggingConfig::new()
            .with_btp_env(&btp_env)
            .with_default_filter("approuter_rs=info,sap_xs_router=info,sap_img_cdn=info"),
    );

    let wrapper_cfg = match load_wrapper_toml(cli.config.as_deref()) {
        Ok(cfg) => cfg,
        Err(err) => {
            error!(error = %err, "failed to load approuter-rs config");
            return ExitCode::FAILURE;
        }
    };

    let xs_app = match XsAppConfig::from_file(&cli.xs_app) {
        Ok(cfg) => cfg,
        Err(err) => {
            error!(path = %cli.xs_app.display(), error = %err, "failed to load xs-app.json");
            return ExitCode::FAILURE;
        }
    };

    let base_dir = cli.base_dir.clone().unwrap_or_else(|| {
        cli.xs_app
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    });

    let external_port = cli.port.unwrap_or_else(|| btp_env.port());

    // Optionally spawn supervised `@sap/approuter` child process
    let mut supervisor: Option<NodeSupervisor> = None;
    let node_backend = if let Some(addr_str) = &cli.node_url {
        let parsed_addr: SocketAddr = match addr_str
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .trim_end_matches('/')
            .parse()
        {
            Ok(a) => a,
            Err(err) => {
                error!(node_url = %addr_str, error = %err, "invalid --node-url socket address (expected host:port)");
                return ExitCode::FAILURE;
            }
        };
        Some(NodeBackend::Tcp(parsed_addr))
    } else if !cli.child_command.is_empty() {
        let internal_port = if cli.internal_port == 0 {
            match pick_free_loopback_port() {
                Ok(p) => p,
                Err(err) => {
                    error!(error = %err, "failed to pick internal loopback port");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            cli.internal_port
        };

        let sup_cfg = SupervisorConfig {
            command: cli.child_command.clone(),
            workdir: Some(base_dir.clone()),
            internal_port,
            extra_env: Vec::new(),
            readiness_timeout: Duration::from_secs(cli.readiness_timeout_secs),
        };
        match NodeSupervisor::spawn(sup_cfg).await {
            Ok(sup) => {
                let backend = sup.backend();
                info!(
                    internal_port = sup.internal_port(),
                    "supervised @sap/approuter child ready"
                );
                supervisor = Some(sup);
                Some(backend)
            }
            Err(err) => {
                error!(error = %err, "failed to start supervised @sap/approuter child");
                return ExitCode::FAILURE;
            }
        }
    } else {
        warn!("no --node-url or child command supplied; xsuaa/login routes will return 502");
        None
    };

    // Build ReDoS-safe redirect engine with pre-indexed static directory table
    let static_dir = base_dir.join("static");
    let static_index = if static_dir.is_dir() {
        StaticDirIndex::scan(&static_dir).unwrap_or_default()
    } else {
        StaticDirIndex::default()
    };
    let redirect_engine = match RedirectEngine::new(
        Vec::new(),
        wrapper_cfg.allowed_redirect_origins,
        static_index,
    ) {
        Ok(engine) => Arc::new(engine),
        Err(err) => {
            error!(error = %err, "failed to initialize redirect engine");
            return ExitCode::FAILURE;
        }
    };

    let mut xs_router = match XsRouter::new(xs_app, &base_dir) {
        Ok(r) => r,
        Err(err) => {
            error!(error = %err, "failed to build XsRouter");
            return ExitCode::FAILURE;
        }
    };

    xs_router = match xs_router.with_destinations(btp_env.destinations().iter().cloned()) {
        Ok(r) => r.with_redirects(redirect_engine),
        Err(err) => {
            error!(error = %err, "failed to configure MTA destinations on XsRouter");
            return ExitCode::FAILURE;
        }
    };

    if let Some(backend) = node_backend {
        xs_router = xs_router.with_node_backend(backend);
    }

    for splice in wrapper_cfg.csp_splices {
        xs_router = xs_router.with_header_rule(RouteHeaderRule::csp_splice(
            splice.path_prefix,
            splice.directive,
            splice.token,
        ));
    }

    // Mount native Rust `/img-cdn` handler if enabled
    let img_cdn_enabled = !cli.disable_img_cdn
        && !cli.img_cdn_path.trim().is_empty()
        && wrapper_cfg
            .img_cdn
            .as_ref()
            .and_then(|c| c.enabled)
            .unwrap_or(true);

    if img_cdn_enabled {
        let mut img_cfg = ImgCdnConfig::default();
        if let Some(toml_img) = wrapper_cfg.img_cdn {
            if let Some(hosts) = toml_img.allowed_hosts {
                img_cfg.allowed_hosts = hosts;
            }
            if let Some(w) = toml_img.max_width {
                img_cfg.max_width = w;
            }
            if let Some(cap) = toml_img.cache_max_bytes {
                img_cfg.cache_max_bytes = cap;
            }
            if let Some(heal) = toml_img.heal_enabled {
                img_cfg.heal_enabled = heal;
            }
            let dest_name = toml_img
                .store_destination
                .unwrap_or_else(|| "srv-api".to_string());
            if let Some(dest) = btp_env.destination(&dest_name) {
                img_cfg.store_origin_base_url = Some(dest.url.clone());
            }
        } else if let Some(dest) = btp_env.destination("srv-api") {
            img_cfg.store_origin_base_url = Some(dest.url.clone());
        }

        match ImgCdnService::new(img_cfg) {
            Ok(svc) => {
                let mount_path = if cli.img_cdn_path.starts_with('/') {
                    cli.img_cdn_path.clone()
                } else {
                    format!("/{}", cli.img_cdn_path)
                };
                info!(mount = %mount_path, "mounted native Rust /img-cdn service");
                let sub = axum::Router::new()
                    .route(&mount_path, get(img_cdn_handler))
                    .with_state(svc);
                xs_router = xs_router.merge_router(sub);
            }
            Err(err) => {
                warn!(error = %err, "failed to initialize /img-cdn service; continuing without it");
            }
        }
    }

    let app = match xs_router.into_axum_router() {
        Ok(r) => r.layer(middleware::from_fn(correlation_id_middleware)),
        Err(err) => {
            error!(error = %err, "failed to build Axum router");
            if let Some(sup) = supervisor {
                let _ = sup.shutdown().await;
            }
            return ExitCode::FAILURE;
        }
    };

    let addr = SocketAddr::from(([0, 0, 0, 0], external_port));
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            error!(%addr, error = %err, "failed to bind external listener");
            if let Some(sup) = supervisor {
                let _ = sup.shutdown().await;
            }
            return ExitCode::FAILURE;
        }
    };

    info!(
        service = SERVICE_NAME,
        version = SERVICE_VERSION,
        %addr,
        xs_app = %cli.xs_app.display(),
        destinations = btp_env.destinations().len(),
        "approuter-rs listening"
    );

    let serve_result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;

    if let Some(sup) = supervisor {
        let _ = sup.shutdown().await;
    }

    match serve_result {
        Ok(()) => {
            info!("approuter-rs shutdown complete");
            ExitCode::SUCCESS
        }
        Err(err) => {
            error!(error = %err, "HTTP server exited with error");
            ExitCode::FAILURE
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_cli_with_child_command() {
        let cli = Cli::try_parse_from([
            "approuter-rs",
            "--xs-app",
            "approuter/xs-app.json",
            "--port",
            "5000",
            "--",
            "node",
            "server.js",
        ])
        .unwrap();
        assert_eq!(cli.xs_app, PathBuf::from("approuter/xs-app.json"));
        assert_eq!(cli.port, Some(5000));
        assert_eq!(cli.child_command, vec!["node", "server.js"]);
    }

    #[test]
    fn loads_wrapper_toml_config() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("approuter-rs.toml");
        std::fs::write(
            &file,
            r#"
allowed_redirect_origins = ["https://developers.sap.com"]

[[csp_splices]]
path_prefix = "/devtoberfest"
directive = "script-src"
token = "'unsafe-eval'"

[img_cdn]
enabled = true
max_width = 2400
store_destination = "srv-api"
"#,
        )
        .unwrap();

        let cfg = load_wrapper_toml(Some(&file)).unwrap();
        assert_eq!(
            cfg.allowed_redirect_origins,
            vec!["https://developers.sap.com"]
        );
        assert_eq!(cfg.csp_splices.len(), 1);
        assert_eq!(cfg.csp_splices[0].path_prefix, "/devtoberfest");
        assert_eq!(cfg.img_cdn.unwrap().max_width, Some(2400));
    }
}
