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

use std::collections::HashMap;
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
    DEFAULT_HITS_FLUSH_INTERVAL, DEFAULT_REDIRECT_HTTP_TIMEOUT, DEFAULT_REDIRECT_REFRESH_INTERVAL,
    DynamicRedirectConfig, DynamicRedirectHandles, DynamicRedirects, NodeBackend, NodeSupervisor,
    PassthroughProxyConfig, RedirectEngine, RedirectRule, RouteHeaderRule, StatelessRoutesConfig,
    StaticDirIndex, SupervisorConfig, XsAppConfig, XsRouter, pick_free_loopback_port,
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
    /// Path prefixes that must always fail closed to the supervised Node `@sap/approuter`
    /// process (e.g. custom `insertMiddleware.first` endpoints such as `"/.well-known/mcp*"`,
    /// `"/.well-known/security.txt"`, `"/sitemap_index.xml"`, `"/search"`).
    pub delegate_prefixes: Vec<String>,
    /// Declarative route-scoped CSP `script-src` splices (`prefix` -> `token`).
    pub csp_splices: Vec<CspSpliceConfig>,
    /// Optional `/img-cdn` tuning.
    pub img_cdn: Option<ImgCdnTomlConfig>,
    /// Optional dynamic redirect table polling and hit-counter batch flushing.
    pub redirects: Option<RedirectsTomlConfig>,
    /// Optional transparent passthrough reverse-proxy routes (e.g. SAP ADT endpoints preserving
    /// multi-value `Set-Cookie` headers and manual `302` redirects).
    pub passthrough_proxies: Vec<PassthroughProxyConfig>,
    /// Optional declarative stateless public routes (`search_redirect`, `sitemap_index_redirect`,
    /// `security_txt`).
    pub stateless_routes: Option<StatelessRoutesConfig>,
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
    /// MTA destination name (e.g. `"srv-api"`) for pre-cache media authorization.
    pub authorize_destination: Option<String>,
    /// Path (or full URL) appended to `authorize_destination` (default: `"/content/media-access"`).
    pub authorize_path: Option<String>,
    /// Optional private channel redirect map overriding default `qa` / `prerelease` prefixes.
    pub private_channel_redirects: Option<HashMap<String, String>>,
    /// Forward caller `Cookie` and `Authorization` headers to the authorization endpoint.
    pub forward_auth_headers_to_authorize: Option<bool>,
    /// Optional per-request HTTP timeout in milliseconds for `authorize_destination` calls (default `15000`).
    pub authorize_timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RedirectsTomlConfig {
    /// MTA destination name (e.g. `"srv-api"`) resolved via `BtpEnvironment::destination()`.
    pub source_destination: Option<String>,
    /// Explicit base URL for redirect polling (used directly or as fallback when destination is absent).
    pub source_url: Option<String>,
    /// Path (or full URL) returning active redirect rules (default: `"/homepage/redirectsActive"`).
    pub fetch_path: Option<String>,
    /// Optional path (or full URL) accepting batched hit-counter POSTs.
    pub hits_path: Option<String>,
    /// Periodic refresh interval in seconds (default: `3600`).
    pub refresh_interval_secs: Option<u64>,
    /// Periodic hit-counter flush interval in seconds (default: `60`).
    pub hits_flush_interval_secs: Option<u64>,
    /// HTTP timeout in seconds for refresh and hit-flush requests (default: `5`).
    pub timeout_secs: Option<u64>,
    /// Optional static bootstrap rules served until the first live fetch succeeds.
    pub bootstrap_rules: Vec<RedirectRule>,
}

fn join_base_and_path(base: &str, path: &str) -> String {
    let trimmed_path = path.trim();
    if trimmed_path.starts_with("http://") || trimmed_path.starts_with("https://") {
        return trimmed_path.to_string();
    }
    let trimmed_base = base.trim().trim_end_matches('/');
    let rel = trimmed_path.trim_start_matches('/');
    if rel.is_empty() {
        trimmed_base.to_string()
    } else {
        format!("{trimmed_base}/{rel}")
    }
}

fn resolve_dynamic_redirect_config(
    cfg: &RedirectsTomlConfig,
    allowed_origins: &[String],
    lookup_destination: impl Fn(&str) -> Option<String>,
) -> Option<DynamicRedirectConfig> {
    let fetch_path = cfg
        .fetch_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/homepage/redirectsActive");

    let dest_name = cfg
        .source_destination
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let explicit_url = cfg
        .source_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let base_url = if let Some(name) = dest_name
        && let Some(resolved) = lookup_destination(name)
    {
        Some(resolved)
    } else if let Some(url) = explicit_url {
        Some(url.to_string())
    } else if let Some(name) = dest_name {
        warn!(
            destination = %name,
            "redirects.source_destination not found in BTP destinations; falling back to static RedirectEngine"
        );
        return None;
    } else if fetch_path.starts_with("http://") || fetch_path.starts_with("https://") {
        None
    } else {
        warn!(
            "redirects section configured without source_destination or source_url; falling back to static RedirectEngine"
        );
        return None;
    };

    let fetch_url = match &base_url {
        Some(base) => join_base_and_path(base, fetch_path),
        None => fetch_path.to_string(),
    };

    let hits_url = cfg
        .hits_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|hp| {
            if hp.starts_with("http://") || hp.starts_with("https://") {
                Some(hp.to_string())
            } else {
                base_url.as_deref().map(|b| join_base_and_path(b, hp))
            }
        });

    let mut dyn_cfg = DynamicRedirectConfig::new(fetch_url)
        .with_refresh_interval(
            cfg.refresh_interval_secs
                .map(Duration::from_secs)
                .unwrap_or(DEFAULT_REDIRECT_REFRESH_INTERVAL),
        )
        .with_hits_flush_interval(
            cfg.hits_flush_interval_secs
                .map(Duration::from_secs)
                .unwrap_or(DEFAULT_HITS_FLUSH_INTERVAL),
        )
        .with_timeout(
            cfg.timeout_secs
                .map(Duration::from_secs)
                .unwrap_or(DEFAULT_REDIRECT_HTTP_TIMEOUT),
        )
        .with_allowed_origins(allowed_origins.to_vec())
        .with_bootstrap_rules(cfg.bootstrap_rules.clone());

    if let Some(h) = hits_url {
        dyn_cfg = dyn_cfg.with_hits_url(h);
    }

    Some(dyn_cfg)
}

fn resolve_img_cdn_config(
    toml_img: Option<&ImgCdnTomlConfig>,
    lookup_destination: impl Fn(&str) -> Option<String>,
) -> ImgCdnConfig {
    let mut img_cfg = ImgCdnConfig::default();
    if let Some(toml_img) = toml_img {
        if let Some(hosts) = &toml_img.allowed_hosts {
            img_cfg.allowed_hosts = hosts.clone();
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
        if let Some(redirects) = &toml_img.private_channel_redirects
            && !redirects.is_empty()
        {
            img_cfg.private_channel_redirects = redirects.clone();
        }
        if let Some(forward) = toml_img.forward_auth_headers_to_authorize {
            img_cfg.forward_auth_headers_to_authorize = forward;
        }
        if let Some(timeout_ms) = toml_img.authorize_timeout_ms
            && timeout_ms > 0
        {
            img_cfg.authorize_timeout = Duration::from_millis(timeout_ms);
        }

        let dest_name = toml_img
            .store_destination
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("srv-api");
        if let Some(url) = lookup_destination(dest_name) {
            img_cfg.store_origin_base_url = Some(url);
        }

        if let Some(auth_dest) = toml_img
            .authorize_destination
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(dest_url) = lookup_destination(auth_dest) {
                let auth_path = toml_img
                    .authorize_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/content/media-access");
                img_cfg.authorize_url = Some(join_base_and_path(&dest_url, auth_path));
            } else {
                warn!(
                    destination = %auth_dest,
                    "img_cdn.authorize_destination not found in BTP destinations; pre-cache media authorization disabled"
                );
            }
        }
    } else if let Some(url) = lookup_destination("srv-api") {
        img_cfg.store_origin_base_url = Some(url);
    }
    img_cfg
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

    // Build ReDoS-safe redirect engine (dynamic polling when `[redirects]` resolves, else static)
    let static_dir = base_dir.join("static");
    let static_index = if static_dir.is_dir() {
        StaticDirIndex::scan(&static_dir).unwrap_or_default()
    } else {
        StaticDirIndex::default()
    };

    let mut xs_router = match XsRouter::new(xs_app, &base_dir) {
        Ok(r) => r,
        Err(err) => {
            error!(error = %err, "failed to build XsRouter");
            return ExitCode::FAILURE;
        }
    };

    xs_router = match xs_router.with_destinations(btp_env.destinations().iter().cloned()) {
        Ok(r) => r,
        Err(err) => {
            error!(error = %err, "failed to configure MTA destinations on XsRouter");
            return ExitCode::FAILURE;
        }
    };

    let mut dynamic_redirect_handles: Option<DynamicRedirectHandles> = None;
    let resolved_dyn_cfg = wrapper_cfg.redirects.as_ref().and_then(|cfg| {
        resolve_dynamic_redirect_config(cfg, &wrapper_cfg.allowed_redirect_origins, |name| {
            btp_env.destination(name).map(|d| d.url.clone())
        })
    });

    if let Some(dyn_cfg) = resolved_dyn_cfg {
        info!(
            fetch_url = %dyn_cfg.fetch_url,
            hits_url = ?dyn_cfg.hits_url,
            refresh_secs = dyn_cfg.refresh_interval.as_secs(),
            hits_flush_secs = dyn_cfg.hits_flush_interval.as_secs(),
            "enabling dynamic redirect table polling"
        );
        let dyn_redirects = match DynamicRedirects::new(dyn_cfg, static_index) {
            Ok(dr) => Arc::new(dr),
            Err(err) => {
                error!(error = %err, "failed to initialize dynamic redirect engine");
                if let Some(sup) = supervisor {
                    let _ = sup.shutdown().await;
                }
                return ExitCode::FAILURE;
            }
        };
        dynamic_redirect_handles = Some(dyn_redirects.spawn_background_tasks());
        xs_router = xs_router.with_dynamic_redirects(dyn_redirects);
    } else {
        let redirect_engine = match RedirectEngine::new(
            Vec::new(),
            wrapper_cfg.allowed_redirect_origins,
            static_index,
        ) {
            Ok(engine) => Arc::new(engine),
            Err(err) => {
                error!(error = %err, "failed to initialize redirect engine");
                if let Some(sup) = supervisor {
                    let _ = sup.shutdown().await;
                }
                return ExitCode::FAILURE;
            }
        };
        xs_router = xs_router.with_redirects(redirect_engine);
    }

    if let Some(backend) = node_backend {
        xs_router = xs_router.with_node_backend(backend);
    }

    if !wrapper_cfg.delegate_prefixes.is_empty() {
        info!(
            count = wrapper_cfg.delegate_prefixes.len(),
            prefixes = ?wrapper_cfg.delegate_prefixes,
            "configured fail-closed Node delegate prefixes"
        );
        xs_router = xs_router.with_delegate_prefixes(wrapper_cfg.delegate_prefixes);
    }

    if !wrapper_cfg.passthrough_proxies.is_empty() {
        info!(
            count = wrapper_cfg.passthrough_proxies.len(),
            "configured transparent passthrough proxy routes"
        );
        xs_router = match xs_router.with_passthrough_proxies(&wrapper_cfg.passthrough_proxies) {
            Ok(r) => r,
            Err(err) => {
                error!(error = %err, "failed to configure passthrough_proxies");
                if let Some(sup) = supervisor {
                    let _ = sup.shutdown().await;
                }
                return ExitCode::FAILURE;
            }
        };
    }

    if let Some(stateless_cfg) = &wrapper_cfg.stateless_routes {
        info!("configured declarative stateless public routes");
        xs_router = match xs_router.with_stateless_routes(stateless_cfg) {
            Ok(r) => r,
            Err(err) => {
                error!(error = %err, "failed to configure stateless_routes");
                if let Some(sup) = supervisor {
                    let _ = sup.shutdown().await;
                }
                return ExitCode::FAILURE;
            }
        };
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
        let img_cfg = resolve_img_cdn_config(wrapper_cfg.img_cdn.as_ref(), |name| {
            btp_env.destination(name).map(|d| d.url.clone())
        });

        match ImgCdnService::new(img_cfg) {
            Ok(svc) => {
                let mount_raw = if cli.img_cdn_path.starts_with('/') {
                    cli.img_cdn_path.clone()
                } else {
                    format!("/{}", cli.img_cdn_path)
                };
                let mount_base = mount_raw.trim_end_matches('/');
                let mount_base = if mount_base.is_empty() {
                    "/img-cdn"
                } else {
                    mount_base
                };
                let mount_slash = format!("{mount_base}/");
                info!(mount = %mount_base, mount_slash = %mount_slash, "mounted native Rust /img-cdn service");
                let sub = axum::Router::new()
                    .route(mount_base, get(img_cdn_handler))
                    .route(&mount_slash, get(img_cdn_handler))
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

    let mut child_crashed = false;

    let serve_result = {
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = std::future::IntoFuture::into_future(
            axum::serve(listener, app).with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            }),
        );
        tokio::pin!(server);

        // Non-destructively poll the supervised Node child so an OOM kill or crash
        // immediately closes port $PORT instead of serving 502s until CF liveness fails.
        let child_monitor = async {
            match supervisor.as_ref() {
                Some(sup) => {
                    let mut interval = tokio::time::interval(Duration::from_millis(250));
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        match sup.try_exit_status().await {
                            Ok(Some(status)) => return Ok(status),
                            Ok(None) => {}
                            Err(err) => return Err(err),
                        }
                    }
                }
                None => std::future::pending().await,
            }
        };
        tokio::pin!(child_monitor);

        tokio::select! {
            res = &mut server => res,
            () = shutdown_signal() => {
                let _ = shutdown_tx.send(());
                server.await
            }
            exit_res = &mut child_monitor => {
                child_crashed = true;
                match exit_res {
                    Ok(status) => {
                        error!(
                            %status,
                            "supervised Node AppRouter child exited unexpectedly; stopping approuter-rs so orchestrator replaces this instance"
                        );
                    }
                    Err(err) => {
                        error!(
                            error = %err,
                            "error monitoring supervised Node AppRouter child; stopping approuter-rs"
                        );
                    }
                }
                let _ = shutdown_tx.send(());
                server.await
            }
        }
    };

    if let Some(handles) = dynamic_redirect_handles {
        handles.shutdown().await;
    }

    if !child_crashed && let Some(sup) = supervisor {
        let _ = sup.shutdown().await;
    }

    if child_crashed {
        return ExitCode::FAILURE;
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
        assert!(cfg.redirects.is_none());
    }

    #[test]
    fn loads_and_resolves_redirects_toml_section() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("approuter-rs.toml");
        std::fs::write(
            &file,
            r#"
allowed_redirect_origins = ["https://community.sap.com"]

[redirects]
source_destination = "srv-api"
fetch_path = "/homepage/redirectsActive"
hits_path = "/homepage/recordRedirectHits"
refresh_interval_secs = 1800
hits_flush_interval_secs = 30
timeout_secs = 8
"#,
        )
        .unwrap();

        let cfg = load_wrapper_toml(Some(&file)).unwrap();
        let redirects_cfg = cfg.redirects.as_ref().expect("[redirects] should parse");
        assert_eq!(redirects_cfg.source_destination.as_deref(), Some("srv-api"));
        assert_eq!(
            redirects_cfg.fetch_path.as_deref(),
            Some("/homepage/redirectsActive")
        );
        assert_eq!(
            redirects_cfg.hits_path.as_deref(),
            Some("/homepage/recordRedirectHits")
        );
        assert_eq!(redirects_cfg.refresh_interval_secs, Some(1800));
        assert_eq!(redirects_cfg.hits_flush_interval_secs, Some(30));

        // Resolve via MTA destination lookup
        let resolved =
            resolve_dynamic_redirect_config(redirects_cfg, &cfg.allowed_redirect_origins, |name| {
                (name == "srv-api").then(|| "https://srv-api.cfapps.eu10.hana.ondemand.com/".into())
            })
            .expect("destination should resolve");
        assert_eq!(
            resolved.fetch_url,
            "https://srv-api.cfapps.eu10.hana.ondemand.com/homepage/redirectsActive"
        );
        assert_eq!(
            resolved.hits_url.as_deref(),
            Some("https://srv-api.cfapps.eu10.hana.ondemand.com/homepage/recordRedirectHits")
        );
        assert_eq!(resolved.refresh_interval, Duration::from_secs(1800));
        assert_eq!(resolved.hits_flush_interval, Duration::from_secs(30));
        assert_eq!(resolved.timeout, Duration::from_secs(8));
        assert_eq!(resolved.allowed_origins, vec!["https://community.sap.com"]);

        // Missing destination falls back gracefully to None
        assert!(resolve_dynamic_redirect_config(redirects_cfg, &[], |_| None).is_none());

        // Explicit source_url works without destination
        let explicit_toml: WrapperTomlConfig = toml::from_str(
            r#"
[redirects]
source_url = "http://localhost:4004"
fetch_path = "/homepage/redirectsActive"
hits_path = "/homepage/recordRedirectHits"
"#,
        )
        .unwrap();
        let explicit_resolved =
            resolve_dynamic_redirect_config(explicit_toml.redirects.as_ref().unwrap(), &[], |_| {
                None
            })
            .unwrap();
        assert_eq!(
            explicit_resolved.fetch_url,
            "http://localhost:4004/homepage/redirectsActive"
        );
        assert_eq!(
            explicit_resolved.hits_url.as_deref(),
            Some("http://localhost:4004/homepage/recordRedirectHits")
        );
        assert_eq!(
            explicit_resolved.refresh_interval,
            DEFAULT_REDIRECT_REFRESH_INTERVAL
        );
        assert_eq!(
            explicit_resolved.hits_flush_interval,
            DEFAULT_HITS_FLUSH_INTERVAL
        );
    }

    #[test]
    fn parses_delegate_prefixes_in_wrapper_toml() {
        let cfg: WrapperTomlConfig = toml::from_str(
            r#"
delegate_prefixes = ["/.well-known/mcp*", "/.well-known/security.txt", "/sitemap_index.xml", "/search"]
"#,
        )
        .unwrap();
        assert_eq!(
            cfg.delegate_prefixes,
            vec![
                "/.well-known/mcp*",
                "/.well-known/security.txt",
                "/sitemap_index.xml",
                "/search"
            ]
        );
    }

    #[test]
    fn loads_and_resolves_img_cdn_authorize_toml_config() {
        let cfg: WrapperTomlConfig = toml::from_str(
            r#"
[img_cdn]
enabled = true
store_destination = "srv-api"
authorize_destination = "srv-api"
forward_auth_headers_to_authorize = true

[img_cdn.private_channel_redirects]
qa = "/custom-qa/img-cdn"
prerelease = "/custom-pre/img-cdn"
"#,
        )
        .unwrap();

        let img_toml = cfg.img_cdn.as_ref().expect("[img_cdn] should parse");
        let resolved = resolve_img_cdn_config(Some(img_toml), |name| {
            (name == "srv-api").then(|| "https://srv-api.cfapps.eu10.hana.ondemand.com/".into())
        });
        assert_eq!(
            resolved.store_origin_base_url.as_deref(),
            Some("https://srv-api.cfapps.eu10.hana.ondemand.com/")
        );
        assert_eq!(
            resolved.authorize_url.as_deref(),
            Some("https://srv-api.cfapps.eu10.hana.ondemand.com/content/media-access")
        );
        assert!(resolved.forward_auth_headers_to_authorize);
        assert_eq!(
            resolved
                .private_channel_redirects
                .get("qa")
                .map(String::as_str),
            Some("/custom-qa/img-cdn")
        );
        assert_eq!(
            resolved
                .private_channel_redirects
                .get("prerelease")
                .map(String::as_str),
            Some("/custom-pre/img-cdn")
        );

        // Custom authorize_path overrides default
        let custom_cfg: WrapperTomlConfig = toml::from_str(
            r#"
[img_cdn]
authorize_destination = "auth-svc"
authorize_path = "/v2/media-access"
"#,
        )
        .unwrap();
        let custom_resolved = resolve_img_cdn_config(custom_cfg.img_cdn.as_ref(), |name| {
            (name == "auth-svc").then(|| "https://auth.internal".into())
        });
        assert_eq!(
            custom_resolved.authorize_url.as_deref(),
            Some("https://auth.internal/v2/media-access")
        );
        assert!(!custom_resolved.forward_auth_headers_to_authorize);
        assert_eq!(
            custom_resolved
                .private_channel_redirects
                .get("qa")
                .map(String::as_str),
            Some("/media-qa/img-cdn")
        );

        // Missing destination leaves authorize_url as None
        let missing = resolve_img_cdn_config(custom_cfg.img_cdn.as_ref(), |_| None);
        assert!(missing.authorize_url.is_none());
    }

    #[test]
    fn loads_passthrough_proxies_and_stateless_routes_from_wrapper_toml() {
        let cfg: WrapperTomlConfig = toml::from_str(
            r#"
[[passthrough_proxies]]
path_prefixes = ["/sap/bc/adt", "/sap/public/bc/icf/logoff"]
exclude_paths = ["/sap/bc/adt/core/http/reentranceticket"]
destination = "srv-mcp-abap-api"
strip_header_prefixes = ["x-abap-user-", "x-abap-auth-"]
hmac_secret_env = "ABAP_WORKSPACE_API_KEY"
virtualhost_path = "/sap/public/bc/icf/virtualhost"

[[passthrough_proxies]]
path_prefixes = ["/custom/passthrough"]
destination = "custom-api"
preserve_set_cookie = false
max_body_bytes = 65536
timeout_secs = 15

[stateless_routes.search_redirect]
enabled = true
path = "/search"
target = "/tutorial-navigator/"

[stateless_routes.sitemap_index_redirect]
enabled = true
prefix = "/sitemap_"
target = "/sitemap.xml"
status_code = 308

[stateless_routes.security_txt]
enabled = true
path = "/.well-known/security.txt"
body = "Contact: https://www.sap.com/report-a-vulnerability\n"
cache_control = "public, max-age=1800"
"#,
        )
        .unwrap();

        assert_eq!(cfg.passthrough_proxies.len(), 2);
        let adt = &cfg.passthrough_proxies[0];
        assert_eq!(
            adt.path_prefixes,
            vec!["/sap/bc/adt", "/sap/public/bc/icf/logoff"]
        );
        assert_eq!(
            adt.exclude_paths,
            vec!["/sap/bc/adt/core/http/reentranceticket"]
        );
        assert_eq!(adt.destination, "srv-mcp-abap-api");
        assert!(adt.preserve_set_cookie);
        assert_eq!(adt.max_body_bytes, 524_288);
        assert_eq!(adt.timeout_secs, 30);
        assert_eq!(
            adt.hmac_secret_env.as_deref(),
            Some("ABAP_WORKSPACE_API_KEY")
        );
        assert_eq!(
            adt.virtualhost_path.as_deref(),
            Some("/sap/public/bc/icf/virtualhost")
        );

        let custom = &cfg.passthrough_proxies[1];
        assert!(!custom.preserve_set_cookie);
        assert_eq!(custom.max_body_bytes, 65_536);
        assert_eq!(custom.timeout_secs, 15);

        let stateless = cfg.stateless_routes.as_ref().unwrap();
        let search = stateless.search_redirect.as_ref().unwrap();
        assert!(search.enabled);
        assert_eq!(search.path, "/search");
        assert_eq!(search.target, "/tutorial-navigator/");
        assert_eq!(search.status_code, 301);

        let sitemap = stateless.sitemap_index_redirect.as_ref().unwrap();
        assert!(sitemap.enabled);
        assert_eq!(sitemap.prefix, "/sitemap_");
        assert_eq!(sitemap.target, "/sitemap.xml");
        assert_eq!(sitemap.status_code, 308);

        let sec = stateless.security_txt.as_ref().unwrap();
        assert!(sec.enabled);
        assert_eq!(sec.path, "/.well-known/security.txt");
        assert_eq!(
            sec.body.as_deref(),
            Some("Contact: https://www.sap.com/report-a-vulnerability\n")
        );
        assert_eq!(sec.cache_control.as_deref(), Some("public, max-age=1800"));
    }
}
