//! Child process supervisor for spawning, readiness-polling, and gracefully draining
//! a CAP Node.js (`cds-serve` / `node ...`) process on an internal loopback port.

use std::process::{ExitStatus, Stdio};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout};

use crate::error::{CapEdgeError, Result};

/// Default internal loopback port bound by supervised CAP `cds-serve`.
pub const DEFAULT_INTERNAL_PORT: u16 = 4004;

/// Readiness probe strategy used by [`CapSupervisor::wait_ready`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadinessProbe {
    /// Poll an HTTP GET endpoint on `127.0.0.1:<internal_port>` (e.g. `"/health/ready"`).
    ///
    /// When `accept_404` is `true`, a `404 Not Found` response also counts as ready so
    /// generic CAP applications without a custom `/health/ready` route start cleanly,
    /// while explicit `503 Service Unavailable` responses continue polling.
    Http {
        /// Request path starting with `'/'`.
        path: String,
        /// Treat `404 Not Found` as ready (default `true`).
        accept_404: bool,
    },
    /// Probe readiness purely via TCP connection to `127.0.0.1:<internal_port>`.
    Tcp,
}

impl Default for ReadinessProbe {
    fn default() -> Self {
        Self::Http {
            path: "/health/ready".to_string(),
            accept_404: true,
        }
    }
}

/// Configuration for [`CapSupervisor`].
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Executable program to spawn (e.g. `"npx"`, `"cds-serve"`, or `"node"`).
    pub program: String,
    /// Command-line arguments passed to `program`.
    pub args: Vec<String>,
    /// Internal loopback port injected into the child process as `PORT=<internal_port>`.
    pub internal_port: u16,
    /// Readiness probe strategy (default HTTP `GET /health/ready`, accepting `2xx`/`3xx`/`404`).
    pub readiness_probe: ReadinessProbe,
    /// Maximum time to wait for the CAP child to become ready (default `60s`).
    pub readiness_timeout: Duration,
    /// Delay between readiness probe attempts (default `250ms`).
    pub readiness_poll_interval: Duration,
    /// Grace period after sending a termination signal before force-killing (default `10s`).
    pub shutdown_grace_period: Duration,
    /// Additional environment variables injected into the child process.
    pub extra_env: Vec<(String, String)>,
}

impl SupervisorConfig {
    /// Construct a [`SupervisorConfig`] from a program, argument list, and internal port.
    #[must_use]
    pub fn new(program: impl Into<String>, args: Vec<String>, internal_port: u16) -> Self {
        Self {
            program: program.into(),
            args,
            internal_port,
            readiness_probe: ReadinessProbe::default(),
            readiness_timeout: Duration::from_secs(60),
            readiness_poll_interval: Duration::from_millis(250),
            shutdown_grace_period: Duration::from_secs(10),
            extra_env: Vec::new(),
        }
    }

    /// Return the local HTTP upstream base URL (`http://127.0.0.1:<internal_port>`).
    #[must_use]
    pub fn upstream_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.internal_port)
    }
}

/// Supervises a CAP Node.js child process listening on `127.0.0.1:<internal_port>`.
#[derive(Debug)]
pub struct CapSupervisor {
    config: SupervisorConfig,
    child: Child,
}

impl CapSupervisor {
    /// Spawn the CAP child process with `PORT=<internal_port>` and inherited stdio.
    pub fn spawn(config: SupervisorConfig) -> Result<Self> {
        if config.program.trim().is_empty() {
            return Err(CapEdgeError::Supervisor(
                "child program command must not be empty".into(),
            ));
        }

        let mut cmd = Command::new(&config.program);
        cmd.args(&config.args)
            .env("PORT", config.internal_port.to_string())
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);

        for (k, v) in &config.extra_env {
            cmd.env(k, v);
        }

        tracing::info!(
            program = %config.program,
            args = ?config.args,
            internal_port = config.internal_port,
            "spawning supervised CAP child process"
        );

        let child = cmd.spawn().map_err(|e| {
            CapEdgeError::Supervisor(format!(
                "failed to spawn CAP child process {:?}: {e}",
                config.program
            ))
        })?;

        Ok(Self { config, child })
    }

    /// Return the OS process ID of the supervised child, if still running.
    #[must_use]
    pub fn pid(&self) -> Option<u32> {
        self.child.id()
    }

    /// Return the internal upstream base URL (`http://127.0.0.1:<internal_port>`).
    #[must_use]
    pub fn upstream_url(&self) -> String {
        self.config.upstream_url()
    }

    /// Non-blocking check for whether the child process has exited.
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
        self.child
            .try_wait()
            .map_err(|e| CapEdgeError::Supervisor(format!("failed to poll child process: {e}")))
    }

    /// Await child process exit.
    pub async fn wait(&mut self) -> Result<ExitStatus> {
        self.child
            .wait()
            .await
            .map_err(|e| CapEdgeError::Supervisor(format!("failed waiting on child process: {e}")))
    }

    /// Poll until the CAP child reports ready, exits early, or `readiness_timeout` expires.
    pub async fn wait_ready(&mut self) -> Result<()> {
        let deadline = Instant::now() + self.config.readiness_timeout;
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|e| CapEdgeError::Supervisor(format!("failed to build probe client: {e}")))?;

        loop {
            if let Some(status) = self.try_wait()? {
                return Err(CapEdgeError::Supervisor(format!(
                    "CAP child process exited before becoming ready (status: {status})"
                )));
            }

            let ready = match &self.config.readiness_probe {
                ReadinessProbe::Tcp => TcpStream::connect(("127.0.0.1", self.config.internal_port))
                    .await
                    .is_ok(),
                ReadinessProbe::Http { path, accept_404 } => {
                    let normalized = if path.starts_with('/') {
                        path.as_str()
                    } else {
                        "/"
                    };
                    let url = format!(
                        "http://127.0.0.1:{}{}",
                        self.config.internal_port, normalized
                    );
                    match http_client.get(&url).send().await {
                        Ok(resp) => {
                            let code = resp.status().as_u16();
                            (200..400).contains(&code) || (*accept_404 && code == 404)
                        }
                        Err(_) => false,
                    }
                }
            };

            if ready {
                tracing::info!(
                    internal_port = self.config.internal_port,
                    pid = self.pid(),
                    "CAP child process is ready"
                );
                return Ok(());
            }

            if Instant::now() >= deadline {
                return Err(CapEdgeError::Supervisor(format!(
                    "timed out waiting {:?} for CAP child on 127.0.0.1:{}",
                    self.config.readiness_timeout, self.config.internal_port
                )));
            }

            sleep(self.config.readiness_poll_interval).await;
        }
    }

    /// Gracefully terminate the CAP child process (sending `SIGTERM` on Unix where available),
    /// waiting up to `shutdown_grace_period` before force-killing.
    pub async fn shutdown(&mut self) -> Result<Option<ExitStatus>> {
        if let Some(status) = self.try_wait()? {
            return Ok(Some(status));
        }

        #[cfg(unix)]
        if let Some(pid) = self.child.id() {
            tracing::info!(pid, "sending SIGTERM to supervised CAP child process");
            let _ = std::process::Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        #[cfg(not(unix))]
        {
            tracing::info!(
                pid = self.child.id(),
                "terminating supervised CAP child process"
            );
            let _ = self.child.start_kill();
        }

        match timeout(self.config.shutdown_grace_period, self.child.wait()).await {
            Ok(Ok(status)) => {
                tracing::info!(%status, "supervised CAP child exited cleanly");
                Ok(Some(status))
            }
            Ok(Err(err)) => Err(CapEdgeError::Supervisor(format!(
                "error awaiting child shutdown: {err}"
            ))),
            Err(_) => {
                tracing::warn!(
                    grace_period = ?self.config.shutdown_grace_period,
                    "CAP child did not exit within grace period; sending SIGKILL"
                );
                self.child.kill().await.map_err(|e| {
                    CapEdgeError::Supervisor(format!("failed to kill CAP child: {e}"))
                })?;
                let status = self.child.wait().await.ok();
                Ok(status)
            }
        }
    }
}

/// Execute the child CAP command directly without the Rust edge proxy (`CAP_EDGE_RS_BYPASS=true`).
///
/// Preserves the original process `$PORT` and environment variables so operators can bypass
/// `cap-edge-rs` via `cf set-env <app> CAP_EDGE_RS_BYPASS true && cf restart <app>` with
/// zero rebuild or redeploy.
pub async fn run_bypass_passthrough(program: &str, args: &[String]) -> Result<ExitStatus> {
    if program.trim().is_empty() {
        return Err(CapEdgeError::Supervisor(
            "CAP_EDGE_RS_BYPASS=true requires a child command after `--`".into(),
        ));
    }

    tracing::warn!(
        program,
        ?args,
        "CAP_EDGE_RS_BYPASS=true — launching CAP child directly on external $PORT"
    );

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| {
            CapEdgeError::Supervisor(format!("failed to spawn bypass child {program:?}: {e}"))
        })?;

    child
        .wait()
        .await
        .map_err(|e| CapEdgeError::Supervisor(format!("bypass child wait failed: {e}")))
}
