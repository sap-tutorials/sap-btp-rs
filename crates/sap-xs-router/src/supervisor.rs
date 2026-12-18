//! Cross-platform supervisor for the fallback Node `@sap/approuter` child process.
//!
//! Binds the child on a loopback `127.0.0.1:<internal_port>` (chosen automatically when
//! `internal_port == 0`) by passing `PORT=<internal_port>`, polls TCP readiness while detecting
//! early child crashes, and provides clean shutdown on `SIGTERM`/`SIGINT`.

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::ExitStatus;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use crate::error::{Result, XsRouterError};
use crate::proxy::NodeBackend;

const READINESS_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Configuration for [`NodeSupervisor`].
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Command and arguments to execute (e.g. `["node", "server.js"]`).
    pub command: Vec<String>,
    /// Optional working directory for the spawned child process.
    pub workdir: Option<PathBuf>,
    /// Loopback port on `127.0.0.1` (`0` selects an ephemeral free port automatically).
    pub internal_port: u16,
    /// Additional environment variables passed to the child process.
    pub extra_env: Vec<(String, String)>,
    /// Maximum duration to wait for the child to start accepting TCP connections.
    pub readiness_timeout: Duration,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            command: vec!["node".into(), "server.js".into()],
            workdir: None,
            internal_port: 0,
            extra_env: Vec::new(),
            readiness_timeout: Duration::from_secs(30),
        }
    }
}

/// Manages the lifecycle of a supervised Node `@sap/approuter` fallback child process.
#[derive(Clone)]
pub struct NodeSupervisor {
    internal_port: u16,
    pid: Option<u32>,
    child: Arc<Mutex<Option<Child>>>,
    last_exit: Arc<Mutex<Option<ExitStatus>>>,
}

impl NodeSupervisor {
    /// Spawn the Node child process, pass `PORT=<internal_port>`, and wait until it is
    /// accepting TCP connections on `127.0.0.1:<internal_port>` (or detect early exit).
    pub async fn spawn(config: SupervisorConfig) -> Result<Self> {
        let Some((program, args)) = config.command.split_first() else {
            return Err(XsRouterError::SupervisorConfig(
                "supervisor command must not be empty".into(),
            ));
        };

        let port = if config.internal_port == 0 {
            pick_free_loopback_port()?
        } else {
            config.internal_port
        };

        let mut cmd = Command::new(program);
        cmd.args(args)
            .env("PORT", port.to_string())
            .kill_on_drop(true);

        if let Some(wd) = &config.workdir {
            cmd.current_dir(wd);
        }
        for (k, v) in &config.extra_env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().map_err(|source| XsRouterError::Io {
            context: format!("spawning supervised child {:?}", config.command),
            source,
        })?;
        let pid = child.id();

        info!(
            pid = ?pid,
            internal_port = port,
            program = %program,
            "spawned supervised Node @sap/approuter child; waiting for TCP readiness"
        );

        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let deadline = Instant::now() + config.readiness_timeout;

        loop {
            if let Some(status) = child.try_wait().map_err(|source| XsRouterError::Io {
                context: "polling supervised child exit status".into(),
                source,
            })? {
                return Err(XsRouterError::SupervisorEarlyExit { status });
            }

            if TcpStream::connect(addr).await.is_ok() {
                debug!(pid = ?pid, internal_port = port, "supervised Node child is ready");
                break;
            }

            if Instant::now() >= deadline {
                let _ = child.start_kill();
                let _ = child.wait().await;
                return Err(XsRouterError::SupervisorReadinessTimeout {
                    port,
                    timeout: config.readiness_timeout,
                });
            }

            tokio::time::sleep(READINESS_POLL_INTERVAL).await;
        }

        Ok(Self {
            internal_port: port,
            pid,
            child: Arc::new(Mutex::new(Some(child))),
            last_exit: Arc::new(Mutex::new(None)),
        })
    }

    /// Loopback port assigned to the supervised Node child (`PORT`).
    #[must_use]
    pub fn internal_port(&self) -> u16 {
        self.internal_port
    }

    /// Loopback socket address (`127.0.0.1:<internal_port>`).
    #[must_use]
    pub fn backend_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.internal_port))
    }

    /// [`NodeBackend`] target suitable for passing into [`crate::ReverseProxy`] or [`crate::XsRouter`].
    #[must_use]
    pub fn backend(&self) -> NodeBackend {
        NodeBackend::Tcp(self.backend_addr())
    }

    /// OS process ID of the spawned child, if available.
    #[must_use]
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Non-blocking check for whether the child has exited.
    pub async fn try_exit_status(&self) -> Result<Option<ExitStatus>> {
        if let Some(cached) = *self.last_exit.lock().await {
            return Ok(Some(cached));
        }

        let mut guard = self.child.lock().await;
        if let Some(child) = guard.as_mut()
            && let Some(status) = child.try_wait().map_err(|source| XsRouterError::Io {
                context: "checking supervised child status".into(),
                source,
            })?
        {
            *self.last_exit.lock().await = Some(status);
            *guard = None;
            return Ok(Some(status));
        }
        Ok(None)
    }

    /// Returns `true` if the supervised child is still running.
    pub async fn is_running(&self) -> bool {
        matches!(self.try_exit_status().await, Ok(None))
    }

    /// Await child termination and return its [`ExitStatus`].
    pub async fn wait_exit(&self) -> Result<Option<ExitStatus>> {
        if let Some(cached) = *self.last_exit.lock().await {
            return Ok(Some(cached));
        }

        let child_opt = self.child.lock().await.take();
        if let Some(mut child) = child_opt {
            let status = child.wait().await.map_err(|source| XsRouterError::Io {
                context: "waiting for supervised child exit".into(),
                source,
            })?;
            *self.last_exit.lock().await = Some(status);
            return Ok(Some(status));
        }

        Ok(*self.last_exit.lock().await)
    }

    /// Cleanly terminate the supervised Node child (safe to call on `SIGTERM`/`SIGINT`).
    pub async fn shutdown(&self) -> Result<()> {
        let child_opt = self.child.lock().await.take();
        let Some(mut child) = child_opt else {
            return Ok(());
        };

        if let Some(status) = child.try_wait().map_err(|source| XsRouterError::Io {
            context: "checking child before shutdown".into(),
            source,
        })? {
            *self.last_exit.lock().await = Some(status);
            return Ok(());
        }

        info!(pid = ?self.pid, internal_port = self.internal_port, "shutting down supervised Node child");
        if let Err(err) = child.start_kill() {
            warn!(error = %err, "failed to signal supervised child");
        }

        match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
            Ok(Ok(status)) => {
                *self.last_exit.lock().await = Some(status);
            }
            Ok(Err(source)) => {
                return Err(XsRouterError::Io {
                    context: "reaping supervised child during shutdown".into(),
                    source,
                });
            }
            Err(_) => {
                warn!(pid = ?self.pid, "timed out waiting for supervised child to exit");
            }
        }
        Ok(())
    }
}

/// Allocate an ephemeral free TCP port on `127.0.0.1`.
pub fn pick_free_loopback_port() -> Result<u16> {
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|source| XsRouterError::Io {
            context: "binding ephemeral loopback port".into(),
            source,
        })?;
    let port = listener
        .local_addr()
        .map_err(|source| XsRouterError::Io {
            context: "reading ephemeral loopback port".into(),
            source,
        })?
        .port();
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_nonzero_free_loopback_port() {
        let port = pick_free_loopback_port().unwrap();
        assert!(port > 0);
    }

    #[tokio::test]
    async fn rejects_empty_supervisor_command() {
        let err = NodeSupervisor::spawn(SupervisorConfig {
            command: vec![],
            workdir: None,
            internal_port: 0,
            extra_env: vec![],
            readiness_timeout: Duration::from_secs(1),
        })
        .await
        .err()
        .expect("empty command should fail");
        assert!(matches!(err, XsRouterError::SupervisorConfig(_)));
    }
}
