//! Identity of one insertion into the MCP server registry.
//!
//! The running map is keyed by name, so a later start or restart can reuse a
//! name while an older handshake is still in flight. Publication and failure
//! cleanup must touch only the insertion that owns the attempt.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::mpsc;

use super::{McpService, RunningServer, ServerManager};
use crate::capabilities::{CapabilitiesHandler, ServerNotice};
use crate::config::{ServerConfig, Transport};
use crate::error::{McpError, McpResult};
use crate::types::{ServerInfo, ToolDefinition};

/// Configuration and handshake ownership for one registry insertion.
pub(crate) struct Registration {
    key: String,
    config: ServerConfig,
    handshake: tokio::sync::Mutex<()>,
    #[cfg(test)]
    fabricated_marker: std::sync::Mutex<Option<u64>>,
    #[cfg(test)]
    publish_gap: std::sync::Mutex<Option<PauseGate>>,
    #[cfg(test)]
    start_gap: std::sync::Mutex<Option<PauseGate>>,
}

/// Pauses one registration attempt so a test can insert a replacement.
#[cfg(test)]
pub(super) struct PauseGate {
    reached: tokio::sync::oneshot::Sender<()>,
    resume: tokio::sync::oneshot::Receiver<()>,
}

/// Test half of [`PauseGate`].
#[cfg(test)]
pub(crate) struct PausePermit {
    reached: Option<tokio::sync::oneshot::Receiver<()>>,
    resume: Option<tokio::sync::oneshot::Sender<()>>,
}

struct LiveSession {
    service: McpService,
    info: Option<ServerInfo>,
    tools: Vec<ToolDefinition>,
}

enum DialedSession {
    Live(Box<LiveSession>),
    #[cfg(test)]
    Marker(u64),
}

impl Registration {
    pub(super) fn new(key: impl Into<String>, config: ServerConfig) -> Self {
        Self {
            key: key.into(),
            config,
            handshake: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            fabricated_marker: std::sync::Mutex::new(None),
            #[cfg(test)]
            publish_gap: std::sync::Mutex::new(None),
            #[cfg(test)]
            start_gap: std::sync::Mutex::new(None),
        }
    }

    pub(crate) fn key(&self) -> &str {
        &self.key
    }

    pub(crate) fn config(&self) -> &ServerConfig {
        &self.config
    }

    #[cfg(test)]
    pub(crate) fn fabricate_success(&self, marker: u64) {
        *lock_pause_slot(&self.fabricated_marker) = Some(marker);
    }

    #[cfg(test)]
    fn take_fabricated_marker(&self) -> Option<u64> {
        lock_pause_slot(&self.fabricated_marker).take()
    }

    #[cfg(test)]
    pub(crate) fn arm_publish_pause(&self) -> PausePermit {
        arm_pause(&self.publish_gap)
    }

    #[cfg(test)]
    pub(crate) fn arm_start_pause(&self) -> PausePermit {
        arm_pause(&self.start_gap)
    }

    #[cfg(test)]
    async fn wait_before_publish(&self) {
        wait_pause(&self.publish_gap).await;
    }
}

#[cfg(test)]
impl PausePermit {
    pub(crate) async fn wait_until_reached(&mut self) {
        if let Some(reached) = self.reached.take() {
            let _ = reached.await;
        }
    }

    pub(crate) fn resume(mut self) {
        if let Some(resume) = self.resume.take() {
            let _ = resume.send(());
        }
    }
}

#[cfg(test)]
pub(super) fn arm_pause(slot: &std::sync::Mutex<Option<PauseGate>>) -> PausePermit {
    let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    *lock_pause_slot(slot) = Some(PauseGate {
        reached: reached_tx,
        resume: resume_rx,
    });
    PausePermit {
        reached: Some(reached_rx),
        resume: Some(resume_tx),
    }
}

#[cfg(test)]
pub(super) async fn wait_pause(slot: &std::sync::Mutex<Option<PauseGate>>) {
    let gate = lock_pause_slot(slot).take();
    if let Some(gate) = gate {
        let _ = gate.reached.send(());
        let _ = gate.resume.await;
    }
}

#[cfg(test)]
fn lock_pause_slot<T>(slot: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    slot.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn matching_slot<'map>(
    running: &'map mut HashMap<String, RunningServer>,
    registration: &Arc<Registration>,
) -> Option<&'map mut RunningServer> {
    running
        .get_mut(&registration.key)
        .filter(|server| Arc::ptr_eq(&server.registration, registration))
}

pub(super) fn take_matching(
    running: &mut HashMap<String, RunningServer>,
    registration: &Arc<Registration>,
) -> Option<RunningServer> {
    let current = running
        .get(&registration.key)
        .is_some_and(|server| Arc::ptr_eq(&server.registration, registration));
    if current {
        running.remove(&registration.key)
    } else {
        None
    }
}

pub(super) async fn connect_registered(
    manager: &ServerManager,
    registration: &Arc<Registration>,
    handler: Arc<CapabilitiesHandler>,
    notice_tx: Option<mpsc::UnboundedSender<ServerNotice>>,
) -> McpResult<()> {
    // This mutex is per registration, not the registry. Holding it across the
    // handshake keeps a second attempt on the same insertion from publishing
    // twice, while a replacement insertion uses a different mutex.
    let _handshake = registration.handshake.lock().await;
    if current_is_alive(manager, registration).await? {
        return Ok(());
    }
    #[cfg(test)]
    wait_pause(&registration.start_gap).await;
    let dialed = dial(manager, registration, handler, notice_tx).await;
    // Test builds can stop here, after dial and before the slot is claimed.
    #[cfg(test)]
    registration.wait_before_publish().await;
    publish(manager, registration, dialed).await
}

pub(super) async fn reregister(
    manager: &ServerManager,
    name: &str,
    handler: Arc<CapabilitiesHandler>,
    notice_tx: Option<mpsc::UnboundedSender<ServerNotice>>,
) -> McpResult<Arc<Registration>> {
    // The previous registration has already been removed. Anything inserted
    // under this name now belongs to someone else and must be left alone.
    #[cfg(test)]
    wait_pause(&manager.restart_gap).await;
    let registration = manager.start_registration(name).await?;
    manager
        .connect_server(&registration, handler, notice_tx)
        .await?;
    Ok(registration)
}

pub(super) async fn note_restart(
    manager: &ServerManager,
    registration: &Arc<Registration>,
    restart_count: u32,
    attempted_at: Option<Instant>,
) {
    let mut running = manager.running.write().await;
    if let Some(server) = matching_slot(&mut running, registration) {
        server.restart_count = restart_count;
        if let Some(attempted_at) = attempted_at {
            server.last_restart_attempt = Some(attempted_at);
        }
    }
}

async fn current_is_alive(
    manager: &ServerManager,
    registration: &Arc<Registration>,
) -> McpResult<bool> {
    let running = manager.running.read().await;
    running
        .get(&registration.key)
        .filter(|server| Arc::ptr_eq(&server.registration, registration))
        .map(RunningServer::is_alive)
        .ok_or_else(|| McpError::ServerNotRunning {
            name: registration.key.clone(),
        })
}

async fn dial(
    manager: &ServerManager,
    registration: &Arc<Registration>,
    handler: Arc<CapabilitiesHandler>,
    notice_tx: Option<mpsc::UnboundedSender<ServerNotice>>,
) -> McpResult<DialedSession> {
    #[cfg(test)]
    if let Some(marker) = registration.take_fabricated_marker() {
        return Ok(DialedSession::Marker(marker));
    }
    let config = registration.config();
    let name = registration.key();
    match config.transport {
        Transport::Stdio => {
            let transport = {
                let running = manager.running.read().await;
                let server = running.get(name).filter(|server| {
                    Arc::ptr_eq(&server.registration, registration)
                }).ok_or_else(|| McpError::ServerNotRunning { name: name.to_owned() })?;
                // Replacement and removal wait for command, log and process creation.
                // Negotiation proceeds after this short read guard is released.
                manager.start_stdio_server(name, server.registration.config())?
            };
            let (service, info, tools) =
                ServerManager::handshake_stdio_server(name, transport, handler, notice_tx).await?;
            Ok(DialedSession::Live(Box::new(LiveSession {
                service,
                info,
                tools,
            })))
        },
        Transport::Sse => Err(McpError::ConfigError(
            "SSE transport not yet supported; enable `transport-streamable-http-client` feature in rmcp"
                .to_owned(),
        )),
    }
}

async fn publish(
    manager: &ServerManager,
    registration: &Arc<Registration>,
    dialed: McpResult<DialedSession>,
) -> McpResult<()> {
    let session = match dialed {
        Ok(session) => session,
        Err(error) => return Err(discard_failed(manager, registration, error).await),
    };
    publish_session(manager, registration, session).await
}

async fn discard_failed(
    manager: &ServerManager,
    registration: &Arc<Registration>,
    error: McpError,
) -> McpError {
    let owned = {
        let mut running = manager.running.write().await;
        take_matching(&mut running, registration)
    };
    if let Some(server) = owned
        && let Err(cleanup_error) = manager.stop_owned(registration.key(), server).await
    {
        tracing::error!(
            server = registration.key(),
            %cleanup_error,
            "Could not close failed MCP registration"
        );
    }
    error
}

fn install_session(server: &mut RunningServer, session: DialedSession) {
    match session {
        DialedSession::Live(live) => {
            server.service = Some(live.service);
            server.info = live.info;
            server.tools = live.tools;
        },
        #[cfg(test)]
        DialedSession::Marker(marker) => {
            server.marker = marker;
        },
    }
    server.ready = true;
}

async fn close_orphaned_session(session: DialedSession) -> McpResult<()> {
    match session {
        DialedSession::Live(mut live) => {
            live.service
                .close()
                .await
                .map_err(|error| McpError::ConnectionFailed(error.to_string()))?;
            Ok(())
        },
        #[cfg(test)]
        DialedSession::Marker(_) => Ok(()),
    }
}

fn published_tool_count(session: &DialedSession) -> usize {
    match session {
        DialedSession::Live(live) => live.tools.len(),
        #[cfg(test)]
        DialedSession::Marker(_) => 0,
    }
}

enum PublishAttempt {
    Installed(usize),
    Superseded(DialedSession),
}

async fn publish_session(
    manager: &ServerManager,
    registration: &Arc<Registration>,
    session: DialedSession,
) -> McpResult<()> {
    let attempt = {
        let mut running = manager.running.write().await;
        if let Some(server) = matching_slot(&mut running, registration) {
            let tool_count = published_tool_count(&session);
            install_session(server, session);
            PublishAttempt::Installed(tool_count)
        } else {
            PublishAttempt::Superseded(session)
        }
    };
    match attempt {
        PublishAttempt::Installed(tool_count) => {
            // The handshake can finish after a replacement owns the name.
            // Report the connection only once this registration's session is installed.
            tracing::info!(
                server = registration.key(),
                tool_count,
                "MCP connection established"
            );
            Ok(())
        },
        PublishAttempt::Superseded(session) => {
            // The name now belongs to a replacement. Close the orphan outside the lock.
            close_orphaned_session(session).await?;
            Err(McpError::ServerNotRunning {
                name: registration.key.clone(),
            })
        },
    }
}
