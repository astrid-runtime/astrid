//! Identity of one insertion into the MCP server registry.
//!
//! The running map is keyed by name, so a later start or restart can reuse a
//! name while an older handshake is still in flight. Publication and failure
//! cleanup must touch only the insertion that owns the attempt.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use tokio::sync::watch;
use tracing::{error, info};

use super::receipt_slot::ReceiptSlot;
use super::{McpService, RunningServer, ServerManager, StartedStdio, StdioStart, peer_selection};
use crate::capabilities::CapabilitiesHandler;
use crate::config::{ServerConfig, Transport};
use crate::error::{McpError, McpResult};
use crate::process_transport::ProcessTermination;
use crate::types::{ServerInfo, ToolDefinition};

/// Configuration and handshake ownership for one registry insertion.
pub(crate) struct Registration {
    key: String,
    config: ServerConfig,
    #[cfg(target_os = "linux")]
    package: Option<astrid_core::native_executable::PackageExecutable>,
    handshake: tokio::sync::Mutex<()>,
    stopping: watch::Sender<bool>,
    termination: Mutex<ReceiptSlot<ProcessTermination>>,
    #[cfg(test)]
    fabricated_marker: std::sync::Mutex<Option<u64>>,
    #[cfg(test)]
    publish_gap: std::sync::Mutex<Option<PauseGate>>,
    #[cfg(test)]
    start_gap: std::sync::Mutex<Option<PauseGate>>,
    #[cfg(test)]
    handshake_gap: std::sync::Mutex<Option<PauseGate>>,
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
            #[cfg(target_os = "linux")]
            package: None,
            handshake: tokio::sync::Mutex::new(()),
            stopping: watch::Sender::new(false),
            termination: Mutex::new(ReceiptSlot::new()),
            #[cfg(test)]
            fabricated_marker: std::sync::Mutex::new(None),
            #[cfg(test)]
            publish_gap: std::sync::Mutex::new(None),
            #[cfg(test)]
            start_gap: std::sync::Mutex::new(None),
            #[cfg(test)]
            handshake_gap: std::sync::Mutex::new(None),
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn with_package(
        mut self,
        package: Option<astrid_core::native_executable::PackageExecutable>,
    ) -> Self {
        self.package = package;
        self
    }

    #[cfg(target_os = "linux")]
    pub(super) fn package(&self) -> Option<&astrid_core::native_executable::PackageExecutable> {
        self.package.as_ref()
    }

    pub(crate) fn key(&self) -> &str {
        &self.key
    }

    pub(crate) fn config(&self) -> &ServerConfig {
        &self.config
    }

    pub(super) fn record_termination(&self, termination: ProcessTermination) {
        self.termination
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attach(termination, ProcessTermination::seal_writes);
    }

    pub(crate) fn cancel_negotiation(&self) {
        self.termination
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retire(ProcessTermination::seal_writes);
        self.stopping.send_replace(true);
    }

    /// Run a synchronous effect under the same gate as receipt retirement.
    pub(super) fn while_live<T, O>(&self, input: T, effect: impl FnOnce(T) -> O) -> Result<O, T> {
        let Ok(slot) = self.termination.lock() else {
            return Err(input);
        };
        slot.while_live(input, effect)
    }

    pub(super) async fn wait_for_termination(&self) -> McpResult<()> {
        let termination = self
            .termination
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .receipt()
            .cloned();
        if let Some(termination) = termination {
            termination.wait().await.map_err(|error| {
                McpError::ConnectionFailed(format!(
                    "MCP process cleanup for {} is unconfirmed: {error}",
                    self.key
                ))
            })?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn arm_handshake_pause(&self) -> PausePermit {
        arm_pause(&self.handshake_gap)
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
    catalog: Option<Weak<ServerManager>>,
    start: impl FnOnce(StdioStart<'_>) -> McpResult<StartedStdio> + Send,
) -> McpResult<()> {
    // This mutex is per registration, not the registry. Holding it across the
    // handshake keeps a second attempt on the same insertion from publishing
    // twice, while a replacement insertion uses a different mutex.
    let _handshake = registration.handshake.lock().await;
    let previous = {
        let mut running = manager.running.write().await;
        let server = matching_slot(&mut running, registration).ok_or_else(|| {
            McpError::ServerNotRunning {
                name: registration.key.clone(),
            }
        })?;
        if server.is_alive() {
            return Ok(());
        }
        server.ready = false;
        server.tools.clear();
        server.info = None;
        server.service.take()
    };
    // A closed service may still own the transport. Close it before waiting
    // for the receipt, then keep the same insertion only if cleanup succeeded.
    let close = match previous {
        Some(mut service) => service.close().await.map(drop),
        None => Ok(()),
    };
    registration.wait_for_termination().await?;
    close.map_err(|error| McpError::ConnectionFailed(error.to_string()))?;
    #[cfg(test)]
    wait_pause(&registration.start_gap).await;
    let dialed = dial(manager, registration, handler, catalog, start).await;
    // Test builds can stop here, after dial and before the slot is claimed.
    #[cfg(test)]
    registration.wait_before_publish().await;
    publish(manager, registration, dialed).await
}

pub(super) async fn reregister(
    manager: &ServerManager,
    name: &str,
    handler: Arc<CapabilitiesHandler>,
    catalog: Option<Weak<ServerManager>>,
) -> McpResult<Arc<Registration>> {
    // The previous registration has already been removed. Anything inserted
    // under this name now belongs to someone else and must be left alone.
    #[cfg(test)]
    wait_pause(&manager.restart_gap).await;
    let registration = manager.start_registration(name).await?;
    manager
        .connect_server(&registration, handler, catalog)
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

async fn dial(
    manager: &ServerManager,
    registration: &Arc<Registration>,
    handler: Arc<CapabilitiesHandler>,
    catalog: Option<Weak<ServerManager>>,
    start: impl FnOnce(StdioStart<'_>) -> McpResult<StartedStdio> + Send,
) -> McpResult<DialedSession> {
    #[cfg(test)]
    if let Some(marker) = registration.take_fabricated_marker() {
        return Ok(DialedSession::Marker(marker));
    }
    let config = registration.config();
    let name = registration.key();
    match config.transport {
        Transport::Stdio => {
            let started = {
                let running = manager.running.read().await;
                let selected = peer_selection::select(&running, name, |server| {
                    Arc::ptr_eq(&server.registration, registration)
                        .then(|| Arc::clone(&server.registration))
                }).map_err(|_| McpError::ServerNotRunning { name: name.to_owned() })?;
                // Record the child even if configuring its pipes fails. A
                // competing stop can observe it once this lock is released.
                let started = start(StdioStart::new(manager, &selected));
                drop(running);
                started
            };
            #[cfg(target_os = "linux")]
            let started = match started {
                Ok(transport) => {
                    let mut stopping = registration.stopping.subscribe();
                    tokio::select! {
                        biased;
                        _ = stopping.wait_for(|stopped| *stopped) => {
                            Err(McpError::ServerNotRunning { name: name.to_owned() })
                        },
                        result = transport.finish(manager, registration) => result,
                    }
                },
                Err(error) => Err(error),
            };
            #[cfg(not(target_os = "linux"))]
            let started = started.map(StartedStdio::into_transport);
            let transport = match started {
                Ok(transport) => transport,
                Err(error) => {
                    if let Err(cleanup) = registration.wait_for_termination().await {
                        return Err(McpError::ServerStartFailed {
                            name: name.to_owned(),
                            reason: format!("{error}; {cleanup}"),
                        });
                    }
                    return Err(error);
                },
            };
            let mut stopping = registration.stopping.subscribe();
            let negotiated = tokio::select! {
                biased;
                _ = stopping.wait_for(|stopped| *stopped) => {
                    Err(McpError::ServerNotRunning { name: name.to_owned() })
                },
                result = async {
                    #[cfg(test)]
                    wait_pause(&registration.handshake_gap).await;
                    ServerManager::handshake_stdio(name, transport, handler, catalog).await
                } => result,
            };
            let (service, info, tools) = match negotiated {
                Ok(session) => session,
                Err(error) => {
                    registration.wait_for_termination().await?;
                    return Err(error);
                },
            };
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
    // A completed handshake can lose its registration before publication.
    tracing::info!(
        server = server.registration.key(),
        tool_count = server.tools.len(),
        "MCP connection established"
    );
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

async fn publish_session(
    manager: &ServerManager,
    registration: &Arc<Registration>,
    session: DialedSession,
) -> McpResult<()> {
    let orphan = {
        let mut running = manager.running.write().await;
        match matching_slot(&mut running, registration) {
            Some(server) => {
                match registration.while_live(session, |owned| install_session(server, owned)) {
                    Ok(()) => return Ok(()),
                    Err(orphan) => orphan,
                }
            },
            None => session,
        }
    };

    // The registration retired or lost its slot. Close the orphan outside the lock.
    let close = close_orphaned_session(orphan).await;
    registration.wait_for_termination().await?;
    close?;
    Err(McpError::ServerNotRunning {
        name: registration.key.clone(),
    })
}

impl ServerManager {
    pub(crate) async fn register_with_package(
        &self,
        name: &str,
        config: ServerConfig,
        #[cfg(target_os = "linux")] package: Option<
            astrid_core::native_executable::PackageExecutable,
        >,
    ) -> McpResult<Arc<Registration>> {
        crate::config::validate_server_name(name)?;
        if name != config.name {
            return Err(McpError::ConfigError(format!(
                "server name mismatch: key '{name}' does not match config name '{}'",
                config.name
            )));
        }
        if self.is_running(name).await {
            return Err(McpError::ServerAlreadyRunning {
                name: name.to_owned(),
            });
        }
        info!(server = name, "Dynamically registering MCP server");
        self.insert_registration(
            name,
            config,
            #[cfg(target_os = "linux")]
            package,
        )
        .await
    }

    pub(super) async fn insert_registration(
        &self,
        key: &str,
        config: ServerConfig,
        #[cfg(target_os = "linux")] package: Option<
            astrid_core::native_executable::PackageExecutable,
        >,
    ) -> McpResult<Arc<Registration>> {
        #[cfg(target_os = "linux")]
        if let Some(pin) = &package
            && (config.trusted
                || config.binary_hash.is_some()
                || config.transport != crate::config::Transport::Stdio
                || config.command.as_deref().map(std::path::Path::new) != Some(pin.path()))
        {
            return Err(McpError::ConfigError(
                "native MCP package pin does not match its sandboxed registration".to_owned(),
            ));
        }
        if let Err(error) = config.verify_binary() {
            error!(server = key, error = %error, "Binary verification failed");
            return Err(error);
        }
        let mut running = self.running.write().await;
        let accepting = self
            .supervision
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .accepting();
        super::supervision_policy::admit(accepting, || {
            let std::collections::hash_map::Entry::Vacant(slot) = running.entry(key.to_owned())
            else {
                return Err(McpError::ServerAlreadyRunning {
                    name: key.to_owned(),
                });
            };
            let registration = Registration::new(key, config);
            #[cfg(target_os = "linux")]
            let registration = registration.with_package(package);
            let server = slot.insert(RunningServer::from_registration(registration));
            Ok(Arc::clone(&server.registration))
        })
        .unwrap_or_else(|| {
            Err(McpError::ConnectionFailed(
                "MCP manager is shutting down".to_owned(),
            ))
        })
    }
}
