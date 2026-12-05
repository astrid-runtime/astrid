//! The synchronous process creation boundary and the asynchronous handshake.

use std::sync::{Arc, Weak};

use rmcp::{ClientCacheConfig, ClientServiceExt};
use tracing::info;

#[cfg(target_os = "linux")]
use super::NativeLaunchLifetime;
#[cfg(target_os = "linux")]
use super::command::GatedStdio;
#[cfg(target_os = "linux")]
use super::parked_launch::{DeferredRelease, ParkedLaunch, ReleaseAuthority};
use super::{McpService, Registration, ServerManager};
use crate::capabilities::{AstridClientHandler, CapabilitiesHandler};
use crate::error::{McpError, McpResult};
use crate::process_transport::{OwnedProcessTransport, ProcessTermination};
use crate::server_process::{mcp_client_lifecycle, today_date_string, wrap_process_tree};
use crate::types::{ServerInfo, ToolDefinition};

/// One attempt to prepare and start the native process for the selected server.
#[must_use]
pub struct StdioStart<'a> {
    manager: &'a ServerManager,
    registration: &'a Arc<Registration>,
}

/// The process transport from a completed native start, before negotiation.
#[must_use]
pub struct StartedStdio(NativeStart);

enum NativeStart {
    Ready(OwnedProcessTransport),
    #[cfg(target_os = "linux")]
    Parked(ParkedLaunch),
}

impl StartedStdio {
    #[cfg(target_os = "linux")]
    pub(super) async fn finish(
        self,
        manager: &ServerManager,
        registration: &Arc<Registration>,
    ) -> McpResult<OwnedProcessTransport> {
        match self.0 {
            NativeStart::Ready(transport) => Ok(transport),
            NativeStart::Parked(launch) => launch.finish(manager, registration).await,
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn into_transport(self) -> OwnedProcessTransport {
        let NativeStart::Ready(transport) = self.0;
        transport
    }
}

pub(crate) fn start_stdio(start: StdioStart<'_>) -> McpResult<StartedStdio> {
    #[cfg(target_os = "linux")]
    if start.registration.package().is_some() {
        return Err(McpError::AuthorizationFailed {
            reason: "native MCP package startup requires its capsule owner".to_owned(),
        });
    }
    cfg_select! {
        target_os = "linux" => start.park_system(NativeLaunchLifetime::default()),
        _ => start.run(),
    }
}

impl<'a> StdioStart<'a> {
    pub(super) fn new(manager: &'a ServerManager, registration: &'a Arc<Registration>) -> Self {
        Self {
            manager,
            registration,
        }
    }

    /// Prepare command and log paths and create the owned process transport.
    ///
    /// Callers can hold admission across this synchronous operation. Protocol
    /// negotiation takes place after it returns.
    ///
    /// # Errors
    ///
    /// Returns an error when command preparation or native process creation fails.
    pub fn run(self) -> McpResult<StartedStdio> {
        self.start(
            #[cfg(target_os = "linux")]
            None,
        )
    }

    /// Start the wrapper for a system-owned registration before awaiting its report.
    ///
    /// # Errors
    /// Returns an error if command preparation or wrapper creation fails.
    #[cfg(target_os = "linux")]
    pub fn park_system(self, lifetime: NativeLaunchLifetime) -> McpResult<StartedStdio> {
        if lifetime.package_owner().is_some() {
            return Err(package_owner_mismatch());
        }
        self.start(Some(DeferredRelease {
            authority: ReleaseAuthority::System,
            lifetime,
        }))
    }

    /// Start a wrapper whose payload release must recheck this admitted principal.
    ///
    /// # Errors
    /// Returns an error if command preparation or wrapper creation fails.
    #[cfg(target_os = "linux")]
    pub fn park_principal(
        self,
        directory: &astrid_storage::PrincipalDirectory,
        principal: &astrid_core::principal::PrincipalId,
        uid: astrid_core::identity::PrincipalUid,
        lifetime: NativeLaunchLifetime,
    ) -> McpResult<StartedStdio> {
        if lifetime.package_owner().is_some_and(|owner| owner != uid) {
            return Err(package_owner_mismatch());
        }
        self.start(Some(DeferredRelease {
            authority: ReleaseAuthority::Principal {
                directory: directory.clone(),
                principal: principal.clone(),
                uid,
            },
            lifetime,
        }))
    }

    fn start(
        self,
        #[cfg(target_os = "linux")] deferred: Option<DeferredRelease>,
    ) -> McpResult<StartedStdio> {
        let name = self.registration.key();
        let config = self.registration.config();
        // Untrusted non-Linux native servers have no durable process custody.
        // Refuse before constructing or spawning their command.
        #[cfg(not(target_os = "linux"))]
        super::native_stdio::native_stdio_launch(config)?;
        #[cfg(target_os = "linux")]
        if super::native_stdio::native_stdio_launch(config)?
            == super::native_stdio::NativeStdioLaunch::UntrustedLinux
        {
            super::native_stdio::admit_untrusted_linux_sandbox(
                self.manager
                    .sandbox_policy_override
                    .unwrap_or_else(astrid_workspace::SandboxPolicy::from_env),
            )?;
        }
        let command = config.command.as_ref().ok_or_else(|| {
            McpError::ConfigError(format!("No command specified for stdio server {name}"))
        })?;

        let mut prepared = self.manager.prepare_stdio(
            name,
            command,
            config,
            #[cfg(target_os = "linux")]
            self.registration.package(),
        )?;

        // Redirect capsule stderr to a per-capsule daily log file if configured.
        if let Some(ref log_dir) = self.manager.capsule_log_dir {
            let capsule_name = name.strip_prefix("capsule:").unwrap_or(name);
            let capsule_log_dir = log_dir.join(capsule_name);
            let _ = std::fs::create_dir_all(&capsule_log_dir);
            let today = today_date_string();
            let log_path = capsule_log_dir.join(format!("{today}.log"));
            if let Ok(file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
            {
                prepared.command.stderr(file);
                info!(server = name, log = %log_path.display(), "Redirecting capsule stderr to log file");
            }
        }

        let command = wrap_process_tree(prepared.command);
        #[cfg(target_os = "linux")]
        if let Some(GatedStdio {
            report,
            payload_pin,
        }) = prepared.gated
        {
            let release = deferred.ok_or_else(|| McpError::AuthorizationFailed {
                reason: "hosted native MCP startup requires deferred release authority".to_owned(),
            })?;
            let process = OwnedProcessTransport::park_observed(command, |receipt| {
                self.record_termination(receipt);
            })
            .map_err(|error| start_error(self.registration, &error))?;
            return Ok(StartedStdio(NativeStart::Parked(ParkedLaunch {
                process,
                report,
                payload_pin,
                release,
            })));
        }
        self.spawn(command)
    }

    pub(super) fn spawn(
        self,
        command: process_wrap::tokio::CommandWrap,
    ) -> McpResult<StartedStdio> {
        let transport = OwnedProcessTransport::new_observed(command, |receipt| {
            self.record_termination(receipt);
        })
        .map_err(|error| start_error(self.registration, &error))?;
        Ok(StartedStdio(NativeStart::Ready(transport)))
    }

    fn record_termination(&self, receipt: ProcessTermination) {
        self.manager
            .supervision
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(self.registration, receipt.clone());
        self.registration.record_termination(receipt);
    }
}

#[cfg(target_os = "linux")]
fn package_owner_mismatch() -> McpError {
    McpError::AuthorizationFailed {
        reason: "native MCP release authority differs from the installed package owner".to_owned(),
    }
}

pub(super) fn start_error(registration: &Registration, error: &std::io::Error) -> McpError {
    McpError::ServerStartFailed {
        name: registration.key().to_owned(),
        reason: error.to_string(),
    }
}

impl ServerManager {
    pub(super) async fn handshake_stdio(
        name: &str,
        transport: OwnedProcessTransport,
        handler: Arc<CapabilitiesHandler>,
        catalog: Option<Weak<ServerManager>>,
    ) -> McpResult<(McpService, Option<ServerInfo>, Vec<ToolDefinition>)> {
        // Create the client handler and negotiate the newest lifecycle both
        // sides support, falling back only when the peer proves it is legacy.
        let mut client_handler = AstridClientHandler::new(name, handler);
        if let Some(manager) = catalog {
            client_handler = client_handler.with_catalog(manager);
        }
        let termination = transport.termination();
        let mut service = match client_handler
            .serve_with_lifecycle(transport, mcp_client_lifecycle())
            .await
        {
            Ok(service) => service,
            Err(error) => {
                let failure = McpError::InitializationFailed(format!(
                    "MCP lifecycle negotiation failed for {name}: {error}"
                ));
                return Err(startup_failure(name, failure, &termination).await);
            },
        };

        // Astrid owns tool-inventory caching and invalidation. rmcp 3 enables
        // a response cache with stale-on-error fallback by default; disable it
        // so a server failure cannot resurrect a stale tool or capability view.
        service
            .peer()
            .set_response_cache_config(ClientCacheConfig::disabled())
            .await;

        // Read the protocol-neutral peer information negotiated by either the
        // legacy initialize handshake or modern server discovery lifecycle.
        let server_info = service
            .peer_info()
            .as_deref()
            .map(|info| ServerInfo::from_rmcp(info, name));

        // Fetch available tools
        let tools = match crate::catalog_fetch::fetch_catalog(service.peer(), name).await {
            Ok(tools) => tools,
            Err(error) => {
                if let Err(close_error) = service.close().await {
                    tracing::warn!(server = name, error = %close_error, "MCP startup close task failed");
                }
                drop(service);
                return Err(startup_failure(name, error, &termination).await);
            },
        };
        info!(
            server = name,
            tool_count = tools.len(),
            "MCP connection established"
        );

        Ok((service, server_info, tools))
    }
}

async fn startup_failure(
    name: &str,
    failure: McpError,
    termination: &ProcessTermination,
) -> McpError {
    match termination.wait().await {
        Ok(()) => failure,
        Err(error) => McpError::InitializationFailed(format!(
            "{failure}; native process cleanup for {name} is unconfirmed: {error}"
        )),
    }
}
