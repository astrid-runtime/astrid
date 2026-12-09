mod command_grant;
mod command_path;
#[cfg(target_os = "linux")]
pub use command_path::NativePackageEntries;
mod launch_scope;
mod network;

use async_trait::async_trait;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::ExecutionEngine;
use super::mcp_teardown::McpTeardown;
use crate::context::CapsuleContext;
use crate::error::{CapsuleError, CapsuleResult};
use crate::manifest::{CapsuleManifest, McpServerDef};

use astrid_core::{PrincipalId, PrincipalUid};
use astrid_mcp::{McpError, SecureMcpClient, StdioStart};

use crate::registry::RuntimeScope;

#[cfg(test)]
#[async_trait]
pub(super) trait ActivationConnectOps: Send + Sync {
    fn retirement_target(&self) -> Box<dyn super::mcp_teardown::RetirementTarget>;

    async fn connect_dynamic(
        &self,
        server_id: &str,
        config: astrid_mcp::ServerConfig,
    ) -> Result<(), String>;
}

use crate::registry::generation::RuntimeId as RegistryId;

#[path = "mcp_registration.rs"]
mod registration;

pub(super) fn runtime_server_id(server: &str, runtime_id: &crate::registry::RuntimeId) -> String {
    registration::runtime_name(
        runtime_id,
        server,
        crate::capsule::CapsuleId::as_str,
        |scope| match scope {
            crate::registry::RuntimeScope::Principal(uid) => Some(uid.to_string()),
            crate::registry::RuntimeScope::SystemResident => None,
        },
    )
}

/// Executes Legacy Host MCP servers via `stdio`.
///
/// This engine requires the `host_process` capability. It securely spawns
/// the host command (e.g. `npx` or `python`) and manages its stdio pipes,
/// forwarding the JSON-RPC traffic to the Astrid IPC bus.
///
/// Server lifecycle ops (`connect_dynamic`, `disconnect`) go through
/// `SecureMcpClient` so they are audit-logged. Internal interceptor hook
/// calls use the bare inner `McpClient` with `AuthorizationProof::System`
/// semantics - they are kernel infrastructure, not user-facing tool calls.
pub struct McpHostEngine {
    manifest: Arc<CapsuleManifest>,
    server_def: McpServerDef,
    capsule_dir: PathBuf,
    #[cfg(target_os = "linux")]
    archive: Option<Arc<NativePackageEntries>>,
    mcp_client: SecureMcpClient,
    /// Unique to one authority-scoped runtime incarnation. Never keyed by
    /// capsule name alone, which would let one principal replace another's
    /// process in the global MCP manager.
    teardown: McpTeardown,
    #[cfg(test)]
    connect_ops: Option<Arc<dyn ActivationConnectOps>>,
    pending: Option<PreparedMcpStart>,
    cancelled: CancellationToken,
    #[cfg(target_os = "linux")]
    native_lifetime: astrid_mcp::NativeLaunchLifetime,
    runtime_id: Option<crate::registry::RuntimeId>,
}

struct PreparedMcpStart {
    config: astrid_mcp::ServerConfig,
    #[cfg(target_os = "linux")]
    package: Option<astrid_core::native_executable::PackageExecutable>,
    scope: RuntimeScope,
    principal: PrincipalId,
    directory: astrid_storage::PrincipalDirectory,
}

impl McpHostEngine {
    /// Create a new MCP host engine.
    pub fn new(
        manifest: CapsuleManifest,
        server_def: McpServerDef,
        capsule_dir: PathBuf,
        mcp_client: SecureMcpClient,
    ) -> Self {
        Self::new_shared(Arc::new(manifest), server_def, capsule_dir, mcp_client)
    }

    pub(crate) fn new_shared(
        manifest: Arc<CapsuleManifest>,
        server_def: McpServerDef,
        capsule_dir: PathBuf,
        mcp_client: SecureMcpClient,
    ) -> Self {
        Self {
            manifest,
            server_def,
            capsule_dir,
            #[cfg(target_os = "linux")]
            archive: None,
            teardown: McpTeardown::new(),
            #[cfg(test)]
            connect_ops: None,
            mcp_client,
            pending: None,
            cancelled: CancellationToken::new(),
            #[cfg(target_os = "linux")]
            native_lifetime: astrid_mcp::NativeLaunchLifetime::default(),
            runtime_id: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_native_package_entries(
        mut self,
        archive: Option<Arc<NativePackageEntries>>,
    ) -> Self {
        if let Some(package) = archive.as_deref() {
            self.native_lifetime = self.native_lifetime.with_publication(package.publication());
        }
        self.archive = archive;
        self
    }

    #[cfg(test)]
    pub(super) fn with_activation_probe(
        mut self,
        connect: Arc<dyn ActivationConnectOps>,
        teardown: McpTeardown,
    ) -> Self {
        self.connect_ops = Some(connect);
        self.teardown = teardown;
        self
    }

    async fn finish_activation(&self, result: CapsuleResult<()>) -> CapsuleResult<()> {
        if self.teardown.retirement_started() {
            let mut reason = "MCP runtime generation was retired during activation".to_owned();
            if let Err(error) = result {
                reason.push_str(&format!(": {error}"));
            }
            if let Err(error) = self.teardown.wait().await {
                reason.push_str(&format!(". Cleanup failed with {error}"));
            }
            return Err(CapsuleError::ExecutionFailed(reason));
        }
        result
    }

    fn close_lifetime(&self) {
        #[cfg(target_os = "linux")]
        self.native_lifetime.cancel();
        self.cancelled.cancel();
    }

    #[cfg(test)]
    pub(super) fn prepared_config(&self) -> Option<&astrid_mcp::ServerConfig> {
        self.pending.as_ref().map(|pending| &pending.config)
    }

    #[must_use]
    pub(crate) fn with_runtime_id(
        mut self,
        runtime_id: Option<crate::registry::RuntimeId>,
    ) -> Self {
        self.runtime_id = runtime_id;
        self
    }
    #[cfg(all(test, unix))]
    pub(crate) fn prepared_command(&self) -> Option<&str> {
        self.pending
            .as_ref()
            .and_then(|pending| pending.config.command.as_deref())
    }

    #[cfg(all(test, unix))]
    pub(crate) fn prepared_trusted(&self) -> Option<bool> {
        self.pending.as_ref().map(|pending| pending.config.trusted)
    }
}

#[async_trait]
impl ExecutionEngine for McpHostEngine {
    async fn load(&mut self, ctx: &CapsuleContext) -> CapsuleResult<()> {
        let original_command_str = self
            .server_def
            .command
            .as_ref()
            .ok_or_else(|| {
                CapsuleError::UnsupportedEntryPoint("MCP server requires a 'command' field".into())
            })?
            .clone();

        // The manifest supplies process arguments separately from the executable.
        if !command_grant::allows(
            &original_command_str,
            &self.manifest.capabilities.host_process,
        ) {
            return Err(CapsuleError::UnsupportedEntryPoint(format!(
                "Security Check Failed: host_process capability for '{}' was not declared in the manifest.",
                original_command_str
            )));
        }

        // Native process sandboxes expose an on/off network switch. A
        // destination grant must never be widened to that switch.
        let Some(settings) = network::admit(
            &self.manifest.capabilities.net,
            &self.manifest.capabilities.net_bind,
            &self.manifest.capabilities.net_connect,
        ) else {
            return Err(CapsuleError::UnsupportedEntryPoint(
                "native stdio MCP cannot enforce destination-scoped network access; use an Astrid WASM component for network requests".into(),
            ));
        };

        #[cfg(target_os = "linux")]
        let (command_str, package) = if self.mcp_client.server_manager().has_hosted_linux_launch() {
            match self.archive.as_deref() {
                Some(archive) => command_path::resolve_archived(
                    &original_command_str,
                    &self.capsule_dir,
                    &archive.inventory,
                )?,
                None => command_path::resolve_hosted(&original_command_str, &self.capsule_dir)?,
            }
        } else {
            (
                command_path::resolve(&original_command_str, &self.capsule_dir)?,
                None,
            )
        };
        #[cfg(not(target_os = "linux"))]
        let command_str = command_path::resolve(&original_command_str, &self.capsule_dir)?;

        info!(
            capsule = %self.manifest.package.name,
            original_command = %original_command_str,
            resolved_command = %command_str,
            "Registering legacy MCP host process dynamically (Airlock Override)"
        );

        let runtime_id = self.runtime_id.as_ref().ok_or_else(|| {
            CapsuleError::ExecutionFailed(
                "MCP host engine requires a preallocated runtime generation".to_string(),
            )
        })?;
        let resolved_env = super::resolve_env(
            &self.manifest,
            ctx,
            &[],
            "mcp_host_engine",
            Some(runtime_id.key().scope()),
        )
        .await?;
        let server_id = runtime_server_id(&self.server_def.id, runtime_id);

        // `trusted` stays at its default of false. A capsule manifest has no
        // trust bit, so a host engine cannot opt out of the native stdio gate.
        let config = astrid_mcp::ServerConfig {
            name: server_id.clone(),
            command: Some(command_str),
            args: self.server_def.args.clone(),
            env: resolved_env,
            cwd: Some(self.capsule_dir.clone()),
            restart_policy: astrid_mcp::RestartPolicy::Always, // Host engines should restart on crash
            transport: astrid_mcp::Transport::Stdio,
            trusted: settings.trusted,
            allow_network: settings.allow_network,
            ..Default::default()
        };

        // Loading validates and prepares the process definition. The process is
        // started only when the candidate generation is activated, so a failed
        // replacement never runs alongside the current generation.
        self.pending = Some(PreparedMcpStart {
            config,
            #[cfg(target_os = "linux")]
            package,
            scope: runtime_id.key().scope(),
            principal: ctx.principal.clone(),
            directory: ctx.principal_directory.clone(),
        });

        Ok(())
    }

    async fn activate(&mut self) -> CapsuleResult<()> {
        let PreparedMcpStart {
            config,
            #[cfg(target_os = "linux")]
            package,
            scope,
            principal,
            directory,
        } = self.pending.take().ok_or_else(|| {
            CapsuleError::ExecutionFailed("MCP server has not been prepared".to_string())
        })?;
        let server_id = config.name.clone();
        // Record ownership before the first await. If activation is cancelled
        // or times out halfway through process startup, request_cancel/unload
        // can still synchronously find and reclaim the manager entry.
        let Some(mut activation) = self.teardown.register(server_id.clone()) else {
            return Err(CapsuleError::ExecutionFailed(
                "MCP runtime generation was retired before activation".to_string(),
            ));
        };
        #[cfg(test)]
        if let Some(ops) = &self.connect_ops {
            activation.record(ops.retirement_target());
            let result = ops
                .connect_dynamic(&server_id, config)
                .await
                .map_err(|error| {
                    CapsuleError::UnsupportedEntryPoint(format!(
                        "Failed to connect MCP host engine: {error}"
                    ))
                });
            drop(activation);
            return self.finish_activation(result).await;
        }

        let start = |start: StdioStart<'_>| {
            let start_principal = |uid, start: StdioStart<'_>| {
                directory
                    .with_bound_input(&principal, uid, start, |start| {
                        cfg_select! {
                            target_os = "linux" => start.park_principal(
                                &directory, &principal, uid, self.native_lifetime.clone()
                            ),
                            _ => start.run(),
                        }
                    })
                    .map_err(|_| McpError::AuthorizationFailed {
                        reason: format!(
                            "MCP process owner for {principal} changed before native start"
                        ),
                    })?
            };
            #[cfg(target_os = "linux")]
            let system_start = |start: StdioStart<'_>| {
                let lifetime = self.native_lifetime.clone();
                match lifetime.package_owner() {
                    Some(uid) => start_principal(uid, start),
                    None => start.park_system(lifetime),
                }
            };
            #[cfg(not(target_os = "linux"))]
            let system_start = StdioStart::run;
            launch_scope::dispatch(scope, start, system_start, start_principal)
        };
        let registered = |handle| activation.record_registration(self.mcp_client.clone(), handle);
        #[cfg(target_os = "linux")]
        let result = match package {
            Some(package) => {
                self.mcp_client
                    .connect_package_observed(&server_id, config, package, start, registered)
                    .await
            },
            None => {
                self.mcp_client
                    .connect_dynamic_observed(&server_id, config, start, registered)
                    .await
            },
        };
        #[cfg(not(target_os = "linux"))]
        let result = self
            .mcp_client
            .connect_dynamic_observed(&server_id, config, start, registered)
            .await;
        if result.is_ok() {
            activation.publish_registration();
        }
        drop(activation);
        self.finish_activation(result.map_err(|error| {
            CapsuleError::UnsupportedEntryPoint(format!(
                "Failed to connect MCP host engine: {error}"
            ))
        }))
        .await
    }

    async fn unload(&mut self) -> CapsuleResult<()> {
        info!(
            capsule = %self.manifest.package.name,
            "Shutting down MCP host process"
        );
        self.close_lifetime();
        self.teardown
            .wait()
            .await
            .map_err(CapsuleError::ExecutionFailed)?;

        // Let astrid-mcp drop the Child process and `Stdio` streams.
        Ok(())
    }

    fn request_cancel(&self) {
        self.close_lifetime();
        self.teardown.start();
    }

    fn check_health(&self) -> crate::capsule::CapsuleState {
        let Some(server_id) = self.teardown.server_id() else {
            return crate::capsule::CapsuleState::Failed(
                "MCP server has not been loaded".to_string(),
            );
        };
        // Requires multi-threaded tokio runtime (the kernel health monitor
        // satisfies this). `health_check()` calls `is_alive()` on each
        // running server, which checks `RunningService::is_closed()` to
        // detect crashed subprocesses. `is_server_running()` only checks
        // HashMap membership and would miss a dead process.
        debug_assert!(
            tokio::runtime::Handle::try_current()
                .map(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
                .unwrap_or(false),
            "check_health() with block_in_place requires multi-threaded tokio runtime"
        );
        let is_alive = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let health = self
                    .mcp_client
                    .inner()
                    .server_manager()
                    .health_check()
                    .await;
                health.get(&server_id).copied().unwrap_or(false)
            })
        });
        if is_alive {
            crate::capsule::CapsuleState::Ready
        } else {
            crate::capsule::CapsuleState::Failed(format!(
                "MCP server '{server_id}' is no longer running"
            ))
        }
    }

    async fn invoke_interceptor(
        &self,
        action: &str,
        payload: &[u8],
        _caller: Option<&astrid_events::ipc::IpcMessage>,
    ) -> CapsuleResult<crate::capsule::InterceptResult> {
        if self.cancelled.is_cancelled() {
            return Err(CapsuleError::ExecutionFailed(
                "MCP runtime generation is retired".to_string(),
            ));
        }
        let registration = self.teardown.hook_registration().ok_or_else(|| {
            CapsuleError::ExecutionFailed("MCP server has not been loaded".to_string())
        })?;

        let params: serde_json::Value = serde_json::from_slice(payload).map_err(|e| {
            CapsuleError::ExecutionFailed(format!("failed to deserialize interceptor payload: {e}"))
        })?;

        // The activation handle limits this internal hook to its own insertion.
        let result = registration.call_hook(action, params);
        let result = tokio::select! {
            () = self.cancelled.cancelled() => {
                return Err(CapsuleError::ExecutionFailed(
                    "MCP runtime generation was retired during invocation".to_string(),
                ));
            }
            result = result => result,
        };

        match result {
            Ok(tool_result) => {
                // Extract text content from the MCP ToolResult
                let text = tool_result
                    .content
                    .iter()
                    .filter_map(|c| {
                        if let astrid_mcp::ToolContent::Text { text } = c {
                            Some(text.as_str())
                        } else {
                            None
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("");

                // MCP interceptors always continue — no wire format for
                // short-circuit in the MCP protocol. Future: add convention.
                if text.is_empty() || text == "null" {
                    Ok(crate::capsule::InterceptResult::Continue(Vec::new()))
                } else {
                    Ok(crate::capsule::InterceptResult::Continue(text.into_bytes()))
                }
            },
            Err(e) => {
                warn!(
                    capsule = %self.manifest.package.name,
                    hook = %action,
                    error = %e,
                    "Failed to invoke hook interceptor on MCP capsule"
                );
                Ok(crate::capsule::InterceptResult::Continue(Vec::new()))
            },
        }
    }
}
