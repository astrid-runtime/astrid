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
    mcp_client: SecureMcpClient,
    /// Unique to one authority-scoped runtime incarnation. Never keyed by
    /// capsule name alone, which would let one principal replace another's
    /// process in the global MCP manager.
    teardown: McpTeardown,
    pending: Option<PreparedMcpStart>,
    cancelled: CancellationToken,
    runtime_id: Option<crate::registry::RuntimeId>,
}

struct PreparedMcpStart {
    config: astrid_mcp::ServerConfig,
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
            teardown: McpTeardown::new(),
            mcp_client,
            pending: None,
            cancelled: CancellationToken::new(),
            runtime_id: None,
        }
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

        // 1. Explicitly verify if the host_process capability was granted in the manifest.
        // We check against the *original* command name *before* any path resolution occurs.
        // This prevents malicious capsules from bypassing checks by naming directories
        // with substrings of allowed commands (e.g., `./bin/npx-compat/`).
        let is_granted = self.manifest.capabilities.host_process.iter().any(|cmd| {
            original_command_str == *cmd || original_command_str.starts_with(&format!("{cmd} "))
        });

        if !is_granted {
            return Err(CapsuleError::UnsupportedEntryPoint(format!(
                "Security Check Failed: host_process capability for '{}' was not declared in the manifest.",
                original_command_str
            )));
        }

        // Native process sandboxes expose an on/off network switch. A
        // destination grant must never be widened to that switch.
        let Some(settings) = network::admit(
            &self.manifest.capabilities.net,
            &self.manifest.capabilities.net_connect,
        ) else {
            return Err(CapsuleError::UnsupportedEntryPoint(
                "native stdio MCP cannot enforce destination-scoped network access; use an Astrid WASM component for network requests".into(),
            ));
        };

        let mut command_str = original_command_str.clone();

        // 2. Fat Binary Resolution:
        // If the command is a relative path (e.g. "./bin/my-tool") that exists locally within
        // the capsule directory, check if it's a directory. If it is, append the host's target triple.
        //
        // Absolute paths to system binaries (e.g. "/opt/homebrew/opt/node@22/bin/node")
        // are allowed if they were explicitly declared in the host_process capability.
        // These are already validated in step 1 and don't need path traversal checks.
        let is_absolute_system_binary = std::path::Path::new(&command_str).is_absolute();

        let local_cmd_path = self.capsule_dir.join(&command_str);

        // Prevent path traversal outside the capsule directory (skip for system binaries)
        if !is_absolute_system_binary
            && let Ok(canonical_cmd) = local_cmd_path.canonicalize()
            && let Ok(canonical_capsule_dir) = self.capsule_dir.canonicalize()
        {
            if !canonical_cmd.starts_with(&canonical_capsule_dir) {
                return Err(CapsuleError::UnsupportedEntryPoint(format!(
                    "Path traversal detected: command '{}' escapes the capsule directory.",
                    command_str
                )));
            }

            if canonical_cmd.is_dir() {
                let host_triple = env!("TARGET"); // Injected by cargo at build time
                let arch_slice = canonical_cmd.join(host_triple);

                // Ensure it is a regular file and canonicalize to check symlinks don't escape
                if arch_slice.is_file() {
                    if let Ok(canon_slice) = arch_slice.canonicalize() {
                        if !canon_slice.starts_with(&canonical_capsule_dir) {
                            return Err(CapsuleError::UnsupportedEntryPoint(format!(
                                "Fat binary slice '{}' resolves outside the capsule boundary.",
                                host_triple
                            )));
                        }
                        info!(
                            "Fat binary resolved: using {} slice for {}",
                            host_triple, command_str
                        );
                        command_str = canon_slice.to_string_lossy().to_string();
                    } else {
                        return Err(CapsuleError::UnsupportedEntryPoint(format!(
                            "Failed to resolve fat binary slice for the current architecture: {}",
                            host_triple
                        )));
                    }
                } else {
                    return Err(CapsuleError::UnsupportedEntryPoint(format!(
                        "Fat binary directory '{}' does not contain a valid slice for the current architecture: {}",
                        command_str, host_triple
                    )));
                }
            } else if canonical_cmd.is_file() {
                // It's a local file, just use the absolute path directly to be safe
                command_str = canonical_cmd.to_string_lossy().to_string();
            }
        }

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
            scope: runtime_id.key().scope(),
            principal: ctx.principal.clone(),
            directory: ctx.principal_directory.clone(),
        });

        Ok(())
    }

    async fn activate(&mut self) -> CapsuleResult<()> {
        let PreparedMcpStart {
            config,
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
        let Some(activation) = self.teardown.register(server_id.clone()) else {
            return Err(CapsuleError::ExecutionFailed(
                "MCP runtime generation was retired before activation".to_string(),
            ));
        };
        let result = self
            .mcp_client
            .connect_dynamic_observed(
                &server_id,
                config,
                |start| {
                    #[cfg(target_os = "linux")]
                    let system_start = |start: StdioStart<'_>| {
                        let cancelled = self.cancelled.clone();
                        start.park_system(move || !cancelled.is_cancelled())
                    };
                    #[cfg(not(target_os = "linux"))]
                    let system_start = StdioStart::run;
                    launch_scope::dispatch(scope, start, system_start, |uid, start| {
                        directory
                            .with_bound_input(&principal, uid, start, |start| {
                                cfg_select! {
                                    target_os = "linux" => {
                                        let cancelled = self.cancelled.clone();
                                        start.park_principal(&directory, &principal, uid, move || !cancelled.is_cancelled())
                                    },
                                    _ => start.run(),
                                }
                            })
                            .map_err(|_| McpError::AuthorizationFailed {
                                reason: format!(
                                    "MCP process owner for {principal} changed before native start"
                                ),
                            })?
                    })
                },
                |handle| activation.record_registration(self.mcp_client.clone(), handle),
            )
            .await;
        drop(activation);
        if self.teardown.retirement_started() {
            self.teardown
                .wait()
                .await
                .map_err(CapsuleError::ExecutionFailed)?;
            return Err(CapsuleError::ExecutionFailed(
                "MCP runtime generation was retired during activation".to_string(),
            ));
        }
        result.map_err(|error| {
            CapsuleError::UnsupportedEntryPoint(format!(
                "Failed to connect MCP host engine: {error}"
            ))
        })
    }

    async fn unload(&mut self) -> CapsuleResult<()> {
        info!(
            capsule = %self.manifest.package.name,
            "Shutting down MCP host process"
        );
        self.cancelled.cancel();
        self.teardown
            .wait()
            .await
            .map_err(CapsuleError::ExecutionFailed)?;

        // Let astrid-mcp drop the Child process and `Stdio` streams.
        Ok(())
    }

    fn request_cancel(&self) {
        self.cancelled.cancel();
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
        let server_id = self.teardown.server_id().ok_or_else(|| {
            CapsuleError::ExecutionFailed("MCP server has not been loaded".to_string())
        })?;

        let params: serde_json::Value = serde_json::from_slice(payload).map_err(|e| {
            CapsuleError::ExecutionFailed(format!("failed to deserialize interceptor payload: {e}"))
        })?;

        // Interceptor hooks are kernel-internal infrastructure, not
        // user-facing tool calls. Use the bare inner McpClient directly -
        // no capability check needed for the kernel invoking its own hooks.
        let client = self.mcp_client.inner().clone();

        let result = client.call_hook(&server_id, action, params);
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
