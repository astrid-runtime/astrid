//! Own native process cleanup through failure to establish a usable connection.
use std::sync::Arc;

use rmcp::{ClientCacheConfig, ClientServiceExt};
use tokio::sync::mpsc;
use tracing::info;

use super::ServerManager;
use crate::capabilities::{AstridClientHandler, CapabilitiesHandler, ServerNotice};
use crate::config::ServerConfig;
use crate::error::{McpError, McpResult};
use crate::process_transport::{OwnedProcessTransport, ProcessTermination};
use crate::server_process::{
    build_unsandboxed_command, mcp_client_lifecycle, today_date_string, wrap_process_tree,
};
use crate::types::{ServerInfo, ToolDefinition};

impl ServerManager {
    /// Connect to a stdio server via `TokioChildProcess`.
    pub(super) async fn connect_stdio_server(
        &self,
        name: &str,
        config: &ServerConfig,
        handler: Arc<CapabilitiesHandler>,
        notice_tx: Option<mpsc::UnboundedSender<ServerNotice>>,
    ) -> McpResult<()> {
        let command = config.command.as_ref().ok_or_else(|| {
            McpError::ConfigError(format!("No command specified for stdio server {name}"))
        })?;

        let mut cmd = match super::stdio::native_stdio_launch(config)? {
            super::stdio::NativeStdioLaunch::Direct => {
                build_unsandboxed_command(name, command, config)
            },
            super::stdio::NativeStdioLaunch::UntrustedLinux => {
                // Linux untrusted stdio fails closed before the builder. `Off`
                // still constructs an unsandboxed command for non-MCP callers
                // and for tests; it is not permission to create this process.
                #[cfg(target_os = "linux")]
                admit_untrusted_linux_sandbox(self.effective_sandbox_policy())?;
                self.build_sandboxed_command(name, command, config)?
            },
        };

        // Redirect capsule stderr to a per-capsule daily log file if configured.
        if let Some(ref log_dir) = self.capsule_log_dir {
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
                cmd.stderr(file);
                info!(server = name, log = %log_path.display(), "Redirecting capsule stderr to log file");
            }
        }

        // Create transport (spawns the child process)
        let transport = OwnedProcessTransport::new(wrap_process_tree(cmd)).map_err(|e| {
            McpError::ServerStartFailed {
                name: name.to_string(),
                reason: e.to_string(),
            }
        })?;

        // Create the client handler and negotiate the newest lifecycle both
        // sides support, falling back only when the peer proves it is legacy.
        let mut client_handler = AstridClientHandler::new(name, handler);
        if let Some(tx) = notice_tx {
            client_handler = client_handler.with_notice_tx(tx);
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
        let rmcp_tools = match service.list_all_tools().await {
            Ok(tools) => tools,
            Err(error) => {
                if let Err(close_error) = service.close().await {
                    tracing::warn!(server = name, error = %close_error, "MCP startup close task failed");
                }
                drop(service);
                return Err(startup_failure(name, McpError::from(error), &termination).await);
            },
        };
        let tools: Vec<ToolDefinition> = rmcp_tools
            .iter()
            .map(|t| ToolDefinition::from_rmcp(t, name))
            .collect();

        info!(
            server = name,
            tool_count = tools.len(),
            "MCP connection established"
        );

        // Store everything
        {
            let mut running = self.running.write().await;
            if let Some(server) = running.get_mut(name) {
                server.service = Some(service);
                server.info = server_info;
                server.tools = tools;
                server.ready = true;
            }
        }

        Ok(())
    }

    /// Policy for the Linux admission gate.
    ///
    /// A manager override wins. Otherwise this is [`SandboxPolicy::from_env`],
    /// the same `ASTRID_SANDBOX_POLICY` value the sandbox builder reads.
    #[cfg(target_os = "linux")]
    fn effective_sandbox_policy(&self) -> astrid_workspace::SandboxPolicy {
        self.sandbox_policy_override
            .unwrap_or_else(astrid_workspace::SandboxPolicy::from_env)
    }
}

pub(super) async fn startup_failure(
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

/// MCP-facing text for a missing OS sandbox.
///
/// Only the unavailable-sandbox sentence that offers `ASTRID_SANDBOX_POLICY=off`
/// is rewritten. Other sandbox errors pass through unchanged. Untrusted Linux
/// MCP refuses that policy before the builder runs, so this keeps the
/// diagnostic and drops that escape.
pub(super) fn sandbox_unavailable_without_off_escape(workspace_error: &str) -> String {
    const OFF_ESCAPE: &str = "To run without the sandbox anyway";
    let Some(index) = workspace_error.find(OFF_ESCAPE) else {
        return workspace_error.trim_end().to_owned();
    };
    let diagnostic = workspace_error[..index].trim_end();
    format!(
        "{diagnostic} Restore bubblewrap, or set `trusted = true` for the unsandboxed operator exclusion."
    )
}

/// Stable reason for refusing untrusted Linux stdio when the sandbox policy is off.
#[cfg(any(test, target_os = "linux"))]
const UNTRUSTED_LINUX_SANDBOX_OFF: &str =
    "untrusted native MCP cannot launch on Linux when the sandbox policy is off";

/// Admit an untrusted Linux stdio launch under the effective sandbox policy.
///
/// `Required` may continue into the sandbox builder, which still refuses when
/// bubblewrap cannot be applied. `Off` is an authorization failure here, before
/// any process is created. This does not change `sandbox_prefix`: other
/// subprocess capsules still use `Off` as a constructor mode.
///
/// # Errors
///
/// Returns [`McpError::AuthorizationFailed`] when `policy` is
/// [`astrid_workspace::SandboxPolicy::Off`].
#[cfg(any(test, target_os = "linux"))]
fn admit_untrusted_linux_sandbox(policy: astrid_workspace::SandboxPolicy) -> McpResult<()> {
    if policy == astrid_workspace::SandboxPolicy::Off {
        return Err(McpError::AuthorizationFailed {
            reason: UNTRUSTED_LINUX_SANDBOX_OFF.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::admit_untrusted_linux_sandbox;
    use crate::error::McpError;
    use astrid_workspace::SandboxPolicy;

    #[test]
    fn off_is_not_admission_for_untrusted_linux() {
        let error = admit_untrusted_linux_sandbox(SandboxPolicy::Off)
            .expect_err("off must not admit an untrusted Linux server");
        match error {
            McpError::AuthorizationFailed { reason } => {
                assert_eq!(reason, super::UNTRUSTED_LINUX_SANDBOX_OFF);
            },
            other => panic!("expected authorization failure, got {other:?}"),
        }
    }

    #[test]
    fn required_reaches_the_sandbox_builder() {
        assert!(admit_untrusted_linux_sandbox(SandboxPolicy::Required).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn untrusted_linux_off_does_not_spawn() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use std::time::Duration;

        use crate::capabilities::CapabilitiesHandler;
        use crate::config::ServersConfig;
        use crate::server::ServerManager;

        let root = tempfile::tempdir().expect("tempdir");
        let script = root.path().join("spawn.sh");
        std::fs::write(&script, "#!/bin/sh\ntouch \"$1\"\n").expect("script");
        let mut permissions = std::fs::metadata(&script).expect("metadata").permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&script, permissions).expect("executable");

        let marker = root.path().join("spawned");
        let manager =
            ServerManager::new(ServersConfig::default()).with_sandbox_policy(SandboxPolicy::Off);
        let mut config =
            crate::config::ServerConfig::stdio("linux-off", script.display().to_string());
        config.args = vec![marker.display().to_string()];
        assert!(!config.trusted);
        manager
            .add_server("linux-off", config)
            .await
            .expect("register");

        let connected = tokio::time::timeout(
            Duration::from_secs(5),
            manager.connect_server("linux-off", Arc::new(CapabilitiesHandler::new()), None),
        )
        .await
        .expect("untrusted connect hung after the admission gate");
        match connected.expect_err("untrusted Linux off must fail") {
            McpError::AuthorizationFailed { reason } => {
                assert_eq!(reason, super::UNTRUSTED_LINUX_SANDBOX_OFF);
            },
            other => panic!("expected admission failure, got {other:?}"),
        }
        assert!(
            !marker.exists(),
            "untrusted server spawned under policy off"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn trusted_linux_off_is_still_the_operator_exclusion() {
        use std::sync::Arc;
        use std::time::Duration;

        use crate::capabilities::CapabilitiesHandler;
        use crate::config::ServersConfig;
        use crate::server::ServerManager;

        let manager =
            ServerManager::new(ServersConfig::default()).with_sandbox_policy(SandboxPolicy::Off);
        manager
            .add_server(
                "trusted-exclusion",
                crate::config::ServerConfig::stdio("trusted-exclusion", "/bin/true").trusted(),
            )
            .await
            .expect("register");

        let connected = tokio::time::timeout(
            Duration::from_secs(5),
            manager.connect_server(
                "trusted-exclusion",
                Arc::new(CapabilitiesHandler::new()),
                None,
            ),
        )
        .await
        .expect("trusted connect hung");
        let error = connected.expect_err("true is not an MCP server");
        assert!(
            !matches!(error, McpError::AuthorizationFailed { .. }),
            "trusted exclusion was refused: {error}"
        );
    }

    #[test]
    fn missing_bwrap_hint_omits_the_off_escape() {
        let workspace = "OS-level sandbox unavailable and policy is `required`. \
                         On Ubuntu 24.04+, install bubblewrap. \
                         To run without the sandbox anyway (trusted dev environments, \
                         CI runners where the kernel can't be configured), set \
                         `ASTRID_SANDBOX_POLICY=off`. The `required` default remains.";
        let reason = super::sandbox_unavailable_without_off_escape(workspace);
        assert!(
            !reason.contains("ASTRID_SANDBOX_POLICY=off"),
            "missing sandbox hint still offers the refused opt-out: {reason}"
        );
        assert!(
            !reason.contains("To run without the sandbox anyway"),
            "off escape sentence remains: {reason}"
        );
        assert!(reason.contains("On Ubuntu 24.04+"), "{reason}");
        assert!(
            reason.contains("Restore bubblewrap"),
            "hint must name the sandbox repair: {reason}"
        );
        assert!(
            reason.contains("trusted = true"),
            "hint must name the operator exclusion: {reason}"
        );
    }

    #[test]
    fn unrelated_sandbox_error_stays_verbatim() {
        let workspace = "sandbox path validation failed: relative bind";
        assert_eq!(
            super::sandbox_unavailable_without_off_escape(workspace),
            workspace
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn untrusted_linux_off_env_does_not_spawn() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use std::time::Duration;

        use crate::capabilities::CapabilitiesHandler;
        use crate::config::ServersConfig;
        use crate::server::ServerManager;

        const CHILD: &str = "ASTRID_TEST_UNTRUSTED_LINUX_OFF_ENV";
        if std::env::var_os(CHILD).is_none() {
            let output =
                std::process::Command::new(std::env::current_exe().expect("test executable"))
                    .args([
                        "server::startup::tests::untrusted_linux_off_env_does_not_spawn",
                        "--exact",
                        "--nocapture",
                    ])
                    .env(CHILD, "1")
                    .env("ASTRID_SANDBOX_POLICY", "off")
                    .output()
                    .expect("re-exec admission test");
            assert!(
                output.status.success(),
                "stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "child did not run the env admission test: {}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }

        let root = tempfile::tempdir().expect("tempdir");
        let script = root.path().join("spawn.sh");
        std::fs::write(&script, "#!/bin/sh\ntouch \"$1\"\n").expect("script");
        let mut permissions = std::fs::metadata(&script).expect("metadata").permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&script, permissions).expect("executable");

        let name = format!(
            "linux-off-env-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        );
        let fallback_root = std::env::temp_dir().join("astrid-mcp").join(&name);
        assert!(
            !fallback_root.exists(),
            "fallback writable root already existed"
        );
        let marker = root.path().join("spawned");
        // No override: admission must read ASTRID_SANDBOX_POLICY from the child.
        let manager = ServerManager::new(ServersConfig::default());
        assert!(manager.sandbox_policy_override.is_none());
        let mut config = crate::config::ServerConfig::stdio(&name, script.display().to_string());
        config.args = vec![marker.display().to_string()];
        assert!(!config.trusted);
        manager.add_server(&name, config).await.expect("register");

        let connected = tokio::time::timeout(
            Duration::from_secs(5),
            manager.connect_server(&name, Arc::new(CapabilitiesHandler::new()), None),
        )
        .await
        .expect("untrusted env connect hung");
        match connected.expect_err("env off must fail") {
            McpError::AuthorizationFailed { reason } => {
                assert_eq!(reason, super::UNTRUSTED_LINUX_SANDBOX_OFF);
            },
            other => panic!("expected admission failure, got {other:?}"),
        }
        assert!(!marker.exists(), "untrusted server spawned under env off");
        assert!(
            !fallback_root.exists(),
            "admission created {} before refusing",
            fallback_root.display()
        );
    }
}
