//! Decide whether a native stdio server may launch.
//!
//! Operator servers and capsule-declared MCP host engines share this gate.
//! A host engine always prepares `trusted = false`. Its manifest has no trust
//! bit and cannot opt out. Non-Linux untrusted launches fail closed before a
//! process is created, including when `ASTRID_SANDBOX_POLICY=off`. That
//! opt-out is inert here: `sandbox-exec` confines one process and a later
//! boot cannot use it to quiesce an orphan.
//!
//! Linux untrusted launches use the sandbox builder only after admission.
//! Required policy wraps them in bubblewrap or refuses if bubblewrap is
//! unavailable. `off` is an authorization failure before a process is
//! created. The builder's direct `Off` arm is not this admission.
//!
//! `trusted = true` is an operator exclusion on every host. The process is
//! not sandboxed, inherits the daemon environment except
//! `ASTRID_SOCKET_PATH`, `ASTRID_SESSION_TOKEN`, and `ASTRID_HOME`, and is
//! not a custody claim. WASM guest process spawns are a separate path.

use crate::config::ServerConfig;
#[cfg(not(target_os = "linux"))]
use crate::error::McpError;
use crate::error::McpResult;

/// How [`super::ServerManager::connect_stdio_server`] may create the process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NativeStdioLaunch {
    /// Explicit operator exclusion: direct, unsandboxed, inherits the daemon
    /// environment except the runtime socket, session token, and `ASTRID_HOME`.
    /// No custody claim.
    Direct,
    /// Linux untrusted launch. Required policy wraps with bubblewrap or
    /// refuses. `off` is refused before the builder, so this variant does
    /// not mean the process is confined or that `off` may spawn. This is
    /// not a restart journal.
    ///
    /// Only Linux constructs this variant. It remains part of the type so
    /// every host matches the same launch decision.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    UntrustedLinux,
}

/// Admit one native stdio launch from the server's trust flag.
///
/// `trusted: true` selects [`NativeStdioLaunch::Direct`] on every host. That
/// is an explicit operator exclusion: the process is not sandboxed, and a
/// restart is not claimed to be able to quiesce it.
///
/// Untrusted Linux launches go through the sandbox builder after admission.
/// Required policy wraps them in bubblewrap or refuses if bubblewrap is
/// unavailable. `off` is an authorization failure before spawn and is not
/// a confinement claim or a direct launch.
/// Every other host refuses untrusted launches. `off` does not admit them.
/// Capsule-declared host engines are untrusted and use this same decision.
/// WASM guest process spawns are a separate path.
///
/// # Errors
///
/// Returns [`McpError::AuthorizationFailed`] when an untrusted server would
/// launch on a non-Linux host.
#[cfg_attr(target_os = "linux", allow(clippy::unnecessary_wraps))]
pub(super) fn native_stdio_launch(config: &ServerConfig) -> McpResult<NativeStdioLaunch> {
    if config.trusted {
        return Ok(NativeStdioLaunch::Direct);
    }
    cfg_select! {
        target_os = "linux" => Ok(NativeStdioLaunch::UntrustedLinux),
        _ => Err(McpError::AuthorizationFailed {
            reason: "untrusted native MCP has no durable process custody on non-Linux hosts"
                .to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{NativeStdioLaunch, native_stdio_launch};
    use crate::config::ServerConfig;
    #[cfg(not(target_os = "linux"))]
    use crate::error::McpError;

    #[test]
    fn admission_follows_host_custody() {
        let untrusted = native_stdio_launch(&ServerConfig::stdio("untrusted", "tool"));
        let trusted = native_stdio_launch(&ServerConfig::stdio("trusted", "tool").trusted());

        cfg_select! {
            target_os = "linux" => {
                assert_eq!(untrusted.expect("linux admits untrusted"), NativeStdioLaunch::UntrustedLinux);
                assert_eq!(trusted.expect("trusted exclusion"), NativeStdioLaunch::Direct);
            }
            _ => {
                match untrusted {
                    Err(McpError::AuthorizationFailed { reason }) => {
                        assert!(reason.contains("no durable process custody"));
                    }
                    other => panic!("untrusted non-Linux launch must fail closed, got {other:?}"),
                }
                assert_eq!(trusted.expect("trusted exclusion"), NativeStdioLaunch::Direct);
            }
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    #[tokio::test]
    async fn untrusted_connect_does_not_spawn() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use std::time::Duration;

        use astrid_workspace::SandboxPolicy;

        use crate::capabilities::CapabilitiesHandler;
        use crate::config::ServersConfig;
        use crate::server::ServerManager;

        let root = tempfile::tempdir().expect("tempdir");
        let script = root.path().join("spawn.sh");
        std::fs::write(&script, "#!/bin/sh\ntouch \"$1\"\n").expect("script");
        let mut permissions = std::fs::metadata(&script).expect("metadata").permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&script, permissions).expect("executable");

        for (name, policy) in [("required", None), ("off", Some(SandboxPolicy::Off))] {
            let marker = root.path().join(name);
            let mut manager = ServerManager::new(ServersConfig::default());
            if let Some(policy) = policy {
                manager = manager.with_sandbox_policy(policy);
            }
            let mut config = ServerConfig::stdio(name, script.display().to_string());
            config.args = vec![marker.display().to_string()];
            assert!(!config.trusted);
            manager.add_server(name, config).await.expect("register");

            let connected = tokio::time::timeout(
                Duration::from_secs(5),
                manager.connect_server(name, Arc::new(CapabilitiesHandler::new()), None),
            )
            .await
            .expect("untrusted connect hung after the admission gate");
            match connected.expect_err("untrusted connect must fail") {
                McpError::AuthorizationFailed { reason } => {
                    assert!(reason.contains("no durable process custody"));
                },
                other => panic!("expected admission failure, got {other:?}"),
            }
            assert!(
                !marker.exists(),
                "untrusted server spawned under policy {name}"
            );
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    #[tokio::test]
    async fn trusted_connect_passes_the_admission_gate() {
        use std::sync::Arc;
        use std::time::Duration;

        use crate::capabilities::CapabilitiesHandler;
        use crate::config::ServersConfig;
        use crate::server::ServerManager;

        let manager = ServerManager::new(ServersConfig::default());
        manager
            .add_server(
                "trusted-exclusion",
                ServerConfig::stdio("trusted-exclusion", "/usr/bin/true").trusted(),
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
}
