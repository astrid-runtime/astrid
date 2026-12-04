//! Decide whether a native stdio server may launch.
//!
//! Linux can wrap an untrusted server in bubblewrap. Other hosts have no
//! durable process custody: `sandbox-exec` confines one process and a later
//! boot cannot use it to quiesce an orphan. Untrusted launches there fail
//! closed, before a process is created.

use crate::config::ServerConfig;
use crate::error::{McpError, McpResult};

/// How [`super::ServerManager::connect_stdio_server`] may create the process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NativeStdioLaunch {
    /// Explicit operator exclusion: direct, unsandboxed, no custody claim.
    Direct,
    /// Linux bubblewrap wrap. This is not a restart journal.
    ///
    /// Only Linux constructs this variant. It remains part of the type so
    /// every host matches the same launch decision.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Sandboxed,
}

/// Admit one native stdio launch from the server's trust flag.
///
/// `trusted: true` selects [`NativeStdioLaunch::Direct`]. That is an explicit
/// operator exclusion: the process is not sandboxed, and a restart is not
/// claimed to be able to quiesce it.
///
/// Untrusted launches are sandboxed on Linux. Every other host refuses them,
/// including when the sandbox policy is off.
///
/// # Errors
///
/// Returns [`McpError::AuthorizationFailed`] when an untrusted server would
/// launch on a non-Linux host.
pub(super) fn native_stdio_launch(config: &ServerConfig) -> McpResult<NativeStdioLaunch> {
    if config.trusted {
        return Ok(NativeStdioLaunch::Direct);
    }
    cfg_select! {
        target_os = "linux" => Ok(NativeStdioLaunch::Sandboxed),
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
    use crate::error::McpError;

    #[test]
    fn admission_follows_host_custody() {
        let untrusted = native_stdio_launch(&ServerConfig::stdio("untrusted", "tool"));
        let trusted = native_stdio_launch(&ServerConfig::stdio("trusted", "tool").trusted());

        cfg_select! {
            target_os = "linux" => {
                assert_eq!(untrusted.expect("linux admits untrusted"), NativeStdioLaunch::Sandboxed);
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
