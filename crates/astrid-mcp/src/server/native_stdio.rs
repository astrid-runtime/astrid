//! Decide whether a native stdio server may launch.
//!
//! Operator servers and capsule-declared MCP host engines share this gate.
//! A host engine always prepares `trusted = false`. Its manifest has no trust
//! bit and cannot opt out. Non-Linux untrusted launches fail closed before a
//! process is created, including when `ASTRID_SANDBOX_POLICY=off`. That
//! opt-out is inert here: `sandbox-exec` confines one process and a later
//! boot cannot use it to quiesce an orphan.
//!
//! Linux untrusted launches use the sandbox builder. Required policy wraps
//! them in bubblewrap or refuses if bubblewrap is unavailable. The startup
//! path refuses `off` before command preparation.
//!
//! `trusted = true` is an operator exclusion on every host. The process is
//! not sandboxed, inherits the daemon environment except
//! `ASTRID_SOCKET_PATH`, `ASTRID_SESSION_TOKEN`, and `ASTRID_HOME`, and is
//! not a custody claim. WASM guest process spawns are a separate path.

use crate::config::ServerConfig;
use crate::error::{McpError, McpResult};

/// How [`super::StdioStart`] may create the process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NativeStdioLaunch {
    /// Explicit operator exclusion: direct, unsandboxed, inherits the daemon
    /// environment except the runtime socket, session token, and `ASTRID_HOME`.
    /// No custody claim.
    Direct,
    /// Linux untrusted launch. Required policy wraps with bubblewrap or
    /// refuses. Startup refuses `off` before the builder.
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
/// Untrusted Linux launches go through the sandbox builder. Required policy
/// wraps them in bubblewrap or refuses if bubblewrap is unavailable. `off`
/// is refused at startup before command preparation.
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
pub(super) fn admit_untrusted_linux_sandbox(
    policy: astrid_workspace::SandboxPolicy,
) -> McpResult<()> {
    if policy == astrid_workspace::SandboxPolicy::Off {
        return Err(McpError::AuthorizationFailed {
            reason: UNTRUSTED_LINUX_SANDBOX_OFF.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{NativeStdioLaunch, admit_untrusted_linux_sandbox, native_stdio_launch};
    use crate::config::ServerConfig;

    #[test]
    fn untrusted_linux_stdio_requires_the_sandbox_policy() {
        use astrid_workspace::SandboxPolicy;

        assert!(admit_untrusted_linux_sandbox(SandboxPolicy::Required).is_ok());
        assert!(matches!(
            admit_untrusted_linux_sandbox(SandboxPolicy::Off),
            Err(crate::error::McpError::AuthorizationFailed { .. })
        ));
    }

    #[test]
    fn admission_follows_host_custody() {
        let untrusted = native_stdio_launch(&ServerConfig::stdio("untrusted", "tool"));
        let trusted = native_stdio_launch(&ServerConfig::stdio("trusted", "tool").trusted());
        cfg_select! {
            target_os = "linux" => {
                assert_eq!(untrusted.unwrap(), NativeStdioLaunch::UntrustedLinux);
                assert_eq!(trusted.unwrap(), NativeStdioLaunch::Direct);
            },
            _ => {
                assert!(matches!(untrusted, Err(crate::error::McpError::AuthorizationFailed { .. })));
                assert_eq!(trusted.unwrap(), NativeStdioLaunch::Direct);
            },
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
            let registration = manager.register(name, config).await.expect("register");

            let connected = tokio::time::timeout(
                Duration::from_secs(5),
                manager.connect_server(&registration, Arc::new(CapabilitiesHandler::new()), None),
            )
            .await
            .expect("untrusted connect hung after the admission gate");
            match connected.expect_err("untrusted connect must fail") {
                crate::error::McpError::AuthorizationFailed { reason } => {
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
        let registration = manager
            .register(
                "trusted-exclusion",
                ServerConfig::stdio("trusted-exclusion", "/usr/bin/true").trusted(),
            )
            .await
            .expect("register");

        let connected = tokio::time::timeout(
            Duration::from_secs(5),
            manager.connect_server(&registration, Arc::new(CapabilitiesHandler::new()), None),
        )
        .await
        .expect("trusted connect hung");
        let error = connected.expect_err("true is not an MCP server");
        assert!(
            !matches!(error, crate::error::McpError::AuthorizationFailed { .. }),
            "trusted exclusion was refused: {error}"
        );
    }
}
