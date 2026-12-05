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
//! them in bubblewrap or refuses if bubblewrap is unavailable. `off` starts
//! the resolved binary directly and is outside the confinement guarantee.
//!
//! `trusted = true` is an operator exclusion on every host. The process is
//! not sandboxed, inherits the daemon environment except
//! `ASTRID_SOCKET_PATH`, `ASTRID_SESSION_TOKEN`, and `ASTRID_HOME`, and is
//! not a custody claim. WASM guest process spawns are a separate path.

use crate::config::ServerConfig;
#[cfg(not(target_os = "linux"))]
use crate::error::McpError;
use crate::error::McpResult;

/// How [`super::StdioStart`] may create the process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NativeStdioLaunch {
    /// Explicit operator exclusion: direct, unsandboxed, inherits the daemon
    /// environment except the runtime socket, session token, and `ASTRID_HOME`.
    /// No custody claim.
    Direct,
    /// Linux untrusted launch. Required policy wraps with bubblewrap or
    /// refuses. `off` is a direct opt-out inside the builder, so this variant
    /// does not mean the process is confined. This is not a restart journal.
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
/// is an explicit direct opt-out on Linux and is not a confinement claim.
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
}
