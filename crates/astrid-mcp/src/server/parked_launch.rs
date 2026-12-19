//! Observe a parked wrapper without holding the registry or principal directory.

use std::os::fd::AsFd as _;
use std::sync::Arc;

use astrid_core::identity::PrincipalUid;
use astrid_core::principal::PrincipalId;
use astrid_storage::PrincipalDirectory;
use astrid_workspace::sandbox::LinuxSandboxLaunchReport;

use super::linux_launch::LinuxLaunch;
use super::{
    NativeLaunchLifetime, Registration, ServerManager, launch_lifetime, peer_selection, stdio,
};
use crate::error::{McpError, McpResult};
use crate::process_transport::{OwnedProcessTransport, ParkedProcess, launch_release_policy};

pub(super) enum ReleaseAuthority {
    System,
    Principal {
        directory: PrincipalDirectory,
        principal: PrincipalId,
        uid: PrincipalUid,
    },
}

pub(super) struct ParkedLaunch {
    pub(super) process: ParkedProcess,
    pub(super) report: LinuxSandboxLaunchReport,
    pub(super) payload_pin: std::fs::File,
    pub(super) release: DeferredRelease,
}

pub(super) struct DeferredRelease {
    pub(super) authority: ReleaseAuthority,
    pub(super) lifetime: NativeLaunchLifetime,
}

impl ParkedLaunch {
    pub(super) async fn finish(
        self,
        manager: &ServerManager,
        registration: &Arc<Registration>,
    ) -> McpResult<OwnedProcessTransport> {
        let Self {
            process,
            report,
            payload_pin,
            release:
                DeferredRelease {
                    authority,
                    lifetime,
                },
        } = self;
        let pid = process.monitor_pid();
        let stdout = process
            .launch_stdout()
            .try_clone_to_owned()
            .map_err(|error| stdio::start_error(registration, &error))?;
        let observed =
            tokio::task::spawn_blocking(move || LinuxLaunch::observe(report, pid, stdout.as_fd()))
                .await
                .map_err(|error| McpError::ServerStartFailed {
                    name: registration.key().to_owned(),
                    reason: error.to_string(),
                })?
                .map_err(|error| stdio::start_error(registration, &error))?;

        // The gate holds the file from now on.
        drop(payload_pin);
        let running = manager.running.read().await;
        peer_selection::select(&running, registration.key(), |server| {
            Arc::ptr_eq(&server.registration, registration).then_some(())
        })
        .map_err(|_| McpError::ServerNotRunning {
            name: registration.key().to_owned(),
        })?;
        let launch = manager.linux_launch.get().ok_or_else(|| {
            McpError::ConfigError("native containment authority missing at launch".to_owned())
        })?;
        let cancelled = || McpError::AuthorizationFailed {
            reason: format!(
                "MCP process {} was cancelled before payload release",
                registration.key()
            ),
        };
        let release = |process: ParkedProcess| {
            launch_release_policy::release_if_live(
                process,
                lifetime.is_live(),
                cancelled(),
                |process| {
                    launch.admit(process, observed, &lifetime).map_err(|error| {
                        if launch_lifetime::is_cancellation(&error) {
                            cancelled()
                        } else {
                            stdio::start_error(registration, &error)
                        }
                    })
                },
            )
        };
        let released = match authority {
            ReleaseAuthority::System => release(process),
            ReleaseAuthority::Principal {
                directory,
                principal,
                uid,
            } => directory
                .with_bound_input(&principal, uid, process, release)
                .map_err(|_| McpError::AuthorizationFailed {
                    reason: format!(
                        "MCP process owner for {principal} changed before payload release"
                    ),
                })?,
        };
        drop(running);
        released
    }
}
