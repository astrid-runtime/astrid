//! Live-load nudge — make a fresh `astrid capsule install` / `update` usable
//! without a daemon restart.
//!
//! Installing a capsule writes it to disk through a deliberately standalone,
//! daemon-independent path (it must work with no daemon running). This module
//! adds the *optional* second half: when a daemon is up, ask it to hot-load —
//! or hot-swap — the just-installed capsule(s) so they're immediately usable. It
//! is kept separate from `install.rs` (source resolution) because activating a
//! running daemon over IPC is a distinct concern from resolving a source.

/// After a manual `astrid capsule install` / `update`, ask a running daemon to
/// hot-load each just-installed capsule so it becomes usable WITHOUT a restart.
///
/// For each id, sends `KernelRequest::ReloadCapsule { id }`, which the daemon
/// resolves as add-or-restart: an already-loaded capsule is hot-swapped to the
/// new on-disk bytes (a live upgrade), otherwise it is loaded fresh. Either way
/// the daemon publishes `astrid.v1.capsules_loaded`, which the `astrid mcp serve`
/// shim turns into an MCP `notifications/tools/list_changed`, so a connected
/// agent sees the change live.
///
/// Best-effort and non-fatal by design. The on-disk install is standalone, so a
/// missing/unreachable daemon is silent (the capsule activates on the next daemon
/// start) and a declined/timed-out reload only prints a note. Never changes the
/// install's exit status. A `ReloadCapsule` rate-limit is one such note; the
/// operator cap lives in `[rate_limits].capsule_reload_per_min` and must cover
/// a core-set live-install burst.
pub(crate) async fn nudge_daemon_reload(capsule_ids: &[String]) {
    use astrid_core::kernel_api::{KernelRequest, KernelResponse};

    if capsule_ids.is_empty() {
        return;
    }
    // A stale socket is still an offline install. Probe reachability without an
    // authenticated handshake before the workspace checks so missing readiness
    // metadata cannot turn an unreachable daemon into a 60-second wait.
    if !daemon_socket_reachable().await {
        return;
    }
    let mut client = match connect_live_client().await {
        Ok(Some(client)) => client,
        Ok(None) => return,
        Err(error) => {
            eprintln!("Note: installed capsules to disk, but skipped live reload because {error}.");
            return;
        },
    };

    for id in capsule_ids {
        match client
            .request(KernelRequest::ReloadCapsule { id: id.clone() })
            .await
        {
            Ok(KernelResponse::Success(_)) => {
                eprintln!("Live: the running daemon loaded '{id}' — no restart needed.");
            },
            Ok(KernelResponse::Error(reason)) => {
                eprintln!(
                    "Note: installed '{id}' to disk, but the daemon declined a live reload ({reason}); it will load on the next daemon start."
                );
            },
            Err(error) if error.is_timeout() => {
                eprintln!(
                    "Note: installed '{id}' to disk, but the running daemon didn't confirm a live reload in time and may still be working."
                );
            },
            _ => {
                eprintln!("Note: installed '{id}' to disk, but couldn't confirm a live reload.");
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LiveUnload {
    NoDaemon,
    NotLoaded,
    Unloaded,
}

/// Ask a running daemon to unload `capsule_id`.
///
/// Missing or unreachable daemon sockets return [`LiveUnload::NoDaemon`] so
/// offline local removal still works. Once connected, the daemon must
/// authorize and confirm the unload before the caller can delete disk state.
pub(crate) async fn try_daemon_unload(capsule_id: &str) -> anyhow::Result<LiveUnload> {
    use anyhow::{Context, bail};
    use astrid_core::kernel_api::{KernelRequest, KernelResponse};

    if capsule_id.is_empty() || !daemon_socket_reachable().await {
        return Ok(LiveUnload::NoDaemon);
    }
    let Some(mut client) = connect_live_client()
        .await
        .context("refusing to unload from a daemon with a different workspace selection")?
    else {
        return Ok(LiveUnload::NoDaemon);
    };

    let response = client
        .request(KernelRequest::UnloadCapsule {
            id: capsule_id.to_string(),
        })
        .await
        .context("running daemon did not confirm live capsule unload")?;

    match response {
        KernelResponse::Success(data) => {
            match data.get("status").and_then(serde_json::Value::as_str) {
                Some("unloaded") => Ok(LiveUnload::Unloaded),
                Some("not_loaded") => Ok(LiveUnload::NotLoaded),
                Some(other) => bail!("running daemon returned unknown unload status {other:?}"),
                None => bail!("running daemon returned unload success without a status"),
            }
        },
        KernelResponse::Error(reason) => {
            bail!("running daemon declined live capsule unload: {reason}")
        },
        _ => bail!("running daemon returned a malformed live capsule unload response"),
    }
}

async fn daemon_socket_reachable() -> bool {
    let path = crate::socket_client::proxy_socket_path();
    matches!(
        astrid_core::local_transport::connect_outcome(&path).await,
        Ok(astrid_core::local_transport::ConnectOutcome::Connected(_))
    )
}

async fn connect_live_client() -> anyhow::Result<Option<astrid_uplink::KernelClient>> {
    classify_live_client(
        crate::socket_client::connect_workspace_client(None, || {
            astrid_uplink::KernelClient::connect(crate::principal::current())
        })
        .await,
    )
}

fn classify_live_client<T>(
    result: crate::socket_client::WorkspaceConnectionResult<T>,
) -> anyhow::Result<Option<T>> {
    match result {
        Ok(client) => Ok(Some(client)),
        Err(crate::socket_client::WorkspaceConnectionError::Connect(_)) => Ok(None),
        Err(crate::socket_client::WorkspaceConnectionError::Selection(error)) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::classify_live_client;
    use crate::socket_client::WorkspaceConnectionError;

    #[test]
    fn live_client_classification_keeps_offline_and_mismatch_distinct() {
        assert!(
            classify_live_client::<()>(Err(WorkspaceConnectionError::Connect(anyhow::anyhow!(
                "unreachable socket"
            ))))
            .unwrap()
            .is_none()
        );
        assert!(
            classify_live_client::<()>(Err(WorkspaceConnectionError::Selection(anyhow::anyhow!(
                "workspace mismatch"
            ))))
            .is_err()
        );
    }
}
