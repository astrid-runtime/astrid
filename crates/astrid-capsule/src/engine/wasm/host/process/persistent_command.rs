use std::process::Stdio;

use tokio::process::Command as TokioCommand;

use super::context::PreparedSpawnContext;
use super::{ErrorCode, SpawnRequest, configure_piped, prepare_sandboxed_command};

/// Build the sandboxed command with piped output, an owned process group and reaping.
pub(super) fn build(
    request: &SpawnRequest,
    workspace_root: &std::path::Path,
    context: &PreparedSpawnContext,
    want_stdin: bool,
    injections: &[astrid_workspace::RoInjection],
    inject_env: &[(String, String)],
    extra_masks: &[std::path::PathBuf],
) -> Result<TokioCommand, ErrorCode> {
    let mut sandboxed = prepare_sandboxed_command(
        &request.cmd,
        &request.args,
        workspace_root,
        context,
        injections,
        inject_env,
        extra_masks,
    )
    .map_err(|error| {
        tracing::warn!(%error, "native process sandbox construction failed");
        ErrorCode::InvalidInput
    })?;
    configure_piped(&mut sandboxed);
    if want_stdin {
        sandboxed.stdin(Stdio::piped());
    } else {
        sandboxed.stdin(Stdio::null());
    }
    let mut tokio_cmd = TokioCommand::from(sandboxed);
    tokio_cmd.kill_on_drop(true);
    Ok(tokio_cmd)
}
