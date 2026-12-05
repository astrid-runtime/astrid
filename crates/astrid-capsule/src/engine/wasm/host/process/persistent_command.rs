use std::process::Stdio;

use tokio::process::Command as TokioCommand;
use tokio::process::{Child, ChildStdin};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use super::context::PreparedSpawnContext;
use super::{ErrorCode, SpawnRequest, configure_piped, managed, prepare_sandboxed_command};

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

/// Deliver an initial stdin value before publishing the child in the registry.
/// A failed or cancelled prelude must terminate the whole process group while
/// the child is still exclusively owned here.
pub(super) fn write_prelude(
    child: &mut Child,
    pipe: ChildStdin,
    prelude: Vec<u8>,
    handle: &tokio::runtime::Handle,
    semaphore: &Semaphore,
    cancel: &CancellationToken,
) -> Result<ChildStdin, ErrorCode> {
    let write = crate::engine::wasm::host::util::bounded_block_on_cancellable(
        handle,
        semaphore,
        cancel,
        async move {
            use tokio::io::AsyncWriteExt as _;
            let mut pipe = pipe;
            let result = pipe.write_all(&prelude).await;
            (pipe, result)
        },
    );
    match write {
        Some((pipe, Ok(()))) => Ok(pipe),
        Some((_, Err(_))) => {
            managed::kill_and_reap(child);
            Err(ErrorCode::Unknown(
                "spawn-persistent: stdin prelude write failed".to_string(),
            ))
        },
        None => {
            managed::kill_and_reap(child);
            Err(ErrorCode::Cancelled)
        },
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;
    use std::time::Duration;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelling_a_blocked_prelude_kills_the_descendant() {
        let fixture = tempfile::tempdir().unwrap();
        let ready = fixture.path().join("ready");
        let descendant_marker = fixture.path().join("descendant-ran");
        let mut command = std::process::Command::new("sh");
        command
            .arg("-c")
            .arg(
                "sh -c 'sleep 1; printf child > \"$1\"' child \"$1\" & printf ready > \"$2\"; wait",
            )
            .arg("parent")
            .arg(&descendant_marker)
            .arg(&ready)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let mut command = tokio::process::Command::from(command);
        command.kill_on_drop(true);
        let mut child = command.spawn().expect("child with background descendant");
        let pid = child.id().unwrap();
        let pipe = child.stdin.take().unwrap();
        let cancel = CancellationToken::new();
        let canceller = {
            let cancel = cancel.clone();
            let ready = ready.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                    while !ready.exists() {
                        tokio::task::yield_now().await;
                    }
                })
                .await;
                cancel.cancel();
            })
        };
        let result = write_prelude(
            &mut child,
            pipe,
            vec![0; 8 * 1024 * 1024],
            &tokio::runtime::Handle::current(),
            &Semaphore::new(1),
            &cancel,
        );
        canceller.await.unwrap();
        assert!(ready.exists(), "descendant must exist before cancellation");
        assert!(matches!(result, Err(ErrorCode::Cancelled)));
        tokio::time::sleep(Duration::from_millis(1200)).await;
        managed::kill_process_group(pid);
        assert!(
            !descendant_marker.exists(),
            "canceled prelude must stop the whole child group"
        );
    }
}
