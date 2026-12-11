//! Finite stdin delivery while stdout and stderr are drained concurrently.

use std::io;
use std::process::Output;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::Child;
use tokio_util::sync::CancellationToken;

/// A cancelled foreground call still owns the child until its exit is observed.
pub(super) async fn wait_with_input(
    mut child: Child,
    input: Option<Vec<u8>>,
    cancel: &CancellationToken,
) -> io::Result<Option<Output>> {
    let collected = tokio::select! {
        biased;
        () = cancel.cancelled() => None,
        output = collect_output(&mut child, input) => Some(output),
    };
    if collected.is_none() || collected.as_ref().is_some_and(Result::is_err) {
        #[cfg(unix)]
        if let Some(pid) = child.id() {
            super::managed::kill_process_group(pid);
        }
        if child.id().is_some() {
            let _ = child.start_kill();
        }
        child.wait().await?;
    }
    collected.transpose()
}

async fn collect_output(child: &mut Child, input: Option<Vec<u8>>) -> io::Result<Output> {
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let write = async {
        if let Some(input) = input {
            let mut stdin =
                stdin.ok_or_else(|| io::Error::other("spawn stdin pipe unavailable"))?;
            stdin.write_all(&input).await?;
        }
        Ok::<(), io::Error>(())
    };
    let ((), stdout, stderr) = tokio::try_join!(write, read_pipe(stdout), read_pipe(stderr))?;
    let status = child.wait().await?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

async fn read_pipe(pipe: Option<impl tokio::io::AsyncRead + Unpin>) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    if let Some(mut pipe) = pipe {
        pipe.read_to_end(&mut bytes).await?;
    }
    Ok(bytes)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::Stdio;
    use tokio::process::Command;

    fn shell(script: &str) -> Child {
        Command::new("/bin/sh")
            .args(["-c", script])
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }

    #[tokio::test]
    async fn delivers_json_and_eof() {
        let input = b"{\"operation\":\"slice\",\"query\":\"run_init\"}\n".to_vec();
        let output = wait_with_input(shell("cat"), Some(input.clone()), &CancellationToken::new())
            .await
            .unwrap()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, input);
    }

    #[tokio::test]
    async fn empty_and_absent_input_close_stdin() {
        for input in [None, Some(Vec::new())] {
            let output =
                wait_with_input(shell("cat; printf eof"), input, &CancellationToken::new())
                    .await
                    .unwrap()
                    .unwrap();
            assert!(output.status.success());
            assert_eq!(output.stdout, b"eof");
        }
    }

    #[tokio::test]
    async fn early_stdin_close_reports_write_failure_and_reaps_child() {
        let child = shell("exec 0<&-; exit 0");
        let error = wait_with_input(
            child,
            Some(vec![b'x'; super::super::MAX_SPAWN_STDIN_BYTES]),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn drains_output_while_delivering_large_input() {
        let input = vec![b'x'; super::super::MAX_SPAWN_STDIN_BYTES];
        let child = shell(
            "dd if=/dev/zero bs=65536 count=4 2>/dev/null; dd if=/dev/zero bs=65536 count=4 >&2 2>/dev/null; cat",
        );
        let output = wait_with_input(child, Some(input.clone()), &CancellationToken::new())
            .await
            .unwrap()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(&output.stdout[..262_144], vec![0; 262_144]);
        assert_eq!(&output.stdout[262_144..], input);
        assert_eq!(output.stderr, vec![0; 262_144]);
    }

    #[tokio::test]
    async fn cancellation_waits_for_the_foreground_child_to_exit() {
        let child = shell("exec sleep 30");
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id().unwrap()).unwrap());
        use std::future::{Future as _, poll_fn};
        use std::task::Poll;

        let cancel = CancellationToken::new();
        let wait = wait_with_input(child, None, &cancel);
        tokio::pin!(wait);
        assert!(poll_fn(|cx| Poll::Ready(wait.as_mut().poll(cx).is_pending())).await);
        cancel.cancel();
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), wait)
            .await
            .expect("foreground cancellation must reap the child")
            .unwrap();
        assert!(result.is_none());
        assert_eq!(
            nix::sys::signal::kill(pid, None),
            Err(nix::errno::Errno::ESRCH)
        );
    }
}
