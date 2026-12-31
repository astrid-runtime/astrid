//! Serialize native child stdin polls and sealing for one process.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::io::AsyncWrite;

use super::pipe_policy::PipeState;

#[derive(Clone)]
pub(super) struct PipeGate(Arc<Mutex<PipeControl>>);

struct PipeControl {
    state: PipeState,
    pending: Option<Waker>,
}

impl PipeGate {
    pub(super) fn new() -> Self {
        Self(Arc::new(Mutex::new(PipeControl {
            state: PipeState::Open,
            pending: None,
        })))
    }

    pub(super) fn seal(&self) {
        let pending = {
            let mut control = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            control.state.seal();
            control.pending.take()
        };
        if let Some(pending) = pending {
            pending.wake();
        }
    }

    fn poll<T, R>(
        &self,
        input: T,
        cx: &mut Context<'_>,
        write: impl FnOnce(T, &mut Context<'_>) -> Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>> {
        let Ok(mut control) = self.0.lock() else {
            return sealed();
        };
        let result = control
            .state
            .poll(input, sealed(), |value| write(value, cx));
        // The transport holds its writer lock across the poll sequence.
        if result.is_pending() {
            if let Some(prior) = &mut control.pending {
                prior.clone_from(cx.waker());
            } else {
                control.pending = Some(cx.waker().clone());
            }
        } else {
            control.pending = None;
        }
        result
    }
}

fn sealed<R>() -> Poll<io::Result<R>> {
    Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
}

pub(super) struct PipeWriter<W> {
    inner: Option<W>,
    gate: PipeGate,
}

impl<W> PipeWriter<W> {
    pub(super) fn new(inner: W, gate: PipeGate) -> Self {
        Self {
            inner: Some(inner),
            gate,
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for PipeWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self { inner, gate } = self.get_mut();
        let Some(inner) = inner.as_mut() else {
            return sealed();
        };
        gate.poll(input, cx, |bytes, cx| Pin::new(inner).poll_write(cx, bytes))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self { inner, gate } = self.get_mut();
        let Some(inner) = inner.as_mut() else {
            return sealed();
        };
        gate.poll((), cx, |(), cx| Pin::new(inner).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self { inner, gate } = self.get_mut();
        // Closing the owned stdin is not a protocol write. Discard the
        // endpoint without allowing a sealed writer to flush more bytes.
        gate.seal();
        drop(inner.take());
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[derive(Default)]
    struct Notification(AtomicBool);

    impl std::task::Wake for Notification {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn a_pending_write_cannot_resume_after_seal() {
        let (sink, mut reader) = tokio::io::duplex(1);
        let gate = PipeGate::new();
        let mut writer = PipeWriter::new(sink, gate.clone());
        writer.write_all(b"a").await.unwrap();
        let notified = Arc::new(Notification::default());
        let waker = Waker::from(notified.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut writer).poll_write(&mut cx, b"b").is_pending());
        gate.seal();
        assert!(notified.0.load(Ordering::SeqCst));
        assert_eq!(reader.read_u8().await.unwrap(), b'a');
        assert_eq!(
            writer.write(b"b").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        drop(writer);
        let mut after = Vec::new();
        reader.read_to_end(&mut after).await.unwrap();
        assert_eq!(after.len(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sealing_a_native_pipe_stops_the_next_write() {
        use std::process::Stdio;

        let mut child = tokio::process::Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let gate = PipeGate::new();
        let mut writer = PipeWriter::new(child.stdin.take().unwrap(), gate.clone());
        writer.write_all(b"before").await.unwrap();
        gate.seal();
        assert_eq!(
            writer.write_all(b"after").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        writer.shutdown().await.unwrap();
        let output = child.wait_with_output().await.unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"before");
        assert_eq!(
            writer.write_all(b"closed").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
