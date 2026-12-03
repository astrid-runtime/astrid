//! One native I/O poll on the exact socket selected by signed admission.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use astrid_core::local_transport::LocalStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{LiveSocket, SocketAuthority};

pub(crate) struct SignedSocketIo<'a> {
    pub(super) stream: &'a mut LocalStream,
    pub(super) socket: &'a LiveSocket,
    pub(super) authority: &'a SocketAuthority,
}

impl SignedSocketIo<'_> {
    fn poll_authorized<T>(
        &mut self,
        operation: impl FnOnce(Pin<&mut LocalStream>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let refused = || Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        let Some(_binding) = self.socket.directory.try_guard_binding(
            &self.socket.identity.principal,
            self.authority.principal_uid,
        ) else {
            return refused();
        };
        self.socket
            .session
            .with_live_poll(|| operation(Pin::new(&mut *self.stream)))
            .unwrap_or_else(refused)
    }
}

impl AsyncRead for SignedSocketIo<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_authorized(|stream| stream.poll_read(cx, buf))
    }
}

impl AsyncWrite for SignedSocketIo<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_authorized(|stream| stream.poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_authorized(|stream| stream.poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_authorized(|stream| stream.poll_shutdown(cx))
    }
}
