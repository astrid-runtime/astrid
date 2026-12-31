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
        crate::engine::wasm::request_identity::poll_socket(
            self.socket.identity.as_ref(),
            self.authority.principal_uid,
            &mut *self.stream,
            |identity, uid| {
                self.socket
                    .directory
                    .try_guard_binding(&identity.principal, uid)
            },
            || self.socket.session.hold_live(),
            |stream, _binding, _live| operation(Pin::new(stream)),
        )
        .unwrap_or_else(|| Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into())))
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
