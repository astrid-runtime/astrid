//! Hold the hosted principal's authority during each synchronous socket poll.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use astrid_core::profile::device_sessions::DeviceSession;
use astrid_core::{PrincipalId, PrincipalUid};
use tokio::io::AsyncWrite;

use super::{
    PrincipalAuthority, PrincipalBindingProbe, PrincipalWriteScope, egress,
    handshake::AuthenticatedIdentity, transport_identity,
};

pub(super) struct NativeDeliveryBinding<'a> {
    pub(super) identity: &'a AuthenticatedIdentity,
    pub(super) lookup: Option<&'a PrincipalBindingProbe>,
}

impl<'a> NativeDeliveryBinding<'a> {
    pub(super) fn open(
        identity: &'a AuthenticatedIdentity,
        lookup: Option<&'a PrincipalBindingProbe>,
        receiver: &egress::Subscription,
    ) -> Option<(Self, Arc<egress::EgressQueue>)> {
        let binding = Self { identity, lookup };
        if !binding.principal_is_current() {
            return None;
        }
        let queue = receiver.egress_queue(
            identity.request_owner,
            identity.principal.as_str(),
            identity.device_stamp(),
        )?;
        Some((binding, queue))
    }

    pub(super) fn principal_is_current(&self) -> bool {
        self.permits_uid(None)
    }

    pub(super) fn permits_inbound(&self, reserved_admin: bool) -> bool {
        if !self.principal_is_current() {
            return false;
        }
        if reserved_admin {
            let principal = self.identity.principal.as_str();
            tracing::warn!(%principal, "reserved admin connection attempted multiple requests");
        }
        !reserved_admin
    }

    pub(super) fn permits_uid(&self, reply: Option<&[u8; 32]>) -> bool {
        let captured = self
            .identity
            .principal_uid
            .as_ref()
            .map(PrincipalUid::as_bytes);
        let live = captured.and_then(|_| {
            self.lookup
                .and_then(|lookup| lookup(&self.identity.principal))
        });
        transport_identity::allows(
            captured,
            live.as_ref().map(PrincipalUid::as_bytes),
            reply,
            self.lookup.is_some() && self.identity.is_principal_verified(),
        )
    }
}

enum WriteAuthority<'a> {
    Standalone(Option<&'a DeviceSession>),
    Refused,
    Bound {
        principal: &'a PrincipalId,
        uid: PrincipalUid,
        scope: &'a PrincipalWriteScope,
        device_session: &'a DeviceSession,
    },
}

pub(super) struct ScopedWriter<'a, W> {
    writer: W,
    authority: WriteAuthority<'a>,
}

impl<'a, W> ScopedWriter<'a, W> {
    pub(super) fn new(
        writer: W,
        identity: &'a AuthenticatedIdentity,
        authority: Option<&'a PrincipalAuthority>,
        device_session: Option<&'a DeviceSession>,
    ) -> Self {
        Self::for_peer(
            writer,
            &identity.principal,
            identity.principal_uid,
            identity.is_principal_verified(),
            authority,
            device_session,
        )
    }

    pub(super) fn for_signed_handshake(
        writer: W,
        principal: &'a PrincipalId,
        uid: Option<PrincipalUid>,
        authority: Option<&'a PrincipalAuthority>,
        session: &'a DeviceSession,
    ) -> Self {
        Self::for_peer(writer, principal, uid, true, authority, Some(session))
    }

    fn for_peer(
        writer: W,
        principal: &'a PrincipalId,
        uid: Option<PrincipalUid>,
        signed: bool,
        authority: Option<&'a PrincipalAuthority>,
        device_session: Option<&'a DeviceSession>,
    ) -> Self {
        let authority = match (authority, uid, device_session) {
            (Some(authority), Some(uid), Some(device_session)) => WriteAuthority::Bound {
                principal,
                uid,
                scope: &authority.write,
                device_session,
            },
            (None, None, session) => WriteAuthority::Standalone(session),
            (Some(_), None, None) if !signed => WriteAuthority::Standalone(None),
            _ => WriteAuthority::Refused,
        };
        Self { writer, authority }
    }

    fn poll_authorized<T>(
        &mut self,
        operation: impl FnOnce(&mut W) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        match &self.authority {
            WriteAuthority::Standalone(None) => operation(&mut self.writer),
            WriteAuthority::Standalone(Some(session)) => session
                .with_live_poll(|| operation(&mut self.writer))
                .unwrap_or_else(refused),
            WriteAuthority::Refused => refused(),
            WriteAuthority::Bound {
                principal,
                uid,
                scope,
                device_session,
            } => {
                let mut operation = Some(operation);
                let mut outcome = None;
                scope(principal, *uid, &mut || {
                    if let Some(operation) = transport_identity::take_poll(&mut operation) {
                        outcome = device_session.with_live_poll(|| operation(&mut self.writer));
                    }
                });
                outcome.unwrap_or_else(refused)
            },
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ScopedWriter<'_, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_authorized(|writer| Pin::new(writer).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_authorized(|writer| Pin::new(writer).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_authorized(|writer| Pin::new(writer).poll_shutdown(cx))
    }
}

fn refused<T>() -> Poll<io::Result<T>> {
    Poll::Ready(Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "native socket write authority unavailable",
    )))
}

#[cfg(test)]
mod tests;
