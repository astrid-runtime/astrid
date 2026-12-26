//! Hold the hosted principal's authority during each synchronous socket poll.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use astrid_core::profile::device_sessions::DeviceSession;
use astrid_core::{PrincipalId, PrincipalUid};
use astrid_events::{NativePromptLease, ipc::DeviceStamp};
use tokio::io::AsyncWrite;

use super::{egress, handshake::AuthenticatedIdentity, transport_identity};

/// Lookup of the current two-way principal binding owned by the host.
pub type PrincipalBindingProbe = Arc<dyn Fn(&PrincipalId) -> Option<PrincipalUid> + Send + Sync>;

/// Run one synchronous socket poll under the live principal authority.
pub type PrincipalWriteScope =
    Arc<dyn Fn(&PrincipalId, PrincipalUid, &mut dyn FnMut()) + Send + Sync>;

/// Run a synchronous socket poll while holding the exact principal and active device registration.
/// A denied or unavailable binding must leave the poll uncalled.
pub type DeviceWriteScope =
    Arc<dyn Fn(&PrincipalId, PrincipalUid, DeviceStamp<'_>, &mut dyn FnMut()) + Send + Sync>;

/// Revalidate the capability for a native audit frame at each socket poll.
pub type AuditWriteScope =
    Arc<dyn Fn(&PrincipalId, PrincipalUid, DeviceStamp<'_>, &str, &mut dyn FnMut()) + Send + Sync>;

pub use transport_identity::WriteScopeOutcome;

/// A device scope that distinguishes temporary profile contention.
pub type CheckedDeviceWriteScope = Arc<
    dyn Fn(&PrincipalId, PrincipalUid, DeviceStamp<'_>, &mut dyn FnMut()) -> WriteScopeOutcome
        + Send
        + Sync,
>;

/// Hosted authority for signed native connections.
#[derive(Clone)]
pub struct PrincipalAuthority {
    pub(super) lookup: PrincipalBindingProbe,
    write: CheckedDeviceWriteScope,
    audit_write: Option<AuditWriteScope>,
}

impl PrincipalAuthority {
    /// Supply a principal-only write scope for embedders.
    #[must_use]
    pub fn new(lookup: PrincipalBindingProbe, write: PrincipalWriteScope) -> Self {
        Self::with_device_scope(
            lookup,
            Arc::new(move |principal, uid, _, operation| {
                write(principal, uid, operation);
            }),
        )
    }

    /// Supply the directory lookup and the guard for the active registration.
    #[must_use]
    pub fn with_device_scope(lookup: PrincipalBindingProbe, write: DeviceWriteScope) -> Self {
        Self::with_checked_device_scope(
            lookup,
            Arc::new(move |principal, uid, stamp, operation| {
                write(principal, uid, stamp, operation);
                WriteScopeOutcome::Checked
            }),
        )
    }

    /// Supply a device guard that distinguishes contention from a completed check.
    #[must_use]
    pub fn with_checked_device_scope(
        lookup: PrincipalBindingProbe,
        write: CheckedDeviceWriteScope,
    ) -> Self {
        Self {
            lookup,
            write,
            audit_write: None,
        }
    }

    /// Set the live policy guard used for protected audit replies.
    #[must_use]
    pub fn with_audit_scope(mut self, scope: AuditWriteScope) -> Self {
        self.audit_write = Some(scope);
        self
    }
}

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
            identity.principal_uid,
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
        scope: &'a CheckedDeviceWriteScope,
        audit_scope: Option<&'a AuditWriteScope>,
        stamp: DeviceStamp<'a>,
        device_session: &'a DeviceSession,
    },
}

pub(super) struct ScopedWriter<'a, W> {
    writer: W,
    authority: WriteAuthority<'a>,
    contention_retry: Option<Pin<Box<tokio::time::Sleep>>>,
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
            identity.device_stamp(),
            authority,
            device_session,
        )
    }

    pub(super) fn for_signed_handshake(
        writer: W,
        principal: &'a PrincipalId,
        uid: Option<PrincipalUid>,
        authority: Option<&'a PrincipalAuthority>,
        fingerprint: &'a str,
        session: &'a DeviceSession,
    ) -> Self {
        let stamp = DeviceStamp {
            fingerprint: Some(fingerprint),
            registration: session.registration().map(Into::into),
        };
        Self::for_peer(writer, principal, uid, stamp, authority, Some(session))
    }

    fn for_peer(
        writer: W,
        principal: &'a PrincipalId,
        uid: Option<PrincipalUid>,
        stamp: DeviceStamp<'a>,
        authority: Option<&'a PrincipalAuthority>,
        device_session: Option<&'a DeviceSession>,
    ) -> Self {
        let authority = match (authority, uid, device_session) {
            (Some(authority), Some(uid), Some(device_session)) => {
                match bound_session(principal, stamp, device_session) {
                    Some(device_session) => WriteAuthority::Bound {
                        principal,
                        uid,
                        scope: &authority.write,
                        audit_scope: authority.audit_write.as_ref(),
                        stamp,
                        device_session,
                    },
                    None => WriteAuthority::Refused,
                }
            },
            (None, None, session) => WriteAuthority::Standalone(session),
            (Some(_), None, None) if stamp == DeviceStamp::default() => {
                WriteAuthority::Standalone(None)
            },
            _ => WriteAuthority::Refused,
        };
        Self {
            writer,
            authority,
            contention_retry: None,
        }
    }

    pub(super) fn for_prompt<'s>(
        &'s mut self,
        lease: &'s NativePromptLease,
    ) -> PromptWriter<'s, 'a, W> {
        PromptWriter {
            writer: self,
            lease,
            started: false,
            retired_poll: false,
        }
    }

    pub(super) fn for_audit(&mut self, capability: &'static str) -> AuditWriter<'_, 'a, W> {
        AuditWriter {
            writer: self,
            capability,
        }
    }

    fn poll_authorized<T>(
        &mut self,
        cx: &mut Context<'_>,
        operation: impl FnOnce(&mut W, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        self.poll_scoped(None, cx, operation)
    }

    fn poll_scoped<T>(
        &mut self,
        capability: Option<&str>,
        cx: &mut Context<'_>,
        operation: impl FnOnce(&mut W, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let Some(retrying) = transport_identity::poll_profile_retry_delay(
            &mut self.contention_retry,
            |mut delay| {
                let ready = delay.as_mut().poll(cx).is_ready();
                (delay, ready)
            },
        ) else {
            return Poll::Pending;
        };
        match &self.authority {
            WriteAuthority::Standalone(_) if capability.is_some() => {
                trace_refusal("standalone audit");
                refused()
            },
            WriteAuthority::Standalone(None) => operation(&mut self.writer, cx),
            WriteAuthority::Standalone(Some(session)) => session
                .with_live_poll(|| operation(&mut self.writer, cx))
                .unwrap_or_else(|| {
                    trace_refusal("standalone device session");
                    refused()
                }),
            WriteAuthority::Refused => {
                trace_refusal("unbound connection");
                refused()
            },
            WriteAuthority::Bound {
                principal,
                uid,
                scope,
                audit_scope,
                stamp,
                device_session,
            } => {
                let mut socket_poll = transport_identity::BoundSocketPoll::new(operation);
                let mut poll = || {
                    socket_poll.visit(|operation| {
                        device_session.with_live_poll(|| operation(&mut self.writer, cx))
                    });
                };
                let contended = if let Some(capability) = capability {
                    let Some(audit_scope) = audit_scope else {
                        trace_refusal("missing audit scope");
                        return refused();
                    };
                    transport_identity::request_bound_socket_poll(
                        principal,
                        *uid,
                        *stamp,
                        &mut poll,
                        |principal, uid, stamp, poll| {
                            audit_scope(principal, uid, stamp, capability, poll);
                        },
                    );
                    false
                } else {
                    transport_identity::request_bound_socket_poll(
                        principal,
                        *uid,
                        *stamp,
                        &mut poll,
                        |principal, uid, stamp, poll| scope(principal, uid, stamp, poll),
                    ) == WriteScopeOutcome::ProfileContended
                };
                let (untouched, disposition) = socket_poll.finish(contended, retrying);
                transport_identity::publish_scoped_poll(
                    disposition,
                    || {
                        // Retry only the untouched poll. Scope and device guards
                        // have already been dropped before this scheduler delay.
                        let mut delay = Box::pin(tokio::time::sleep(Duration::from_millis(1)));
                        if delay.as_mut().poll(cx).is_ready() {
                            cx.waker().wake_by_ref();
                        }
                        self.contention_retry = Some(delay);
                        Poll::Pending
                    },
                    || {
                        trace_refusal(if untouched {
                            "kernel scope"
                        } else {
                            "bound device session"
                        });
                        refused()
                    },
                )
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
        self.get_mut().poll_authorized(cx, |writer, cx| {
            transport_identity::write_offered_socket_slice(buf, |offered| {
                Pin::new(writer).poll_write(cx, offered)
            })
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_authorized(cx, |writer, cx| Pin::new(writer).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_authorized(cx, |writer, cx| Pin::new(writer).poll_shutdown(cx))
    }
}

/// A single audit frame, scoped through every socket write poll.
pub(super) struct AuditWriter<'s, 'a, W> {
    writer: &'s mut ScopedWriter<'a, W>,
    capability: &'static str,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for AuditWriter<'_, '_, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let capability = self.capability;
        self.writer.poll_scoped(Some(capability), cx, |writer, cx| {
            Pin::new(writer).poll_write(cx, buf)
        })
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let capability = self.capability;
        self.writer.poll_scoped(Some(capability), cx, |writer, cx| {
            Pin::new(writer).poll_flush(cx)
        })
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let capability = self.capability;
        self.writer.poll_scoped(Some(capability), cx, |writer, cx| {
            Pin::new(writer).poll_shutdown(cx)
        })
    }
}

/// Preserve framing when a waiter retires against buffered output.
pub(super) struct PromptWriter<'s, 'a, W> {
    writer: &'s mut ScopedWriter<'a, W>,
    lease: &'s NativePromptLease,
    started: bool,
    retired_poll: bool,
}

impl<W> PromptWriter<'_, '_, W> {
    fn poll_prompt<T>(
        &mut self,
        cx: &mut Context<'_>,
        operation: impl FnOnce(&mut W, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let retired_poll = &mut self.retired_poll;
        let lease = self.lease;
        self.writer.poll_authorized(cx, |writer, cx| {
            // Keep the order kernel authority → device session → request.
            let Some(_prompt) = lease.commit_guard() else {
                *retired_poll = true;
                return Poll::Ready(Err(prompt_retired()));
            };
            operation(writer, cx)
        })
    }

    pub(super) fn discarded(&mut self, retired_while_pending: bool) -> bool {
        let discarded = !self.started && (self.retired_poll || retired_while_pending);
        if discarded {
            self.writer.contention_retry = None;
        }
        discarded
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for PromptWriter<'_, '_, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = self.poll_prompt(cx, |writer, cx| Pin::new(writer).poll_write(cx, buf));
        if matches!(&result, Poll::Ready(Ok(written)) if *written != 0) {
            self.started = true;
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_prompt(cx, |writer, cx| Pin::new(writer).poll_flush(cx))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.writer).poll_shutdown(cx)
    }
}

pub(super) fn prompt_retired() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "private prompt retired")
}

fn trace_refusal(authority: &'static str) {
    tracing::warn!(authority, "native reply poll refused");
}

fn refused<T>() -> Poll<io::Result<T>> {
    Poll::Ready(Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "native socket write authority unavailable",
    )))
}

#[cfg(test)]
mod tests;

pub(super) fn matches_session(
    principal: &PrincipalId,
    stamp: DeviceStamp<'_>,
    session: &DeviceSession,
) -> bool {
    bound_session(principal, stamp, session).is_some()
}

fn bound_session<'a>(
    principal: &PrincipalId,
    stamp: DeviceStamp<'_>,
    session: &'a DeviceSession,
) -> Option<&'a DeviceSession> {
    transport_identity::bind_socket_session(
        principal.as_str(),
        stamp.fingerprint,
        stamp.registration.map(|id| id.as_u128()),
        session,
        |session| {
            let (principal, key) = session.subject();
            let registration = session
                .registration()
                .map(|id| uuid::Uuid::from(id).as_u128());
            (principal.as_str(), key.as_str(), registration)
        },
    )
}
