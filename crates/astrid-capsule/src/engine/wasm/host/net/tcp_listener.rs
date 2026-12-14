//! `HostTcpListener` impl — inbound TCP server hosting.

use std::sync::Arc;
use std::sync::atomic::Ordering;

mod stream_table;

use async_trait::async_trait;
use wasmtime::component::Resource;
use wasmtime_wasi::p2::{DynPollable, Pollable};

use astrid_core::profile::device_sessions::DeviceSession;

use super::reservation::{self, StreamCharge, TcpAcceptAdmission};
use super::tcp_listener_device::{
    RacedListenerAccept, RacedPollAccept, ReadinessAccept, UNACCEPTED_PEER, accept_for_readiness,
    admit_bound_listener, admit_listener_device, listener_endpoint, race_listener_accept,
    race_poll_accept, record_binding_refusal, record_listener_device_denial,
    retirement_stopped_unadmitted_poll, take_blocking_permit,
};
use super::{
    HostState, MAX_ACTIVE_STREAMS, PendingTcpAccepted, PendingTcpConnection, TcpListenerBinding,
    TcpListenerSlot, audit_net_accept, map_io_err,
};
use crate::audit_sink::{HostAuditEvent, HostAuditOutcome, HostAuditSink};
use crate::engine::wasm::bindings::astrid::net::host::{
    ErrorCode, HostTcpListener, TcpListener, TcpStream,
};
use crate::engine::wasm::host::util;
use crate::engine::wasm::host_state::PollCallerStamp;

#[cfg(test)]
pub(super) use super::tcp_listener_device::AcceptGate;

impl TcpListenerBinding {
    /// Authority of a slot that binds its own socket: the live caller.
    pub(super) fn capture(state: &HostState) -> Self {
        Self::for_principal(state, state.effective_principal())
    }

    /// Authority of a slot on a socket that another holder bound.
    ///
    /// The principal is the first holder's. The stamp and the retirement map
    /// belong to this store, so a worker that joins a sibling's socket reads
    /// its own `astrid:io/poll` publication while the socket stays bound to
    /// the caller that declared the port.
    pub(super) fn for_principal(
        state: &HostState,
        principal: astrid_core::principal::PrincipalId,
    ) -> Self {
        Self {
            principal,
            generation: state.runtime_generation,
            cancel_tokens: std::sync::Arc::clone(&state.principal_cancel_tokens),
            poll_caller: std::sync::Arc::clone(&state.poll_caller),
            listener_rep: 0,
            #[cfg(test)]
            accept_gate: None,
            #[cfg(test)]
            reserved_delivery_gate: None,
        }
    }

    pub(super) fn principal(&self) -> &astrid_core::principal::PrincipalId {
        &self.principal
    }

    /// Admit the live `accept`, `poll-accept`, and `subscribe-readiness`
    /// caller, or say why not.
    ///
    /// An owner-bound listener follows the live caller, including on a run-loop
    /// store. A different caller is refused. Retirement is a cancelled token
    /// for the bound principal, not the cached wait token. The reason is for
    /// the audit record; the guest only learns that it was refused.
    pub(super) fn refusal(
        &self,
        principal: &astrid_core::principal::PrincipalId,
        generation: Option<u64>,
    ) -> Option<&'static str> {
        if self.bound_principal_retired() {
            Some("listener caller is retired")
        } else if self.generation != generation {
            Some("listener belongs to another runtime generation")
        } else if &self.principal != principal {
            Some("listener is bound to another caller")
        } else {
            None
        }
    }

    /// Pollable future. The stamp is whatever `astrid:io/poll` last published.
    pub(super) fn admits_poll(&self) -> bool {
        let (matches, device) =
            PollCallerStamp::admission(&self.poll_caller, &self.principal, self.generation);
        reservation::admit_readiness(matches, device, || self.bound_principal_retired())
    }

    /// A missing map entry is not retirement. Only a cancelled token for the
    /// bound principal closes admission.
    fn bound_principal_retired(&self) -> bool {
        self.cancel_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&self.principal)
            .is_some_and(tokio_util::sync::CancellationToken::is_cancelled)
    }

    #[cfg(test)]
    pub(super) fn arm_accept_gate(&mut self, gate: Arc<AcceptGate>) {
        self.accept_gate = Some(gate);
    }

    #[cfg(test)]
    pub(super) fn arm_reserved_delivery_gate(&mut self, gate: Arc<AcceptGate>) {
        self.reserved_delivery_gate = Some(gate);
    }

    #[cfg(test)]
    pub(super) async fn pause_before_accept(&self) {
        if let Some(gate) = &self.accept_gate {
            gate.pause().await;
        }
    }

    #[cfg(test)]
    async fn pause_before_reserved_delivery(&self) {
        if let Some(gate) = &self.reserved_delivery_gate {
            gate.pause().await;
        }
    }

    #[cfg(test)]
    pub(super) fn open_for_test(
        principal: astrid_core::principal::PrincipalId,
        generation: Option<u64>,
    ) -> Self {
        Self {
            poll_caller: PollCallerStamp::fresh(principal.clone(), generation),
            principal,
            generation,
            cancel_tokens: HostState::new_principal_cancel_tokens(),
            listener_rep: 0,
            accept_gate: None,
            reserved_delivery_gate: None,
        }
    }
}

type TcpListenerParts = (
    Arc<tokio::net::TcpListener>,
    Arc<PendingTcpConnection>,
    tokio_util::sync::CancellationToken,
    TcpListenerBinding,
);

/// Accept one queued connection when the bind-time caller is still admitted.
///
/// Readiness itself accepts. Admission is checked before that accept and again
/// before the socket is reserved, so a caller change during accept drops the
/// socket and does not keep quota or emit an accept audit. A denied caller
/// stays pending until cancellation and does not take a later connection.
struct TcpListenerReadiness {
    listener: std::sync::Weak<tokio::net::TcpListener>,
    pending: std::sync::Weak<PendingTcpConnection>,
    cancel_token: tokio_util::sync::CancellationToken,
    audit_sink: Option<Arc<dyn HostAuditSink>>,
    binding: TcpListenerBinding,
}

impl TcpListenerReadiness {
    fn publish_reserved(
        &self,
        pending: &PendingTcpConnection,
        slot: &mut Option<PendingTcpAccepted>,
        stream: tokio::net::TcpStream,
        peer_addr: std::net::SocketAddr,
    ) {
        let local_addr = stream.local_addr().map_or_else(
            |error| format!("unknown ({error})"),
            |addr| addr.to_string(),
        );
        let accepted = PendingTcpAccepted {
            stream,
            local_addr,
            peer_addr: peer_addr.to_string(),
        };
        let update =
            pending
                .stream_count
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                    super::reservation::reserve(count, MAX_ACTIVE_STREAMS)
                });
        *slot = super::reservation::reserve_readiness(
            accepted,
            update,
            || {
                pending.local_stream_count.fetch_add(1, Ordering::AcqRel);
            },
            |accepted, reserved| {
                if let Some(sink) = &self.audit_sink {
                    let outcome = if reserved {
                        HostAuditOutcome::Allowed
                    } else {
                        HostAuditOutcome::Failed("network stream quota exceeded")
                    };
                    sink.record(
                        self.binding.principal(),
                        HostAuditEvent::NetAccept {
                            local_addr: &accepted.local_addr,
                            peer_addr: &accepted.peer_addr,
                        },
                        outcome,
                    );
                }
            },
        );
    }
}

#[async_trait]
impl Pollable for TcpListenerReadiness {
    async fn ready(&mut self) {
        let Some((listener, pending)) =
            reservation::live_watcher(|| self.listener.upgrade(), || self.pending.upgrade())
        else {
            return;
        };
        // Cancellation wins over a queued connection. The check is first so a
        // cancelled listener cannot reserve or audit.
        if self.cancel_token.is_cancelled() {
            return;
        }
        // Holding this shared slot lock across accept serializes every watcher.
        // A dropped poll releases the lock. Quota is charged only after the
        // post-accept admission check.
        let mut slot = pending.connection.lock().await;
        match reservation::readiness_start(self.binding.admits_poll(), slot.is_some()) {
            reservation::ReadinessStart::Reserved => return,
            reservation::ReadinessStart::Accept => {},
            reservation::ReadinessStart::Refused => {
                // An earlier subscription, or an earlier poll, already accepted for
                // this listener. Retirement must not audit that peer as
                // `unaccepted`. The refusal itself is handled as for any other.
                let reserved = slot.is_some();
                drop(slot);
                // Retirement completes the watch. Any other refusal stays pending
                // so a later admitted poll can still take a queued socket.
                if retirement_stopped_unadmitted_poll(&self.binding, listener.as_ref(), reserved) {
                    return;
                }
                self.cancel_token.cancelled().await;
                return;
            },
        }
        // Retirement ends the wait and drops the stamp session. A caller
        // change still drops the socket and does not publish it.
        match accept_for_readiness(&self.binding, &self.cancel_token, listener.as_ref()).await {
            // The post-accept stop names the socket that already left the queue.
            ReadinessAccept::Stop { peer } => {
                if let Some(peer) = peer {
                    PollCallerStamp::note_discarded_peer(
                        &self.binding.poll_caller,
                        self.binding.listener_rep,
                        peer.to_string(),
                    );
                }
                return;
            },
            ReadinessAccept::Stream(stream, peer_addr) => {
                self.publish_reserved(&pending, &mut slot, stream, peer_addr);
                // Accepted, including a quota close that left the slot empty.
                // A later retirement must not audit that peer as `unaccepted`.
                PollCallerStamp::drop_open_listener_note(
                    &self.binding.poll_caller,
                    self.binding.listener_rep,
                );
                PollCallerStamp::run_after_reserved(&self.binding.poll_caller);
            },
        }
    }
}

struct DeliveredTcp {
    stream: tokio::net::TcpStream,
    local_addr: String,
    peer_addr: String,
    reserved: bool,
}

impl DeliveredTcp {
    fn reserved(connection: PendingTcpAccepted) -> Self {
        Self {
            stream: connection.stream,
            local_addr: connection.local_addr,
            peer_addr: connection.peer_addr,
            reserved: true,
        }
    }

    fn fresh(stream: tokio::net::TcpStream, peer_addr: std::net::SocketAddr) -> Self {
        let local_addr = stream.local_addr().map_or_else(
            |error| format!("unknown ({error})"),
            |addr| addr.to_string(),
        );
        Self {
            stream,
            local_addr,
            peer_addr: peer_addr.to_string(),
            reserved: false,
        }
    }
}

impl HostState {
    fn tcp_listener_slot(&self, rep: u32) -> Result<TcpListenerParts, ErrorCode> {
        let slot = self
            .resource_table
            .get::<TcpListenerSlot>(&Resource::new_borrow(rep))
            .map_err(|_| ErrorCode::InvalidHandle)?;
        Ok((
            Arc::clone(&slot.listener),
            Arc::clone(&slot.pending),
            slot.cancel_token.clone(),
            slot.binding.clone(),
        ))
    }

    fn admitted_tcp_listener(
        &mut self,
        rep: u32,
        permit: &util::BlockingPermit,
    ) -> Result<(TcpListenerParts, Option<DeviceSession>), ErrorCode> {
        let parts = self.tcp_listener_slot(rep)?;
        let device =
            admit_bound_listener(self, &parts.3, &parts.1, &parts.0, UNACCEPTED_PEER, permit)?;
        Ok((parts, device))
    }

    /// Hold a reserved socket between removal and delivery so a test can retire
    /// the caller with `reserved == true`. Production builds do not call it.
    #[cfg(test)]
    fn pause_reserved_delivery(&self, binding: &TcpListenerBinding) {
        if binding.reserved_delivery_gate.is_none() {
            return;
        }
        let binding = binding.clone();
        let runtime = self.runtime_handle.clone();
        let semaphore = self.blocking_semaphore.clone();
        // The instance token, not the principal overlay. Retirement is the
        // event under test and must not abort this pause before delivery.
        let cancel = self.cancel_token.clone();
        let _ = util::bounded_block_on_cancellable(&runtime, &semaphore, &cancel, async move {
            binding.pause_before_reserved_delivery().await;
        });
    }

    /// Drop a socket that arrived after the caller was no longer admitted.
    /// A readiness reservation is released. Nothing is audited.
    fn discard_unadmitted_tcp(&mut self, accepted: DeliveredTcp) {
        drop(accepted.stream);
        if accepted.reserved {
            self.release_pending_net_stream();
        }
    }

    fn deliver_tcp_accept(
        &mut self,
        binding: &TcpListenerBinding,
        accepted: DeliveredTcp,
    ) -> Result<Resource<TcpStream>, ErrorCode> {
        #[cfg(test)]
        if accepted.reserved {
            self.pause_reserved_delivery(binding);
        }
        // The recheck binds its own session. Reserved accept and poll-accept
        // also keep the pre-accept session until this returns. A fresh accept
        // has already dropped that session inside the race.
        let rechecked =
            admit_listener_device(self, binding, &accepted.local_addr, &accepted.peer_addr);
        let (accepted, _rechecked) =
            reservation::authorize_tcp_delivery(accepted, rechecked, |refused| {
                self.discard_unadmitted_tcp(refused);
            })?;
        let reserved = accepted.reserved;
        let local_addr = accepted.local_addr;
        let peer_addr = accepted.peer_addr;
        let charge = if reserved {
            StreamCharge::Reserved
        } else {
            StreamCharge::Fresh
        };
        let result = self.register_tcp_stream(accepted.stream, charge);
        if !reserved {
            audit_net_accept(self, &local_addr, &peer_addr, &result);
        }
        result
    }

    fn accept_fresh_tcp(
        &mut self,
        listener: Arc<tokio::net::TcpListener>,
        binding: &TcpListenerBinding,
        device: Option<DeviceSession>,
        permit: &util::BlockingPermit,
    ) -> Result<DeliveredTcp, ErrorCode> {
        self.recv_yielded = true;
        let endpoint = listener_endpoint(&listener);
        let runtime = self.runtime_handle.clone();
        let cancel = self.effective_cancel_token();
        let binding = binding.clone();
        let accepted =
            util::block_on_cancellable_with_permit(&runtime, permit, &cancel, async move {
                race_listener_accept(device, &binding, listener).await
            });
        match accepted {
            Some(RacedListenerAccept::Accepted(Ok((stream, peer_addr)))) => {
                Ok(DeliveredTcp::fresh(stream, peer_addr))
            },
            Some(RacedListenerAccept::Accepted(Err(error))) => Err(map_io_err(error)),
            Some(RacedListenerAccept::Retired) => {
                record_listener_device_denial(self, &endpoint, UNACCEPTED_PEER);
                Err(ErrorCode::CapabilityDenied)
            },
            None => Err(ErrorCode::Closed),
        }
    }

    fn poll_fresh_tcp(
        &mut self,
        listener: Arc<tokio::net::TcpListener>,
        binding: &TcpListenerBinding,
        device: Option<DeviceSession>,
        timeout_ms: u64,
        permit: &util::BlockingPermit,
    ) -> Result<Option<DeliveredTcp>, ErrorCode> {
        self.recv_yielded = true;
        let endpoint = listener_endpoint(&listener);
        let runtime = self.runtime_handle.clone();
        let cancel = self.effective_cancel_token();
        let timeout = std::time::Duration::from_millis(timeout_ms);
        let binding = binding.clone();
        let accepted =
            util::block_on_cancellable_with_permit(&runtime, permit, &cancel, async move {
                race_poll_accept(device, &binding, listener, timeout).await
            });
        match accepted {
            Some(RacedPollAccept::Accepted(Ok((stream, peer_addr)))) => {
                Ok(Some(DeliveredTcp::fresh(stream, peer_addr)))
            },
            Some(RacedPollAccept::Accepted(Err(error))) => Err(map_io_err(error)),
            Some(RacedPollAccept::TimedOut) => Ok(None),
            Some(RacedPollAccept::Retired) => {
                record_listener_device_denial(self, &endpoint, UNACCEPTED_PEER);
                Err(ErrorCode::CapabilityDenied)
            },
            None => Err(ErrorCode::Closed),
        }
    }

    /// Readiness charges the capsule stream budget before it publishes a
    /// socket, while holding `pending.connection`. Admission uses that same
    /// lock so a full budget still delivers the reserved socket, and a full
    /// budget with an empty slot does not take a new one.
    fn admit_tcp_accept(
        &self,
        pending: Arc<PendingTcpConnection>,
        permit: &util::BlockingPermit,
    ) -> Result<TcpAcceptAdmission<PendingTcpAccepted>, ErrorCode> {
        let runtime = self.runtime_handle.clone();
        let cancel = self.effective_cancel_token();
        util::block_on_cancellable_with_permit(&runtime, permit, &cancel, async move {
            // The caller still holds the session it bound. Only the invocation
            // token ends this wait. Unreachable today: `pending` belongs to
            // this listener slot, and a readiness future cannot outlive its
            // store's poll.
            let mut slot = pending.connection.lock().await;
            reservation::admit(&mut slot, MAX_ACTIVE_STREAMS, || {
                pending.stream_count.load(Ordering::Acquire)
            })
        })
        .ok_or(ErrorCode::Closed)
    }
}

/// Push the readiness watcher and its pollable. A failed child subscription
/// releases the watcher and preserves the original allocation error.
fn allocate_tcp_readiness(
    table: &mut wasmtime::component::ResourceTable,
    readiness: TcpListenerReadiness,
) -> wasmtime::Result<Resource<DynPollable>> {
    reservation::register_readiness(table, readiness)
}

impl HostTcpListener for HostState {
    fn accept(&mut self, self_: Resource<TcpListener>) -> Result<Resource<TcpStream>, ErrorCode> {
        self.rearm_resumed_invocation_token();
        let (listener, _, _, binding) = self.tcp_listener_slot(self_.rep())?;
        record_binding_refusal(self, &binding, &listener)?;
        // A caller the binding admits, already cancelled, closes here with no
        // session and no denial. The permit stays held through the fresh-accept
        // wait; the semaphore is not reentrant.
        let Some(permit) = take_blocking_permit(self) else {
            return Err(ErrorCode::Closed);
        };
        let ((listener, pending, _, binding), mut device) =
            self.admitted_tcp_listener(self_.rep(), &permit)?;
        let accepted = match self.admit_tcp_accept(pending, &permit)? {
            TcpAcceptAdmission::Full => return Err(ErrorCode::Quota),
            TcpAcceptAdmission::Reserved(connection) => {
                self.recv_yielded = true;
                DeliveredTcp::reserved(connection)
            },
            TcpAcceptAdmission::Fresh => {
                self.accept_fresh_tcp(listener, &binding, device.take(), &permit)?
            },
        };
        // Delivery does not wait. This hold is the pre-accept session on the
        // reserved path; the recheck binds another. Fresh delivery already
        // dropped it.
        let _device = device;
        self.deliver_tcp_accept(&binding, accepted)
    }

    fn poll_accept(
        &mut self,
        self_: Resource<TcpListener>,
        timeout_ms: u64,
    ) -> Result<Option<Resource<TcpStream>>, ErrorCode> {
        self.rearm_resumed_invocation_token();
        let (listener, _, _, binding) = self.tcp_listener_slot(self_.rep())?;
        record_binding_refusal(self, &binding, &listener)?;
        let Some(permit) = take_blocking_permit(self) else {
            return Err(ErrorCode::Closed);
        };
        let ((listener, pending, _, binding), mut device) =
            self.admitted_tcp_listener(self_.rep(), &permit)?;
        let accepted = match self.admit_tcp_accept(pending, &permit)? {
            TcpAcceptAdmission::Full => return Err(ErrorCode::Quota),
            TcpAcceptAdmission::Reserved(connection) => {
                self.recv_yielded = true;
                Some(DeliveredTcp::reserved(connection))
            },
            TcpAcceptAdmission::Fresh => {
                self.poll_fresh_tcp(listener, &binding, device.take(), timeout_ms, &permit)?
            },
        };
        // Same pre-accept hold as `accept`. Only the reserved path still has it.
        let _device = device;
        accepted
            .map(|accepted| self.deliver_tcp_accept(&binding, accepted))
            .transpose()
    }

    fn local_addr(&mut self, self_: Resource<TcpListener>) -> Result<String, ErrorCode> {
        let (listener, _, _, _) = self.tcp_listener_slot(self_.rep())?;
        listener
            .local_addr()
            .map(|addr| addr.to_string())
            .map_err(map_io_err)
    }

    fn subscribe_readiness(
        &mut self,
        self_: Resource<TcpListener>,
    ) -> wasmtime::Result<Resource<DynPollable>> {
        reservation::subscribe_listener(
            self,
            self_.rep(),
            |state, rep| {
                state
                    .tcp_listener_slot(rep)
                    .map_err(|_| wasmtime::Error::msg("invalid TCP listener resource"))
            },
            |state, (listener, _, _, binding)| {
                admit_listener_device(
                    state,
                    binding,
                    &listener_endpoint(listener),
                    UNACCEPTED_PEER,
                )
                .map_err(|_| wasmtime::Error::msg("TCP listener readiness denied"))
            },
            |state, (listener, pending, cancel_token, binding), _device| {
                let audit_sink = state.audit_sink.clone();
                allocate_tcp_readiness(
                    &mut state.resource_table,
                    TcpListenerReadiness {
                        listener: Arc::downgrade(&listener),
                        pending: Arc::downgrade(&pending),
                        cancel_token,
                        audit_sink,
                        binding,
                    },
                )
            },
        )
    }

    fn drop(&mut self, rep: Resource<TcpListener>) -> wasmtime::Result<()> {
        let slot = super::super::io::release::owned_target(rep.rep(), rep.owned())
            .ok_or_else(|| wasmtime::Error::msg("cannot drop a borrowed TCP listener"))?;
        super::super::io::release::from_table(
            &mut self.resource_table,
            Resource::<TcpListenerSlot>::new_own(slot),
            wasmtime::component::ResourceTable::delete,
        )??;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wasmtime::component::{Resource, ResourceTableError};

    use super::*;
    use crate::engine::wasm::bindings::astrid::net::host::{
        ErrorCode, Host as _, HostTcpListener, HostTcpStream,
    };
    use crate::engine::wasm::test_fixtures::minimal_host_state;

    fn stream_budget(state: &HostState) -> (usize, usize, usize) {
        (
            state.capsule_net_stream_count.load(Ordering::Acquire),
            state.local_net_stream_count.load(Ordering::Acquire),
            state.net_stream_count,
        )
    }

    fn fill_other_stores(state: &mut HostState) {
        state
            .capsule_net_stream_count
            .store(MAX_ACTIVE_STREAMS - 1, Ordering::Release);
    }

    fn listener_socket(state: &HostState, rep: u32) -> (Arc<tokio::net::TcpListener>, SocketAddr) {
        let slot = state
            .resource_table
            .get::<TcpListenerSlot>(&Resource::new_borrow(rep))
            .unwrap();
        let listener = Arc::clone(&slot.listener);
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    }

    async fn reserve_last_connection(state: &mut HostState, rep: u32) -> tokio::net::TcpStream {
        let (listener, pending, binding) = {
            let slot = state
                .resource_table
                .get::<TcpListenerSlot>(&Resource::new_borrow(rep))
                .unwrap();
            (
                Arc::clone(&slot.listener),
                Arc::clone(&slot.pending),
                slot.binding.clone(),
            )
        };
        let addr = listener.local_addr().unwrap();
        let client =
            tokio::spawn(async move { tokio::net::TcpStream::connect(addr).await.unwrap() });
        let mut readiness = TcpListenerReadiness {
            listener: Arc::downgrade(&listener),
            pending: Arc::downgrade(&pending),
            cancel_token: tokio_util::sync::CancellationToken::new(),
            audit_sink: None,
            binding,
        };
        Pollable::ready(&mut readiness).await;
        let client = client.await.unwrap();
        assert_eq!(stream_budget(state), (MAX_ACTIVE_STREAMS, 1, 0));
        client
    }

    async fn assert_connection_still_queued(
        mut client: tokio::net::TcpStream,
        raw: Arc<tokio::net::TcpListener>,
    ) {
        let (mut server, _) = tokio::time::timeout(Duration::from_secs(1), raw.accept())
            .await
            .expect("unreserved connection must stay queued")
            .unwrap();
        client.write_all(&[0xA5]).await.unwrap();
        let mut buf = [0u8; 1];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, [0xA5]);
    }

    fn assert_stream_drop_releases(state: &mut HostState, stream: Resource<TcpStream>, rep: u32) {
        HostTcpStream::drop(state, stream).unwrap();
        assert_eq!(stream_budget(state), (MAX_ACTIVE_STREAMS - 1, 0, 0));
        HostTcpListener::drop(state, Resource::new_own(rep)).unwrap();
        assert_eq!(stream_budget(state), (MAX_ACTIVE_STREAMS - 1, 0, 0));
    }

    fn pending(count: &Arc<std::sync::atomic::AtomicUsize>) -> Arc<PendingTcpConnection> {
        Arc::new(PendingTcpConnection {
            connection: tokio::sync::Mutex::new(None),
            stream_count: Arc::clone(count),
            local_stream_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    #[tokio::test]
    async fn readiness_accepts_once_and_reserves_exactly_once() {
        let listener = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pending = pending(&count);
        let mut readiness = TcpListenerReadiness {
            listener: Arc::downgrade(&listener),
            pending: Arc::downgrade(&pending),
            cancel_token: tokio_util::sync::CancellationToken::new(),
            audit_sink: None,
            binding: TcpListenerBinding::open_for_test(
                astrid_core::principal::PrincipalId::default(),
                None,
            ),
        };
        let client = tokio::spawn(tokio::net::TcpStream::connect(addr));

        Pollable::ready(&mut readiness).await;

        assert_eq!(count.load(Ordering::Acquire), 1);
        let accepted = pending.connection.lock().await.take().unwrap();
        assert_eq!(accepted.stream.local_addr().unwrap(), addr);
        client.await.unwrap().unwrap();
        count.fetch_sub(1, Ordering::AcqRel);
        pending.local_stream_count.fetch_sub(1, Ordering::AcqRel);
    }

    #[tokio::test]
    async fn readiness_wakes_when_cancelled() {
        let listener = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pending = pending(&count);
        let cancel = tokio_util::sync::CancellationToken::new();
        let mut readiness = TcpListenerReadiness {
            listener: Arc::downgrade(&listener),
            pending: Arc::downgrade(&pending),
            cancel_token: cancel.clone(),
            audit_sink: None,
            binding: TcpListenerBinding::open_for_test(
                astrid_core::principal::PrincipalId::default(),
                None,
            ),
        };
        cancel.cancel();

        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            Pollable::ready(&mut readiness),
        )
        .await
        .expect("cancelled readiness must wake");
        assert_eq!(count.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn readiness_pollable_does_not_keep_listener_or_quota_alive() {
        let listener = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let listener_count = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let stream_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pending = pending(&stream_count);
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        let table = &mut state.resource_table;
        let listener_resource = table
            .push(TcpListenerSlot {
                listener: Arc::clone(&listener),
                pending: Arc::clone(&pending),
                cancel_token: tokio_util::sync::CancellationToken::new(),
                binding: TcpListenerBinding::open_for_test(
                    astrid_core::principal::PrincipalId::default(),
                    None,
                ),
                share: None,
                listener_count: Some(Arc::clone(&listener_count)),
            })
            .unwrap();
        let pollable = allocate_tcp_readiness(
            table,
            TcpListenerReadiness {
                listener: Arc::downgrade(&listener),
                pending: Arc::downgrade(&pending),
                cancel_token: tokio_util::sync::CancellationToken::new(),
                audit_sink: None,
                binding: TcpListenerBinding::open_for_test(
                    astrid_core::principal::PrincipalId::default(),
                    None,
                ),
            },
        )
        .unwrap();
        let listener_ref = Arc::downgrade(&listener);
        let pending_ref = Arc::downgrade(&pending);
        drop((listener, pending));

        table.delete(listener_resource).unwrap();
        assert_eq!(listener_count.load(Ordering::Acquire), 0);
        assert!(listener_ref.upgrade().is_none() && pending_ref.upgrade().is_none());
        assert!(!table.is_empty());
        crate::engine::wasm::bindings::astrid::io::poll::HostPollable::drop(&mut state, pollable)
            .unwrap();
        assert!(
            state.resource_table.is_empty(),
            "guest drop must also remove the owned watcher"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn accept_delivers_reserved_connection_at_capacity() {
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        fill_other_stores(&mut state);
        let listener = state.bind_tcp("127.0.0.1".into(), 0).unwrap();
        let rep = listener.rep();
        let mut client = reserve_last_connection(&mut state, rep).await;
        assert!(!state.recv_yielded);

        let accepted = HostTcpListener::accept(&mut state, Resource::new_borrow(rep)).unwrap();

        assert!(state.recv_yielded);
        assert_eq!(stream_budget(&state), (MAX_ACTIVE_STREAMS, 1, 1));
        assert_stream_drop_releases(&mut state, accepted, rep);
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(1), client.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "delivered stream drop must close the peer");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn failed_publication_releases_reserved_stream_and_closes_peer() {
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        fill_other_stores(&mut state);
        let listener = state.bind_tcp("127.0.0.1".into(), 0).unwrap();
        let mut peer = reserve_last_connection(&mut state, listener.rep()).await;
        state.resource_table.set_max_capacity(0);

        let result = HostTcpListener::accept(&mut state, Resource::new_borrow(listener.rep()));

        assert!(matches!(result, Err(ErrorCode::Unknown(message))
            if message == format!("resource table: {}", ResourceTableError::Full)));
        assert_eq!(stream_budget(&state), (MAX_ACTIVE_STREAMS - 1, 0, 0));
        let mut byte = [0];
        let read = tokio::time::timeout(Duration::from_secs(1), peer.read(&mut byte))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, 0);
        HostTcpListener::drop(&mut state, listener).unwrap();
        assert_eq!(stream_budget(&state), (MAX_ACTIVE_STREAMS - 1, 0, 0));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn poll_accept_delivers_reserved_connection_at_capacity() {
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        fill_other_stores(&mut state);
        let listener = state.bind_tcp("127.0.0.1".into(), 0).unwrap();
        let rep = listener.rep();
        let client = reserve_last_connection(&mut state, rep).await;

        let accepted = HostTcpListener::poll_accept(&mut state, Resource::new_borrow(rep), 0)
            .unwrap()
            .expect("reserved connection is ready without waiting");

        assert!(state.recv_yielded);
        assert_eq!(stream_budget(&state), (MAX_ACTIVE_STREAMS, 1, 1));
        assert_stream_drop_releases(&mut state, accepted, rep);
        drop(client);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn accept_at_capacity_leaves_unreserved_connection_queued() {
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        state
            .capsule_net_stream_count
            .store(MAX_ACTIVE_STREAMS, Ordering::Release);
        let listener = state.bind_tcp("127.0.0.1".into(), 0).unwrap();
        let rep = listener.rep();
        let (raw, addr) = listener_socket(&state, rep);
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();

        let started = Instant::now();
        let result = HostTcpListener::accept(&mut state, Resource::new_borrow(rep));

        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(matches!(result, Err(ErrorCode::Quota)));
        assert!(!state.recv_yielded);
        assert_eq!(stream_budget(&state), (MAX_ACTIVE_STREAMS, 0, 0));
        assert_connection_still_queued(client, raw).await;
        HostTcpListener::drop(&mut state, listener).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn poll_accept_at_capacity_leaves_unreserved_connection_queued() {
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        state
            .capsule_net_stream_count
            .store(MAX_ACTIVE_STREAMS, Ordering::Release);
        let listener = state.bind_tcp("127.0.0.1".into(), 0).unwrap();
        let rep = listener.rep();
        let (raw, addr) = listener_socket(&state, rep);
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();

        let started = Instant::now();
        let result = HostTcpListener::poll_accept(&mut state, Resource::new_borrow(rep), 30_000);

        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(matches!(result, Err(ErrorCode::Quota)));
        assert!(!state.recv_yielded);
        assert_eq!(stream_budget(&state), (MAX_ACTIVE_STREAMS, 0, 0));
        assert_connection_still_queued(client, raw).await;
        HostTcpListener::drop(&mut state, listener).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn fresh_accept_fills_last_slot_then_refuses_the_next() {
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        fill_other_stores(&mut state);
        let listener = state.bind_tcp("127.0.0.1".into(), 0).unwrap();
        let rep = listener.rep();
        let (raw, addr) = listener_socket(&state, rep);
        let first = tokio::net::TcpStream::connect(addr).await.unwrap();
        let accepted = HostTcpListener::accept(&mut state, Resource::new_borrow(rep)).unwrap();
        assert_eq!(stream_budget(&state), (MAX_ACTIVE_STREAMS, 1, 1));

        let second = tokio::net::TcpStream::connect(addr).await.unwrap();
        let result = HostTcpListener::accept(&mut state, Resource::new_borrow(rep));
        assert!(matches!(result, Err(ErrorCode::Quota)));
        assert_eq!(stream_budget(&state), (MAX_ACTIVE_STREAMS, 1, 1));
        assert_connection_still_queued(second, raw).await;

        HostTcpStream::drop(&mut state, accepted).unwrap();
        assert_eq!(stream_budget(&state), (MAX_ACTIVE_STREAMS - 1, 0, 0));
        HostTcpListener::drop(&mut state, listener).unwrap();
        drop(first);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dropping_unclaimed_reservation_releases_its_budget() {
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        fill_other_stores(&mut state);
        let listener = state.bind_tcp("127.0.0.1".into(), 0).unwrap();
        let mut client = reserve_last_connection(&mut state, listener.rep()).await;

        HostTcpListener::drop(&mut state, listener).unwrap();

        assert_eq!(stream_budget(&state), (MAX_ACTIVE_STREAMS - 1, 0, 0));
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(1), client.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "dropping the reservation must close the peer");
    }

    #[tokio::test]
    async fn readiness_allocation_failure_releases_the_watcher() {
        let listener = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pending = pending(&count);
        let readiness = || TcpListenerReadiness {
            listener: Arc::downgrade(&listener),
            pending: Arc::downgrade(&pending),
            cancel_token: tokio_util::sync::CancellationToken::new(),
            audit_sink: None,
            binding: TcpListenerBinding::open_for_test(
                astrid_core::principal::PrincipalId::default(),
                None,
            ),
        };
        let mut table = wasmtime::component::ResourceTable::new();

        table.set_max_capacity(0);
        assert_table_full(&allocate_tcp_readiness(&mut table, readiness()).unwrap_err());

        table.set_max_capacity(1);
        assert_table_full(&allocate_tcp_readiness(&mut table, readiness()).unwrap_err());
        let watcher = table.push(readiness()).unwrap();
        table
            .delete(Resource::<TcpListenerReadiness>::new_own(watcher.rep()))
            .unwrap();
    }

    fn assert_table_full(error: &wasmtime::Error) {
        assert!(
            matches!(
                error.downcast_ref::<wasmtime::component::ResourceTableError>(),
                Some(wasmtime::component::ResourceTableError::Full)
            ),
            "expected resource-table capacity error, got {error}"
        );
    }
}
