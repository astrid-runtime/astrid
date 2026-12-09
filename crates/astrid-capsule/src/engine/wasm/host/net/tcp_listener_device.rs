//! Live device registration for a TCP listener effect.
//!
//! `TcpListenerBinding::refusal` stays the principal and generation compare.
//! Beside it, a caller that presents a device must still hold the registration
//! captured on the message. A fresh accept races that session against the
//! wait and drops it when retirement wins, so an idle guest cannot stall
//! device retirement. Reserved delivery does not wait: it holds the session
//! across the short recheck. The listener is not pinned to the registration
//! captured at bind: another live device of the same principal is admitted
//! when its own registration is current.

use std::sync::Arc;

use astrid_core::profile::device_sessions::DeviceSession;

use super::{HostState, PendingTcpConnection, TcpListenerBinding, record_net_denied};
use crate::audit_sink::HostAuditEvent;
use crate::engine::wasm::bindings::astrid::net::host::ErrorCode;
use crate::engine::wasm::host_state::{LISTENER_CALLER_DEVICE_NOT_CURRENT, PollCallerStamp};

/// Peer endpoint recorded for a refusal that happened before an accept.
pub(super) const UNACCEPTED_PEER: &str = "unaccepted";

/// Host-observed local endpoint of a listener, for an audit record.
pub(super) fn listener_endpoint(listener: &tokio::net::TcpListener) -> String {
    listener.local_addr().map_or_else(
        |error| format!("unknown ({error})"),
        |addr| addr.to_string(),
    )
}

/// Test handshake that stops after admission and before the kernel accept.
///
/// Parallel tests each arm their own gate. Production builds do not construct
/// it, so the pause cannot ship. `parked` fires from inside the accept future
/// the race actually polls, not from the pause that sits in front of it.
#[cfg(test)]
pub(super) struct AcceptGate {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    parked: tokio::sync::Notify,
}

#[cfg(test)]
impl AcceptGate {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            parked: tokio::sync::Notify::new(),
        })
    }

    pub(super) async fn wait_entered(&self) {
        self.entered.notified().await;
    }

    pub(super) async fn wait_parked(&self) {
        self.parked.notified().await;
    }

    pub(super) fn release(&self) {
        self.release.notify_one();
    }

    pub(super) async fn pause(&self) {
        self.entered.notify_one();
        self.release.notified().await;
    }

    /// The accept future has been polled and is about to park in the kernel.
    fn mark_parked(&self) {
        self.parked.notify_one();
    }
}

/// Accept future the device race polls.
///
/// The park mark is the first thing this future does, before `accept` parks.
/// The fresh-accept race polls retirement first, so that race never polls
/// this future once retirement is already visible. Readiness does the
/// opposite: a completed accept is polled before its stop arms.
async fn parked_accept(
    binding: &TcpListenerBinding,
    listener: &tokio::net::TcpListener,
) -> std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)> {
    #[cfg(test)]
    if let Some(gate) = &binding.accept_gate {
        gate.mark_parked();
    }
    #[cfg(not(test))]
    let _ = binding;
    listener.accept().await
}

/// Admit one listener effect, or audit a single denial.
///
/// `Ok(None)` is a caller with no device. `Ok(Some)` is raced with a fresh
/// accept, or held across a reserved delivery. The check does not compare
/// the live registration with one captured at bind.
pub(super) fn admit_listener_device(
    state: &HostState,
    binding: &TcpListenerBinding,
    local_addr: &str,
    peer_addr: &str,
) -> Result<Option<DeviceSession>, ErrorCode> {
    if let Some(reason) = binding.refusal(&state.effective_principal(), state.runtime_generation) {
        deny(state, local_addr, peer_addr, reason);
        return Err(ErrorCode::CapabilityDenied);
    }
    match state.begin_listener_device() {
        Ok(session) => Ok(session),
        Err(reason) => {
            deny(state, local_addr, peer_addr, reason);
            Err(ErrorCode::CapabilityDenied)
        },
    }
}

/// Admit the caller that is about to take a listener socket.
///
/// A binding refusal belongs to someone else, so the connection reserved for
/// the bound caller stays queued. A device-admission failure is this caller's
/// own, and that reservation is dropped with the denial.
pub(super) fn admit_bound_listener(
    state: &mut HostState,
    binding: &TcpListenerBinding,
    pending: &Arc<PendingTcpConnection>,
    listener: &tokio::net::TcpListener,
    peer_addr: &str,
    permit: &crate::engine::wasm::host::util::BlockingPermit,
) -> Result<Option<DeviceSession>, ErrorCode> {
    // A binding refusal belongs to someone else. Leave the reserved socket
    // queued and keep the passed peer, which has not been accepted.
    if binding
        .refusal(&state.effective_principal(), state.runtime_generation)
        .is_some()
    {
        return admit_listener_device(state, binding, &listener_endpoint(listener), peer_addr);
    }
    match state.begin_listener_device() {
        Ok(session) => Ok(session),
        Err(reason) => {
            let released = release_reserved_listener_socket(state, pending, permit);
            deny(
                state,
                &listener_endpoint(listener),
                released.as_deref().unwrap_or(peer_addr),
                reason,
            );
            Err(ErrorCode::CapabilityDenied)
        },
    }
}

/// Record a binding refusal before the caller takes a blocking permit.
///
/// The refusal binds no device session and leaves a reserved socket queued,
/// so an already-cancelled caller still records it. Device admission stays
/// after the permit: a caller the binding admits, and whose token is already
/// cancelled, closes there with no session and no denial.
pub(super) fn record_binding_refusal(
    state: &HostState,
    binding: &TcpListenerBinding,
    listener: &tokio::net::TcpListener,
) -> Result<(), ErrorCode> {
    let Some(reason) = binding.refusal(&state.effective_principal(), state.runtime_generation)
    else {
        return Ok(());
    };
    deny(state, &listener_endpoint(listener), UNACCEPTED_PEER, reason);
    Err(ErrorCode::CapabilityDenied)
}

/// One denial for a fresh accept that retirement ended before a socket was taken.
pub(super) fn record_listener_device_denial(state: &HostState, local_addr: &str, peer_addr: &str) {
    deny(
        state,
        local_addr,
        peer_addr,
        LISTENER_CALLER_DEVICE_NOT_CURRENT,
    );
}

/// One denial when a readiness poll ends because the caller's device retired.
///
/// `peer_addr` names a socket the post-accept stop already took off the queue.
/// A stop before accept passes none, and the record says the peer was not
/// accepted. The reason stays the not-current sentence.
pub(super) fn record_listener_readiness_denial(
    state: &HostState,
    local_addr: &str,
    peer_addr: Option<&str>,
) {
    deny(
        state,
        local_addr,
        peer_addr.unwrap_or(UNACCEPTED_PEER),
        LISTENER_CALLER_DEVICE_NOT_CURRENT,
    );
}

fn deny(state: &HostState, local_addr: &str, peer_addr: &str, reason: &str) {
    record_net_denied(
        state,
        HostAuditEvent::NetAccept {
            local_addr,
            peer_addr,
        },
        reason,
    );
}

/// Outcome of a fresh `accept` raced with device retirement.
pub(super) enum RacedListenerAccept {
    Accepted(std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)>),
    Retired,
}

/// Outcome of a fresh `poll-accept` raced with device retirement.
pub(super) enum RacedPollAccept {
    Accepted(std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)>),
    TimedOut,
    Retired,
}

/// Socket taken by readiness, or a stop that must not be published.
pub(super) enum ReadinessAccept {
    Stream(tokio::net::TcpStream, std::net::SocketAddr),
    /// Set only when this stop already took a socket off the queue.
    Stop {
        peer: Option<std::net::SocketAddr>,
    },
}

/// Fresh accept.
///
/// `None` keeps today's wait. A session is dropped before this returns,
/// including when retirement wins, so `retire` can finish while the host call
/// is still inside `block_on`.
pub(super) async fn race_listener_accept(
    device: Option<DeviceSession>,
    binding: &TcpListenerBinding,
    listener: Arc<tokio::net::TcpListener>,
) -> RacedListenerAccept {
    pause_for_test(binding).await;
    match device {
        Some(device) => {
            let outcome = device
                .while_live(parked_accept(binding, listener.as_ref()))
                .await;
            drop(device);
            match outcome {
                Some(result) => RacedListenerAccept::Accepted(result),
                None => RacedListenerAccept::Retired,
            }
        },
        None => RacedListenerAccept::Accepted(parked_accept(binding, listener.as_ref()).await),
    }
}

/// Fresh `poll-accept`. Timeout stays a timeout. Retirement is not a timeout.
pub(super) async fn race_poll_accept(
    device: Option<DeviceSession>,
    binding: &TcpListenerBinding,
    listener: Arc<tokio::net::TcpListener>,
    timeout: std::time::Duration,
) -> RacedPollAccept {
    pause_for_test(binding).await;
    let wait = async move { wait_for_accept(binding, listener, timeout).await };
    match device {
        Some(device) => {
            let outcome = device.while_live(wait).await;
            drop(device);
            outcome.unwrap_or(RacedPollAccept::Retired)
        },
        None => wait.await,
    }
}

async fn wait_for_accept(
    binding: &TcpListenerBinding,
    listener: Arc<tokio::net::TcpListener>,
    timeout: std::time::Duration,
) -> RacedPollAccept {
    match tokio::time::timeout(timeout, parked_accept(binding, listener.as_ref())).await {
        Ok(result) => RacedPollAccept::Accepted(result),
        Err(_elapsed) => RacedPollAccept::TimedOut,
    }
}

/// Readiness accept.
///
/// A completed accept is observed before cancellation or retirement. Those
/// arms stop without a socket, so the old order recorded that socket as
/// `unaccepted`. The accept arm still stops when this caller is no longer
/// admitted, and that stop names the peer. Retirement drops the stamp's
/// session so a parked poll does not hold the registry.
pub(super) async fn accept_for_readiness(
    binding: &TcpListenerBinding,
    cancel: &tokio_util::sync::CancellationToken,
    listener: &tokio::net::TcpListener,
) -> ReadinessAccept {
    // Note the endpoint before the pause. A retire during the wait can win
    // the poll entry's select before this future records anything, and that
    // entry cannot see the listener.
    PollCallerStamp::note_listener_endpoint(
        &binding.poll_caller,
        binding.listener_rep,
        listener_endpoint(listener),
    );
    pause_for_test(binding).await;
    // Synchronous, and only a test hook. Yielding here lets the poll entry's
    // retirement select drop this future before a completed accept is observed.
    PollCallerStamp::run_before_readiness_select(&binding.poll_caller);
    let retirement = PollCallerStamp::watch_retirement(&binding.poll_caller);
    tokio::select! {
        biased;
        result = parked_accept(binding, listener) => {
            // Accept has returned. Synchronous so the poll entry cannot drop
            // this future before a discarded peer is paired with this listener.
            PollCallerStamp::run_post_accept(&binding.poll_caller);
            match result {
                // This connection is already off the kernel queue. Completing the
                // watch tells the guest; parking here would wait for instance
                // teardown after the socket was dropped. The pre-accept branch stays
                // pending so a later admitted poll can still take a queued socket.
                Ok((stream, peer)) if cancel.is_cancelled() || !binding.admits_poll() => {
                    drop(stream);
                    PollCallerStamp::retire_live(&binding.poll_caller);
                    ReadinessAccept::Stop { peer: Some(peer) }
                },
                Ok((stream, peer)) => ReadinessAccept::Stream(stream, peer),
                Err(_error) => ReadinessAccept::Stop { peer: None },
            }
        },
        () = cancel.cancelled() => ReadinessAccept::Stop { peer: None },
        () = retirement => {
            PollCallerStamp::retire_live(&binding.poll_caller);
            ReadinessAccept::Stop { peer: None }
        },
    }
}

/// A readiness poll whose published caller is not admitted.
///
/// A refused caller stays pending. Completing would wake the guest with
/// nothing to accept, and this poll must not drain a connection a later
/// admitted poll can still take or demote the stamp shared with the caller's
/// other listeners. Device retirement has already finished the session, so
/// the watch completes and the poll entry can name this listener. `true`
/// means that retirement.
///
/// `reserved` says the slot holds a socket that an earlier subscription or
/// poll already accepted. That peer was accepted, so retirement records no
/// denial for it. The watch completes either way.
pub(super) fn retirement_stopped_unadmitted_poll(
    binding: &TcpListenerBinding,
    listener: &tokio::net::TcpListener,
    reserved: bool,
) -> bool {
    PollCallerStamp::retire_live(&binding.poll_caller);
    if !PollCallerStamp::ended_by_retirement(&binding.poll_caller) {
        PollCallerStamp::note_listener_park(&binding.poll_caller);
        return false;
    }
    if !reserved {
        PollCallerStamp::note_listener_endpoint(
            &binding.poll_caller,
            binding.listener_rep,
            listener_endpoint(listener),
        );
    }
    true
}

/// Take the blocking permit before a listener effect binds a device session.
///
/// `None` means the caller's token is already cancelled, or cancellation won
/// the queue. The caller reports [`ErrorCode::Closed`] without admitting and
/// without a denial. Later waits in the same call reuse the permit.
pub(super) fn take_blocking_permit(
    state: &HostState,
) -> Option<crate::engine::wasm::host::util::BlockingPermit> {
    let runtime = state.runtime_handle.clone();
    let semaphore = Arc::clone(&state.blocking_semaphore);
    let cancel = state.effective_cancel_token();
    PollCallerStamp::note_permit_wait(&state.poll_caller);
    crate::engine::wasm::host::util::blocking_permit_cancellable(&runtime, &semaphore, &cancel)
}

/// Drop a readiness reservation that this denial will not deliver.
///
/// Admission fails before `accept` claims the pending socket. An empty slot
/// was not charged. A cancellation that cannot take the lock leaves the
/// reservation for slot drop; the caller still receives the denial. The
/// returned peer is the socket that was reserved, when one was taken. `permit`
/// is the slot the caller already holds: this lock wait must not acquire again.
pub(super) fn release_reserved_listener_socket(
    state: &mut HostState,
    pending: &Arc<PendingTcpConnection>,
    permit: &crate::engine::wasm::host::util::BlockingPermit,
) -> Option<String> {
    let runtime = state.runtime_handle.clone();
    let cancel = state.effective_cancel_token();
    let pending = Arc::clone(pending);
    let held = crate::engine::wasm::host::util::block_on_cancellable_with_permit(
        &runtime,
        permit,
        &cancel,
        async move { pending.connection.lock().await.take() },
    )?;
    let super::PendingTcpAccepted { peer_addr, .. } = held?;
    state.release_pending_net_stream();
    Some(peer_addr)
}

async fn pause_for_test(binding: &TcpListenerBinding) {
    #[cfg(test)]
    binding.pause_before_accept().await;
    #[cfg(not(test))]
    let _ = binding;
}
