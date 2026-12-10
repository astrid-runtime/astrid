//! Readiness admission for a preserved TCP listener slot.
//!
//! `astrid:io/poll` drives the listener pollable. The effect that matters is
//! an accepted socket, a reserved stream, and an accept audit — not the
//! readiness bool. These cases are the fail-closed contract for a caller who
//! did not bind, a restarted runtime generation, and a retired principal.
//! Every refusal is audited, and a shared socket stays bound to the caller
//! that declared the port.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wasmtime::component::Resource;

use super::{PendingTcpConnection, TcpListenerSlot};
use crate::audit_sink::{HostAuditEvent, HostAuditOutcome, HostAuditSink};
use crate::engine::wasm::bindings::astrid::io::poll::{
    ErrorCode as PollErrorCode, HostPollable, Pollable,
};
use crate::engine::wasm::bindings::astrid::net::host::{
    ErrorCode, Host as _, HostTcpListener, TcpListener,
};
use crate::engine::wasm::cancel_principal_token;
use crate::engine::wasm::host_state::HostState;
use crate::engine::wasm::test_fixtures::minimal_host_state;

#[derive(Clone, Copy, Debug)]
enum AdmissionShift {
    ForeignCaller,
    NextGeneration,
    RetiredPrincipal,
}

#[derive(Debug)]
struct ReadinessEffect {
    pending: bool,
    quota: usize,
    local_quota: usize,
    audits: usize,
    refusals: usize,
    still_queued: bool,
}

#[derive(Default)]
struct AcceptAudit {
    principals: Mutex<Vec<astrid_core::PrincipalId>>,
    refusals: Mutex<Vec<(astrid_core::PrincipalId, String)>>,
}

impl HostAuditSink for AcceptAudit {
    fn record(
        &self,
        principal: &astrid_core::PrincipalId,
        event: HostAuditEvent<'_>,
        outcome: HostAuditOutcome<'_>,
    ) {
        let HostAuditEvent::NetAccept { .. } = event else {
            return;
        };
        match outcome {
            HostAuditOutcome::Allowed => self
                .principals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(principal.clone()),
            HostAuditOutcome::Denied(reason) => self
                .refusals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((principal.clone(), reason.to_owned())),
            _ => {},
        }
    }
}

impl AcceptAudit {
    fn len(&self) -> usize {
        self.principals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    fn refusals(&self) -> Vec<(astrid_core::PrincipalId, String)> {
        self.refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

fn caller_message(principal: &astrid_core::PrincipalId) -> astrid_events::ipc::IpcMessage {
    astrid_events::ipc::IpcMessage::new(
        astrid_events::ipc::Topic::from_raw("net.v1.accept"),
        astrid_events::ipc::IpcPayload::RawJson(serde_json::json!({})),
        uuid::Uuid::new_v4(),
    )
    .with_principal(principal.to_string())
}

fn retire_principal(state: &HostState, principal: &astrid_core::PrincipalId) {
    cancel_principal_token(
        &state.principal_cancel_tokens,
        &state.cancel_token,
        principal,
    );
}

fn listener_parts(state: &HostState, rep: u32) -> (Arc<tokio::net::TcpListener>, SocketAddr) {
    let slot = state
        .resource_table
        .get::<TcpListenerSlot>(&Resource::new_borrow(rep))
        .expect("listener slot");
    let listener = Arc::clone(&slot.listener);
    let addr = listener.local_addr().expect("listener address");
    (listener, addr)
}

fn pending_connection(state: &HostState, rep: u32) -> Arc<PendingTcpConnection> {
    let slot = state
        .resource_table
        .get::<TcpListenerSlot>(&Resource::new_borrow(rep))
        .expect("listener slot");
    Arc::clone(&slot.pending)
}

fn pending_is_published(pending: &PendingTcpConnection) -> bool {
    pending
        .connection
        .try_lock()
        .expect("pending slot is idle after the host poll returns")
        .is_some()
}

fn drive_host_pollable(state: &mut HostState, listener_rep: u32, poll_rep: u32) {
    let pending = pending_connection(state, listener_rep);
    tokio::task::block_in_place(|| {
        let _ = HostPollable::ready(state, Resource::<Pollable>::new_borrow(poll_rep));
        if !pending_is_published(&pending) {
            HostPollable::block(state, Resource::<Pollable>::new_borrow(poll_rep))
                .expect("host pollable block");
        }
    });
}

fn apply_shift(state: &mut HostState, shift: AdmissionShift) {
    let alice = astrid_core::PrincipalId::new("alice").expect("alice");
    match shift {
        AdmissionShift::ForeignCaller => {
            let bob = astrid_core::PrincipalId::new("bob").expect("bob");
            state.caller_context = Some(caller_message(&bob));
        },
        AdmissionShift::NextGeneration => state.runtime_generation = Some(8),
        AdmissionShift::RetiredPrincipal => retire_principal(state, &alice),
    }
}

struct PreparedListener {
    state: HostState,
    listener_rep: u32,
    listener: Resource<TcpListener>,
    audit: Arc<AcceptAudit>,
    client: Option<tokio::net::TcpStream>,
    raw: Arc<tokio::net::TcpListener>,
}

async fn prepare_listener() -> PreparedListener {
    prepare_bound_listener(true).await
}

async fn prepare_bound_listener(connect: bool) -> PreparedListener {
    let audit = Arc::new(AcceptAudit::default());
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.system_runtime = true;
    state.runtime_generation = Some(7);
    state.audit_sink = Some(audit.clone());
    let alice = astrid_core::PrincipalId::new("alice").expect("alice");
    state.caller_context = Some(caller_message(&alice));

    let listener = state
        .bind_tcp("127.0.0.1".into(), 0)
        .expect("loopback bind");
    let listener_rep = listener.rep();
    let (raw, addr) = listener_parts(&state, listener_rep);
    let client = if connect {
        Some(
            tokio::net::TcpStream::connect(addr)
                .await
                .expect("client connect"),
        )
    } else {
        None
    };
    PreparedListener {
        state,
        listener_rep,
        listener,
        audit,
        client,
        raw,
    }
}

fn keep_listener_slot(prepared: &PreparedListener) {
    assert_eq!(
        prepared.listener.rep(),
        prepared.listener_rep,
        "the owned listener resource must stay in the table until the effect is measured"
    );
}

async fn measure(prepared: &mut PreparedListener) -> ReadinessEffect {
    keep_listener_slot(prepared);
    let pending = pending_is_published(&pending_connection(&prepared.state, prepared.listener_rep));
    let quota = prepared
        .state
        .capsule_net_stream_count
        .load(Ordering::Acquire);
    let local_quota = prepared
        .state
        .local_net_stream_count
        .load(Ordering::Acquire);
    let audits = prepared.audit.len();
    let refusals = prepared.audit.refusals().len();
    let client = prepared.client.take().expect("queued client");
    let still_queued = connection_still_queued(client, Arc::clone(&prepared.raw)).await;
    ReadinessEffect {
        pending,
        quota,
        local_quota,
        audits,
        refusals,
        still_queued,
    }
}

async fn connection_still_queued(
    mut client: tokio::net::TcpStream,
    raw: Arc<tokio::net::TcpListener>,
) -> bool {
    let accepted = tokio::time::timeout(std::time::Duration::from_millis(500), raw.accept()).await;
    let Ok(Ok((mut server, _))) = accepted else {
        return false;
    };
    client.write_all(&[0xA5]).await.expect("write queued byte");
    let mut buf = [0u8; 1];
    server.read_exact(&mut buf).await.expect("read queued byte");
    buf == [0xA5]
}

async fn readiness_effect(shift: Option<AdmissionShift>) -> ReadinessEffect {
    let mut prepared = prepare_listener().await;
    let pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.listener_rep),
    )
    .expect("readiness subscription");
    let poll_rep = pollable.rep();
    if let Some(shift) = shift {
        apply_shift(&mut prepared.state, shift);
    }
    if shift.is_some() {
        // A denied pollable must stay pending. Blocking would wait until
        // cancellation and hide an immediate false ready.
        let ready = tokio::task::block_in_place(|| {
            HostPollable::ready(
                &mut prepared.state,
                Resource::<Pollable>::new_borrow(poll_rep),
            )
        });
        assert!(
            !ready,
            "denied readiness pollable completed instead of staying pending"
        );
    } else {
        drive_host_pollable(&mut prepared.state, prepared.listener_rep, poll_rep);
    }
    measure(&mut prepared).await
}

fn assert_no_accept_effect(effect: ReadinessEffect) {
    assert!(
        !effect.pending
            && effect.quota == 0
            && effect.local_quota == 0
            && effect.audits == 0
            && effect.refusals == 0
            && effect.still_queued,
        "readiness performed an accept effect: {effect:?}"
    );
}

/// A direct refusal performs no accept effect and leaves one audit record.
fn assert_audited_refusal(effect: &ReadinessEffect) {
    assert!(
        !effect.pending
            && effect.quota == 0
            && effect.local_quota == 0
            && effect.audits == 0
            && effect.refusals == 1
            && effect.still_queued,
        "refused listener call had the wrong effect: {effect:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreign_caller_readiness_does_not_accept() {
    assert_no_accept_effect(readiness_effect(Some(AdmissionShift::ForeignCaller)).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restarted_generation_readiness_does_not_accept() {
    assert_no_accept_effect(readiness_effect(Some(AdmissionShift::NextGeneration)).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retired_principal_readiness_does_not_accept() {
    assert_no_accept_effect(readiness_effect(Some(AdmissionShift::RetiredPrincipal)).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authorized_caller_readiness_accepts() {
    let effect = readiness_effect(None).await;
    assert!(
        effect.pending
            && effect.quota == 1
            && effect.local_quota == 1
            && effect.audits == 1
            && !effect.still_queued,
        "authorized readiness did not accept: {effect:?}"
    );
}

async fn direct_listener_effect(shift: AdmissionShift, poll: bool) -> ReadinessEffect {
    let mut prepared = prepare_listener().await;
    apply_shift(&mut prepared.state, shift);
    let result = if poll {
        HostTcpListener::poll_accept(
            &mut prepared.state,
            Resource::new_borrow(prepared.listener_rep),
            0,
        )
    } else {
        HostTcpListener::accept(
            &mut prepared.state,
            Resource::new_borrow(prepared.listener_rep),
        )
        .map(Some)
    };
    assert!(
        matches!(result, Err(ErrorCode::CapabilityDenied)),
        "listener call was not denied: {result:?}"
    );
    let effect = measure(&mut prepared).await;
    assert_audited_refusal(&effect);
    effect
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shifted_caller_accept_and_poll_accept_do_not_accept() {
    for shift in [
        AdmissionShift::ForeignCaller,
        AdmissionShift::NextGeneration,
        AdmissionShift::RetiredPrincipal,
    ] {
        direct_listener_effect(shift, false).await;
        direct_listener_effect(shift, true).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shifted_caller_cannot_subscribe_readiness() {
    for shift in [
        AdmissionShift::ForeignCaller,
        AdmissionShift::NextGeneration,
        AdmissionShift::RetiredPrincipal,
    ] {
        let mut prepared = prepare_listener().await;
        keep_listener_slot(&prepared);
        apply_shift(&mut prepared.state, shift);
        let before = prepared.audit.refusals().len();
        let result = HostTcpListener::subscribe_readiness(
            &mut prepared.state,
            Resource::new_borrow(prepared.listener_rep),
        );
        assert!(result.is_err(), "subscribe was admitted after {shift:?}");
        assert_eq!(
            prepared.audit.refusals().len(),
            before + 1,
            "readiness refusal was not audited after {shift:?}"
        );
    }
}

fn arm_gate(state: &mut HostState, rep: u32) -> Arc<super::tcp_listener::AcceptGate> {
    let gate = super::tcp_listener::AcceptGate::new();
    let slot = state
        .resource_table
        .get_mut::<TcpListenerSlot>(&Resource::new_borrow(rep))
        .expect("listener slot");
    slot.binding.arm_accept_gate(Arc::clone(&gate));
    gate
}

fn arm_delivery_gate(state: &mut HostState, rep: u32) -> Arc<super::tcp_listener::AcceptGate> {
    let gate = super::tcp_listener::AcceptGate::new();
    let slot = state
        .resource_table
        .get_mut::<TcpListenerSlot>(&Resource::new_borrow(rep))
        .expect("listener slot");
    slot.binding.arm_reserved_delivery_gate(Arc::clone(&gate));
    gate
}

fn retire_bound(
    tokens: &crate::engine::wasm::host_state::PrincipalCancelTokens,
    parent: &tokio_util::sync::CancellationToken,
    principal: &astrid_core::PrincipalId,
) {
    cancel_principal_token(tokens, parent, principal);
}

fn assert_no_reservation(state: &HostState, audit: &AcceptAudit) {
    assert_eq!(state.capsule_net_stream_count.load(Ordering::Acquire), 0);
    assert_eq!(state.local_net_stream_count.load(Ordering::Acquire), 0);
    assert_eq!(state.net_stream_count, 0);
    assert_eq!(audit.len(), 0, "unadmitted accept was audited");
}

async fn assert_peer_closed(mut client: tokio::net::TcpStream) {
    let mut buf = [0u8; 1];
    let read =
        tokio::time::timeout(std::time::Duration::from_millis(500), client.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "unadmitted accept kept the socket open: {read:?}"
    );
}

async fn retire_during_fresh_accept(poll: bool) {
    let mut prepared = prepare_listener().await;
    let alice = astrid_core::PrincipalId::new("alice").expect("alice");
    let tokens = Arc::clone(&prepared.state.principal_cancel_tokens);
    let parent = prepared.state.cancel_token.clone();
    let gate = arm_gate(&mut prepared.state, prepared.listener_rep);
    let mut state = prepared.state;
    let listener_rep = prepared.listener_rep;
    let task = tokio::spawn(async move {
        let result = tokio::task::block_in_place(|| {
            if poll {
                HostTcpListener::poll_accept(&mut state, Resource::new_borrow(listener_rep), 5_000)
            } else {
                HostTcpListener::accept(&mut state, Resource::new_borrow(listener_rep)).map(Some)
            }
        });
        (state, result)
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), gate.wait_entered())
        .await
        .expect("fresh accept did not reach the pre-accept gate");
    retire_bound(&tokens, &parent, &alice);
    gate.release();
    let (state, result) = tokio::time::timeout(std::time::Duration::from_secs(5), task)
        .await
        .expect("accept did not return after retirement")
        .expect("accept task");
    assert!(
        matches!(result, Err(ErrorCode::CapabilityDenied)),
        "in-flight retirement still delivered a socket: {result:?}"
    );
    assert_no_reservation(&state, &prepared.audit);
    assert_eq!(
        prepared.audit.refusals().len(),
        1,
        "retirement refusal was not audited"
    );
    let client = prepared.client.take().expect("queued client");
    assert_peer_closed(client).await;
    prepared.state = state;
    keep_listener_slot(&prepared);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retired_during_accept_does_not_reserve_or_audit() {
    retire_during_fresh_accept(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retired_during_poll_accept_does_not_reserve_or_audit() {
    retire_during_fresh_accept(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retired_during_readiness_drops_the_socket_without_audit() {
    let mut prepared = prepare_bound_listener(false).await;
    let alice = astrid_core::PrincipalId::new("alice").expect("alice");
    let tokens = Arc::clone(&prepared.state.principal_cancel_tokens);
    let parent = prepared.state.cancel_token.clone();
    let gate = arm_gate(&mut prepared.state, prepared.listener_rep);
    let pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.listener_rep),
    )
    .expect("readiness subscription");
    let poll_rep = pollable.rep();
    let addr = prepared.raw.local_addr().expect("listener address");
    let mut state = prepared.state;
    let task = tokio::spawn(async move {
        let result = tokio::task::block_in_place(|| {
            HostPollable::block(&mut state, Resource::<Pollable>::new_borrow(poll_rep))
        });
        (state, result)
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), gate.wait_entered())
        .await
        .expect("readiness did not reach the pre-accept gate");
    retire_bound(&tokens, &parent, &alice);
    gate.release();
    let client = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect after retirement");
    let (state, result) = tokio::time::timeout(std::time::Duration::from_secs(5), task)
        .await
        .expect("readiness did not return after the dropped accept")
        .expect("readiness task");
    assert!(result.is_ok(), "readiness block failed: {result:?}");
    assert_no_reservation(&state, &prepared.audit);
    assert!(
        !pending_is_published(&pending_connection(&state, prepared.listener_rep)),
        "retired readiness published a socket"
    );
    assert_peer_closed(client).await;
    prepared.state = state;
    keep_listener_slot(&prepared);
}

struct ReadyNow;

#[async_trait::async_trait]
impl wasmtime_wasi::p2::Pollable for ReadyNow {
    async fn ready(&mut self) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_poll_uses_the_published_caller() {
    let mut prepared = prepare_listener().await;
    let alice = astrid_core::PrincipalId::new("alice").expect("alice");
    // Seed the stamp with the binder. Only `astrid:io/poll` `poll` may
    // republish it in this test; `ready` and `block` would hide a missing
    // publish on the list-poll entry.
    crate::engine::wasm::host_state::PollCallerStamp::publish(
        &prepared.state.poll_caller,
        alice,
        prepared.state.runtime_generation,
        Ok(None),
    );
    let listener_pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.listener_rep),
    )
    .expect("readiness subscription");
    apply_shift(&mut prepared.state, AdmissionShift::ForeignCaller);
    let ready_resource = prepared
        .state
        .resource_table
        .push(ReadyNow)
        .expect("ready pollable");
    let ready_pollable =
        wasmtime_wasi::p2::subscribe(&mut prepared.state.resource_table, ready_resource)
            .expect("ready subscription");
    let listener_rep = listener_pollable.rep();
    let ready_rep = ready_pollable.rep();
    let indices = tokio::task::block_in_place(|| {
        crate::engine::wasm::bindings::astrid::io::poll::Host::poll(
            &mut prepared.state,
            vec![
                Resource::new_borrow(listener_rep),
                Resource::new_borrow(ready_rep),
            ],
        )
    })
    .expect("list poll");
    assert!(
        !indices.contains(&0) && indices.contains(&1),
        "list poll treated the shifted listener as ready: {indices:?}"
    );
    let effect = measure(&mut prepared).await;
    assert_no_accept_effect(effect);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_readiness_does_not_reserve_or_audit() {
    for _ in 0..16 {
        let mut prepared = prepare_listener().await;
        let pollable = HostTcpListener::subscribe_readiness(
            &mut prepared.state,
            Resource::new_borrow(prepared.listener_rep),
        )
        .expect("readiness subscription");
        prepared.state.cancel_token.cancel();
        let ready = tokio::task::block_in_place(|| {
            HostPollable::ready(
                &mut prepared.state,
                Resource::<Pollable>::new_borrow(pollable.rep()),
            )
        });
        let effect = measure(&mut prepared).await;
        assert_no_accept_effect(effect);
        let _ = ready;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_loop_retirement_does_not_complete_readiness() {
    let audit = Arc::new(AcceptAudit::default());
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.system_runtime = true;
    state.runtime_generation = Some(7);
    state.audit_sink = Some(audit.clone());
    let alice = astrid_core::PrincipalId::new("alice").expect("alice");
    state.caller_context = Some(caller_message(&alice));
    // The run-loop store installs this before bind, so the slot used to
    // capture the same token retirement cancels.
    state.install_invocation_cancel_token(Some(&alice));

    let listener = state
        .bind_tcp("127.0.0.1".into(), 0)
        .expect("loopback bind");
    let listener_rep = listener.rep();
    let (_raw, addr) = listener_parts(&state, listener_rep);
    let client = tokio::net::TcpStream::connect(addr)
        .await
        .expect("queue connection");
    let pollable =
        HostTcpListener::subscribe_readiness(&mut state, Resource::new_borrow(listener_rep))
            .expect("readiness subscription");
    let poll_rep = pollable.rep();
    retire_principal(&state, &alice);

    let ready = tokio::task::block_in_place(|| {
        HostPollable::ready(&mut state, Resource::<Pollable>::new_borrow(poll_rep))
    });
    assert!(
        !ready,
        "principal retirement completed readiness without accepting"
    );
    assert!(
        !pending_is_published(&pending_connection(&state, listener_rep)),
        "retired readiness published a socket"
    );
    assert_eq!(state.capsule_net_stream_count.load(Ordering::Acquire), 0);
    assert_eq!(state.local_net_stream_count.load(Ordering::Acquire), 0);
    assert_eq!(audit.len(), 0);
    // A live overlay would park in the wasi executor. Time out that hang
    // instead of letting a bad rearm stall the suite.
    let retired = tokio::spawn(async move {
        let blocked = tokio::task::block_in_place(|| {
            HostPollable::block(&mut state, Resource::<Pollable>::new_borrow(poll_rep))
        });
        (state, blocked)
    });
    let (mut state, blocked) = tokio::time::timeout(std::time::Duration::from_secs(5), retired)
        .await
        .expect("retired block parked instead of returning cancelled")
        .expect("retired block task");
    assert!(
        matches!(blocked, Err(PollErrorCode::Cancelled)),
        "retired readiness blocked instead of cancelling: {blocked:?}"
    );

    // Resume only removes the tombstone. The run export does not return to
    // `ipc::recv`, and this test must not install a token resume does not install.
    crate::engine::wasm::resume_principal_token(&state.principal_cancel_tokens, &alice);
    assert!(
        state.effective_cancel_token().is_cancelled(),
        "resume replaced the cancelled overlay"
    );
    let resumed = tokio::spawn(async move {
        tokio::task::block_in_place(|| drive_host_pollable(&mut state, listener_rep, poll_rep));
        state
    });
    let mut state = tokio::time::timeout(std::time::Duration::from_secs(5), resumed)
        .await
        .expect("resumed readiness did not accept the queued connection")
        .expect("readiness task");
    assert!(
        pending_is_published(&pending_connection(&state, listener_rep)),
        "resumed readiness did not accept the queued connection"
    );
    assert_eq!(state.capsule_net_stream_count.load(Ordering::Acquire), 1);
    assert_eq!(state.local_net_stream_count.load(Ordering::Acquire), 1);
    assert_eq!(state.net_stream_count, 0);
    assert_eq!(audit.len(), 1);
    // `ready` can publish from the slot's instance child without rearming.
    // The guest accept is the call that must mint after resume and claim it.
    let accepted = tokio::task::block_in_place(|| {
        HostTcpListener::accept(&mut state, Resource::new_borrow(listener_rep))
    });
    assert!(
        accepted.is_ok(),
        "resumed accept did not claim the queued socket: {accepted:?}"
    );
    assert_eq!(state.net_stream_count, 1);
    assert_eq!(state.capsule_net_stream_count.load(Ordering::Acquire), 1);
    assert_eq!(state.local_net_stream_count.load(Ordering::Acquire), 1);
    assert_eq!(audit.len(), 1, "claiming the reservation audited again");
    drop(client);
    drop(accepted);
    let _ = (listener, pollable);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rearm_keeps_a_tombstone_until_resume() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let alice = astrid_core::PrincipalId::new("alice").expect("alice");
    state.caller_context = Some(caller_message(&alice));
    state.install_invocation_cancel_token(Some(&alice));

    retire_principal(&state, &alice);
    state.install_invocation_cancel_token(Some(&alice));
    state.rearm_resumed_invocation_token();
    assert!(
        state.effective_cancel_token().is_cancelled(),
        "rearm cleared a retirement tombstone"
    );

    crate::engine::wasm::resume_principal_token(&state.principal_cancel_tokens, &alice);
    assert!(
        state.effective_cancel_token().is_cancelled(),
        "resume replaced the cancelled overlay"
    );
    state.rearm_resumed_invocation_token();
    assert!(
        !state.effective_cancel_token().is_cancelled(),
        "resume did not mint a live overlay"
    );

    crate::engine::wasm::resume_principal_token(&state.principal_cancel_tokens, &alice);
    state.cancel_token.cancel();
    state.rearm_resumed_invocation_token();
    let minted = state
        .principal_cancel_tokens
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains_key(&alice);
    assert!(
        !minted && state.effective_cancel_token().is_cancelled(),
        "instance teardown minted a replacement token"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retired_reserved_delivery_releases_the_pending_reservation() {
    let mut prepared = prepare_listener().await;
    let alice = astrid_core::PrincipalId::new("alice").expect("alice");
    let pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.listener_rep),
    )
    .expect("readiness subscription");
    drive_host_pollable(&mut prepared.state, prepared.listener_rep, pollable.rep());
    assert!(pending_is_published(&pending_connection(
        &prepared.state,
        prepared.listener_rep
    )));
    assert_eq!(
        prepared
            .state
            .capsule_net_stream_count
            .load(Ordering::Acquire),
        1
    );
    assert_eq!(
        prepared
            .state
            .local_net_stream_count
            .load(Ordering::Acquire),
        1
    );
    assert_eq!(prepared.state.net_stream_count, 0);
    assert_eq!(prepared.audit.len(), 1);
    // A claimed stream is not the pending reservation. Discard must not
    // saturating-sub it.
    prepared.state.net_stream_count = 1;

    let gate = arm_delivery_gate(&mut prepared.state, prepared.listener_rep);
    let tokens = Arc::clone(&prepared.state.principal_cancel_tokens);
    let parent = prepared.state.cancel_token.clone();
    let mut state = prepared.state;
    let listener_rep = prepared.listener_rep;
    let task = tokio::spawn(async move {
        let result = tokio::task::block_in_place(|| {
            HostTcpListener::accept(&mut state, Resource::new_borrow(listener_rep))
        });
        (state, result)
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), gate.wait_entered())
        .await
        .expect("reserved delivery did not reach the pause");
    retire_bound(&tokens, &parent, &alice);
    gate.release();
    let (state, result) = tokio::time::timeout(std::time::Duration::from_secs(5), task)
        .await
        .expect("accept did not return after retirement")
        .expect("accept task");
    assert!(
        matches!(result, Err(ErrorCode::CapabilityDenied)),
        "retired reserved delivery still returned a socket: {result:?}"
    );
    assert_eq!(state.capsule_net_stream_count.load(Ordering::Acquire), 0);
    assert_eq!(state.local_net_stream_count.load(Ordering::Acquire), 0);
    assert_eq!(state.net_stream_count, 1);
    assert_eq!(
        prepared.audit.len(),
        1,
        "discard emitted another accept audit"
    );
    let client = prepared.client.take().expect("queued client");
    assert_peer_closed(client).await;
    prepared.state = state;
    keep_listener_slot(&prepared);
    let _ = pollable;
}

fn shared_store(
    caller: &str,
    registry: &Arc<
        dashmap::DashMap<(String, u16), crate::engine::wasm::host_state::SharedTcpListener>,
    >,
    quota: &Arc<AtomicUsize>,
    audit: Arc<AcceptAudit>,
) -> HostState {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.system_runtime = true;
    state.runtime_generation = Some(7);
    state.audit_sink = Some(audit);
    state.caller_context = Some(caller_message(
        &astrid_core::PrincipalId::new(caller).expect("caller principal"),
    ));
    state.share_tcp_listeners = true;
    state.shared_listeners = Arc::clone(registry);
    state.tcp_listener_count = Arc::clone(quota);
    state
}

fn bound_principal(state: &HostState, rep: u32) -> astrid_core::PrincipalId {
    state
        .resource_table
        .get::<TcpListenerSlot>(&Resource::new_borrow(rep))
        .expect("listener slot")
        .binding
        .principal()
        .clone()
}

/// A run-loop worker that binds a sibling's port while a peer's event is live
/// joins the socket but not its authority. The peer cannot accept from the
/// socket the owner declared; the owner still can.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shared_socket_stays_bound_to_the_caller_that_declared_the_port() {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("port probe");
    let port = probe.local_addr().expect("probe address").port();
    drop(probe);

    let registry = HostState::new_shared_listeners();
    let quota = Arc::new(AtomicUsize::new(0));
    let audit = Arc::new(AcceptAudit::default());
    let alice = astrid_core::PrincipalId::new("alice").expect("alice");
    let bob = astrid_core::PrincipalId::new("bob").expect("bob");

    let mut owner = shared_store("alice", &registry, &quota, Arc::clone(&audit));
    let owner_listener = owner
        .bind_tcp("127.0.0.1".into(), port)
        .expect("owner binds");
    let owner_rep = owner_listener.rep();
    let addr = listener_parts(&owner, owner_rep).1;

    let mut peer_worker = shared_store("bob", &registry, &quota, Arc::clone(&audit));
    let peer_listener = peer_worker
        .bind_tcp("127.0.0.1".into(), port)
        .expect("the sibling joins the declared socket");
    let peer_rep = peer_listener.rep();
    assert_eq!(bound_principal(&peer_worker, peer_rep), alice);
    assert_eq!(registry.len(), 1, "one socket serves both slots");
    assert_eq!(
        quota.load(Ordering::Acquire),
        1,
        "one socket is charged once"
    );

    let client = tokio::net::TcpStream::connect(addr)
        .await
        .expect("client connect");
    assert!(matches!(
        HostTcpListener::accept(&mut peer_worker, Resource::new_borrow(peer_rep)),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(
        HostTcpListener::subscribe_readiness(&mut peer_worker, Resource::new_borrow(peer_rep))
            .is_err(),
        "the peer subscribed to readiness on the owner's socket"
    );
    let refusals = audit.refusals();
    assert_eq!(
        refusals
            .iter()
            .map(|(principal, _)| principal.clone())
            .collect::<Vec<_>>(),
        [bob.clone(), bob.clone()],
        "the peer's refusals are audited under the peer: {refusals:?}"
    );
    assert!(
        refusals
            .iter()
            .all(|(_, reason)| reason == "listener is bound to another caller"),
        "unexpected refusal reasons: {refusals:?}"
    );

    let pollable =
        HostTcpListener::subscribe_readiness(&mut owner, Resource::new_borrow(owner_rep))
            .expect("the owner subscribes to its own socket");
    drive_host_pollable(&mut owner, owner_rep, pollable.rep());
    HostTcpListener::accept(&mut owner, Resource::new_borrow(owner_rep))
        .expect("the owner accepts the connection the peer left queued");
    drop(client);

    drop(peer_worker);
    assert_eq!(registry.len(), 1, "the owner's slot keeps the socket");
    drop(owner);
    assert!(registry.is_empty(), "the last slot closed the socket");
    assert_eq!(quota.load(Ordering::Acquire), 0);
}
