//! Readiness admission for a preserved TCP listener slot.
//!
//! `astrid:io/poll` drives the listener pollable. The effect that matters is
//! an accepted socket, a reserved stream, and an accept audit — not the
//! readiness bool. These cases are the fail-closed contract for a caller who
//! did not bind, a restarted runtime generation, and a retired principal.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wasmtime::component::Resource;

use super::{PendingTcpConnection, TcpListenerSlot};
use crate::audit_sink::{HostAuditEvent, HostAuditOutcome, HostAuditSink};
use crate::engine::wasm::bindings::astrid::io::poll::{HostPollable, Pollable};
use crate::engine::wasm::bindings::astrid::net::host::{
    ErrorCode, Host as _, HostTcpListener, TcpListener,
};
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
    still_queued: bool,
}

#[derive(Default)]
struct AcceptAudit {
    principals: Mutex<Vec<astrid_core::PrincipalId>>,
}

impl HostAuditSink for AcceptAudit {
    fn record(
        &self,
        principal: &astrid_core::PrincipalId,
        event: HostAuditEvent<'_>,
        _outcome: HostAuditOutcome<'_>,
    ) {
        if matches!(event, HostAuditEvent::NetAccept { .. }) {
            self.principals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(principal.clone());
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
    let token = {
        let mut map = state
            .principal_cancel_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.entry(principal.clone())
            .or_insert_with(|| state.cancel_token.child_token())
            .clone()
    };
    token.cancel();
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
    let client = tokio::net::TcpStream::connect(addr)
        .await
        .expect("client connect");
    PreparedListener {
        state,
        listener_rep,
        listener,
        audit,
        client: Some(client),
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
    let client = prepared.client.take().expect("queued client");
    let still_queued = connection_still_queued(client, Arc::clone(&prepared.raw)).await;
    ReadinessEffect {
        pending,
        quota,
        local_quota,
        audits,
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
    drive_host_pollable(&mut prepared.state, prepared.listener_rep, poll_rep);
    measure(&mut prepared).await
}

fn assert_no_accept_effect(effect: ReadinessEffect) {
    assert!(
        !effect.pending
            && effect.quota == 0
            && effect.local_quota == 0
            && effect.audits == 0
            && effect.still_queued,
        "readiness performed an accept effect: {effect:?}"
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
    measure(&mut prepared).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shifted_caller_accept_and_poll_accept_do_not_accept() {
    for shift in [
        AdmissionShift::ForeignCaller,
        AdmissionShift::NextGeneration,
        AdmissionShift::RetiredPrincipal,
    ] {
        assert_no_accept_effect(direct_listener_effect(shift, false).await);
        assert_no_accept_effect(direct_listener_effect(shift, true).await);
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
        let result = HostTcpListener::subscribe_readiness(
            &mut prepared.state,
            Resource::new_borrow(prepared.listener_rep),
        );
        assert!(result.is_err(), "subscribe was admitted after {shift:?}");
    }
}
