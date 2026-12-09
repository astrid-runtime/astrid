//! A replaced device registration must not finish a TCP listener effect.
//!
//! Principal and generation still match, so `refusal` returns `None`. The
//! effect is admitted only when the registration captured on the live caller
//! is still the active one. `Ok(None)` callers are covered by the principal
//! admission tests. A second live device is covered separately.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wasmtime::component::Resource;

use super::TcpListenerSlot;
use crate::audit_sink::{HostAuditEvent, HostAuditOutcome, HostAuditSink};
use crate::engine::wasm::bindings::astrid::io::poll::{
    ErrorCode as PollErrorCode, Host as PollHost, HostPollable, Pollable,
};
use crate::engine::wasm::bindings::astrid::net::host::{
    ErrorCode, Host as _, HostTcpListener, TcpListener,
};
use crate::engine::wasm::host_state::HostState;
use crate::engine::wasm::test_fixtures::{minimal_host_state, register_stream_caller};

#[derive(Default)]
pub(super) struct AcceptAudit {
    allowed: Mutex<usize>,
    /// Local endpoint, peer, and reason.
    refusals: Mutex<Vec<(String, String, String)>>,
    /// Peer and reason of each `NetAccept` failure.
    pub(super) failures: Mutex<Vec<(String, String)>>,
}

impl HostAuditSink for AcceptAudit {
    fn record(
        &self,
        _principal: &astrid_core::PrincipalId,
        event: HostAuditEvent<'_>,
        outcome: HostAuditOutcome<'_>,
    ) {
        let HostAuditEvent::NetAccept {
            local_addr,
            peer_addr,
        } = event
        else {
            return;
        };
        match outcome {
            HostAuditOutcome::Allowed => {
                *self
                    .allowed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
            },
            HostAuditOutcome::Denied(reason) => self
                .refusals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((
                    local_addr.to_owned(),
                    peer_addr.to_owned(),
                    reason.to_owned(),
                )),
            HostAuditOutcome::Failed(reason) => self
                .failures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((peer_addr.to_owned(), reason.to_owned())),
        }
    }
}

impl AcceptAudit {
    fn counts(&self) -> (usize, usize) {
        (
            *self
                .allowed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            self.refusals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
        )
    }

    /// Local endpoint, peer, and reason of each `NetAccept` denial, in record order.
    pub(super) fn endpoint_denials(&self) -> Vec<(String, String, String)> {
        self.refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Peer and reason of each `NetAccept` denial, in record order.
    pub(super) fn denials(&self) -> Vec<(String, String)> {
        self.endpoint_denials()
            .into_iter()
            .map(|(_, peer, reason)| (peer, reason))
            .collect()
    }
}

pub(super) struct Prepared {
    pub(super) state: HostState,
    pub(super) listener: Resource<TcpListener>,
    pub(super) rep: u32,
    pub(super) audit: Arc<AcceptAudit>,
    pub(super) client: Option<tokio::net::TcpStream>,
    pub(super) raw: Arc<tokio::net::TcpListener>,
    pub(super) key: astrid_core::profile::DeviceKeyId,
    pub(super) principal: astrid_core::PrincipalId,
    pub(super) _home: tempfile::TempDir,
}

pub(super) async fn prepare() -> Prepared {
    open_prepared(true).await
}

pub(super) async fn prepare_idle() -> Prepared {
    open_prepared(false).await
}

async fn open_prepared(queue_peer: bool) -> Prepared {
    let home = tempfile::tempdir().expect("device profile home");
    let audit = Arc::new(AcceptAudit::default());
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.system_runtime = true;
    state.runtime_generation = Some(7);
    state.audit_sink = Some(audit.clone());
    let principal = astrid_core::PrincipalId::new("listener-device").expect("principal");
    state.principal = principal.clone();
    let key = register_stream_caller(&mut state, home.path());
    let listener = state
        .bind_tcp("127.0.0.1".into(), 0)
        .expect("loopback bind");
    let rep = listener.rep();
    let raw = {
        let slot = state
            .resource_table
            .get::<TcpListenerSlot>(&Resource::new_borrow(rep))
            .expect("listener slot");
        Arc::clone(&slot.listener)
    };
    let client = if queue_peer {
        Some(
            tokio::net::TcpStream::connect(raw.local_addr().expect("listener address"))
                .await
                .expect("queue connection"),
        )
    } else {
        None
    };
    Prepared {
        state,
        listener,
        rep,
        audit,
        client,
        raw,
        key,
        principal,
        _home: home,
    }
}

fn refusal_is_none(state: &HostState, rep: u32) {
    let slot = state
        .resource_table
        .get::<TcpListenerSlot>(&Resource::new_borrow(rep))
        .expect("listener slot");
    assert!(
        slot.binding
            .refusal(&state.effective_principal(), state.runtime_generation)
            .is_none(),
        "principal and generation still match"
    );
}

fn replace_registration(state: &mut HostState) {
    state
        .caller_context
        .as_mut()
        .expect("signed caller")
        .device_registration_id = Some(uuid::Uuid::nil());
}

fn assert_key_still_paired(prepared: &Prepared) {
    let profile = prepared
        .state
        .profile_cache
        .as_ref()
        .expect("profile cache")
        .resolve(&prepared.principal)
        .expect("profile");
    assert!(
        profile.active_device(&prepared.key).is_some(),
        "the fingerprint stays paired"
    );
}

fn assert_no_reservation(prepared: &Prepared) {
    assert_eq!(
        prepared
            .state
            .capsule_net_stream_count
            .load(std::sync::atomic::Ordering::Acquire),
        0
    );
    assert_eq!(
        prepared
            .state
            .local_net_stream_count
            .load(std::sync::atomic::Ordering::Acquire),
        0
    );
    assert_eq!(prepared.audit.counts(), (0, 0));
}

pub(super) async fn connection_still_queued(prepared: &mut Prepared) {
    let mut client = prepared.client.take().expect("queued client");
    let accepted =
        tokio::time::timeout(std::time::Duration::from_millis(500), prepared.raw.accept()).await;
    let Ok(Ok((mut server, _))) = accepted else {
        panic!("stale registration took the queued connection off the listener");
    };
    client.write_all(&[0xA5]).await.expect("write queued byte");
    let mut buf = [0u8; 1];
    server.read_exact(&mut buf).await.expect("read queued byte");
    assert_eq!(buf, [0xA5]);
}

struct ReadyNow;

#[async_trait::async_trait]
impl wasmtime_wasi::p2::Pollable for ReadyNow {
    async fn ready(&mut self) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_registration_readiness_stays_pending() {
    let mut prepared = prepare().await;
    let pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.rep),
    )
    .expect("registration is still current at subscribe");
    replace_registration(&mut prepared.state);
    refusal_is_none(&prepared.state, prepared.rep);
    let ready_resource = prepared
        .state
        .resource_table
        .push(ReadyNow)
        .expect("ready pollable");
    let ready_pollable =
        wasmtime_wasi::p2::subscribe(&mut prepared.state.resource_table, ready_resource)
            .expect("ready subscription");
    let listener_rep = pollable.rep();
    let ready_rep = ready_pollable.rep();
    let indices = tokio::task::block_in_place(|| {
        PollHost::poll(
            &mut prepared.state,
            vec![
                Resource::new_borrow(listener_rep),
                Resource::new_borrow(ready_rep),
            ],
        )
    })
    .expect("astrid:io/poll");
    assert!(
        !indices.contains(&0) && indices.contains(&1),
        "stale registration completed readiness even though refusal is None: {indices:?}"
    );
    assert!(
        !pending_published(&prepared.state, prepared.rep),
        "stale registration published a socket"
    );
    assert_no_reservation(&prepared);
    assert_key_still_paired(&prepared);
    connection_still_queued(&mut prepared).await;
    let _ = prepared.listener;
}

pub(super) fn pending_published(state: &HostState, rep: u32) -> bool {
    let slot = state
        .resource_table
        .get::<TcpListenerSlot>(&Resource::new_borrow(rep))
        .expect("listener slot");
    slot.pending
        .connection
        .try_lock()
        .expect("pending slot is idle")
        .is_some()
}

async fn stale_registration_direct(poll: bool) {
    let mut prepared = prepare().await;
    replace_registration(&mut prepared.state);
    refusal_is_none(&prepared.state, prepared.rep);
    let result = if poll {
        HostTcpListener::poll_accept(&mut prepared.state, Resource::new_borrow(prepared.rep), 0)
    } else {
        HostTcpListener::accept(&mut prepared.state, Resource::new_borrow(prepared.rep)).map(Some)
    };
    assert!(
        matches!(result, Err(ErrorCode::CapabilityDenied)),
        "stale registration was admitted even though refusal is None: {result:?}"
    );
    assert_eq!(
        prepared.audit.counts(),
        (0, 1),
        "listener denial must be audited exactly once"
    );
    assert_no_reservation_counts(&prepared);
    assert_key_still_paired(&prepared);
    connection_still_queued(&mut prepared).await;
    let _ = prepared.listener;
}

fn assert_no_reservation_counts(prepared: &Prepared) {
    assert_eq!(
        prepared
            .state
            .capsule_net_stream_count
            .load(std::sync::atomic::Ordering::Acquire),
        0
    );
    assert_eq!(
        prepared
            .state
            .local_net_stream_count
            .load(std::sync::atomic::Ordering::Acquire),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_registration_accept_is_denied() {
    stale_registration_direct(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_registration_poll_accept_is_denied() {
    stale_registration_direct(true).await;
}

fn install_second_device(state: &mut HostState) -> (String, uuid::Uuid) {
    use astrid_core::profile::{DeviceKey, DeviceScope, PrincipalProfile};
    let home = state
        .profile_cache
        .as_ref()
        .expect("profile cache")
        .home()
        .clone();
    let principal = state.effective_principal();
    let mut profile = PrincipalProfile::load_required(&home, &principal).expect("profile");
    let key = DeviceKey::new("b".repeat(64), DeviceScope::Full, None, 0);
    let key_id = key.key_id.clone();
    let registration = uuid::Uuid::from(key.registration_id.expect("registration"));
    profile.add_device(key);
    profile.save(&home, &principal).expect("save second device");
    state.profile_cache = Some(std::sync::Arc::new(
        crate::profile_cache::PrincipalProfileCache::with_home(home),
    ));
    (key_id, registration)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_live_device_completes_listener_effects() {
    let mut prepared = prepare().await;
    let bound = prepared
        .state
        .caller_context
        .as_ref()
        .expect("binder")
        .device_registration_id;
    let (key_id, registration) = install_second_device(&mut prepared.state);
    assert_ne!(
        Some(registration),
        bound,
        "the second device must not reuse the registration captured at bind"
    );
    {
        let message = prepared.state.caller_context.as_mut().expect("caller");
        message.device_key_id = Some(key_id);
        message.device_registration_id = Some(registration);
    }
    refusal_is_none(&prepared.state, prepared.rep);

    let accepted = tokio::task::block_in_place(|| {
        HostTcpListener::accept(&mut prepared.state, Resource::new_borrow(prepared.rep))
    });
    assert!(
        accepted.is_ok(),
        "second live device was refused on accept: {accepted:?}"
    );
    assert_eq!(prepared.audit.counts(), (1, 0));
    assert_eq!(
        prepared
            .state
            .capsule_net_stream_count
            .load(std::sync::atomic::Ordering::Acquire),
        1
    );

    let _next = tokio::net::TcpStream::connect(prepared.raw.local_addr().expect("address"))
        .await
        .expect("queue a second connection");
    let pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.rep),
    )
    .expect("second device subscribes");
    let listener_rep = pollable.rep();
    let ready_resource = prepared
        .state
        .resource_table
        .push(ReadyNow)
        .expect("ready pollable");
    let ready_pollable =
        wasmtime_wasi::p2::subscribe(&mut prepared.state.resource_table, ready_resource)
            .expect("ready subscription");
    let ready_rep = ready_pollable.rep();
    let indices = tokio::task::block_in_place(|| {
        PollHost::poll(
            &mut prepared.state,
            vec![
                Resource::new_borrow(listener_rep),
                Resource::new_borrow(ready_rep),
            ],
        )
    })
    .expect("astrid:io/poll");
    assert!(
        indices.contains(&0),
        "second live device readiness stayed pending: {indices:?}"
    );
    assert!(pending_published(&prepared.state, prepared.rep));
    let _ = (prepared.listener, pollable);
}

pub(super) const PARK_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Clone, Copy)]
enum ParkedDirect {
    Accept,
    PollAccept,
}

pub(super) fn arm_gate(state: &mut HostState, rep: u32) -> Arc<super::tcp_listener::AcceptGate> {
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

fn assert_streams_idle(state: &HostState) {
    assert_eq!(
        state
            .capsule_net_stream_count
            .load(std::sync::atomic::Ordering::Acquire),
        0,
        "capsule stream quota was left reserved"
    );
    assert_eq!(
        state
            .local_net_stream_count
            .load(std::sync::atomic::Ordering::Acquire),
        0,
        "local stream quota was left reserved"
    );
    assert_eq!(state.net_stream_count, 0, "a denied listener took a stream");
}

async fn assert_peer_closed(mut client: tokio::net::TcpStream) {
    let mut buf = [0u8; 1];
    let read =
        tokio::time::timeout(std::time::Duration::from_millis(500), client.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "denied accept kept the socket open: {read:?}"
    );
}

fn replace_saved_registration(
    cache: &crate::profile_cache::PrincipalProfileCache,
    principal: &astrid_core::PrincipalId,
    captured: uuid::Uuid,
) {
    use astrid_core::profile::{DeviceKey, DeviceScope, PrincipalProfile};
    let home = cache.home().clone();
    let mut profile = PrincipalProfile::load_required(&home, principal).expect("profile");
    let fresh = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
    let stored = uuid::Uuid::from(fresh.registration_id.expect("registration"));
    assert_ne!(
        stored, captured,
        "replacement reused the captured registration"
    );
    assert_eq!(
        fresh.key_id,
        profile
            .auth
            .public_keys
            .first()
            .expect("paired device")
            .key_id,
        "replacement changed the fingerprint"
    );
    profile.auth.public_keys = vec![fresh];
    profile
        .save(&home, principal)
        .expect("save replaced registration");
    cache.invalidate(principal);
}

fn captured_registration(state: &HostState) -> uuid::Uuid {
    state
        .caller_context
        .as_ref()
        .expect("signed caller")
        .device_registration_id
        .expect("captured registration")
}

async fn finish_parked<T>(
    gate: &super::tcp_listener::AcceptGate,
    retire: impl std::future::Future<Output = ()> + Send + 'static,
    call: tokio::task::JoinHandle<T>,
) -> T {
    tokio::time::timeout(PARK_BOUND, gate.wait_entered())
        .await
        .expect("parked listener call did not reach the pre-accept gate");
    gate.release();
    tokio::time::timeout(PARK_BOUND, gate.wait_parked())
        .await
        .expect("parked listener call did not reach the accept");
    let retired = tokio::spawn(retire);
    let (retired, call) = tokio::time::timeout(PARK_BOUND, async { tokio::join!(retired, call) })
        .await
        .expect("device retirement and the parked listener call did not both finish");
    retired.expect("retire task");
    call.expect("listener task")
}

async fn retirement_ends_parked_direct(kind: ParkedDirect) {
    let mut prepared = prepare_idle().await;
    let gate = arm_gate(&mut prepared.state, prepared.rep);
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    let rep = prepared.rep;
    let mut state = prepared.state;
    let call = tokio::spawn(async move {
        let result = tokio::task::block_in_place(|| match kind {
            ParkedDirect::Accept => {
                HostTcpListener::accept(&mut state, Resource::new_borrow(rep)).map(Some)
            },
            ParkedDirect::PollAccept => {
                HostTcpListener::poll_accept(&mut state, Resource::new_borrow(rep), 60_000)
            },
        });
        (state, result)
    });
    let (state, result) = finish_parked(
        &gate,
        async move {
            sessions
                .retire(&principal, &key)
                .await
                .expect("retire device");
        },
        call,
    )
    .await;
    assert!(
        matches!(result, Err(ErrorCode::CapabilityDenied)),
        "parked listener call returned {result:?}, expected capability-denied"
    );
    assert!(
        !pending_published(&state, rep),
        "retirement published a socket"
    );
    assert_streams_idle(&state);
    assert_eq!(
        prepared.audit.counts(),
        (0, 1),
        "retirement must record exactly one denial"
    );
    prepared.state = state;
    assert_key_still_paired(&prepared);
    let _ = prepared.listener;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_ends_parked_accept() {
    retirement_ends_parked_direct(ParkedDirect::Accept).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_ends_parked_poll_accept() {
    retirement_ends_parked_direct(ParkedDirect::PollAccept).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_ends_parked_io_poll() {
    let mut prepared = prepare_idle().await;
    let gate = arm_gate(&mut prepared.state, prepared.rep);
    let pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.rep),
    )
    .expect("registration is current at subscribe");
    let poll_rep = pollable.rep();
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    let rep = prepared.rep;
    let mut state = prepared.state;
    let call = tokio::spawn(async move {
        let result = tokio::task::block_in_place(|| {
            HostPollable::block(&mut state, Resource::<Pollable>::new_borrow(poll_rep))
        });
        (state, result)
    });
    let (state, result) = finish_parked(
        &gate,
        async move {
            sessions
                .retire(&principal, &key)
                .await
                .expect("retire device");
        },
        call,
    )
    .await;
    assert!(
        matches!(result, Err(PollErrorCode::Unknown(ref message)) if message == "caller device is not current"),
        "parked io poll returned {result:?}"
    );
    assert!(
        !pending_published(&state, rep),
        "retirement published a socket"
    );
    assert_streams_idle(&state);
    assert_eq!(
        prepared.audit.counts(),
        (0, 1),
        "retirement must record exactly one denial: {:?}",
        prepared.audit.denials()
    );
    assert_eq!(
        prepared.audit.denials(),
        vec![(
            "unaccepted".to_string(),
            "listener caller device is not current".to_string(),
        )],
        "readiness retirement recorded the wrong denial"
    );
    prepared.state = state;
    assert_key_still_paired(&prepared);
    let _ = (prepared.listener, pollable);
}

async fn registration_replaced_during_fresh(poll: bool) {
    let mut prepared = prepare().await;
    let gate = arm_gate(&mut prepared.state, prepared.rep);
    let cache = std::sync::Arc::clone(
        prepared
            .state
            .profile_cache
            .as_ref()
            .expect("profile cache"),
    );
    let principal = prepared.principal.clone();
    let captured = captured_registration(&prepared.state);
    let rep = prepared.rep;
    let mut state = prepared.state;
    let call = tokio::spawn(async move {
        let result = tokio::task::block_in_place(|| {
            if poll {
                HostTcpListener::poll_accept(&mut state, Resource::new_borrow(rep), 5_000)
            } else {
                HostTcpListener::accept(&mut state, Resource::new_borrow(rep)).map(Some)
            }
        });
        (state, result)
    });
    tokio::time::timeout(PARK_BOUND, gate.wait_entered())
        .await
        .expect("fresh accept did not reach the pre-accept gate");
    replace_saved_registration(&cache, &principal, captured);
    gate.release();
    let (state, result) = tokio::time::timeout(PARK_BOUND, call)
        .await
        .expect("registration replaced during accept did not finish")
        .expect("listener task");
    assert!(
        matches!(result, Err(ErrorCode::CapabilityDenied)),
        "replaced registration delivered a socket: {result:?}"
    );
    assert!(
        !pending_published(&state, rep),
        "replaced registration left a socket pending"
    );
    assert_streams_idle(&state);
    assert_eq!(
        prepared.audit.counts(),
        (0, 1),
        "replaced registration must record exactly one denial"
    );
    assert_peer_closed(prepared.client.take().expect("queued client")).await;
    prepared.state = state;
    assert_key_still_paired(&prepared);
    let _ = prepared.listener;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replaced_registration_during_accept_denies_once() {
    registration_replaced_during_fresh(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replaced_registration_during_poll_accept_denies_once() {
    registration_replaced_during_fresh(true).await;
}

pub(super) fn reserve_queued(state: &mut HostState, rep: u32) {
    let pollable = HostTcpListener::subscribe_readiness(state, Resource::new_borrow(rep))
        .expect("registration is current at subscribe");
    let listener_rep = pollable.rep();
    let indices = tokio::task::block_in_place(|| {
        PollHost::poll(state, vec![Resource::new_borrow(listener_rep)])
    })
    .expect("readiness poll");
    assert!(
        indices.contains(&0),
        "queued connection did not become ready: {indices:?}"
    );
    assert!(
        pending_published(state, rep),
        "readiness did not reserve the socket"
    );
    let _ = pollable;
}

async fn registration_replaced_during_delivery(poll: bool) {
    let mut prepared = prepare().await;
    reserve_queued(&mut prepared.state, prepared.rep);
    let gate = arm_delivery_gate(&mut prepared.state, prepared.rep);
    let cache = std::sync::Arc::clone(
        prepared
            .state
            .profile_cache
            .as_ref()
            .expect("profile cache"),
    );
    let principal = prepared.principal.clone();
    let captured = captured_registration(&prepared.state);
    let rep = prepared.rep;
    let mut state = prepared.state;
    let call = tokio::spawn(async move {
        let result = tokio::task::block_in_place(|| {
            if poll {
                HostTcpListener::poll_accept(&mut state, Resource::new_borrow(rep), 0)
            } else {
                HostTcpListener::accept(&mut state, Resource::new_borrow(rep)).map(Some)
            }
        });
        (state, result)
    });
    tokio::time::timeout(PARK_BOUND, gate.wait_entered())
        .await
        .expect("reserved delivery did not reach the recheck gate");
    replace_saved_registration(&cache, &principal, captured);
    gate.release();
    let (state, result) = tokio::time::timeout(PARK_BOUND, call)
        .await
        .expect("registration replaced during delivery did not finish")
        .expect("listener task");
    assert!(
        matches!(result, Err(ErrorCode::CapabilityDenied)),
        "replaced registration during delivery delivered a socket: {result:?}"
    );
    assert!(
        !pending_published(&state, rep),
        "delivery denial left the reserved socket pending"
    );
    assert_streams_idle(&state);
    assert_eq!(
        prepared.audit.counts().1,
        1,
        "delivery denial must be recorded exactly once: {:?}",
        prepared.audit.counts()
    );
    assert_peer_closed(prepared.client.take().expect("queued client")).await;
    prepared.state = state;
    assert_key_still_paired(&prepared);
    let _ = prepared.listener;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replaced_registration_during_reserved_accept_releases() {
    registration_replaced_during_delivery(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replaced_registration_during_reserved_poll_accept_releases() {
    registration_replaced_during_delivery(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_subscribe_readiness_denies_once() {
    let mut prepared = prepare().await;
    replace_registration(&mut prepared.state);
    let result = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.rep),
    );
    assert!(
        result.is_err(),
        "stale subscribe_readiness was admitted: {result:?}"
    );
    assert_eq!(
        prepared.audit.counts(),
        (0, 1),
        "stale subscribe must record exactly one denial"
    );
    let _ = prepared.listener;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_listener_poll_releases_device_session() {
    let mut prepared = prepare_idle().await;
    let preflight = prepared
        .state
        .begin_device_operation()
        .expect("fixture binds a device session");
    assert!(preflight.is_some(), "fixture did not take a device session");
    drop(preflight);
    let ready_resource = prepared
        .state
        .resource_table
        .push(ReadyNow)
        .expect("ready pollable");
    let ready_pollable =
        wasmtime_wasi::p2::subscribe(&mut prepared.state.resource_table, ready_resource)
            .expect("ready subscription");
    let indices = tokio::task::block_in_place(|| {
        PollHost::poll(
            &mut prepared.state,
            vec![Resource::new_borrow(ready_pollable.rep())],
        )
    })
    .expect("non-listener poll");
    assert_eq!(indices, vec![0]);
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    tokio::time::timeout(PARK_BOUND, sessions.retire(&principal, &key))
        .await
        .expect("retire did not finish after a non-listener poll returned")
        .expect("retire device");
    let _ = prepared.listener;
}

async fn denied_call_releases_reserved_socket(poll: bool) {
    let mut prepared = prepare().await;
    reserve_queued(&mut prepared.state, prepared.rep);
    let peer = prepared
        .client
        .as_ref()
        .expect("queued client")
        .local_addr()
        .expect("queued client address")
        .to_string();
    replace_registration(&mut prepared.state);
    let rep = prepared.rep;
    let result = tokio::task::block_in_place(|| {
        if poll {
            HostTcpListener::poll_accept(&mut prepared.state, Resource::new_borrow(rep), 0)
        } else {
            HostTcpListener::accept(&mut prepared.state, Resource::new_borrow(rep)).map(Some)
        }
    });
    assert!(
        matches!(result, Err(ErrorCode::CapabilityDenied)),
        "device denial returned {result:?}"
    );
    assert!(
        !pending_published(&prepared.state, rep),
        "denied accept left the reserved socket pending"
    );
    assert_streams_idle(&prepared.state);
    assert_eq!(
        prepared.audit.denials(),
        vec![(peer, "listener caller device is not current".to_string())],
        "device denial must name the discarded peer once"
    );
    let _ = prepared.listener;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denied_accept_releases_a_reserved_socket() {
    denied_call_releases_reserved_socket(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denied_poll_accept_releases_a_reserved_socket() {
    denied_call_releases_reserved_socket(true).await;
}

struct NeverReady {
    entered: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl wasmtime_wasi::p2::Pollable for NeverReady {
    async fn ready(&mut self) {
        self.entered.notify_one();
        std::future::pending::<()>().await;
    }
}

async fn retirement_ends_parked_non_listener(block: bool) {
    let mut prepared = prepare_idle().await;
    let entered = Arc::new(tokio::sync::Notify::new());
    let resource = prepared
        .state
        .resource_table
        .push(NeverReady {
            entered: Arc::clone(&entered),
        })
        .expect("never-ready pollable");
    let pollable = wasmtime_wasi::p2::subscribe(&mut prepared.state.resource_table, resource)
        .expect("never-ready subscription");
    let poll_rep = pollable.rep();
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    let mut state = prepared.state;
    let call = tokio::spawn(async move {
        tokio::task::block_in_place(|| {
            if block {
                HostPollable::block(&mut state, Resource::<Pollable>::new_borrow(poll_rep))
            } else {
                PollHost::poll(&mut state, vec![Resource::new_borrow(poll_rep)]).map(|_| ())
            }
        })
    });
    tokio::time::timeout(PARK_BOUND, entered.notified())
        .await
        .expect("non-listener poll did not park");
    let retired = tokio::spawn(async move {
        sessions
            .retire(&principal, &key)
            .await
            .expect("retire device");
    });
    let (retired, call) = tokio::time::timeout(PARK_BOUND, async { tokio::join!(retired, call) })
        .await
        .expect("device retirement and the parked non-listener poll did not both finish");
    retired.expect("retire task");
    let result = call.expect("poll task");
    assert!(
        matches!(result, Err(PollErrorCode::Unknown(ref message)) if message == "caller device is not current"),
        "parked non-listener poll returned {result:?}"
    );
    assert_eq!(
        prepared.audit.counts(),
        (0, 0),
        "a non-listener poll must not record a listener denial"
    );
    let _ = pollable;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_ends_parked_non_listener_poll() {
    retirement_ends_parked_non_listener(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_ends_parked_non_listener_block() {
    retirement_ends_parked_non_listener(true).await;
}
