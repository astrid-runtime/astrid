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
use crate::engine::wasm::bindings::astrid::io::poll::Host as PollHost;
use crate::engine::wasm::bindings::astrid::net::host::{
    ErrorCode, Host as _, HostTcpListener, TcpListener,
};
use crate::engine::wasm::host_state::HostState;
use crate::engine::wasm::test_fixtures::{minimal_host_state, register_stream_caller};

#[derive(Default)]
struct AcceptAudit {
    allowed: Mutex<usize>,
    refusals: Mutex<usize>,
}

impl HostAuditSink for AcceptAudit {
    fn record(
        &self,
        _principal: &astrid_core::PrincipalId,
        event: HostAuditEvent<'_>,
        outcome: HostAuditOutcome<'_>,
    ) {
        let HostAuditEvent::NetAccept { .. } = event else {
            return;
        };
        match outcome {
            HostAuditOutcome::Allowed => {
                *self
                    .allowed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
            },
            HostAuditOutcome::Denied(_) => {
                *self
                    .refusals
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
            },
            _ => {},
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
            *self
                .refusals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

struct Prepared {
    state: HostState,
    listener: Resource<TcpListener>,
    rep: u32,
    audit: Arc<AcceptAudit>,
    client: Option<tokio::net::TcpStream>,
    raw: Arc<tokio::net::TcpListener>,
    key: astrid_core::profile::DeviceKeyId,
    principal: astrid_core::PrincipalId,
    _home: tempfile::TempDir,
}

async fn prepare() -> Prepared {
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
    let client = tokio::net::TcpStream::connect(raw.local_addr().expect("listener address"))
        .await
        .expect("queue connection");
    Prepared {
        state,
        listener,
        rep,
        audit,
        client: Some(client),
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

async fn connection_still_queued(prepared: &mut Prepared) {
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

fn pending_published(state: &HostState, rep: u32) -> bool {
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
