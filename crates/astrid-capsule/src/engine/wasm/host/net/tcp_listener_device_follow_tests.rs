//! Regressions that sit beside the listener device-registration checks.
//!
//! A caller refused because the listener is bound to someone else must not
//! drop the connection that caller reserved. The reservation belongs to the
//! bound caller, who can still take it.

use std::sync::Arc;

use wasmtime::component::Resource;

use super::TcpListenerSlot;
use super::tcp_listener_device_tests::{
    PARK_BOUND, pending_published, prepare, prepare_idle, reserve_queued,
};
use crate::engine::wasm::bindings::astrid::io::poll::{HostPollable, Pollable};
use crate::engine::wasm::bindings::astrid::net::host::{ErrorCode, HostTcpListener};
use crate::engine::wasm::host_state::PollCallerStamp;

async fn refused_caller_keeps_reserved_socket(poll: bool) {
    let mut prepared = prepare().await;
    reserve_queued(&mut prepared.state, prepared.rep);
    let owner = prepared.state.caller_context.clone().expect("bound caller");
    let foreign = astrid_core::PrincipalId::new("other-listener").expect("principal");
    prepared.state.caller_context = Some(
        astrid_events::ipc::IpcMessage::new(
            astrid_events::ipc::Topic::from_raw("net.v1.accept"),
            astrid_events::ipc::IpcPayload::RawJson(serde_json::json!({})),
            uuid::Uuid::new_v4(),
        )
        .with_principal(foreign.to_string()),
    );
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
        "foreign caller was not refused: {result:?}"
    );
    assert!(
        pending_published(&prepared.state, rep),
        "refused caller dropped the bound caller's reserved connection"
    );
    prepared.state.caller_context = Some(owner);
    let accepted = tokio::task::block_in_place(|| {
        HostTcpListener::accept(&mut prepared.state, Resource::new_borrow(rep))
    });
    assert!(
        accepted.is_ok(),
        "bound caller could not take the reserved connection: {accepted:?}"
    );
    let _ = prepared.listener;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_accept_keeps_the_bound_callers_reservation() {
    refused_caller_keeps_reserved_socket(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_poll_accept_keeps_the_bound_callers_reservation() {
    refused_caller_keeps_reserved_socket(true).await;
}

fn install_foreign_caller(
    state: &mut crate::engine::wasm::host_state::HostState,
) -> (astrid_core::PrincipalId, astrid_core::profile::DeviceKeyId) {
    use astrid_core::profile::{AuthMethod, DeviceKey, DeviceKeyId, DeviceScope, PrincipalProfile};
    let home = state
        .profile_cache
        .as_ref()
        .expect("profile cache")
        .home()
        .clone();
    let principal = astrid_core::PrincipalId::new("foreign-listener").expect("principal");
    let key = DeviceKey::new("b".repeat(64), DeviceScope::Full, None, 0);
    let key_id = DeviceKeyId::new(key.key_id.clone()).expect("foreign key");
    let mut profile = PrincipalProfile::default();
    profile.auth.methods.push(AuthMethod::Keypair);
    profile.add_device(key.clone());
    profile
        .save(&home, &principal)
        .expect("save foreign profile");
    let mut message = state.caller_context.clone().expect("owner caller");
    message.principal = Some(principal.to_string());
    message.device_key_id = Some(key.key_id);
    message.device_registration_id = key.registration_id.map(uuid::Uuid::from);
    state.caller_context = Some(message);
    (principal, key_id)
}

fn denied_accept(
    prepared: &mut super::tcp_listener_device_tests::Prepared,
) -> Vec<(String, String)> {
    let rep = prepared.rep;
    let result = tokio::task::block_in_place(|| {
        HostTcpListener::accept(&mut prepared.state, Resource::new_borrow(rep))
    });
    assert!(
        matches!(result, Err(ErrorCode::CapabilityDenied)),
        "device denial returned {result:?}"
    );
    prepared.audit.denials()
}

fn unaccepted(reason: &str) -> (String, String) {
    ("unaccepted".to_string(), reason.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nil_registration_denial_cause_is_not_current() {
    let mut prepared = prepare_idle().await;
    prepared
        .state
        .caller_context
        .as_mut()
        .expect("caller")
        .device_registration_id = None;
    assert_eq!(
        denied_accept(&mut prepared),
        vec![unaccepted("listener caller device is not current")]
    );
    let _ = prepared.listener;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_cache_denial_cause_is_unavailable() {
    let mut prepared = prepare_idle().await;
    prepared.state.profile_cache = None;
    assert_eq!(
        denied_accept(&mut prepared),
        vec![unaccepted("listener device registration is unavailable")]
    );
    let _ = prepared.listener;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_key_denial_cause_is_malformed() {
    let mut prepared = prepare_idle().await;
    prepared
        .state
        .caller_context
        .as_mut()
        .expect("caller")
        .device_key_id = Some("not-a-key".to_string());
    assert_eq!(
        denied_accept(&mut prepared),
        vec![unaccepted("listener caller device identity is malformed")]
    );
    let _ = prepared.listener;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreign_poll_releases_the_session_before_the_park() {
    let mut prepared = prepare_idle().await;
    let pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.rep),
    )
    .expect("owner subscribes while the device is current");
    let poll_rep = pollable.rep();
    let (foreign, foreign_key) = install_foreign_caller(&mut prepared.state);
    let bound = prepared
        .state
        .begin_device_operation()
        .expect("foreign profile binds");
    assert!(
        bound.is_some(),
        "foreign caller has no live session, so retire would not wait"
    );
    drop(bound);
    let parked = Arc::new(tokio::sync::Notify::new());
    let stamp = std::sync::Arc::clone(&prepared.state.poll_caller);
    PollCallerStamp::arm_park_notice(&prepared.state.poll_caller, Arc::clone(&parked));
    let cancel = {
        let slot = prepared
            .state
            .resource_table
            .get::<TcpListenerSlot>(&Resource::new_borrow(prepared.rep))
            .expect("listener slot");
        slot.cancel_token.clone()
    };
    let sessions = prepared.state.device_sessions.clone();
    let mut state = prepared.state;
    let call = tokio::spawn(async move {
        tokio::task::block_in_place(|| {
            HostPollable::block(&mut state, Resource::<Pollable>::new_borrow(poll_rep))
        })
    });
    tokio::time::timeout(PARK_BOUND, parked.notified())
        .await
        .expect("foreign poll did not reach the pre-accept park");
    assert!(
        !PollCallerStamp::holds_live_session(&stamp),
        "pre-accept park still holds the device session"
    );
    let retired = tokio::time::timeout(PARK_BOUND, sessions.retire(&foreign, &foreign_key)).await;
    cancel.cancel();
    let _ended = tokio::time::timeout(PARK_BOUND, call)
        .await
        .expect("parked poll did not finish after cancel")
        .expect("poll task");
    retired
        .expect("retire did not finish while a foreign caller was parked on the listener")
        .expect("retire device");
    let _ = (prepared.listener, pollable);
}
