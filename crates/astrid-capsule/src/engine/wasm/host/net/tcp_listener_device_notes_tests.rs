//! Readiness notes that must not outlive a completed accept.
//!
//! A later subscription in the same poll, and a quota close that never
//! reserved a socket, must not be audited as an unaccepted retirement.

use std::sync::atomic::Ordering;

use wasmtime::component::Resource;

use super::MAX_ACTIVE_STREAMS;
use super::tcp_listener_device_tests::{PARK_BOUND, pending_published, prepare};
use crate::engine::wasm::bindings::astrid::io::poll::{
    ErrorCode as PollErrorCode, Host as PollHost,
};
use crate::engine::wasm::bindings::astrid::net::host::HostTcpListener;
use crate::engine::wasm::host_state::PollCallerStamp;

fn signal_device_retirement(
    sessions: astrid_core::profile::device_sessions::DeviceSessions,
    principal: astrid_core::PrincipalId,
    key: astrid_core::profile::DeviceKeyId,
) {
    let mut retire = std::pin::pin!(sessions.retire(&principal, &key));
    let waker = std::task::Waker::noop();
    let mut context = std::task::Context::from_waker(waker);
    match std::future::Future::poll(retire.as_mut(), &mut context) {
        std::task::Poll::Ready(result) => result.expect("retire device"),
        std::task::Poll::Pending => {},
    }
}

fn arm_retirement_after_reserved(prepared: &mut super::tcp_listener_device_tests::Prepared) {
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    let stamp = std::sync::Arc::clone(&prepared.state.poll_caller);
    PollCallerStamp::arm_after_reserved(&prepared.state.poll_caller, move || {
        signal_device_retirement(sessions.clone(), principal.clone(), key.clone());
        PollCallerStamp::retire_live(&stamp);
    });
}

/// Two readiness subscriptions, one queued client, retirement after reserve.
///
/// The lower subscription reserves the socket and drops the open note. The
/// higher one then sees a retired caller. That must not record `unaccepted`
/// for the socket the slot still holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_subscription_does_not_deny_a_reserved_socket() {
    let mut prepared = prepare().await;
    let listener_rep = prepared.rep;
    let mut reps = Vec::new();
    for _ in 0..2 {
        reps.push(
            HostTcpListener::subscribe_readiness(
                &mut prepared.state,
                Resource::new_borrow(listener_rep),
            )
            .expect("readiness")
            .rep(),
        );
    }
    assert!(reps[0] < reps[1], "lower subscription is not visited first");
    arm_retirement_after_reserved(&mut prepared);
    let mut state = prepared.state;
    let call = tokio::spawn(async move {
        let resources = reps.into_iter().map(Resource::new_borrow).collect();
        let result = tokio::task::block_in_place(|| PollHost::poll(&mut state, resources));
        (state, result)
    });
    let (state, result) = tokio::time::timeout(PARK_BOUND, call)
        .await
        .expect("second subscription did not finish")
        .expect("poll task");
    assert!(
        matches!(result, Err(PollErrorCode::Unknown(ref message)) if message == "caller device is not current"),
        "retirement after reserve returned {result:?}"
    );
    assert!(
        pending_published(&state, listener_rep),
        "the reserved socket was dropped"
    );
    assert_eq!(
        prepared.audit.endpoint_denials(),
        Vec::<(String, String, String)>::new(),
        "held socket was audited as a retirement denial"
    );
    tokio::time::timeout(
        PARK_BOUND,
        state
            .device_sessions
            .retire(&prepared.principal, &prepared.key),
    )
    .await
    .expect("retire did not finish after the poll dropped the session")
    .expect("retire device");
    let _ = prepared.listener;
}

/// Quota closes the accepted socket and leaves the slot empty.
///
/// The peer was still accepted. A retirement in the same poll must not record
/// it as `unaccepted`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quota_closed_accept_is_not_a_retirement_denial() {
    let mut prepared = prepare().await;
    prepared
        .state
        .capsule_net_stream_count
        .store(MAX_ACTIVE_STREAMS, Ordering::Release);
    let pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.rep),
    )
    .expect("readiness");
    arm_retirement_after_reserved(&mut prepared);
    let poll_rep = pollable.rep();
    let listener_rep = prepared.rep;
    let mut state = prepared.state;
    let call = tokio::spawn(async move {
        let result = tokio::task::block_in_place(|| {
            PollHost::poll(&mut state, vec![Resource::new_borrow(poll_rep)])
        });
        (state, result)
    });
    let (state, result) = tokio::time::timeout(PARK_BOUND, call)
        .await
        .expect("quota-closed readiness did not finish")
        .expect("poll task");
    assert!(
        matches!(result, Err(PollErrorCode::Unknown(ref message)) if message == "caller device is not current"),
        "retirement after a quota close returned {result:?}"
    );
    assert!(
        !pending_published(&state, listener_rep),
        "quota close reserved a socket"
    );
    assert_eq!(
        state.capsule_net_stream_count.load(Ordering::Acquire),
        MAX_ACTIVE_STREAMS,
        "quota close charged another stream"
    );
    assert_eq!(
        prepared.audit.endpoint_denials(),
        Vec::<(String, String, String)>::new(),
        "quota-closed accept was audited as unaccepted"
    );
    tokio::time::timeout(
        PARK_BOUND,
        state
            .device_sessions
            .retire(&prepared.principal, &prepared.key),
    )
    .await
    .expect("retire did not finish after the poll dropped the session")
    .expect("retire device");
    let _ = (prepared.listener, prepared.client, pollable);
}
