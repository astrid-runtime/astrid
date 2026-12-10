//! Readiness notes that must not outlive a completed accept.
//!
//! A later subscription in the same poll, and a quota close that never
//! reserved a socket, must not be audited as an unaccepted retirement.

use std::sync::atomic::Ordering;

use wasmtime::component::Resource;

use super::MAX_ACTIVE_STREAMS;
use super::tcp_listener_device::UNACCEPTED_PEER;
use super::tcp_listener_device_follow_tests::{
    release_after_retire_is_signalled, signal_device_retirement,
};
use super::tcp_listener_device_tests::{
    PARK_BOUND, arm_gate, pending_published, prepare, prepare_idle, reserve_queued,
};
use crate::engine::wasm::bindings::astrid::io::poll::{
    ErrorCode as PollErrorCode, Host as PollHost, HostPollable, Pollable,
};
use crate::engine::wasm::bindings::astrid::net::host::{Host as _, HostTcpListener};
use crate::engine::wasm::host_state::LISTENER_CALLER_DEVICE_NOT_CURRENT;
use crate::engine::wasm::host_state::PollCallerStamp;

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
    let peer = prepared
        .client
        .as_ref()
        .expect("queued client")
        .local_addr()
        .expect("peer address")
        .to_string();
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
        prepared
            .audit
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
        vec![(peer, "network stream quota exceeded".to_string())],
        "quota close must still record the failed accept"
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

/// Two readiness subscriptions, one queued client, the stream quota full.
///
/// The lower subscription accepts, and the quota closes the socket, so the
/// slot stays empty. Nothing is reserved when the upper subscription meets
/// retirement. Remembering the dropped note until the next publish is the
/// only thing that keeps that accepted peer out of the denial.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_subscription_does_not_deny_a_quota_closed_accept() {
    let mut prepared = prepare().await;
    prepared
        .state
        .capsule_net_stream_count
        .store(MAX_ACTIVE_STREAMS, Ordering::Release);
    let listener_rep = prepared.rep;
    let peer = prepared
        .client
        .as_ref()
        .expect("queued client")
        .local_addr()
        .expect("peer address")
        .to_string();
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
        prepared
            .audit
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
        vec![(peer, "network stream quota exceeded".to_string())],
        "quota close must still record the failed accept"
    );
    assert_eq!(
        prepared.audit.endpoint_denials(),
        Vec::<(String, String, String)>::new(),
        "quota-closed accept was audited as a retirement denial"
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
    let _ = (prepared.listener, prepared.client);
}

/// A reservation outlives the poll that made it, and so does its bookkeeping.
///
/// `ready` publishes a fresh caller before it polls, which forgets the
/// listeners dropped in the earlier poll. Only the held slot then says the
/// peer was accepted. Retirement signalled in that ready's pause must end
/// the watch, report not ready as for an idle listener, and record nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ready_retirement_keeps_an_earlier_poll_reservation_out_of_the_denial() {
    let mut prepared = prepare().await;
    reserve_queued(&mut prepared.state, prepared.rep);
    let pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.rep),
    )
    .expect("readiness");
    let poll_rep = pollable.rep();
    let stamp = std::sync::Arc::clone(&prepared.state.poll_caller);
    PollCallerStamp::arm_ready_pause(&stamp);
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    let listener_rep = prepared.rep;
    let mut state = prepared.state;
    let call = tokio::spawn(async move {
        let ready = tokio::task::block_in_place(|| {
            HostPollable::ready(&mut state, Resource::<Pollable>::new_borrow(poll_rep))
        });
        (state, ready)
    });
    tokio::time::timeout(PARK_BOUND, PollCallerStamp::wait_ready_pause(&stamp))
        .await
        .expect("ready did not publish the device session");
    let retired = release_after_retire_is_signalled(
        async move {
            sessions
                .retire(&principal, &key)
                .await
                .expect("retire device");
        },
        || PollCallerStamp::release_ready_pause(&stamp),
    );
    let ((), ended) = tokio::time::timeout(PARK_BOUND, async { tokio::join!(retired, call) })
        .await
        .expect("retire and ready did not both finish");
    let (state, ready) = ended.expect("ready task");
    assert!(
        !ready,
        "a reserved socket let readiness report ready under retirement"
    );
    assert!(
        pending_published(&state, listener_rep),
        "retirement released the reserved socket early"
    );
    assert_eq!(
        prepared.audit.endpoint_denials(),
        Vec::<(String, String, String)>::new(),
        "a socket reserved by an earlier poll was audited as unaccepted"
    );
    let _ = (prepared.listener, prepared.client, pollable);
}

fn listener_endpoint(state: &crate::engine::wasm::host_state::HostState, rep: u32) -> String {
    state
        .resource_table
        .get::<super::TcpListenerSlot>(&Resource::new_borrow(rep))
        .expect("listener slot")
        .listener
        .local_addr()
        .expect("listener address")
        .to_string()
}

/// Two slots share one socket, so they share one endpoint string.
///
/// Both pass the pre-accept admission check, and each has noted itself,
/// before either accepts. Retirement then lands on the first completed
/// accept. Both denial rows retain the shared endpoint. The first accept
/// identifies its peer. The other listener either identifies a distinct
/// accepted peer or reports that it stopped before accepting. Keying the
/// notes by endpoint would lose one of those rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_socket_listeners_record_both_retirement_denials() {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("port probe");
    let port = probe.local_addr().expect("probe address").port();
    drop(probe);

    let mut prepared = prepare_idle().await;
    prepared.state.share_tcp_listeners = true;
    let lower = prepared
        .state
        .bind_tcp("127.0.0.1".into(), port)
        .expect("lower shared listener");
    let upper = prepared
        .state
        .bind_tcp("127.0.0.1".into(), port)
        .expect("upper shared listener");
    let lower_rep = lower.rep();
    let upper_rep = upper.rep();
    assert!(
        lower_rep < upper_rep,
        "lower listener is not the first slot"
    );
    let endpoint = listener_endpoint(&prepared.state, lower_rep);
    assert_eq!(
        listener_endpoint(&prepared.state, upper_rep),
        endpoint,
        "shared slots do not have one endpoint"
    );
    // Subscribe clones the binding. A gate armed afterwards is not the one
    // the readiness future waits on.
    let lower_gate = arm_gate(&mut prepared.state, lower_rep);
    let upper_gate = arm_gate(&mut prepared.state, upper_rep);
    let lower_poll =
        HostTcpListener::subscribe_readiness(&mut prepared.state, Resource::new_borrow(lower_rep))
            .expect("lower readiness")
            .rep();
    let upper_poll =
        HostTcpListener::subscribe_readiness(&mut prepared.state, Resource::new_borrow(upper_rep))
            .expect("upper readiness")
            .rep();
    assert!(
        lower_poll < upper_poll,
        "lower listener is not visited first"
    );
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    let stamp = std::sync::Arc::clone(&prepared.state.poll_caller);
    let addr = prepared
        .state
        .resource_table
        .get::<super::TcpListenerSlot>(&Resource::new_borrow(lower_rep))
        .expect("lower slot")
        .listener
        .local_addr()
        .expect("shared address");
    let mut state = prepared.state;
    let call = tokio::spawn(async move {
        let result = tokio::task::block_in_place(|| {
            PollHost::poll(
                &mut state,
                vec![
                    Resource::new_borrow(lower_poll),
                    Resource::new_borrow(upper_poll),
                ],
            )
        });
        (state, result)
    });
    tokio::time::timeout(PARK_BOUND, lower_gate.wait_entered())
        .await
        .expect("lower listener did not reach the pre-accept gate");
    tokio::time::timeout(PARK_BOUND, upper_gate.wait_entered())
        .await
        .expect("upper listener did not reach the pre-accept gate");
    let first = tokio::net::TcpStream::connect(addr)
        .await
        .expect("first client");
    let second = tokio::net::TcpStream::connect(addr)
        .await
        .expect("second client");
    let first_peer = first.local_addr().expect("first peer").to_string();
    let second_peer = second.local_addr().expect("second peer").to_string();
    // Retire only after an accept has returned. Signalling while the gates
    // are held lets the poll entry's retirement select drop both futures
    // before either peer is taken.
    PollCallerStamp::arm_post_accept(&stamp, move || {
        signal_device_retirement(sessions.clone(), principal.clone(), key.clone());
    });
    lower_gate.release();
    upper_gate.release();
    let (state, result) = tokio::time::timeout(PARK_BOUND, call)
        .await
        .expect("shared listeners did not finish")
        .expect("poll task");
    assert!(
        matches!(result, Err(PollErrorCode::Unknown(ref message)) if message == "caller device is not current"),
        "shared-socket retirement returned {result:?}"
    );
    assert!(!pending_published(&state, lower_rep));
    assert!(!pending_published(&state, upper_rep));
    assert_shared_listener_denials(
        &prepared.audit.endpoint_denials(),
        &endpoint,
        [first_peer.as_str(), second_peer.as_str()],
    );
    tokio::time::timeout(
        PARK_BOUND,
        state
            .device_sessions
            .retire(&prepared.principal, &prepared.key),
    )
    .await
    .expect("retire did not finish")
    .expect("retire device");
    let _ = (prepared.listener, lower, upper, first, second);
}

fn assert_shared_listener_denials(
    denials: &[(String, String, String)],
    endpoint: &str,
    peers: [&str; 2],
) {
    let [first_row, second_row] = denials else {
        panic!("expected one denial for each shared listener, got {denials:?}");
    };
    for (recorded_endpoint, _, reason) in denials {
        assert_eq!(recorded_endpoint, endpoint);
        assert_eq!(reason, LISTENER_CALLER_DEVICE_NOT_CURRENT);
    }
    let [first_peer, second_peer] = peers;
    // Both clients enter the shared accept queue before either gate opens.
    // Retirement follows the first completed accept, so that peer must
    // appear regardless of which listener produced its audit row.
    let other = if first_row.1 == first_peer {
        second_row.1.as_str()
    } else {
        assert_eq!(
            second_row.1, first_peer,
            "first accepted peer was not recorded"
        );
        first_row.1.as_str()
    };
    assert!(
        other == second_peer || other == UNACCEPTED_PEER,
        "second listener recorded an unexpected disposition: {other}"
    );
}
