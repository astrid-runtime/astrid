//! Regressions that sit beside the listener device-registration checks.
//!
//! A caller refused because the listener is bound to someone else must not
//! drop the connection that caller reserved. The reservation belongs to the
//! bound caller, who can still take it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use wasmtime::component::Resource;

use super::tcp_listener_device_tests::{
    PARK_BOUND, arm_gate, connection_still_queued, pending_published, prepare, prepare_idle,
    reserve_queued,
};
use crate::engine::wasm::bindings::astrid::io::poll::{
    ErrorCode as PollErrorCode, Host as PollHost, HostPollable, Pollable,
};
use crate::engine::wasm::bindings::astrid::net::host::{ErrorCode, Host as _, HostTcpListener};
use crate::engine::wasm::host_state::{HostState, PollCallerStamp};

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
async fn foreign_poll_keeps_the_session_until_retire() {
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
        PollCallerStamp::holds_live_session(&stamp),
        "pre-accept park dropped a session that was still current"
    );
    let retired = tokio::spawn(async move {
        sessions
            .retire(&foreign, &foreign_key)
            .await
            .expect("retire device");
    });
    let (retired, ended) = tokio::time::timeout(PARK_BOUND, async { tokio::join!(retired, call) })
        .await
        .expect("retire and the parked poll did not both finish");
    retired.expect("retire task");
    let result = ended.expect("poll task");
    assert!(
        matches!(result, Err(PollErrorCode::Unknown(ref message)) if message == "caller device is not current"),
        "parked foreign poll returned {result:?}"
    );
    let _ = (prepared.listener, pollable);
}

/// A cancelled caller the binding refuses records that denial and no other.
///
/// The permit closes an already-cancelled call before device admission. A
/// binding refusal binds no session, so the denial is not skipped with it.
/// `accept` and `poll-accept` both record it before taking the permit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_caller_records_the_binding_refusal() {
    for poll in [false, true] {
        let entry = if poll { "poll-accept" } else { "accept" };
        let mut prepared = prepare_idle().await;
        let endpoint = prepared.raw.local_addr().expect("listener").to_string();
        let foreign = astrid_core::PrincipalId::new("other-listener").expect("principal");
        prepared.state.caller_context = Some(
            astrid_events::ipc::IpcMessage::new(
                astrid_events::ipc::Topic::from_raw("net.v1.accept"),
                astrid_events::ipc::IpcPayload::RawJson(serde_json::json!({})),
                uuid::Uuid::new_v4(),
            )
            .with_principal(foreign.to_string()),
        );
        prepared.state.cancel_token.cancel();
        let rep = prepared.rep;
        let result = tokio::task::block_in_place(|| {
            if poll {
                HostTcpListener::poll_accept(&mut prepared.state, Resource::new_borrow(rep), 0)
                    .map(|_| ())
            } else {
                HostTcpListener::accept(&mut prepared.state, Resource::new_borrow(rep)).map(|_| ())
            }
        });
        let denials = prepared.audit.endpoint_denials();
        assert!(
            matches!(result, Err(ErrorCode::CapabilityDenied))
                && denials
                    == vec![(
                        endpoint,
                        "unaccepted".to_string(),
                        "listener is bound to another caller".to_string(),
                    )],
            "{entry} returned {result:?} with denials {denials:?}"
        );
        let _ = prepared.listener;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_park_leaves_the_live_listener_ready() {
    let mut prepared = prepare().await;
    let owner = prepared.state.caller_context.clone().expect("owner caller");
    let _foreign = install_foreign_caller(&mut prepared.state);
    let foreign_listener = prepared
        .state
        .bind_tcp("127.0.0.1".into(), 0)
        .expect("foreign listener");
    let foreign_pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(foreign_listener.rep()),
    )
    .expect("foreign caller subscribes its listener");
    prepared.state.caller_context = Some(owner);
    let live_pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.rep),
    )
    .expect("live caller subscribes its listener");
    assert!(
        foreign_pollable.rep() < live_pollable.rep(),
        "foreign pollable is not visited first: {} then {}",
        foreign_pollable.rep(),
        live_pollable.rep()
    );
    let foreign_rep = foreign_pollable.rep();
    let live_rep = live_pollable.rep();
    let live_listener = prepared.rep;
    // A refused park that demotes the shared stamp also parks the live
    // listener. Cancel both after the bound so that failure returns instead
    // of leaving the runtime blocked inside the poll.
    let stop = Arc::new(AtomicBool::new(false));
    let (foreign_cancel, live_cancel) = {
        let foreign_slot = prepared
            .state
            .resource_table
            .get::<super::TcpListenerSlot>(&Resource::new_borrow(foreign_listener.rep()))
            .expect("foreign slot");
        let live_slot = prepared
            .state
            .resource_table
            .get::<super::TcpListenerSlot>(&Resource::new_borrow(live_listener))
            .expect("live slot");
        (
            foreign_slot.cancel_token.clone(),
            live_slot.cancel_token.clone(),
        )
    };
    let watcher = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            while started.elapsed() < PARK_BOUND {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            foreign_cancel.cancel();
            live_cancel.cancel();
        })
    };
    let indices = tokio::task::block_in_place(|| {
        PollHost::poll(
            &mut prepared.state,
            vec![
                Resource::new_borrow(foreign_rep),
                Resource::new_borrow(live_rep),
            ],
        )
    })
    .expect("poll");
    stop.store(true, Ordering::Release);
    watcher.join().expect("cancel watcher");
    assert_eq!(
        indices,
        vec![1],
        "live listener was not the only ready pollable: {indices:?}"
    );
    assert!(
        pending_published(&prepared.state, live_listener),
        "live listener did not reserve its queued connection"
    );
    let _ = (
        prepared.listener,
        foreign_listener,
        foreign_pollable,
        live_pollable,
    );
}

struct ReadyNow;

#[async_trait::async_trait]
impl wasmtime_wasi::p2::Pollable for ReadyNow {
    async fn ready(&mut self) {}
}

/// Where a listener entry waits for its blocking permit before binding.
#[derive(Clone, Copy, Debug)]
enum PermitEntry {
    Poll,
    Block,
    Ready,
    Accept,
    PollAccept,
    DeliveryRecheck,
}

const PERMIT_ENTRIES: [PermitEntry; 6] = [
    PermitEntry::Poll,
    PermitEntry::Block,
    PermitEntry::Ready,
    PermitEntry::Accept,
    PermitEntry::PollAccept,
    PermitEntry::DeliveryRecheck,
];

impl PermitEntry {
    fn name(self) -> &'static str {
        match self {
            Self::Poll => "poll",
            Self::Block => "block",
            Self::Ready => "ready",
            Self::Accept => "accept",
            Self::PollAccept => "poll-accept",
            Self::DeliveryRecheck => "delivery recheck",
        }
    }

    fn needs_queued_peer(self) -> bool {
        matches!(
            self,
            Self::Accept | Self::PollAccept | Self::DeliveryRecheck
        )
    }
}

async fn prepare_permit_entry(entry: PermitEntry) -> super::tcp_listener_device_tests::Prepared {
    let mut prepared = if entry.needs_queued_peer() {
        prepare().await
    } else {
        prepare_idle().await
    };
    if matches!(entry, PermitEntry::DeliveryRecheck) {
        reserve_queued(&mut prepared.state, prepared.rep);
    }
    prepared
}

fn subscribe_ready_now(state: &mut HostState) -> u32 {
    let ready_resource = state.resource_table.push(ReadyNow).expect("ready pollable");
    wasmtime_wasi::p2::subscribe(&mut state.resource_table, ready_resource)
        .expect("ready subscription")
        .rep()
}

fn finish_permit_entry(
    state: &mut HostState,
    entry: PermitEntry,
    listener_rep: u32,
    poll_rep: Option<u32>,
) -> Result<(), String> {
    match entry {
        PermitEntry::Poll => {
            let indices = PollHost::poll(
                state,
                vec![Resource::new_borrow(poll_rep.expect("pollable"))],
            )
            .map_err(|error| format!("poll returned {error:?}"))?;
            if indices != vec![0] {
                return Err(format!("poll indices {indices:?}"));
            }
        },
        PermitEntry::Block => {
            HostPollable::block(state, Resource::new_borrow(poll_rep.expect("pollable")))
                .map_err(|error| format!("block returned {error:?}"))?;
        },
        PermitEntry::Ready => {
            if !HostPollable::ready(state, Resource::new_borrow(poll_rep.expect("pollable"))) {
                return Err("ready returned false".to_string());
            }
        },
        PermitEntry::Accept | PermitEntry::DeliveryRecheck => {
            HostTcpListener::accept(state, Resource::new_borrow(listener_rep))
                .map_err(|error| format!("{} returned {error:?}", entry.name()))?;
        },
        PermitEntry::PollAccept => {
            let accepted =
                HostTcpListener::poll_accept(state, Resource::new_borrow(listener_rep), 5_000)
                    .map_err(|error| format!("poll-accept returned {error:?}"))?;
            if accepted.is_none() {
                return Err("poll-accept timed out".to_string());
            }
        },
    }
    Ok(())
}

/// Each listener entry queues for its blocking permit before it binds a device
/// session. `retire` finishes inside [`PARK_BOUND`] while that permit is still
/// held. The call must also finish inside that bound once the permit is released.
async fn retire_finishes_during_permit_wait(entry: PermitEntry) {
    let mut prepared = prepare_permit_entry(entry).await;
    let poll_rep = match entry {
        PermitEntry::Poll | PermitEntry::Block | PermitEntry::Ready => {
            Some(subscribe_ready_now(&mut prepared.state))
        },
        PermitEntry::Accept | PermitEntry::PollAccept | PermitEntry::DeliveryRecheck => None,
    };
    prepared.state.blocking_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let held = prepared
        .state
        .blocking_semaphore
        .clone()
        .try_acquire_owned()
        .expect("the only blocking permit");
    let notice = Arc::new(tokio::sync::Notify::new());
    PollCallerStamp::arm_permit_wait(&prepared.state.poll_caller, Arc::clone(&notice));
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    let listener_rep = prepared.rep;
    let site = entry.name();
    let mut state = prepared.state;
    let call = tokio::spawn(async move {
        tokio::task::block_in_place(|| {
            finish_permit_entry(&mut state, entry, listener_rep, poll_rep)
        })
    });
    tokio::time::timeout(PARK_BOUND, notice.notified())
        .await
        .unwrap_or_else(|_| panic!("{site} did not reach the permit wait"));
    let retired = tokio::time::timeout(PARK_BOUND, sessions.retire(&principal, &key)).await;
    // Release before asserting. A session bound ahead of the permit keeps
    // `retire` blocked inside `block_in_place`, and dropping the task does not
    // unblock that worker.
    drop(held);
    let ended = tokio::time::timeout(PARK_BOUND, call)
        .await
        .unwrap_or_else(|_| panic!("{site} blocked past the park bound"))
        .unwrap_or_else(|error| panic!("{site} task: {error}"));
    ended.unwrap_or_else(|error| panic!("{site} did not finish after the permit: {error}"));
    retired
        .unwrap_or_else(|_| {
            panic!("retire did not finish while {site} waited for a blocking permit")
        })
        .expect("retire device");
    let _ = prepared.listener;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permit_wait_does_not_hold_the_device_session() {
    for entry in PERMIT_ENTRIES {
        retire_finishes_during_permit_wait(entry).await;
    }
}

/// Poll `retire` once, with this task's waker, so the signal is sent while
/// `release` still holds the session. A noop waker would not wake the poll
/// that waits for the session to drop.
pub(super) async fn release_after_retire_is_signalled<T>(
    retire: impl std::future::Future<Output = T>,
    release: impl FnOnce(),
) -> T {
    let mut retire = std::pin::pin!(retire);
    let finished = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(match retire.as_mut().poll(cx) {
            std::task::Poll::Ready(result) => Some(result),
            std::task::Poll::Pending => None,
        })
    })
    .await;
    assert!(
        finished.is_none(),
        "retire finished before the held session was released"
    );
    release();
    retire.await
}

/// `ready` is `poll_immediate`. Retirement signalled after the session is
/// published completes that poll, which used to report ready and record nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ready_retirement_records_one_unaccepted_denial() {
    let mut prepared = prepare_idle().await;
    let pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.rep),
    )
    .expect("registration is current at subscribe");
    let poll_rep = pollable.rep();
    let stamp = std::sync::Arc::clone(&prepared.state.poll_caller);
    PollCallerStamp::arm_ready_pause(&stamp);
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    let rep = prepared.rep;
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
        "a listener readiness stopped by retirement was reported ready"
    );
    assert!(
        !pending_published(&state, rep),
        "retirement published a socket"
    );
    assert_eq!(
        prepared.audit.denials(),
        vec![unaccepted("listener caller device is not current")],
        "ready must record exactly one unaccepted denial"
    );
    let _ = (prepared.listener, pollable);
}

/// Retirement signalled while the pre-accept gate is held. `while_live` then
/// skips the kernel accept, so the queued socket stays on the listener.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_effect_retired_before_the_race_is_denied() {
    let mut prepared = prepare().await;
    let gate = arm_gate(&mut prepared.state, prepared.rep);
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    let rep = prepared.rep;
    let mut state = prepared.state;
    let call = tokio::spawn(async move {
        let result = tokio::task::block_in_place(|| {
            HostTcpListener::accept(&mut state, Resource::new_borrow(rep))
        });
        (state, result)
    });
    tokio::time::timeout(PARK_BOUND, gate.wait_entered())
        .await
        .expect("accept did not reach the pre-accept gate");
    let retired = release_after_retire_is_signalled(
        async move {
            sessions
                .retire(&principal, &key)
                .await
                .expect("retire device");
        },
        || gate.release(),
    );
    let ((), ended) = tokio::time::timeout(PARK_BOUND, async { tokio::join!(retired, call) })
        .await
        .expect("retire and accept did not both finish");
    let (state, result) = ended.expect("accept task");
    assert!(
        matches!(result, Err(ErrorCode::CapabilityDenied)),
        "accept retired before the race returned {result:?}"
    );
    assert!(!pending_published(&state, rep), "retirement took a socket");
    assert_eq!(
        prepared.audit.denials(),
        vec![unaccepted("listener caller device is not current")],
        "retirement before the race must record exactly one unaccepted denial"
    );
    prepared.state = state;
    connection_still_queued(&mut prepared).await;
    let _ = prepared.listener;
}

/// Signal device retirement without waiting for the held session to drop.
///
/// `retire` sends the signal before its first await. Polling once leaves the
/// session marked retired while the poll that holds it can still finish.
pub(super) fn signal_device_retirement(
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

/// The lower listener takes a socket and drops it. The higher listener is
/// then refused because that retirement already ended the session. Each
/// denial keeps the endpoint of the listener the poll entered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_listener_poll_pairs_the_discarded_peer_with_its_endpoint() {
    let mut prepared = prepare().await;
    let lower_endpoint = prepared
        .raw
        .local_addr()
        .expect("lower listener")
        .to_string();
    let peer = prepared
        .client
        .as_ref()
        .expect("queued client")
        .local_addr()
        .expect("queued client address")
        .to_string();
    let upper = prepared
        .state
        .bind_tcp("127.0.0.1".into(), 0)
        .expect("second listener");
    let upper_rep = upper.rep();
    let upper_endpoint = {
        let slot = prepared
            .state
            .resource_table
            .get::<super::TcpListenerSlot>(&Resource::new_borrow(upper_rep))
            .expect("upper slot");
        slot.listener
            .local_addr()
            .expect("upper listener")
            .to_string()
    };
    let lower_pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.rep),
    )
    .expect("lower readiness");
    let upper_pollable =
        HostTcpListener::subscribe_readiness(&mut prepared.state, Resource::new_borrow(upper_rep))
            .expect("upper readiness");
    assert!(
        lower_pollable.rep() < upper_pollable.rep(),
        "lower listener is not visited first"
    );
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    PollCallerStamp::arm_post_accept(&prepared.state.poll_caller, move || {
        signal_device_retirement(sessions.clone(), principal.clone(), key.clone());
    });
    let lower_poll = lower_pollable.rep();
    let upper_poll = upper_pollable.rep();
    let lower_listener = prepared.rep;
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
    let (state, result) = tokio::time::timeout(PARK_BOUND, call)
        .await
        .expect("two-listener poll did not finish")
        .expect("poll task");
    assert!(
        matches!(result, Err(PollErrorCode::Unknown(ref message)) if message == "caller device is not current"),
        "retired two-listener poll returned {result:?}"
    );
    assert!(
        !pending_published(&state, lower_listener),
        "the dropped socket was published"
    );
    let reason = "listener caller device is not current";
    assert_eq!(
        prepared.audit.endpoint_denials(),
        vec![
            (lower_endpoint, peer, reason.to_string()),
            (upper_endpoint, "unaccepted".to_string(), reason.to_string(),),
        ]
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
    let _ = (prepared.listener, upper, lower_pollable, upper_pollable);
}

/// Retirement after the kernel accept drops the socket it already took.
/// The denial names that client. A stop before accept would say `unaccepted`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readiness_stop_records_the_discarded_peer() {
    let mut prepared = prepare().await;
    let endpoint = prepared.raw.local_addr().expect("listener").to_string();
    let peer = prepared
        .client
        .as_ref()
        .expect("queued client")
        .local_addr()
        .expect("queued client address")
        .to_string();
    let pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.rep),
    )
    .expect("readiness");
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    PollCallerStamp::arm_post_accept(&prepared.state.poll_caller, move || {
        signal_device_retirement(sessions.clone(), principal.clone(), key.clone());
    });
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
        .expect("readiness stop did not finish")
        .expect("poll task");
    assert!(
        matches!(result, Err(PollErrorCode::Unknown(ref message)) if message == "caller device is not current"),
        "readiness stop returned {result:?}"
    );
    assert!(
        !pending_published(&state, listener_rep),
        "the discarded socket was published"
    );
    assert_eq!(
        prepared.audit.endpoint_denials(),
        vec![(
            endpoint,
            peer,
            "listener caller device is not current".to_string(),
        )]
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
    let _ = (prepared.listener, pollable);
}

/// Retirement is signalled before the select observes a completed accept.
///
/// The denial names that client. The stop arms used to be polled first, so
/// the old order recorded that socket as `unaccepted`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn completed_accept_is_named_when_already_retired() {
    let mut prepared = prepare().await;
    let endpoint = prepared.raw.local_addr().expect("listener").to_string();
    let peer = prepared
        .client
        .as_ref()
        .expect("queued client")
        .local_addr()
        .expect("queued client address")
        .to_string();
    let pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.rep),
    )
    .expect("readiness");
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    PollCallerStamp::arm_before_readiness_select(&prepared.state.poll_caller, move || {
        signal_device_retirement(sessions.clone(), principal.clone(), key.clone());
    });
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
        .expect("completed accept did not finish")
        .expect("poll task");
    assert!(
        matches!(result, Err(PollErrorCode::Unknown(ref message)) if message == "caller device is not current"),
        "completed accept returned {result:?}"
    );
    assert!(
        !pending_published(&state, listener_rep),
        "the named socket was published"
    );
    assert_eq!(
        prepared.audit.endpoint_denials(),
        vec![(
            endpoint,
            peer,
            "listener caller device is not current".to_string(),
        )]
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
    let _ = (prepared.listener, pollable);
}

/// One listener reserves its queued client, then retirement wins the poll.
///
/// The open note is dropped with the reservation, so this poll records no
/// retirement denial. Keeping the note would audit the peer as `unaccepted`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reserved_socket_is_not_a_retirement_denial() {
    let mut prepared = prepare().await;
    let pollable = HostTcpListener::subscribe_readiness(
        &mut prepared.state,
        Resource::new_borrow(prepared.rep),
    )
    .expect("readiness");
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    let stamp = std::sync::Arc::clone(&prepared.state.poll_caller);
    PollCallerStamp::arm_after_reserved(&prepared.state.poll_caller, move || {
        signal_device_retirement(sessions.clone(), principal.clone(), key.clone());
        PollCallerStamp::retire_live(&stamp);
    });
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
        .expect("reserved readiness did not finish")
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
        "reserved socket was audited as a retirement denial"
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
    let _ = (prepared.listener, pollable);
}

/// Two readiness subscriptions of one listener record one denial.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_readiness_subscriptions_record_one_denial() {
    let mut prepared = prepare_idle().await;
    let rep = prepared.rep;
    let mut reps = Vec::new();
    for _ in 0..2 {
        reps.push(
            HostTcpListener::subscribe_readiness(&mut prepared.state, Resource::new_borrow(rep))
                .expect("readiness")
                .rep(),
        );
    }
    let sessions = prepared.state.device_sessions.clone();
    let principal = prepared.principal.clone();
    let key = prepared.key.clone();
    PollCallerStamp::arm_before_readiness_select(&prepared.state.poll_caller, move || {
        signal_device_retirement(sessions.clone(), principal.clone(), key.clone());
    });
    let mut state = prepared.state;
    let call = tokio::spawn(async move {
        let resources = reps.into_iter().map(Resource::new_borrow).collect();
        let result = tokio::task::block_in_place(|| PollHost::poll(&mut state, resources));
        (state, result)
    });
    let (state, result) = tokio::time::timeout(PARK_BOUND, call)
        .await
        .expect("two subscriptions did not finish")
        .expect("poll task");
    assert!(
        matches!(result, Err(PollErrorCode::Unknown(ref message)) if message == "caller device is not current"),
        "two subscriptions returned {result:?}"
    );
    assert_eq!(
        prepared.audit.denials(),
        vec![unaccepted("listener caller device is not current")]
    );
    let registry = state.device_sessions.clone();
    tokio::time::timeout(
        PARK_BOUND,
        registry.retire(&prepared.principal, &prepared.key),
    )
    .await
    .expect("retire did not finish")
    .expect("retire device");
}
