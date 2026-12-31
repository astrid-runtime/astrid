//! Device retirement cancels guest sleep at the slot and completion boundaries.

use std::sync::{Arc, mpsc};
use std::time::Duration;

use super::*;
use crate::engine::wasm::bindings::astrid::sys::host::Host as SysHost;
use crate::engine::wasm::test_fixtures::{minimal_host_state, register_stream_caller};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_retirement_cancels_sleep_waiting_for_host_slot() {
    let home = tempfile::tempdir().expect("device profile home");
    let principal = astrid_core::PrincipalId::new("sleep-device-owner").unwrap();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.principal = principal.clone();
    let key = register_stream_caller(&mut state, home.path());
    state.sleep_ns(1_000_000).expect("live signed sleep");
    assert!(state.recv_yielded);
    state.recv_yielded = false;
    let sessions = state.device_sessions.clone();
    let cache = state.profile_cache.clone().expect("live profile cache");
    let cancel = state.effective_cancel_token();
    let semaphore = Arc::clone(&state.blocking_semaphore);
    let _slots = semaphore.acquire_many_owned(2).await.expect("host slots");

    let (entered_tx, entered_rx) = mpsc::channel();
    let mut worker = tokio::task::spawn_blocking(move || {
        sleep::SLEEP_ADMITTED.with(|hook| *hook.borrow_mut() = Some(entered_tx));
        let result = state.sleep_ns(10_000_000_000);
        (state, result)
    });
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("signed sleep admitted before waiting for a slot");

    assert!(matches!(
        cache.remove_paired_device(&principal, &key).unwrap(),
        crate::profile_cache::DeviceRemoval::Removed(_)
    ));
    tokio::time::timeout(Duration::from_secs(2), sessions.retire(&principal, &key))
        .await
        .expect("device retirement cannot wait for a blocked sleep")
        .expect("retire device");
    let completion = tokio::time::timeout(Duration::from_secs(2), &mut worker).await;
    let (mut state, result) = match completion {
        Ok(joined) => joined.expect("sleep worker"),
        Err(_) => {
            cancel.cancel();
            drop(worker.await.expect("cancelled sleep worker cleanup"));
            panic!("sleep must cancel without a host slot");
        },
    };
    assert!(matches!(result, Err(ErrorCode::Cancelled)));
    assert!(!state.recv_yielded);
    assert!(matches!(
        state.sleep_ns(0),
        Err(ErrorCode::CapabilityDenied)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_retirement_after_timer_denies_sleep_completion() {
    let home = tempfile::tempdir().expect("device profile home");
    let principal = astrid_core::PrincipalId::new("sleep-completion-owner").unwrap();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.principal = principal.clone();
    let key = register_stream_caller(&mut state, home.path());
    let cache = state.profile_cache.clone().expect("live profile cache");
    let sessions = state.device_sessions.clone();
    sleep::TIMER_FINISHED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let crate::profile_cache::DeviceRemoval::Removed(published) =
                cache.remove_paired_device(&principal, &key).unwrap()
            else {
                panic!("the current registration must be removed");
            };
            let (owner, target) = published.subject();
            sessions
                .begin_registration_retirement(owner, target)
                .expect("signal retirement of the completed timer's registration");
        }));
    });

    assert!(matches!(
        state.sleep_ns(1_000_000),
        Err(ErrorCode::Cancelled)
    ));
    assert!(!state.recv_yielded);
}
