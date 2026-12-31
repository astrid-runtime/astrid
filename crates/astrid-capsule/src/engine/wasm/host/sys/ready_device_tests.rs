//! A retired signed caller cannot publish run-loop readiness.

use crate::engine::wasm::bindings::astrid::sys::host::Host as SysHost;
use crate::engine::wasm::test_fixtures::{minimal_host_state, register_stream_caller};

#[tokio::test]
async fn device_retirement_denies_readiness_publication() {
    let home = tempfile::tempdir().expect("device profile home");
    let principal = astrid_core::PrincipalId::new("readiness-device-owner").unwrap();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.principal = principal.clone();
    let key = register_stream_caller(&mut state, home.path());

    let (live_tx, live_rx) = tokio::sync::watch::channel(false);
    state.ready_tx = Some(crate::engine::wasm::ready_signal::ReadySignal::new(
        state.runtime_generation,
        live_tx,
    ));
    state.signal_ready();
    assert!(*live_rx.borrow(), "live signed caller may signal readiness");

    let cache = state.profile_cache.as_ref().expect("live profile cache");
    assert!(matches!(
        cache.remove_paired_device(&principal, &key).unwrap(),
        crate::profile_cache::DeviceRemoval::Removed(_)
    ));
    state
        .device_sessions
        .retire(&principal, &key)
        .await
        .expect("retire device");

    let (retired_tx, retired_rx) = tokio::sync::watch::channel(false);
    state.ready_tx = Some(crate::engine::wasm::ready_signal::ReadySignal::new(
        state.runtime_generation,
        retired_tx,
    ));
    state.signal_ready();
    assert!(
        !*retired_rx.borrow(),
        "retired signed caller must not signal readiness"
    );
}

#[tokio::test]
async fn an_old_generation_cannot_signal_the_current_store() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.runtime_generation = Some(17);
    let (old, old_receiver) = tokio::sync::watch::channel(false);
    state.ready_tx = Some(crate::engine::wasm::ready_signal::ReadySignal::new(
        Some(16),
        old,
    ));
    state.signal_ready();
    assert!(!*old_receiver.borrow());

    let (current, current_receiver) = tokio::sync::watch::channel(false);
    state.ready_tx = Some(crate::engine::wasm::ready_signal::ReadySignal::new(
        Some(17),
        current,
    ));
    state.signal_ready();
    assert!(*current_receiver.borrow());
}
