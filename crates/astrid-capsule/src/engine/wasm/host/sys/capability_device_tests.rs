//! Device retirement must fence capability introspection through its last read.

use std::sync::{Arc, mpsc};
use std::time::Duration;

use super::*;
use crate::engine::wasm::bindings::astrid::sys::host::Host as SysHost;
use crate::engine::wasm::test_fixtures::{minimal_host_state, register_stream_caller};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_retirement_waits_for_capability_lookup_and_denies_late_introspection() {
    let home = tempfile::tempdir().expect("device profile home");
    let principal = astrid_core::PrincipalId::new("capability-device-reader").unwrap();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.principal = principal.clone();
    let key = register_stream_caller(&mut state, home.path());
    state.capability_names = vec!["host_process".to_owned()];
    assert_eq!(state.enumerate_capabilities(), ["host_process"]);

    let sessions = state.device_sessions.clone();
    let cache = state.profile_cache.clone().expect("live profile cache");
    let registry = Arc::new(tokio::sync::RwLock::new(
        crate::registry::CapsuleRegistry::new(),
    ));
    let held = registry.write().await;
    state.capsule_registry = Some(Arc::clone(&registry));
    let (entered_tx, entered_rx) = mpsc::channel();
    let reader = tokio::task::spawn_blocking(move || {
        CAPABILITY_LOOKUP_ADMITTED.with(|hook| *hook.borrow_mut() = Some(entered_tx));
        let result = state.check_capsule_capability(CapabilityCheckRequest {
            source_uuid: uuid::Uuid::new_v4().to_string(),
            capability: "host_process".to_owned(),
        });
        (state, result)
    });
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("lookup admitted before registry read");

    assert!(matches!(
        cache.remove_paired_device(&principal, &key).unwrap(),
        crate::profile_cache::DeviceRemoval::Removed(_)
    ));
    let mut retirement = tokio::spawn({
        let principal = principal.clone();
        async move { sessions.retire(&principal, &key).await }
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut retirement)
            .await
            .is_err(),
        "device retirement acknowledged while the lookup was active"
    );

    drop(held);
    let (mut state, result) = reader.await.expect("lookup worker");
    assert!(!result.expect("admitted lookup result").allowed);
    retirement
        .await
        .expect("retirement task")
        .expect("retire device");

    assert!(matches!(
        state.check_capsule_capability(CapabilityCheckRequest {
            source_uuid: uuid::Uuid::new_v4().to_string(),
            capability: "host_process".to_owned(),
        }),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(state.enumerate_capabilities().is_empty());
}
