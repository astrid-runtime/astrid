//! A retired signed caller cannot keep reading its captured identity.

use super::*;
use crate::engine::wasm::bindings::astrid::sys::host::Host as SysHost;
use crate::engine::wasm::test_fixtures::{minimal_host_state, register_stream_caller};

#[tokio::test]
async fn device_retirement_denies_caller_context_disclosure() {
    let home = tempfile::tempdir().expect("device profile home");
    let principal = astrid_core::PrincipalId::new("caller-context-reader").unwrap();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.principal = principal.clone();
    let key = register_stream_caller(&mut state, home.path());
    let message = state.caller_context.as_ref().expect("signed caller");
    let source_id = message.source_id.to_string();

    let context = state.get_caller().expect("live caller context");
    assert_eq!(context.principal.as_deref(), Some(principal.as_str()));
    assert_eq!(context.source_id, source_id);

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
    assert!(matches!(
        state.get_caller(),
        Err(ErrorCode::CapabilityDenied)
    ));
}
