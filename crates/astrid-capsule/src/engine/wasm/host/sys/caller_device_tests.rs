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

#[tokio::test]
async fn unsigned_caller_context_stays_available() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.caller_context = Some(astrid_events::ipc::IpcMessage::new(
        astrid_events::ipc::Topic::from_raw("stream.test"),
        astrid_events::ipc::IpcPayload::RawJson(serde_json::Value::Null),
        uuid::Uuid::new_v4(),
    ));
    let context = state
        .get_caller()
        .expect("unsigned caller is not a device effect");
    assert!(context.principal.is_none());
}

#[tokio::test]
async fn stale_registration_denies_caller_context_while_the_key_stays_paired() {
    let home = tempfile::tempdir().expect("device profile home");
    let principal = astrid_core::PrincipalId::new("stale-registration").unwrap();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.principal = principal.clone();
    let key = register_stream_caller(&mut state, home.path());
    let message = state.caller_context.as_mut().expect("signed caller");
    message.device_registration_id = Some(uuid::Uuid::nil());

    assert!(matches!(
        state.get_caller(),
        Err(ErrorCode::CapabilityDenied)
    ));

    let profile = state
        .profile_cache
        .as_ref()
        .expect("live profile cache")
        .resolve(&principal)
        .expect("profile");
    assert!(
        profile.active_device(&key).is_some(),
        "the fingerprint stays paired; only the captured registration was wrong"
    );
}
