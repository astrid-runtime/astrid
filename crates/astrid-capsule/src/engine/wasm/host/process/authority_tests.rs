use std::sync::Arc;

#[tokio::test]
async fn cancellation_after_admission_refuses_native_launch() {
    let mut state =
        crate::engine::wasm::test_fixtures::minimal_host_state(tokio::runtime::Handle::current());
    let cancel = tokio_util::sync::CancellationToken::new();
    state.invocation_cancel_token = Some(cancel.clone());
    let _authority = state.begin_process_operation().expect("admitted operation");
    cancel.cancel();
    assert!(matches!(
        state.ensure_process_launch_authority(),
        Err(super::ErrorCode::Cancelled)
    ));
    assert!(matches!(
        state.begin_process_operation(),
        Err(super::ErrorCode::Cancelled)
    ));
}

#[tokio::test]
async fn process_operation_holds_principal_until_native_effect_returns() {
    let mut state =
        crate::engine::wasm::test_fixtures::minimal_host_state(tokio::runtime::Handle::current());
    let principal = state.effective_principal();
    let tracker = Arc::new(crate::engine::wasm::PrincipalInvocationTracker::default());
    state.principal_invocations = Some(Arc::clone(&tracker));

    let authority = state.begin_process_operation().expect("admitted operation");
    tracker.retire(&principal);
    assert!(state.begin_process_operation().is_err());
    drop(authority);
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        tracker.wait_for_quiescence(&principal),
    )
    .await
    .expect("retirement drains when the process effect returns");
}
