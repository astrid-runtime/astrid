//! Regressions that sit beside the listener device-registration checks.
//!
//! A caller refused because the listener is bound to someone else must not
//! drop the connection that caller reserved. The reservation belongs to the
//! bound caller, who can still take it.

use wasmtime::component::Resource;

use super::tcp_listener_device_tests::{pending_published, prepare, reserve_queued};
use crate::engine::wasm::bindings::astrid::net::host::{ErrorCode, HostTcpListener};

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
