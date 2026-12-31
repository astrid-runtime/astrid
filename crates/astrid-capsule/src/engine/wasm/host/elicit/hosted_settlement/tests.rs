use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use astrid_events::ipc::{
    GATEWAY_ELICIT_REPLY_SOURCE, IpcMessage, MessageOrigin, OnboardingFieldType, Topic,
};
use astrid_events::{EventBus, EventMetadata, HostedElicitAuthority};
use tokio::runtime::Handle;
use uuid::Uuid;

use super::*;
use crate::engine::wasm::test_fixtures::{mem_secret_store, minimal_host_state};

fn request(kind: ElicitType) -> ElicitRequest {
    ElicitRequest {
        kind,
        key: "answer".into(),
        description: "Test answer".into(),
        options: None,
        default_value: None,
    }
}

async fn accepted_reply(
    state: &HostState,
    uid: PrincipalUid,
    expected: OnboardingFieldType,
    live: &Arc<AtomicBool>,
) -> HostedElicitReply {
    let principal = state.effective_principal();
    let id = Uuid::new_v4();
    let bus = EventBus::new_hosted();
    let waiter = bus
        .register_hosted_elicit(id, principal.clone(), uid, expected)
        .unwrap();
    let mut message = IpcMessage::new(
        Topic::elicit_response(id),
        IpcPayload::ElicitResponse {
            request_id: id,
            value: Some("fixture".into()),
            values: None,
        },
        Uuid::nil(),
    )
    .with_principal(principal.as_str())
    .with_origin(MessageOrigin::RemoteGateway);
    message.transport_principal_uid = Some(*uid.as_bytes());
    let authority = Arc::clone(live);
    let credential = HostedElicitAuthority::gateway(
        id,
        principal,
        uid,
        astrid_events::ipc::DeviceStamp::default(),
        u64::MAX,
        move |effect| {
            if authority.load(Ordering::SeqCst) {
                effect();
            }
        },
    );
    bus.deliver_hosted_elicit(
        AstridEvent::Ipc {
            message,
            metadata: EventMetadata::new(GATEWAY_ELICIT_REPLY_SOURCE),
        },
        &credential,
    )
    .unwrap();
    waiter.recv().await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_secret_worker_checks_the_original_credential_after_handoff() {
    let mut state = minimal_host_state(Handle::current());
    state.secret_store = mem_secret_store("capsule:hosted-settlement", Handle::current());
    let owner = state
        .principal_directory
        .uid_for(&state.effective_principal())
        .unwrap();
    let live = Arc::new(AtomicBool::new(true));
    let received = accepted_reply(&state, owner, OnboardingFieldType::Secret, &live).await;
    live.store(false, Ordering::SeqCst);
    assert!(matches!(
        finish(
            &mut state,
            &request(ElicitType::Secret),
            owner,
            received,
            None
        ),
        Err(ErrorCode::Cancelled),
    ));
    assert!(!state.secret_store.exists("answer").unwrap());

    live.store(true, Ordering::SeqCst);
    let received = accepted_reply(&state, owner, OnboardingFieldType::Secret, &live).await;
    assert!(matches!(
        finish(
            &mut state,
            &request(ElicitType::Secret),
            owner,
            received,
            None
        ),
        Ok(ElicitResponse::SecretStored),
    ));
    assert_eq!(
        state.secret_store.get("answer").unwrap().as_deref(),
        Some("fixture")
    );
}

#[tokio::test]
async fn hosted_guest_result_checks_its_original_credential_at_frame_exit() {
    let mut state = minimal_host_state(Handle::current());
    let owner = state
        .principal_directory
        .uid_for(&state.effective_principal())
        .unwrap();
    let live = Arc::new(AtomicBool::new(true));
    let reply = accepted_reply(&state, owner, OnboardingFieldType::Text, &live).await;
    state
        .private_reply
        .transition(wasmtime::CallHook::CallingHost)
        .unwrap();
    assert!(matches!(
        finish(&mut state, &request(ElicitType::Text), owner, reply, None),
        Ok(ElicitResponse::Value(value)) if value == "fixture",
    ));
    live.store(false, Ordering::SeqCst);
    assert!(
        state
            .private_reply
            .transition(wasmtime::CallHook::ReturningFromHost)
            .is_err()
    );
    assert!(state.private_reply.at_root());
}
