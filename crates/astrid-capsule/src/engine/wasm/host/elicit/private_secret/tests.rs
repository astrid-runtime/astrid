use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use astrid_events::AstridEvent;
use astrid_events::ipc::{IpcMessage, IpcPayload, Topic};
use uuid::Uuid;

use astrid_core::profile::DeviceKeyId;

use super::*;
use crate::elicitation::{SecretElicitError, SecretElicitId};
use crate::engine::wasm::bindings::astrid::elicit::host::{ElicitType, Host};
use crate::engine::wasm::test_fixtures::{mem_secret_store, minimal_host_state};

const INGRESS_DEVICE: &str = "fedcba9876543210";

fn observe_private_prompts(
    bus: &astrid_events::EventBus,
) -> tokio::sync::mpsc::UnboundedReceiver<Arc<AstridEvent>> {
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    bus.observe_native_prompts(move |event, _| {
        let _ = sender.send(Arc::new(event.clone()));
    });
    receiver
}

fn request() -> ElicitRequest {
    ElicitRequest {
        kind: ElicitType::Secret,
        key: "token".into(),
        description: "Enter a token".into(),
        options: None,
        default_value: None,
    }
}

fn text_request() -> ElicitRequest {
    ElicitRequest {
        kind: ElicitType::Text,
        key: "name".into(),
        description: "Enter a name".into(),
        options: None,
        default_value: None,
    }
}

fn select_request() -> ElicitRequest {
    ElicitRequest {
        kind: ElicitType::Select,
        key: "network".into(),
        description: "Choose network".into(),
        options: Some(vec!["mainnet".into(), "testnet".into()]),
        default_value: None,
    }
}

fn array_request() -> ElicitRequest {
    ElicitRequest {
        kind: ElicitType::Array,
        key: "relays".into(),
        description: "Enter relays".into(),
        options: None,
        default_value: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordinary_answer_cannot_resume_retired_or_unauthorized_invocation() {
    for unauthorized in [false, true] {
        for req in [text_request(), select_request(), array_request()] {
            let (_dir, mut state, _, _) = setup();
            let field = super::super::map_to_onboarding_field(&req).unwrap();
            let reply = match req.kind {
                ElicitType::Text => SecretElicitReply::Value("text".into()),
                ElicitType::Select => SecretElicitReply::Value("mainnet".into()),
                ElicitType::Array => SecretElicitReply::Values(vec!["relay".into()]),
                ElicitType::Secret => unreachable!(),
            };
            if unauthorized {
                state.invocation_profile_authorized = false;
            } else {
                state.effective_cancel_token().cancel();
            }
            assert!(matches!(
                select_guest_answer(
                    &state,
                    &field,
                    SecretElicitKey::new(&req.key).unwrap(),
                    reply
                ),
                Err(ErrorCode::Cancelled)
            ));
        }
    }
}

fn identity_for(state: &HostState, key: &str) -> SecretElicitIdentity {
    SecretElicitIdentity::new(
        state.effective_principal().clone(),
        state.capsule_id.clone(),
        SecretElicitKey::new(key).unwrap(),
    )
}

async fn request_id(
    receive: impl std::future::Future<Output = Option<Arc<AstridEvent>>>,
) -> SecretElicitId {
    request_address(receive).await.0
}

async fn request_address(
    receive: impl std::future::Future<Output = Option<Arc<AstridEvent>>>,
) -> (SecretElicitId, astrid_events::ipc::OwnedDeviceStamp) {
    let event = tokio::time::timeout(Duration::from_secs(5), receive)
        .await
        .unwrap()
        .unwrap();
    let AstridEvent::Ipc { message, .. } = &*event else {
        panic!("expected IPC")
    };
    let IpcPayload::ElicitRequest {
        request_id, field, ..
    } = &message.payload
    else {
        panic!("expected schema")
    };
    assert!(field.default.is_none());
    (
        SecretElicitId::from_uuid(*request_id),
        message.device_stamp().into(),
    )
}

fn setup() -> (
    tempfile::TempDir,
    HostState,
    Arc<PendingSecretElicits>,
    SecretElicitIdentity,
) {
    let rt = tokio::runtime::Handle::current();
    let mut state = minimal_host_state(rt.clone());
    state.secret_store = mem_secret_store("capsule:private-test", rt);
    let dir = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let responder = astrid_core::profile::DeviceKey::new(
        "a".repeat(64),
        astrid_core::profile::DeviceScope::Full,
        None,
        0,
    );
    let mut profile = astrid_core::profile::PrincipalProfile::default();
    profile
        .auth
        .methods
        .push(astrid_core::profile::AuthMethod::Keypair);
    profile.add_device(responder.clone());
    profile.save(&home, &state.effective_principal()).unwrap();
    state.profile_cache = Some(Arc::new(
        crate::profile_cache::PrincipalProfileCache::with_home(home),
    ));
    let registry = Arc::new(PendingSecretElicits::for_bindings(
        NonZeroUsize::new(2).unwrap(),
        [(
            state.effective_principal(),
            DeviceKeyId::new(responder.key_id).unwrap(),
        )]
        .into(),
    ));
    state.secret_elicits = Some(Arc::clone(&registry));
    let identity = SecretElicitIdentity::new(
        state.effective_principal().clone(),
        state.capsule_id.clone(),
        SecretElicitKey::new("token").unwrap(),
    );
    (dir, state, registry, identity)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unselected_principal_keeps_legacy_transport() {
    let (_dir, mut state, _, identity) = setup();
    let registry = Arc::new(PendingSecretElicits::for_principals(
        NonZeroUsize::MIN,
        [astrid_core::PrincipalId::new("other-principal").unwrap()].into(),
    ));
    assert!(!registry.routes_principal(identity.principal()));
    assert!(matches!(
        registry.register(identity.clone()),
        Err(SecretElicitError::IdentityMismatch)
    ));
    state.secret_elicits = Some(registry);
    let bus = state.event_bus.clone();
    let mut legacy = bus.subscribe_topic(Topic::elicit_request().as_str());
    let mut native = observe_private_prompts(&bus);
    let host = tokio::task::spawn_blocking(move || state.elicit(request()));
    let id = request_id(legacy.recv()).await;
    bus.publish(AstridEvent::Ipc {
        message: IpcMessage::new(
            Topic::elicit_response(id.as_uuid()),
            IpcPayload::ElicitResponse {
                request_id: id.as_uuid(),
                value: None,
                values: None,
            },
            Uuid::nil(),
        )
        .with_principal(identity.principal().to_string()),
        metadata: astrid_events::EventMetadata::default(),
    });
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), host)
            .await
            .unwrap()
            .unwrap(),
        Err(ErrorCode::Cancelled)
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), native.recv())
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_secret_resumes_host_without_bus_reply_or_reload() {
    let (_dir, mut state, registry, identity) = setup();
    let bus = state.event_bus.clone();
    let mut requests = observe_private_prompts(&bus);
    let mut legacy_requests = bus.subscribe_topic(Topic::elicit_request().as_str());
    let host = tokio::task::spawn_blocking(move || {
        let result = state.elicit(request());
        let stored = state.effective_secret_store().get("token").unwrap();
        (result, stored)
    });
    let id = request_id(requests.recv()).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(20), legacy_requests.recv())
            .await
            .is_err(),
        "native input must not trigger a competing legacy prompt"
    );
    let mut replies = bus.subscribe_topic(Topic::elicit_response(id.as_uuid()).as_str());
    registry
        .complete(id, &identity, "synthetic-private-value".into())
        .unwrap();
    let (result, stored) = tokio::time::timeout(Duration::from_secs(5), host)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Ok(ElicitResponse::SecretStored)));
    assert_eq!(stored.as_deref(), Some("synthetic-private-value"));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), replies.recv())
            .await
            .is_err()
    );
    assert_eq!(
        registry.cancel(id, &identity),
        Err(SecretElicitError::UnknownRequest)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bus_answer_cannot_complete_private_secret_and_cancel_writes_nothing() {
    let (_dir, mut state, registry, identity) = setup();
    let bus = state.event_bus.clone();
    let mut requests = observe_private_prompts(&bus);
    let host = tokio::task::spawn_blocking(move || {
        let result = state.elicit(request());
        (result, state.effective_secret_store().get("token").unwrap())
    });
    let id = request_id(requests.recv()).await;
    bus.publish(AstridEvent::Ipc {
        message: IpcMessage::new(
            Topic::elicit_response(id.as_uuid()),
            IpcPayload::ElicitResponse {
                request_id: id.as_uuid(),
                value: Some("bus-answer".into()),
                values: None,
            },
            Uuid::nil(),
        )
        .with_principal(identity.principal().to_string()),
        metadata: astrid_events::EventMetadata::default(),
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!host.is_finished());
    registry.cancel(id, &identity).unwrap();
    let (result, stored) = tokio::time::timeout(Duration::from_secs(5), host)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(ErrorCode::Cancelled)));
    assert!(stored.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unload_cancels_private_wait_and_rejects_late_secret() {
    let (_dir, mut state, registry, identity) = setup();
    let cancellation = state.effective_cancel_token();
    let mut requests = observe_private_prompts(&state.event_bus);
    let host = tokio::task::spawn_blocking(move || {
        let result = state.elicit(request());
        (result, state.effective_secret_store().get("token").unwrap())
    });
    let id = request_id(requests.recv()).await;
    cancellation.cancel();
    let (result, stored) = tokio::time::timeout(Duration::from_secs(5), host)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(ErrorCode::Cancelled)));
    assert!(stored.is_none());
    assert_eq!(
        registry.complete(id, &identity, "late".into()),
        Err(SecretElicitError::UnknownRequest)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_default_is_rejected_before_public_notification() {
    let (_dir, mut state, _, _) = setup();
    // Keep the publisher alive after the host returns, so this checks absence
    // of a notification rather than observing a closed receiver.
    let bus = state.event_bus.clone();
    let mut requests = observe_private_prompts(&bus);
    let mut req = request();
    req.default_value = Some("must-not-be-published".into());
    let result = tokio::task::spawn_blocking(move || state.elicit(req))
        .await
        .unwrap();
    assert!(matches!(result, Err(ErrorCode::InvalidInput)));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), requests.recv())
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_text_empty_and_cancel_are_distinct() {
    let (_dir, mut state, registry, _) = setup();
    let identity = identity_for(&state, "name");
    let mut requests = observe_private_prompts(&state.event_bus);
    let host = tokio::task::spawn_blocking(move || state.elicit(text_request()));
    let (id, device) = request_address(requests.recv()).await;
    let replacement = astrid_events::ipc::DeviceStamp {
        registration: Some(Uuid::new_v4()),
        ..device.as_stamp()
    };
    assert!(matches!(
        registry.reply_for_device(id, identity.principal(), replacement, None, None),
        Err(SecretElicitError::IdentityMismatch)
    ));
    assert!(matches!(
        registry.reply_for_principal(id, identity.principal(), None, None),
        Err(SecretElicitError::IdentityMismatch)
    ));
    registry
        .reply_for_device(
            id,
            identity.principal(),
            device.as_stamp(),
            Some(String::new()),
            None,
        )
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), host)
            .await
            .unwrap()
            .unwrap(),
        Ok(ElicitResponse::Value(value)) if value.is_empty()
    ));

    let (_dir, mut state, registry, _) = setup();
    let identity = identity_for(&state, "name");
    let mut requests = observe_private_prompts(&state.event_bus);
    let host = tokio::task::spawn_blocking(move || state.elicit(text_request()));
    let (id, device) = request_address(requests.recv()).await;
    registry
        .reply_for_device(id, identity.principal(), device.as_stamp(), None, None)
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), host)
            .await
            .unwrap()
            .unwrap(),
        Err(ErrorCode::Cancelled)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_array_empty_list_is_distinct_from_cancel() {
    let (_dir, mut state, registry, _) = setup();
    let identity = identity_for(&state, "relays");
    let mut requests = observe_private_prompts(&state.event_bus);
    let host = tokio::task::spawn_blocking(move || state.elicit(array_request()));
    let (id, device) = request_address(requests.recv()).await;
    registry
        .reply_for_device(
            id,
            identity.principal(),
            device.as_stamp(),
            None,
            Some(Vec::new()),
        )
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), host)
            .await
            .unwrap()
            .unwrap(),
        Ok(ElicitResponse::Values(values)) if values.is_empty()
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_select_member_completes_and_bus_cannot_answer() {
    let (_dir, mut state, registry, _) = setup();
    let identity = identity_for(&state, "network");
    let bus = state.event_bus.clone();
    let mut requests = observe_private_prompts(&bus);
    let host = tokio::task::spawn_blocking(move || state.elicit(select_request()));
    let (id, device) = request_address(requests.recv()).await;
    bus.publish(AstridEvent::Ipc {
        message: IpcMessage::new(
            Topic::elicit_response(id.as_uuid()),
            IpcPayload::ElicitResponse {
                request_id: id.as_uuid(),
                value: Some("mainnet".into()),
                values: None,
            },
            Uuid::nil(),
        )
        .with_principal(identity.principal().to_string()),
        metadata: astrid_events::EventMetadata::default(),
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!host.is_finished());
    registry
        .reply_for_device(
            id,
            identity.principal(),
            device.as_stamp(),
            Some("mainnet".into()),
            None,
        )
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), host)
            .await
            .unwrap()
            .unwrap(),
        Ok(ElicitResponse::Value(value)) if value == "mainnet"
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unselected_principal_text_keeps_legacy_transport() {
    let (_dir, mut state, _, identity) = setup();
    let registry = Arc::new(PendingSecretElicits::for_principals(
        NonZeroUsize::MIN,
        [astrid_core::PrincipalId::new("other-principal").unwrap()].into(),
    ));
    state.secret_elicits = Some(registry);
    let bus = state.event_bus.clone();
    let mut legacy = bus.subscribe_topic(Topic::elicit_request().as_str());
    let mut native = observe_private_prompts(&bus);
    let host = tokio::task::spawn_blocking(move || state.elicit(text_request()));
    let id = request_id(legacy.recv()).await;
    bus.publish(AstridEvent::Ipc {
        message: IpcMessage::new(
            Topic::elicit_response(id.as_uuid()),
            IpcPayload::ElicitResponse {
                request_id: id.as_uuid(),
                value: Some("from-legacy".into()),
                values: None,
            },
            Uuid::nil(),
        )
        .with_principal(identity.principal().to_string()),
        metadata: astrid_events::EventMetadata::default(),
    });
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), host)
            .await
            .unwrap()
            .unwrap(),
        Ok(ElicitResponse::Value(value)) if value == "from-legacy"
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), native.recv())
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn array_default_and_select_non_member_default_reject_before_notification() {
    let (_dir, mut state, _, _) = setup();
    let bus = state.event_bus.clone();
    let mut requests = observe_private_prompts(&bus);
    let mut array = array_request();
    array.default_value = Some("must-not-publish".into());
    let result = tokio::task::spawn_blocking(move || state.elicit(array))
        .await
        .unwrap();
    assert!(matches!(result, Err(ErrorCode::InvalidInput)));

    let (_dir, mut state, _, _) = setup();
    let mut select = select_request();
    select.default_value = Some("devnet".into());
    let result = tokio::task::spawn_blocking(move || state.elicit(select))
        .await
        .unwrap();
    assert!(matches!(result, Err(ErrorCode::InvalidInput)));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), requests.recv())
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_collect_stamps_bound_device_not_ingress() {
    let (_dir, mut state, registry, identity) = setup();
    let principal = state.effective_principal();
    let expected = state
        .profile_cache
        .as_ref()
        .unwrap()
        .resolve(&principal)
        .unwrap();
    let responder = expected
        .active_device(registry.bound_device(&principal).unwrap())
        .unwrap();
    state.ingress_device_key_id = Some(INGRESS_DEVICE.into());
    let bus = state.event_bus.clone();
    let mut requests = observe_private_prompts(&bus);
    let host = tokio::task::spawn_blocking(move || state.elicit(request()));
    let event = tokio::time::timeout(Duration::from_secs(5), requests.recv())
        .await
        .unwrap()
        .unwrap();
    let AstridEvent::Ipc { message, .. } = &*event else {
        panic!("expected IPC")
    };
    assert_eq!(
        message.device_key_id.as_deref(),
        Some(responder.key_id.as_str())
    );
    assert_eq!(
        message.device_registration_id,
        responder.registration_id.map(Into::into)
    );
    assert_ne!(message.device_key_id.as_deref(), Some(INGRESS_DEVICE));
    let IpcPayload::ElicitRequest { request_id, .. } = &message.payload else {
        panic!("expected schema")
    };
    let id = SecretElicitId::from_uuid(*request_id);
    registry
        .complete(id, &identity, "synthetic-private-value".into())
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), host)
            .await
            .unwrap()
            .unwrap(),
        Ok(ElicitResponse::SecretStored)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_route_without_bound_device_fails_closed_before_wait() {
    let (_dir, mut state, _, identity) = setup();
    let registry = Arc::new(PendingSecretElicits::for_principals(
        NonZeroUsize::MIN,
        [identity.principal().clone()].into(),
    ));
    assert!(registry.routes_principal(identity.principal()));
    assert!(registry.bound_device(identity.principal()).is_none());
    state.secret_elicits = Some(registry);
    let bus = state.event_bus.clone();
    let mut native = observe_private_prompts(&bus);
    let mut legacy = bus.subscribe_topic(Topic::elicit_request().as_str());
    let result = tokio::task::spawn_blocking(move || state.elicit(request()))
        .await
        .unwrap();
    assert!(matches!(result, Err(ErrorCode::Unknown(_))));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), native.recv())
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(20), legacy.recv())
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replacing_the_responder_while_waiting_cancels_guest_delivery() {
    let (dir, mut state, registry, _) = setup();
    let principal = state.effective_principal();
    let cache = state.profile_cache.clone().unwrap();
    let mut requests = observe_private_prompts(&state.event_bus);
    let task = tokio::task::spawn_blocking(move || state.elicit(text_request()));
    let (id, captured) = request_address(requests.recv()).await;
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let mut profile =
        astrid_core::profile::PrincipalProfile::load_required(&home, &principal).unwrap();
    let replacement = astrid_core::profile::DeviceKey::new(
        "a".repeat(64),
        astrid_core::profile::DeviceScope::Full,
        None,
        0,
    );
    assert_eq!(
        Some(replacement.key_id.as_str()),
        captured.as_stamp().fingerprint
    );
    assert_ne!(
        replacement.registration_id.map(Into::into),
        captured.as_stamp().registration
    );
    profile.auth.public_keys.clear();
    profile.add_device(replacement);
    profile.save(&home, &principal).unwrap();
    cache.invalidate(&principal);
    registry
        .reply_for_device(
            id,
            &principal,
            captured.as_stamp(),
            Some("original answer".into()),
            None,
        )
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap(),
        Err(ErrorCode::Cancelled)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_answer_release_requires_scope_after_the_reply_arrives() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (_dir, mut state, standalone, _) = setup();
    let principal = state.effective_principal();
    let owner = PrincipalUid::from_bytes([7; 32]);
    let responder = standalone.bound_device(&principal).unwrap().clone();
    let profile = state
        .profile_cache
        .as_ref()
        .unwrap()
        .resolve(&principal)
        .unwrap();
    let registration = profile
        .active_device(&responder)
        .unwrap()
        .registration_id
        .map(Into::into);
    let stamp = DeviceStamp {
        fingerprint: Some(responder.as_str()),
        registration,
    };
    let new_host = || {
        PendingSecretElicits::for_hosted_bindings(
            NonZeroUsize::MIN,
            [(principal.clone(), responder.clone())].into(),
        )
    };
    let host = Arc::new(new_host());
    let select = |state: &mut HostState,
                  registry: &Arc<PendingSecretElicits>,
                  reply,
                  req: &ElicitRequest| {
        let field = super::super::map_to_onboarding_field(req).unwrap();
        finish_reply(
            state,
            registry,
            ResultTarget {
                principal: principal.clone(),
                uid: Some(owner),
                responder: stamp,
                secret_key: SecretElicitKey::new(&req.key).unwrap(),
            },
            &field,
            reply,
            None,
        )
    };
    let req = text_request();
    assert!(matches!(
        select(
            &mut state,
            &host,
            SecretElicitReply::Value("answer".into()),
            &req
        ),
        Err(ErrorCode::Cancelled)
    ));
    let budget = Arc::new(AtomicUsize::new(0));
    let remaining = Arc::clone(&budget);
    let expected_principal = principal.clone();
    let expected_key = responder.as_str().to_owned();
    let registry = Arc::new(new_host().with_hosted_result_scope(
        move |principal, uid, caller, stamp, release| {
            assert_eq!(principal, &expected_principal);
            assert_eq!(uid, owner);
            assert_eq!(caller, DeviceStamp::default());
            assert_eq!(stamp.fingerprint, Some(expected_key.as_str()));
            assert_eq!(stamp.registration, registration);
            if remaining
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                release();
            }
        },
    ));
    let secret_req = request();
    assert!(matches!(
        select(
            &mut state,
            &registry,
            SecretElicitReply::Value("answer".into()),
            &req
        ),
        Err(ErrorCode::Cancelled)
    ));
    let secret_identity = identity_for(&state, &secret_req.key).with_owner_uid(owner);
    let secret_reply = || async {
        let waiter = registry.register(secret_identity.clone()).unwrap();
        registry
            .complete(waiter.id(), waiter.identity(), "secret".into())
            .unwrap();
        waiter.recv().await
    };
    assert!(matches!(
        select(&mut state, &registry, secret_reply().await, &secret_req),
        Err(ErrorCode::Cancelled)
    ));
    assert!(!state.secret_store.exists(&secret_req.key).unwrap());
    state
        .private_reply
        .transition(wasmtime::CallHook::CallingHost)
        .unwrap();
    budget.store(1, Ordering::SeqCst);
    assert!(matches!(
        select(&mut state, &registry, SecretElicitReply::Value("answer".into()), &req),
        Ok(ElicitResponse::Value(value)) if value == "answer"
    ));
    assert!(state.private_reply.permit().is_some());
    state
        .private_reply
        .transition(wasmtime::CallHook::ReturningFromHost)
        .unwrap();
    assert!(state.private_reply.permit().is_none());
    // Initial selection succeeds, then the worker sees a retired scope.
    budget.store(1, Ordering::SeqCst);
    assert!(matches!(
        select(&mut state, &registry, secret_reply().await, &secret_req),
        Err(ErrorCode::Cancelled)
    ));
    assert!(!state.secret_store.exists(&secret_req.key).unwrap());
    budget.store(2, Ordering::SeqCst);
    assert!(matches!(
        select(&mut state, &registry, secret_reply().await, &secret_req),
        Ok(ElicitResponse::SecretStored)
    ));
    assert_eq!(
        state.secret_store.get(&secret_req.key).unwrap().as_deref(),
        Some("secret")
    );
}

#[path = "tests/lowering.rs"]
mod lowering;
