//! Private typed input transport; schema notifications contain no answer.

use std::sync::Arc;
use std::time::Duration;

use astrid_core::{
    PrincipalId, PrincipalUid,
    profile::{DeviceKeyId, device_sessions::DeviceSession},
};
use astrid_events::ipc::{DeviceStamp, OnboardingFieldType, OwnedDeviceStamp};
use astrid_storage::SecretStore;

use super::{ElicitRequest, ElicitResponse, ErrorCode, HostState, OnboardingField};
use crate::elicitation::{
    ElicitAnswerKind, PendingSecretElicits, SecretElicitError, SecretElicitIdentity,
    SecretElicitKey, SecretElicitReply, SecretValue,
};
use crate::engine::wasm::{PrincipalInvocationGuard, private_reply::Permit};

pub(super) fn collect(
    state: &mut HostState,
    request: &ElicitRequest,
    field: OnboardingField,
    registry: Arc<PendingSecretElicits>,
    operation: Option<PrincipalInvocationGuard>,
) -> Result<ElicitResponse, ErrorCode> {
    let principal = state.effective_principal();
    // Stamp the operator-configured responder device, never the in-flight
    // ingress connection. A private route without a bound device must not
    // wait or publish, including to other devices of the same principal.
    let Some(device) = registry.bound_device(&principal) else {
        return Err(ErrorCode::Unknown(
            "private secret input has no bound responder device".into(),
        ));
    };
    let profile = state
        .profile_cache
        .as_ref()
        .and_then(|cache| cache.resolve(&principal).ok())
        .ok_or_else(|| ErrorCode::Unknown("private responder profile unavailable".into()))?;
    let responder = profile
        .active_device(device)
        .ok_or_else(|| ErrorCode::Unknown("private responder device is inactive".into()))?;
    let mut identity = SecretElicitIdentity::new(
        principal.clone(),
        state.capsule_id.clone(),
        SecretElicitKey::new(request.key.clone()).map_err(|_| ErrorCode::InvalidInput)?,
    );
    // A caller-scoped request must inherit its invocation's UID. Looking
    // up the alias afresh could attach a stale invocation to a replacement.
    let owner_uid = match state.caller_context.as_ref() {
        Some(caller) if caller.principal.is_some() => {
            if let Some(stamped) = caller.transport_principal_uid
                && state.invocation_storage_uid
                    != Some(astrid_core::PrincipalUid::from_bytes(stamped))
            {
                return Err(ErrorCode::Cancelled);
            }
            state.invocation_storage_uid
        },
        _ => state.runtime_owner_uid,
    };
    if let Some(uid) = owner_uid {
        if state
            .principal_directory
            .try_guard_binding(&principal, uid)
            .is_none()
        {
            return Err(ErrorCode::Cancelled);
        }
        identity = identity.with_owner_uid(uid);
    }
    let responder_stamp = astrid_events::ipc::DeviceStamp {
        fingerprint: Some(device.as_str()),
        registration: responder.registration_id.map(Into::into),
    };
    let waiter = registry
        .register_for_device(identity, expected_kind(&field), responder_stamp)
        .map_err(|error| match error {
            SecretElicitError::IdentityMismatch => ErrorCode::Cancelled,
            _ => ErrorCode::Unknown("secret input request capacity unavailable".into()),
        })?;
    let event = super::elicit_request_event(
        astrid_events::ipc::Topic::private_elicit_request(),
        waiter.id().as_uuid(),
        state.capsule_id.to_string(),
        field.clone(),
        principal.to_string(),
        responder_stamp,
        waiter.identity().owner_uid(),
    );
    let secret_key = waiter.identity().key().clone();
    let bus = state.event_bus.clone();
    let cancellation = state.effective_cancel_token();
    let reply = super::util::bounded_block_on_cancellable(
        &state.runtime_handle,
        &state.blocking_semaphore,
        &cancellation,
        async move {
            // Publish only after admission to the blocking-operation budget.
            // The owned waiter is dropped on timeout or capsule cancellation.
            if !bus.publish_native_prompt(&event, waiter.prompt_lease()) {
                return Err(ErrorCode::InvalidInput);
            }
            tokio::time::timeout(
                Duration::from_millis(super::MAX_ELICIT_TIMEOUT_MS),
                waiter.recv(),
            )
            .await
            .map_err(|_| ErrorCode::Timeout)
        },
    );
    let reply = match reply {
        Some(result) => result?,
        None if cancellation.is_cancelled() => return Err(ErrorCode::Cancelled),
        None => return Err(ErrorCode::Timeout),
    };
    if matches!(reply, SecretElicitReply::Cancelled) {
        return Err(ErrorCode::Cancelled);
    }
    finish_reply(
        state,
        &registry,
        ResultTarget {
            principal,
            uid: owner_uid,
            responder: responder_stamp,
            secret_key,
        },
        &field,
        reply,
        operation,
    )
}

struct ResultTarget<'a> {
    principal: PrincipalId,
    uid: Option<PrincipalUid>,
    responder: DeviceStamp<'a>,
    secret_key: SecretElicitKey,
}

fn finish_reply(
    state: &mut HostState,
    registry: &Arc<PendingSecretElicits>,
    target: ResultTarget<'_>,
    field: &OnboardingField,
    reply: SecretElicitReply,
    operation: Option<PrincipalInvocationGuard>,
) -> Result<ElicitResponse, ErrorCode> {
    // Hold both device lifetimes through settlement. The kernel must be able
    // to revalidate both against one current profile and durable fence view.
    let caller_stamp = state.caller_context.as_ref().map_or_else(
        DeviceStamp::default,
        astrid_events::ipc::IpcMessage::device_stamp,
    );
    let caller = state
        .begin_device_operation()
        .map_err(|()| ErrorCode::Cancelled)?;
    let responder_key = target.responder.fingerprint.ok_or(ErrorCode::Cancelled)?;
    let responder_key =
        DeviceKeyId::new(responder_key.to_owned()).map_err(|_| ErrorCode::Cancelled)?;
    let responder = state
        .bind_device_operation(
            &target.principal,
            responder_key,
            target.responder.registration,
        )
        .map_err(|()| ErrorCode::Cancelled)?;
    let answer = registry
        .with_result_authority(
            &target.principal,
            target.uid,
            caller_stamp,
            target.responder,
            || {
                sessions_live(caller.as_ref(), &responder, || {
                    select_guest_answer(state, field, target.secret_key, reply)
                })
            },
        )
        .flatten()
        .ok_or(ErrorCode::Cancelled)??;
    match answer {
        GuestAnswer::Disclose(response) => {
            if registry.requires_hosted_result_scope() {
                let permit =
                    Permit::new(caller, responder, state.effective_cancel_token(), operation);
                state
                    .private_reply
                    .hold(permit)
                    .map_err(|()| ErrorCode::Cancelled)?;
            }
            Ok(response)
        },
        GuestAnswer::Persist(write) => {
            if registry.requires_hosted_result_scope() {
                let registry = Arc::clone(registry);
                let principal = target.principal;
                let uid = target.uid;
                let caller_stamp = OwnedDeviceStamp::from(caller_stamp);
                let responder_stamp = OwnedDeviceStamp::from(target.responder);
                let cancellation = state.effective_cancel_token();
                let admit = Box::new(move || {
                    registry
                        .with_result_authority(
                            &principal,
                            uid,
                            caller_stamp.as_stamp(),
                            responder_stamp.as_stamp(),
                            || {
                                sessions_live(caller.as_ref(), &responder, || {
                                    (!cancellation.is_cancelled()).then_some(())
                                })
                            },
                        )
                        .flatten()
                        .flatten()?;
                    Some(Box::new((caller, responder, operation)) as Box<dyn Send>)
                });
                let stored = write
                    .store
                    .set_with_admission(write.key.as_str(), write.value.expose_as_str(), admit)
                    .map_err(|_| ErrorCode::StoreUnavailable)?;
                if !stored {
                    return Err(ErrorCode::Cancelled);
                }
            } else {
                write
                    .store
                    .set(write.key.as_str(), write.value.expose_as_str())
                    .map_err(|_| ErrorCode::StoreUnavailable)?;
            }
            Ok(ElicitResponse::SecretStored)
        },
    }
}

fn sessions_live<T>(
    caller: Option<&DeviceSession>,
    responder: &DeviceSession,
    operation: impl FnOnce() -> T,
) -> Option<T> {
    let select = || responder.with_live_poll(operation);
    match caller {
        Some(caller) => caller.with_live_poll(select).flatten(),
        None => select(),
    }
}

fn expected_kind(field: &OnboardingField) -> ElicitAnswerKind {
    match &field.field_type {
        OnboardingFieldType::Text => ElicitAnswerKind::Text,
        OnboardingFieldType::Secret => ElicitAnswerKind::Secret,
        OnboardingFieldType::Enum(options) => ElicitAnswerKind::Select(options.clone()),
        OnboardingFieldType::Array => ElicitAnswerKind::Array,
    }
}

enum GuestAnswer {
    Disclose(ElicitResponse),
    Persist(SecretWrite),
}

struct SecretWrite {
    store: Arc<dyn SecretStore>,
    key: SecretElicitKey,
    value: SecretValue,
}

fn select_guest_answer(
    state: &HostState,
    field: &OnboardingField,
    key: SecretElicitKey,
    reply: SecretElicitReply,
) -> Result<GuestAnswer, ErrorCode> {
    // The invocation can retire while the human is answering. Delivery alone
    // does not authorize either returning ordinary input or storing a secret.
    if !state.invocation_authority_active() {
        return Err(ErrorCode::Cancelled);
    }
    match reply {
        SecretElicitReply::Cancelled => Err(ErrorCode::Cancelled),
        SecretElicitReply::Provided(secret) => {
            if !matches!(field.field_type, OnboardingFieldType::Secret) {
                return Err(ErrorCode::InvalidInput);
            }
            Ok(GuestAnswer::Persist(SecretWrite {
                store: Arc::clone(state.effective_secret_store()),
                key,
                value: secret,
            }))
        },
        SecretElicitReply::Value(value) => {
            if let OnboardingFieldType::Enum(options) = &field.field_type
                && !options.iter().any(|option| option == &value)
            {
                return Err(ErrorCode::InvalidInput);
            }
            if matches!(
                field.field_type,
                OnboardingFieldType::Secret | OnboardingFieldType::Array
            ) {
                return Err(ErrorCode::InvalidInput);
            }
            Ok(GuestAnswer::Disclose(ElicitResponse::Value(value)))
        },
        SecretElicitReply::Values(values) => {
            if !matches!(field.field_type, OnboardingFieldType::Array) {
                return Err(ErrorCode::InvalidInput);
            }
            Ok(GuestAnswer::Disclose(ElicitResponse::Values(values)))
        },
    }
}

#[cfg(test)]
#[path = "private_secret/tests.rs"]
mod tests;
