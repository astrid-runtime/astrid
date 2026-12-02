//! Private typed input transport; schema notifications contain no answer.

use std::sync::Arc;
use std::time::Duration;

use astrid_events::ipc::OnboardingFieldType;

use super::{ElicitRequest, ElicitResponse, ErrorCode, HostState, OnboardingField};
use crate::elicitation::{
    ElicitAnswerKind, PendingSecretElicits, SecretElicitError, SecretElicitIdentity,
    SecretElicitKey, SecretElicitReply,
};

pub(super) fn collect(
    state: &mut HostState,
    request: &ElicitRequest,
    field: OnboardingField,
    registry: Arc<PendingSecretElicits>,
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
    // Waiting for a human holds no device session. Re-enter both authority
    // domains before disclosing an answer or persisting a secret.
    let _caller = state
        .begin_device_operation()
        .map_err(|()| ErrorCode::Cancelled)?;
    let _responder = state
        .bind_device_operation(&principal, device.clone(), responder_stamp.registration)
        .map_err(|()| ErrorCode::Cancelled)?;
    into_guest_response(state, request, &field, reply)
}

fn expected_kind(field: &OnboardingField) -> ElicitAnswerKind {
    match &field.field_type {
        OnboardingFieldType::Text => ElicitAnswerKind::Text,
        OnboardingFieldType::Secret => ElicitAnswerKind::Secret,
        OnboardingFieldType::Enum(options) => ElicitAnswerKind::Select(options.clone()),
        OnboardingFieldType::Array => ElicitAnswerKind::Array,
    }
}

fn into_guest_response(
    state: &mut HostState,
    request: &ElicitRequest,
    field: &OnboardingField,
    reply: SecretElicitReply,
) -> Result<ElicitResponse, ErrorCode> {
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
            // Completion only delivers bytes. Authority and persistence remain here,
            // in the same invocation, never in the UI/admin handler or an env reload.
            state
                .effective_secret_store()
                .set(&request.key, secret.expose_as_str())
                .map_err(|_| ErrorCode::StoreUnavailable)?;
            Ok(ElicitResponse::SecretStored)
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
            Ok(ElicitResponse::Value(value))
        },
        SecretElicitReply::Values(values) => {
            if !matches!(field.field_type, OnboardingFieldType::Array) {
                return Err(ErrorCode::InvalidInput);
            }
            Ok(ElicitResponse::Values(values))
        },
    }
}

#[cfg(test)]
#[path = "private_secret/tests.rs"]
mod tests;
