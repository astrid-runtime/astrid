//! Settle a hosted one-shot reply against the current effect authority.

use astrid_core::{PrincipalUid, profile::DeviceKeyId};
use astrid_events::ipc::{IpcPayload, MessageOrigin};
use astrid_events::{AstridEvent, HostedElicitReply};

use crate::elicitation::SecretValue;
use crate::engine::wasm::{
    PrincipalInvocationGuard,
    private_reply::{Permit, ReplyOwner},
};

use super::{ElicitRequest, ElicitResponse, ElicitType, ErrorCode, HostState};

pub(super) fn finish(
    state: &mut HostState,
    request: &ElicitRequest,
    owner: PrincipalUid,
    reply: HostedElicitReply,
    operation: Option<PrincipalInvocationGuard>,
) -> Result<ElicitResponse, ErrorCode> {
    let (event, authority) = reply.into_parts();
    let AstridEvent::Ipc { message, .. } = event else {
        return Err(ErrorCode::InvalidInput);
    };
    let principal = state.effective_principal();
    if !state.invocation_authority_active()
        || state
            .principal_directory
            .try_guard_binding(&principal, owner)
            .is_none()
    {
        return Err(ErrorCode::Cancelled);
    }

    let caller = state
        .begin_device_operation()
        .map_err(|()| ErrorCode::Cancelled)?;
    // Native replies already retain the exact socket's original session.
    // For a gateway device, acquire a matching session, then recheck the bearer gate.
    let responder = if message.origin == MessageOrigin::RemoteGateway {
        let stamp = message.device_stamp();
        stamp
            .fingerprint
            .map(|fingerprint| {
                let key =
                    DeviceKeyId::new(fingerprint.to_owned()).map_err(|_| ErrorCode::Cancelled)?;
                state
                    .bind_device_operation(&principal, key, stamp.registration)
                    .map_err(|()| ErrorCode::Cancelled)
            })
            .transpose()?
    } else {
        None
    };
    let permit = Permit::hosted(
        caller,
        responder,
        authority,
        ReplyOwner {
            directory: state.principal_directory.clone(),
            principal,
            uid: owner,
        },
        state.effective_cancel_token(),
        operation,
    );
    let IpcPayload::ElicitResponse { value, values, .. } = message.payload else {
        return Err(ErrorCode::InvalidInput);
    };
    if value.is_none() && values.is_none() {
        return Err(ErrorCode::Cancelled);
    }

    match (&request.kind, value, values) {
        (ElicitType::Secret, Some(value), None) => {
            let value = SecretValue::try_new(value).map_err(|_| ErrorCode::InvalidInput)?;
            let stored = state
                .effective_secret_store()
                .set_with_admission(
                    &request.key,
                    value.expose_as_str(),
                    Box::new(move || {
                        permit.with_live(|| ())?;
                        Some(Box::new(permit) as Box<dyn Send>)
                    }),
                )
                .map_err(|_| ErrorCode::StoreUnavailable)?;
            stored
                .then_some(ElicitResponse::SecretStored)
                .ok_or(ErrorCode::Cancelled)
        },
        (ElicitType::Array, None, Some(values)) => {
            disclose(state, permit, ElicitResponse::Values(values))
        },
        (ElicitType::Text | ElicitType::Select, Some(value), None) => {
            disclose(state, permit, ElicitResponse::Value(value))
        },
        _ => Err(ErrorCode::InvalidInput),
    }
}

fn disclose(
    state: &mut HostState,
    permit: Permit,
    response: ElicitResponse,
) -> Result<ElicitResponse, ErrorCode> {
    permit.with_live(|| ()).ok_or(ErrorCode::Cancelled)?;
    state
        .private_reply
        .hold(permit)
        .map_err(|()| ErrorCode::Cancelled)?;
    Ok(response)
}

#[cfg(test)]
#[path = "hosted_settlement/tests.rs"]
mod tests;
