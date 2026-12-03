//! Return only the empty acknowledgement for this request's committed self-revocation.

mod selection;

use std::sync::Arc;

use astrid_core::{PrincipalId, kernel_api::AdminResponseBody};
use astrid_storage::gateway_fences::rejects_owned_device_bearer;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::error::{GatewayError, GatewayResult};
use crate::routes::principals::{caller_from, unexpected};
use crate::state::GatewayState;

#[derive(Clone)]
pub(super) struct Admission(Arc<()>);

#[derive(Clone)]
struct Completed(Arc<()>);

impl Admission {
    pub(super) fn attach(request: &mut Request<Body>) -> Self {
        let admission = Self(Arc::new(()));
        request.extensions_mut().insert(admission.clone());
        admission
    }

    pub(super) fn same_request(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(super) fn take_acknowledgement(&self, response: &mut Response) -> Option<Response> {
        let completed = response
            .extensions_mut()
            .remove::<Completed>()
            .map(|ticket| ticket.0);
        selection::select(&self.0, completed, Arc::ptr_eq, || {
            StatusCode::NO_CONTENT.into_response()
        })
    }
}

/// Complete the HTTP response after the correlated kernel retirement.
pub(crate) async fn finish_retirement(
    state: &GatewayState,
    request: Request<Body>,
    target: (&PrincipalId, &str),
    retired_key: String,
    retired_calling_device: bool,
) -> GatewayResult<Response> {
    let caller = caller_from(&request)?;
    let issued_at = caller.issued_at_epoch;
    let same_owner = caller.principal == *target.0;
    let caller_key = caller.device_key_id.clone();
    let Some(retirement) = selection::Retirement::bind(
        request,
        target,
        same_owner,
        caller_key.as_deref(),
        &retired_key,
        retired_calling_device,
    ) else {
        return Err(unexpected(AdminResponseBody::PairDeviceRevoked {
            key_id: retired_key,
            retired_calling_device,
        }));
    };
    let (owner, key) = retirement.target();
    let published = if state.kernel_device_fences {
        Ok(())
    } else {
        publish_standalone_device_fence(state, owner, key).await
    };
    let fenced = published.and_then(|()| {
        if retirement.needs_self_ack() {
            observe_scoped_fence(state, owner, key, issued_at)
        } else {
            Ok(())
        }
    });
    Ok(match retirement.finish(fenced)? {
        Some(admitted) => acknowledge(&admitted),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

fn observe_scoped_fence(
    state: &GatewayState,
    owner: &PrincipalId,
    key: &str,
    issued_at: u64,
) -> GatewayResult<()> {
    let live = state
        .revoked_key_ids
        .read()
        .map_err(|_| GatewayError::Internal(anyhow::anyhow!("device revocation map poisoned")))?;
    if rejects_owned_device_bearer(&live, owner.as_str(), key, issued_at) {
        Ok(())
    } else {
        Err(GatewayError::Internal(anyhow::anyhow!(
            "device retirement missing the caller's effective scoped fence"
        )))
    }
}

async fn publish_standalone_device_fence(
    state: &GatewayState,
    owner: &PrincipalId,
    fingerprint: &str,
) -> GatewayResult<()> {
    use astrid_core::profile::DeviceKeyId;
    use astrid_storage::gateway_fences::{publish_owned_device, record_retired_device_max};

    let key = DeviceKeyId::new(fingerprint)
        .map_err(|error| GatewayError::Internal(anyhow::anyhow!(error)))?;
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let published = if let Some(store) = state.storage_kv.as_deref() {
        match record_retired_device_max(store, owner, &key, epoch).await {
            Ok(epoch) => epoch,
            Err(error) => {
                publish_owned_device(&state.revoked_key_ids, owner, &key, u64::MAX)
                    .map_err(|error| GatewayError::Internal(error.into()))?;
                return Err(GatewayError::Internal(error.into()));
            },
        }
    } else {
        epoch
    };
    publish_owned_device(&state.revoked_key_ids, owner, &key, published)
        .map_err(|error| GatewayError::Internal(error.into()))
}

/// Call only after the correlated kernel reply confirms retirement of the
/// caller's registration and the gateway fence has been published.
fn acknowledge(request: &Request<Body>) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Some(admission) = request.extensions().get::<Admission>() {
        response
            .extensions_mut()
            .insert(Completed(Arc::clone(&admission.0)));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_matching_request_can_release_the_empty_acknowledgement() {
        let mut first = Request::new(Body::empty());
        let mut second = Request::new(Body::empty());
        let a = Admission::attach(&mut first);
        let b = Admission::attach(&mut second);

        let mut other_response = acknowledge(&second);
        assert!(a.take_acknowledgement(&mut other_response).is_none());
        assert!(b.take_acknowledgement(&mut other_response).is_none());

        let mut response = acknowledge(&first);
        *response.status_mut() = StatusCode::OK;
        *response.body_mut() = Body::from("discard these bytes");
        let empty = a.take_acknowledgement(&mut response).unwrap();
        assert_eq!(empty.status(), StatusCode::NO_CONTENT);
        assert!(http_body::Body::is_end_stream(empty.body()));
        assert!(a.take_acknowledgement(&mut response).is_none());
    }
}
