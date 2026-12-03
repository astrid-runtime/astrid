//! Return only the empty acknowledgement for this request's committed self-revocation.

mod selection;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use astrid_core::profile::DeviceKeyId;
use astrid_core::{
    PrincipalId,
    kernel_api::{AdminResponseBody, SelfDeviceRetirement},
};
use astrid_storage::KvStore;
use astrid_storage::gateway_fences::{
    DeviceFences, publish_owned_device, record_retired_device_max, rejects_owned_device_bearer,
};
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
    evidence: Option<&SelfDeviceRetirement>,
) -> GatewayResult<Response> {
    let caller = caller_from(&request)?;
    let issued_at = caller.issued_at_epoch;
    let same_owner = caller.principal == *target.0;
    let caller_key = caller.device_key_id.clone();
    let caller_uid = caller.principal_uid;
    let generation = caller
        .registration_id
        .map(|id| uuid::Uuid::from(id).as_u128());
    let evidence = evidence.filter(|_| retired_calling_device);
    let Some(retirement) = selection::Retirement::bind(
        request,
        target,
        target.0.as_str(),
        &selection::CallerBinding {
            same_owner,
            key: caller_key.as_deref(),
            uid: caller_uid.as_ref().map(astrid_core::PrincipalUid::as_bytes),
            generation,
        },
        &retired_key,
        evidence.map(|retired| selection::RetiredBinding {
            alias: retired.principal.as_str(),
            uid: retired.principal_uid.as_bytes(),
            generation: retired
                .registration_id
                .map(|id| uuid::Uuid::from(id).as_u128()),
        }),
    ) else {
        return Err(unexpected(AdminResponseBody::PairDeviceRevoked {
            key_id: retired_key,
            retired_calling_device,
        }));
    };
    let (owner, key) = retirement.target();
    let key =
        DeviceKeyId::new(key).map_err(|error| GatewayError::Internal(anyhow::anyhow!(error)))?;
    let self_ack = retirement.needs_self_ack();
    let published = if state.kernel_device_fences {
        Ok(())
    } else {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|elapsed| elapsed.as_secs());
        publish_standalone_device_fence(
            &state.revoked_key_ids,
            state.storage_kv.as_deref(),
            owner,
            &key,
            now,
            self_ack.then_some(issued_at),
        )
        .await
    };
    let fenced = published.and_then(|()| {
        if self_ack {
            observe_scoped_fence(state, owner, key.as_str(), issued_at)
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
    live: &DeviceFences,
    store: Option<&dyn KvStore>,
    owner: &PrincipalId,
    key: &DeviceKeyId<&str>,
    observed_epoch: Option<u64>,
    admitted_issuance: Option<u64>,
) -> GatewayResult<()> {
    let epoch = selection::standalone_epoch(observed_epoch, admitted_issuance);
    let published = if let Some(store) = store {
        match record_retired_device_max(store, owner, key, epoch).await {
            Ok(epoch) => epoch,
            Err(error) => {
                publish_owned_device(live, owner, key, u64::MAX)
                    .map_err(|error| GatewayError::Internal(error.into()))?;
                return Err(GatewayError::Internal(error.into()));
            },
        }
    } else {
        epoch
    };
    publish_owned_device(live, owner, key, published)
        .map_err(|error| GatewayError::Internal(error.into()))?;
    if observed_epoch.is_none() {
        return Err(GatewayError::Internal(anyhow::anyhow!(
            "device fence is published but the gateway clock is before the Unix epoch"
        )));
    }
    Ok(())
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

    #[tokio::test]
    async fn standalone_publication_covers_issuance_and_fences_a_broken_clock() {
        use astrid_storage::gateway_fences::{REVOCATION_NAMESPACE, decode, device_address};
        use astrid_storage::kv::MemoryKvStore;

        let live = DeviceFences::default();
        let store = MemoryKvStore::new();
        let owner = PrincipalId::new("owner").unwrap();
        let key = DeviceKeyId::new("0123456789abcdef").unwrap();
        let address = device_address(owner.as_str(), key.as_str());

        publish_standalone_device_fence(&live, Some(&store), &owner, &key, Some(7), Some(11))
            .await
            .unwrap();
        assert_eq!(live.read().unwrap().get(&address), Some(&11));
        let durable = store.get(REVOCATION_NAMESPACE, &address).await.unwrap();
        assert_eq!(durable.as_deref().and_then(decode), Some(11));

        assert!(
            publish_standalone_device_fence(&live, Some(&store), &owner, &key, None, Some(11))
                .await
                .is_err()
        );
        assert_eq!(live.read().unwrap().get(&address), Some(&u64::MAX));
        let durable = store.get(REVOCATION_NAMESPACE, &address).await.unwrap();
        assert_eq!(durable.as_deref().and_then(decode), Some(u64::MAX));
    }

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
