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
            retirement.standalone_cutoff(now, issued_at),
            now.is_some(),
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

pub(crate) async fn publish_standalone_device_fence(
    live: &DeviceFences,
    store: Option<&dyn KvStore>,
    owner: &PrincipalId,
    key: &DeviceKeyId<&str>,
    epoch: u64,
    clock_valid: bool,
) -> GatewayResult<()> {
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
    if !clock_valid {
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
    async fn self_ack_requires_the_signed_owner_and_generation() {
        use crate::auth::{mint_bound_device_bearer, tests::test_state, verify_bearer};
        use astrid_core::PrincipalUid;

        let owner = PrincipalId::new("paired-owner").unwrap();
        let peer = PrincipalId::new("peer-owner").unwrap();
        let uid = PrincipalUid::from_bytes([1; 32]);
        let other_uid = PrincipalUid::from_bytes([2; 32]);
        let key = "0123456789abcdef";
        let generation = Some(uuid::Uuid::new_v4().to_string().parse().unwrap());
        let other_generation = Some(uuid::Uuid::new_v4().to_string().parse().unwrap());
        for (retired_owner, retired_uid, retired_generation, acknowledged) in [
            (&owner, uid, generation, true),
            (&peer, uid, generation, false),
            (&owner, other_uid, generation, false),
            (&owner, uid, other_generation, false),
        ] {
            let mut state = test_state();
            let directory = astrid_storage::PrincipalDirectory::default();
            directory.register(owner.clone(), uid).unwrap();
            Arc::get_mut(&mut state).unwrap().principal_directory = Some(directory);
            let raw = mint_bound_device_bearer(
                &state.signing.signer,
                &owner,
                key,
                generation,
                Some(uid),
                600,
            );
            let caller = verify_bearer(&state, &raw).unwrap();
            assert_eq!(caller.principal_uid, Some(uid));
            let mut request = Request::new(Body::empty());
            let admission = Admission::attach(&mut request);
            request.extensions_mut().insert(caller);
            let evidence = SelfDeviceRetirement {
                principal: retired_owner.clone(),
                principal_uid: retired_uid,
                registration_id: retired_generation,
            };
            let mut response = finish_retirement(
                &state,
                request,
                (&owner, key),
                key.to_owned(),
                true,
                Some(&evidence),
            )
            .await
            .unwrap();
            assert_eq!(
                admission.take_acknowledgement(&mut response).is_some(),
                acknowledged
            );
        }
    }

    #[tokio::test]
    async fn standalone_publication_covers_issuance_and_fences_a_broken_clock() {
        use astrid_storage::gateway_fences::{REVOCATION_NAMESPACE, decode, device_address};
        use astrid_storage::kv::MemoryKvStore;

        let live = DeviceFences::default();
        let store = MemoryKvStore::new();
        let owner = PrincipalId::new("owner").unwrap();
        let key = DeviceKeyId::new("0123456789abcdef").unwrap();
        let address = device_address(owner.as_str(), key.as_str());

        let binding = selection::Retirement::bind(
            (),
            (&owner, key.as_str()),
            owner.as_str(),
            &selection::CallerBinding {
                same_owner: true,
                key: Some(key.as_str()),
                uid: None,
                generation: None,
            },
            key.as_str(),
            Some(selection::RetiredBinding {
                alias: owner.as_str(),
                uid: &[1; 32],
                generation: None,
            }),
        )
        .expect("matching legacy retirement");
        let cutoff = binding.standalone_cutoff(Some(7), 11);
        publish_standalone_device_fence(&live, Some(&store), &owner, &key, cutoff, true)
            .await
            .unwrap();
        assert_eq!(live.read().unwrap().get(&address), Some(&11));
        let durable = store.get(REVOCATION_NAMESPACE, &address).await.unwrap();
        assert_eq!(durable.as_deref().and_then(decode), Some(11));

        let cutoff = binding.standalone_cutoff(None, 11);
        assert!(
            publish_standalone_device_fence(&live, Some(&store), &owner, &key, cutoff, false)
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
