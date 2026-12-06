//! Construct retirement evidence only after the exact drain and durability barrier.
use std::sync::Arc;

use astrid_capsule::profile_cache::{PublishedRemoval, RemovalConfirmationError};
use astrid_core::PrincipalId;
use astrid_core::kernel_api::{AdminResponseBody, SelfDeviceRetirement};
use astrid_core::profile::{DeviceRevocationTarget, ProfileReplacement};
use tracing::info;

use super::{AuthorizedRequest, PairIssueError};

pub(in crate::kernel_router::admin) struct RevocationReply {
    pub(in crate::kernel_router::admin) body: AdminResponseBody,
    pub(in crate::kernel_router::admin) self_retirement: Option<SelfDeviceRetirement>,
}

impl RevocationReply {
    pub(super) fn without_retirement(body: AdminResponseBody) -> Self {
        Self {
            body,
            self_retirement: None,
        }
    }
}

pub(super) async fn confirm_device_retirement(
    kernel: &Arc<crate::Kernel>,
    authorization: Option<&AuthorizedRequest>,
    published: PublishedRemoval<ProfileReplacement, (PrincipalId, DeviceRevocationTarget)>,
    retired_uid: astrid_core::PrincipalUid,
    confirm: impl FnOnce(&ProfileReplacement) -> std::io::Result<()>,
) -> Result<RevocationReply, PairIssueError> {
    let (owner, registration) = published.subject();
    let retired_registration = registration.registration();
    let retired_generation = retired_registration.map(|id| uuid::Uuid::from(id).as_u128());
    let retired_owner = owner.clone();
    let receipt = kernel
        .device_sessions
        .retire_registration(owner, registration)
        .await
        .map_err(|error| {
            PairIssueError::Internal(format!(
                "device removed but session retirement failed: {error}"
            ))
        })?;
    let receipt = published
        .confirm_matching(
            receipt,
            |(owner, registration), candidate| {
                candidate.certifies_subject(
                    owner.as_str(),
                    registration.key().as_str(),
                    registration
                        .registration()
                        .map(|id| uuid::Uuid::from(id).as_u128()),
                )
            },
            |path| confirm(path),
        )
        .map_err(|error| match error {
            RemovalConfirmationError::ReceiptMismatch => PairIssueError::Internal(
                "device session retirement returned a different registration".to_owned(),
            ),
            RemovalConfirmationError::Barrier(error) => PairIssueError::Internal(format!(
                "device removed from live profile but persistence is unconfirmed: {error}"
            )),
        })?;

    info!(
        principal = receipt.principal(),
        key_id = receipt.key_id(),
        security_event = true,
        "Layer 6 auth.pair.revoke"
    );

    let retired_calling_device = authorization.is_some_and(|caller| {
        caller.expected_uid.is_none_or(|uid| uid == retired_uid)
            && calling_device_matches_revocation(
                caller,
                receipt.principal(),
                receipt.key_id(),
                retired_generation,
            )
    });
    Ok(RevocationReply {
        body: AdminResponseBody::PairDeviceRevoked {
            key_id: receipt.key_id().to_owned(),
            retired_calling_device,
        },
        self_retirement: retired_calling_device.then_some(SelfDeviceRetirement {
            principal: retired_owner,
            principal_uid: retired_uid,
            registration_id: retired_registration,
        }),
    })
}

fn calling_device_matches_revocation(
    caller: &AuthorizedRequest,
    retired_principal: &str,
    retired_key: &str,
    retired_generation: Option<u128>,
) -> bool {
    let matches_key = caller
        .device_key_id
        .as_ref()
        .is_some_and(|key| key.as_str() == retired_key);
    super::super::self_device_revocation::matches_registration(
        caller.principal.as_str() == retired_principal,
        matches_key,
        caller
            .device_registration
            .map(|id| uuid::Uuid::from(id).as_u128()),
        retired_generation,
    )
}
