//! Keep revocation retryable until the gateway compatibility fence is durable.

use std::sync::Arc;

use astrid_capsule::profile_cache::{DeviceRemoval, PairProfilePublication};
use astrid_core::profile::{
    DeviceKeyId, DeviceRevocationTarget, ProfileError, ProfileReplacement, ProfileResult,
};
use astrid_core::{PrincipalId, PrincipalUid};
use astrid_storage::gateway_fences::{publish_owned_device, record_owned_device_max};

use super::{AuthorizedRequest, PairIssueError, run_pair_profile_effect};

mod retirement;

pub(super) struct RetirementSubject {
    owner: PrincipalId,
    pub(super) uid: PrincipalUid,
    registration: DeviceRevocationTarget,
}

#[cfg(test)]
mod tests;

/// The caller holds the admin and pairing publication guards through both
/// this fence and the exact profile removal. A failed write leaves the
/// registration available for retry. A cancelled removal after a successful
/// write leaves that owner's existing bearers fenced.
pub(super) async fn before_removal(
    kernel: &Arc<crate::Kernel>,
    authorization: Option<&AuthorizedRequest>,
    principal: &PrincipalId,
    publication: &PairProfilePublication<'_>,
    key: &DeviceKeyId<&str>,
    captured: Option<&DeviceRevocationTarget>,
) -> Result<RetirementSubject, PairIssueError> {
    let (owner, selected) = run_pair_profile_effect(kernel, authorization, principal, |owner| {
        let selected = read_target(publication, owner, key, captured)?;
        Ok::<_, PairIssueError>((owner.clone(), selected))
    })??;
    let directory = &kernel.principal_directory;
    let expected =
        authorization.and_then(|admitted| admitted.effect_target.as_ref().map(|(_, uid)| *uid));
    let uid = directory.bound_uid(&owner, expected).map_err(|error| {
        PairIssueError::Unauthorized(format!("resolve native retirement owner: {error}"))
    })?;
    let pending = directory
        .with_bound_input(&owner, uid, (), |()| {
            let pending = kernel
                .native_device_fences
                .publish(uid, selected.key(), selected.registration().map(Into::into))
                .map_err(|error| {
                    PairIssueError::Internal(format!("publish native device retirement: {error}"))
                })?;
            // Wake existing readers before awaiting durable storage. Fresh
            // signed handshakes must pass the already-published native fence.
            kernel
                .device_sessions
                .begin_registration_retirement(&owner, &selected)
                .map_err(|error| {
                    PairIssueError::Internal(format!("signal native device retirement: {error}"))
                })?;
            Ok::<_, PairIssueError>(pending)
        })
        .map_err(|()| PairIssueError::Unauthorized("native retirement owner changed".into()))??;
    let publish = |subject: &RetirementSubject, epoch| {
        publish_owned_device(
            &kernel.gateway_device_fences,
            &subject.owner,
            subject.registration.key(),
            epoch,
        )
        .map_err(|error| {
            PairIssueError::Internal(format!("publish device retirement fence: {error}"))
        })
    };
    // Neither live fence may be rolled back after a partial write.
    let requested = astrid_runtime::clock::now_epoch_secs();
    let subject = RetirementSubject {
        owner,
        uid,
        registration: selected,
    };
    let live = retirement::LiveFence::publish(subject, requested, publish)?;
    let native = pending.persist(kernel.kv.as_ref()).await.map_err(|error| {
        PairIssueError::Internal(format!("persist native device retirement: {error}"))
    });
    let ready = live.native_persisted(native)?;
    let durable = ready
        .record(|subject, epoch| {
            record_owned_device_max(
                kernel.kv.as_ref(),
                &subject.owner,
                subject.registration.key(),
                epoch,
            )
        })
        .await
        .map_err(|error| {
            PairIssueError::Internal(format!("persist device retirement fence: {error}"))
        });
    ready.finish(durable, publish)
}

/// Remove only the owner and registration carried through the completed fences.
pub(super) fn remove_after_fences(
    kernel: &Arc<crate::Kernel>,
    authorization: Option<&AuthorizedRequest>,
    publication: &PairProfilePublication<'_>,
    subject: RetirementSubject,
) -> Result<ProfileResult<DeviceRemoval<ProfileReplacement>>, PairIssueError> {
    let RetirementSubject {
        owner,
        uid,
        registration,
    } = subject;
    match authorization {
        Some(authorization) => {
            if !retirement::same_owner(
                (&owner, &uid),
                authorization.effect_target.as_ref(),
                PartialEq::eq,
                PartialEq::eq,
            ) {
                return Err(PairIssueError::Unauthorized(
                    "retirement fence does not match the authorized owner".into(),
                ));
            }
            run_pair_profile_effect(kernel, Some(authorization), &owner, |target| {
                publication.remove_captured_device_for_confirmation(target, &registration)
            })
        },
        None => kernel
            .principal_directory
            .with_bound_input(&owner, uid, (), |()| {
                publication.remove_captured_device_for_confirmation(&owner, &registration)
            })
            .map_err(|()| PairIssueError::Unauthorized("native retirement owner changed".into())),
    }
}

fn read_target(
    publication: &PairProfilePublication<'_>,
    owner: &PrincipalId,
    key: &DeviceKeyId<&str>,
    captured: Option<&DeviceRevocationTarget>,
) -> Result<DeviceRevocationTarget, PairIssueError> {
    let profile = match publication.load_profile(owner) {
        Ok(profile) => profile,
        Err(ProfileError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(PairIssueError::BadInput(format!(
                "principal {owner} does not exist (no profile.toml)"
            )));
        },
        Err(error) => {
            return Err(PairIssueError::Internal(format!(
                "profile load failed: {error}"
            )));
        },
    };
    let key_owned = match captured {
        Some(selected) => selected.key().clone(),
        None => DeviceKeyId::new(key.as_str().to_owned()).map_err(PairIssueError::BadInput)?,
    };
    profile
        .auth
        .revocation_target(key_owned)
        .filter(|current| captured.is_none_or(|expected| expected == current))
        .ok_or_else(|| {
            PairIssueError::BadInput(format!(
                "no paired device with key_id {} on principal {owner}",
                key.as_str()
            ))
        })
}
