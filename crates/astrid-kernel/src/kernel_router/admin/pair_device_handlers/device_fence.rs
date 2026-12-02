//! Keep revocation retryable until the gateway compatibility fence is durable.

use std::sync::Arc;

use astrid_capsule::profile_cache::PairProfilePublication;
use astrid_core::PrincipalId;
use astrid_core::profile::{DeviceKeyId, DeviceRevocationTarget, ProfileError};
use astrid_storage::gateway_fences::{publish_owned_device, record_owned_device_max};

use super::{AuthorizedRequest, PairIssueError, run_pair_profile_effect};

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
) -> Result<DeviceRevocationTarget, PairIssueError> {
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
    let publish = |epoch| {
        publish_owned_device(&kernel.gateway_device_fences, &owner, selected.key(), epoch).map_err(
            |error| PairIssueError::Internal(format!("publish device retirement fence: {error}")),
        )
    };
    // Neither live fence may be rolled back after a partial write.
    let requested = astrid_runtime::clock::now_epoch_secs();
    publish(requested)?;
    pending.persist(kernel.kv.as_ref()).await.map_err(|error| {
        PairIssueError::Internal(format!("persist native device retirement: {error}"))
    })?;
    let durable = record_owned_device_max(kernel.kv.as_ref(), &owner, selected.key(), requested)
        .await
        .map_err(|error| {
            PairIssueError::Internal(format!("persist device retirement fence: {error}"))
        })?;
    publish(durable)?;
    Ok(selected)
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
