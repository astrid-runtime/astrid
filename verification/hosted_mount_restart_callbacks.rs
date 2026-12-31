//! Compose cold mount identity allocation and callback admission.
use std::collections::HashMap;
use vstd::prelude::*;

use crate::hosted_mount_id_history::{
    publish_after_recovering_mount_sequence, publish_mount_history_without_reviving_retired_id,
};

verus! {

/// A cold registry cannot revive the retired ID, and an old credential
/// submitted to a selected replacement has no accepted operation.
/// The digest projections describe the concrete listener and request.
fn cold_mount_history_refuses_previous_callback(
    retired: u128, retired_sequence: u64, recovered: u64,
    admissions: &[(u64, u128, u64, bool)], replacement: u128,
    installed_digest: [u8; 32], previous_digest: [u8; 32],
    operation: crate::storage_filesystem::StorageFilesystemOperationV1,
) -> (result: Option<crate::storage_callback::Admission<u64, crate::storage_filesystem::StorageFilesystemOperationV1>>)
    requires
        retired_sequence <= recovered,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
            == retired_sequence as u128,
        forall|i: int| 0 <= i < admissions.len() ==>
            recovered < admissions@[i].0
            && ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
        installed_digest@ != previous_digest@,
    ensures
        replacement == retired ==> result.is_none(),
        result matches Some(admission) ==> admission is Unauthorized,
{
    let mut live = HashMap::<u128, u64>::new();
    publish_mount_history_without_reviving_retired_id(
        &mut live, retired, retired_sequence, recovered, admissions,
    );
    let allocation = *live.get(&replacement)?;
    let (_, admission) = crate::lease_model::previous_credential_cannot_enter_fresh_listener(
        (), allocation, operation, true, true, &installed_digest,
        &previous_digest, previous_digest,
        |supplied: &[u8; 32]| -> (digest: [u8; 32])
            requires *supplied == previous_digest,
            ensures digest == previous_digest,
        { *supplied },
        |expected: &[u8; 32], actual: &[u8; 32]| -> (equal: bool)
            ensures equal == (expected@ == actual@),
        {
            if expected.as_slice() != actual.as_slice() { return false; }
            assert(expected@ =~= actual@);
            true
        },
    );
    Some(admission)
}


/// Exhibit both outcomes on the same replacement after a fresh reservation.
pub(super) fn cold_mount_replacement_accepts_its_own_callback(
    retired: u128, retired_sequence: u64, recovered: u64, next: u64,
    issued: u128, allocation: u64, own_digest: [u8; 32], previous_digest: [u8; 32],
    old_operation: crate::storage_filesystem::StorageFilesystemOperationV1,
    own_operation: crate::storage_filesystem::StorageFilesystemOperationV1,
) -> (result: (
    crate::storage_callback::Admission<u64, crate::storage_filesystem::StorageFilesystemOperationV1>,
    crate::storage_callback::Admission<u64, crate::storage_filesystem::StorageFilesystemOperationV1>,
))
    requires
        retired_sequence <= recovered < next,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
            == retired_sequence as u128,
        (issued & 0x3fff_ffff_ffff_ffff) | (((issued >> 64) & 3) << 62)
            == next as u128,
        own_digest@ != previous_digest@,
    ensures
        result.0 is Unauthorized,
        result.1 matches crate::storage_callback::Admission::Accepted(grant)
            && grant.binding().0 == allocation && grant.binding().1 == own_operation,
{
    let mut table = HashMap::<u128, u64>::new();
    let published = publish_after_recovering_mount_sequence(
        &mut table, retired, retired_sequence, recovered, next, issued, allocation, false,
    );
    assert(published);
    let selected = *table.get(&issued).unwrap();
    let (_, old) = crate::lease_model::previous_credential_cannot_enter_fresh_listener(
        (), selected, old_operation, true, true, &own_digest, &previous_digest, previous_digest,
        |supplied: &[u8; 32]| -> (digest: [u8; 32])
            requires *supplied == previous_digest,
            ensures digest == previous_digest,
        { *supplied },
        |expected: &[u8; 32], actual: &[u8; 32]| -> (equal: bool)
            ensures equal == (expected@ == actual@),
        {
            if expected.as_slice() != actual.as_slice() { return false; }
            assert(expected@ =~= actual@);
            true
        },
    );
    let authenticated = crate::storage_callback::authenticates_live_lease(
        true,
        || -> (accepted: bool) ensures accepted {
            crate::storage_callback::compare_credential(
                &own_digest, &own_digest,
                |supplied: &[u8; 32]| -> (digest: [u8; 32])
                    requires *supplied == own_digest,
                    ensures digest == own_digest,
                { *supplied },
                |expected: &[u8; 32], actual: &[u8; 32]| -> (equal: bool)
                    requires expected@ == actual@,
                    ensures equal,
                {
                    let expected_bytes = expected.as_slice();
                    let actual_bytes = actual.as_slice();
                    assert(expected_bytes@ =~= actual_bytes@);
                    expected_bytes == actual_bytes
                },
            )
        },
    );
    let (_, own) = crate::storage_callback::admit_request(
        (), selected, true, authenticated, true, own_operation,
    );
    (old, own)
}


/// Carry both generation-specific endpoint names with their callback outcomes.
fn cold_fskit_replacement_preserves_endpoint_and_callback_separation(
    retired_sequence: u64, recovered: u64, next: u64, namespace: u64,
    allocation: u64, own_digest: [u8; 32], previous_digest: [u8; 32],
    old_operation: crate::storage_filesystem::StorageFilesystemOperationV1,
    own_operation: crate::storage_filesystem::StorageFilesystemOperationV1,
) -> (result: (
    Vec<u8>, Vec<u8>,
    crate::storage_callback::Admission<u64, crate::storage_filesystem::StorageFilesystemOperationV1>,
    crate::storage_callback::Admission<u64, crate::storage_filesystem::StorageFilesystemOperationV1>,
))
    requires retired_sequence <= recovered < next, namespace < (1u64 << 58),
        own_digest@ != previous_digest@,
    ensures result.0@ != result.1@,
        result.0@.len() == 26, result.1@.len() == 26,
        result.2 is Unauthorized,
        result.3 matches crate::storage_callback::Admission::Accepted(grant)
            && grant.binding().0 == allocation,
{
    let retired = crate::mount_watermark_codec::mount_namespaced_uuid(retired_sequence, namespace);
    let replacement = crate::mount_watermark_codec::mount_namespaced_uuid(next, namespace);
    assert(retired != replacement);
    let (old_name, new_name) =
        crate::hosted_mount_generation::mount_endpoint_restart::fskit_durable_recovered_filename_pair(
            retired, replacement,
        );
    let (old, own) = cold_mount_replacement_accepts_its_own_callback(
        retired, retired_sequence, recovered, next, replacement, allocation,
        own_digest, previous_digest, old_operation, own_operation,
    );
    (old_name, new_name, old, own)
}


/// Complete an already admitted write before observing retirement, then
/// use the same retired ID for cold callback selection. The caller supplies
/// the persisted owner root and the recovered allocation watermark.
fn restart_after_drained_owner_write(
    callbacks: &mut crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requester: [u8; 32], caller: [u8; 32],
    retired: u128, retired_sequence: u64, recovered: u64,
    next: u64, replacement: u128, allocation: u64,
    own_digest: [u8; 32], previous_digest: [u8; 32],
    operation: crate::storage_filesystem::StorageFilesystemOperationV1,
    replacement_operation: crate::storage_filesystem::StorageFilesystemOperationV1,
    held: crate::ObjectId, prior: crate::RootState,
    committed: crate::commit_outcome::CommitOutcome,
    recovered_root: Option<crate::RootState>,
) -> (result: Option<(
    crate::root_transition::Replay,
    crate::storage_callback::Admission<u64, crate::storage_filesystem::StorageFilesystemOperationV1>,
    crate::storage_callback::Admission<u64, crate::storage_filesystem::StorageFilesystemOperationV1>,
)>)
    requires
        old(callbacks).parts() == (false, 2usize),
        connections.parts() == (true, 0usize),
        retired_sequence <= recovered < next,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
            == retired_sequence as u128,
        (replacement & 0x3fff_ffff_ffff_ffff) | (((replacement >> 64) & 3) << 62)
            == next as u128,
        own_digest@ != previous_digest@,
        committed.binding().0.generation.value() as int == prior.generation.value() as int + 1,
    ensures
        result.is_some() == (caller@ == requester@),
        result.is_none() ==> final(callbacks).parts() == old(callbacks).parts(),
        result matches Some((replay, old, new)) ==> {
            &&& old is Unauthorized
            &&& new matches crate::storage_callback::Admission::Accepted(grant)
            &&& grant.binding().0 == allocation && grant.binding().1 == replacement_operation
            &&& final(callbacks).parts() == (true, 0usize)
            &&& (replay is Apply) == (recovered_root == Some(prior))
            &&& (replay is AlreadyPublished) == (recovered_root == Some(committed.binding().0))
            &&& (replay is Conflict) ==
                (recovered_root != Some(prior) && recovered_root != Some(committed.binding().0))
        },
{
    // The original requester's authority applies to the old allocation.
    let selected = crate::storage_lease_requester::select_management_lease(
        retired, Some(requester), false,
        || -> (uid: Option<[u8; 32]>) ensures uid == Some(caller) { Some(caller) },
    )?;
    callbacks.close();
    let late = callbacks.admit();
    assert(!late);

    // The worker has both the effect and callback permits. Losing its
    // waiter does not release either permit. Retirement can observe
    // completion only after releasing both.
    let pending = callbacks.observe_drain();
    assert(pending.is_none());
    let effect_release = callbacks.release_for_drain();
    assert(effect_release == Some(false));
    let pending = callbacks.observe_drain();
    assert(pending.is_none());
    let callback_release = callbacks.release_for_drain();
    assert(callback_release == Some(true));

    let receipt = crate::hosted_runtime_work::native_mount_revocation_receipt(
        callbacks, connections, true, true, true, selected,
        retired_sequence, retired_sequence, &Err::<(), ()>(()), Some(retired_sequence),
        String::new(), String::new(), Ok(()), true, true, String::new(),
    );
    let retired_id = receipt.ok()?;
    let (old, new) = cold_mount_replacement_accepts_its_own_callback(
        retired_id, retired_sequence, recovered, next, replacement, allocation,
        own_digest, previous_digest, operation, replacement_operation,
    );
    let replay = crate::lease_model::replay::mount_root_replay_preserves_the_admitted_transition(
        held, Some(held), prior, committed, recovered_root,
    )?;
    Some((replay, old, new))
}

}
