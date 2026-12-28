//! Connect the cancelled worker's publication and retirement to cold startup.
use super::*;
use crate::mount_destination::{Backend, Target};
use crate::storage_subtree::Owner;

verus! {

struct CancelledReplyObservations {
    cancelled: Option<Result<CommitOutcome, u64>>,
    after_drain: Option<(u64, u64, crate::RootState, u64)>,
}

/// Recover the internal result while preserving both reply refusal observations.
fn restart_after_cancelled_owner_overwrite<Publish,W,R,H,Decode,Encode>(
    request: u64, token: u64, expected: u64,
    issued: Destinations<u64, OwnerScope, u64>,
    operation: StorageFilesystemOperationV1,
    live: bool, writable: bool, guard: Option<u64>, live_after_wait: bool,
    retained: Option<u64>, fresh: Option<u64>,
    held: crate::ObjectId, original: &[u8], budget: u64, publish: Publish,
    callbacks: &mut crate::runtime_work_state::State,
    connections: &mut crate::runtime_work_state::State,
    peer_callbacks: usize, peer_connections: usize,
    recovered: &crate::hosted_recovered_roots::Loaded<u64>,
    predecessor: crate::RootState, catalog_file: Option<crate::ObjectId>,
    cold_file: Option<crate::ObjectId>, cold_bytes: &[u8],
    reader: &mut R, journal: &crate::hosted_acknowledged_root::JournalCommit,
    journal_name: &[u8], scheme: crate::root_wire::Scheme, journal_limit: u64, hash: H,
    decode: Decode, encode: Encode, caller: [u8; 32], restart: OwnerRestart<'_>,
) -> (out: Option<((CommitOutcome,crate::ObjectId,u64),u128,
    (RestartAdmission,RestartAdmission),CancelledReplyObservations)>)
    where Publish: FnOnce(&(u64,u64,String,crate::ObjectId),u64,u64,u64,&[u8])
        -> Result<GroupedWrite<W>,u8>,
        R: crate::frame_repair::FrameReader,
        H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        Decode: FnOnce(&[u8])->Option<u64>, Encode: FnOnce(&u64)->Vec<u8>,
    requires
        issued.parts().1.0 is OwnerRoot,
        issued.parts().1.0->OwnerRoot_0 is Principal,
        operation.canonical_paths(), !operation.publication_mutation(),
        !old(callbacks).parts().0,
        old(callbacks).parts().1 as int == peer_callbacks as int + 2,
        old(connections).parts().1 == peer_connections,
        restart.retired_sequence == issued.parts().0,
        restart.system != issued.parts().1.0->OwnerRoot_0->Principal_0,
        (restart.retired & 0x3fff_ffff_ffff_ffff) | (((restart.retired >> 64) & 3) << 62)
            == restart.retired_sequence as u128,
        (restart.replacement & 0x3fff_ffff_ffff_ffff) | (((restart.replacement >> 64) & 3) << 62)
            == restart.next_sequence as u128,
        restart.retired_digest@ != restart.replacement_digest@,
        forall|name:&[u8]| #[trigger] decode.requires((name,)),
        forall|owner:&u64| #[trigger] encode.requires((owner,)),
        forall|name:&[u8],key:u64| #[trigger] decode.ensures((name,),Some(key)) && name@ == journal_name@
            ==> key == issued.parts().1.0->OwnerRoot_0->Principal_0,
        old(reader).target() == journal.target@,
        recovered.journal@ == Some((old(reader).target(), old(reader).image())),
        recovered.end == old(reader).image().len(),
        old(reader).position() == journal.offset,
        journal_name.len() < u64::MAX,
        journal.payload@ == crate::journal_transition::wire(
            journal_name@, scheme, Some(predecessor), journal.outcome.binding().0,
        ),
        crate::frame_scan::authentic(
            old(reader).image(), journal.offset, journal.payload@,
            crate::arena_frame::ROOT_MAGIC, crate::arena_frame::FRAME_VERSION, journal_limit, hash,
        ),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
        forall|a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@ == b@
            && #[trigger] hash.ensures((crate::arena_frame::ROOT_MAGIC,journal.payload@.len() as u64,a),d)
            && #[trigger] hash.ensures((crate::arena_frame::ROOT_MAGIC,journal.payload@.len() as u64,b),e)
            ==> d == e,
        forall|target: &(u64,u64,String,crate::ObjectId), old: u64, extent: u64, at: u64, bytes: &[u8], receipt: GroupedWrite<W>|
            #[trigger] publish.ensures((target, old, extent, at, bytes), Ok(receipt))
                && receipt.0.binding().1 is Some
                && receipt.0.binding().1->Some_0 is Journal
                ==> receipt.0.binding().0 == journal.outcome
                    && receipt.0.binding().1->Some_0->Journal_0.offset == journal.offset,
        vstd::std_specs::btree::btree_map_inv(&recovered.roots),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        operation matches StorageFilesystemOperationV1::Write { path, offset, data } ==>
            forall|length: u64, bytes: &[u8]|
                0 < data@.len() <= budget && offset < original@.len()
                && offset as int + data@.len() <= i64::MAX && original@.len() <= i64::MAX
                && bytes@ == overwrite_bytes(original@, data@, offset as int)
                && length == bytes@.len()
                ==> #[trigger] publish.requires((
                    &(issued.parts().1.0->OwnerRoot_0->Principal_0, issued.parts().2, path, held),
                    original@.len() as u64, length, offset, bytes,
                )),
    ensures
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            &&& live && writable && token == expected && live_after_wait
            &&& guard == Some(issued.parts().2)
            &&& retained == Some(issued.parts().0) && fresh == Some(issued.parts().0)
            &&& caller@ == issued.parts().1.1@
            &&& catalog_file == Some(held)
            &&& write_publication(publish, (owner, issued.parts().2), operation, held,
                original@, cold_bytes@.len() as u64, commit, file, position)
            &&& commit == journal.outcome && position == journal.offset
            &&& recovered.roots@.get(owner) == Some(commit.binding().0)
            &&& cold_file == Some(file)
            &&& (operation matches StorageFilesystemOperationV1::Write { offset, data, .. }
                && cold_bytes@ == overwrite_bytes(original@, data@, offset as int))
            &&& final(callbacks).parts() == (true, 0usize)
            &&& final(connections).parts() == (true, 0usize)
            &&& retired == restart.retired && restart.listener_and_registry_retired(issued.parts().0)
            &&& reply.cancelled.is_none() && reply.after_drain.is_none()
            &&& restart.replacement_permitted()
            &&& restart.reservation_succeeded(recovered.roots@.get(restart.system))
            &&& old is Unauthorized
            &&& new matches crate::storage_callback::Admission::Accepted(grant)
            &&& grant.binding().0 == restart.replacement_allocation
            &&& grant.binding().1 == restart.replacement_operation
        },
{
    let (lease, _, (target, requester), backing, effect, _) = decoded_mount_path_runs_with_its_own_permit(
        request, token, expected, issued, operation, live, writable, guard,
        live_after_wait, retained, fresh,
    )?;
    let (backing, backend) = target.backend_on(backing, effect);
    let Backend::Filesystem(Target::OwnerRoot(Owner::Principal(owner)), effect) = backend
        else { return None; };
    let StorageFilesystemOperationV1::Write { path, offset, data } = effect
        else { return None; };
    if data.len() == 0 || data.len() as u64 > budget || offset >= original.len() as u64
        || original.len() as u64 > i64::MAX as u64
        || !crate::storage_lease_requester::same_requester(Some(requester), Some(caller))
    {
        return None;
    }
    let end = offset.checked_add(data.len() as u64)?;
    if end > i64::MAX as u64 || end > usize::MAX as u64 { return None; }
    let write = (owner, backing, path, held);
    let (result, retired) = cancelled_owner_write_publication(
        Ghost(issued), lease, requester, &write, original, data.as_slice(), offset as usize,
        predecessor, catalog_file, callbacks, connections, peer_callbacks, peer_connections,
        publish, &restart, caller,
    );
    let (commit, file, position) = result.ok()?;
    let retired = retired?;
    proof {
        let (bytes, receipt) = choose|bytes:&[u8],receipt:GroupedWrite<W>|
            bytes@ == overwrite_bytes(original@, data@, offset as int)
            && selected_journal_receipt(receipt, commit, file, position)
            && #[trigger] publish.ensures((
                &write, original@.len() as u64, bytes@.len() as u64, offset, bytes,
            ), Ok(receipt));
        assert(publish.ensures((
            &write, original@.len() as u64, bytes@.len() as u64, offset, bytes,
        ), Ok(receipt)));
        assert(receipt.0.binding().0 == journal.outcome);
    }
    let cancelled = crate::lease_model::replay::poll_mount_receipt(
        request, (request, Ok(commit)), true,
    );
    // Exercise the reply path with a live, uninterrupted poll. Only the
    // sealed gate returned by drain prevents delivery of the selected commit.
    let after_drain = crate::lease_model::replay::poll_committed_mount_reply(
        callbacks, lease, request, (request, Ok(commit)), request, false, true,
        original.len().max(end as usize) as u64, "",
    );
    let replies = CancelledReplyObservations { cancelled, after_drain };

    let record = reread_owner_publication(
        reader, recovered, journal, position, journal_name, scheme, predecessor, journal_limit, hash,
    ).ok()?;
    let recovered_owner = crate::journal_history::principal(record.principal.as_slice(), decode, encode)?;
    assert(recovered_owner == owner);
    let cold_root = recovered.roots.get(&recovered_owner).copied();
    if !recovered_owner_overwrite_bytes(
        record.replacement, file, cold_root, cold_file, cold_bytes, original, data.as_slice(), offset as usize,
    ) {
        return None;
    }
    let system_root = recovered.roots.get(&restart.system).copied();
    let admissions = admit_replacement_from_retirement(
        retired, restart, system_root, StorageFilesystemOperationV1::Write { path: write.2, offset, data },
    )?;
    Some(((commit, file, position), retired, admissions, replies))
}

}
