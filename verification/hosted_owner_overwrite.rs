//! Byte and publication evidence for a native principal owner-root overwrite.
use crate::commit_outcome::CommitOutcome;
use crate::storage_callback::{self, Destinations};
use crate::storage_filesystem::StorageFilesystemOperationV1;
use super::decoded_mount_path_runs_with_its_own_permit;
use vstd::prelude::*;

#[path = "hosted_cancelled_owner_restart.rs"]
mod cancelled_restart;

verus! {

pub(crate) open spec fn overwrite_bytes(original: Seq<u8>, patch: Seq<u8>, offset: int) -> Seq<u8> {
    let end = offset + patch.len();
    original.take(offset) + patch
        + original.skip(if end < original.len() { end } else { original.len() as int })
}

/// Materialize the selected overwrite using the same emitter as the native reader.
pub(crate) fn owner_overwrite_stream(
    original: &[u8], patch: &[u8], offset: usize, capacity: usize,
) -> (bytes: Vec<u8>)
    requires
        offset < original@.len(), patch@.len() > 0, capacity > 0,
        offset as int + patch@.len() <= usize::MAX,
    ensures bytes@ == overwrite_bytes(original@, patch@, offset as int),
{
    let old = original.len();
    let patch_end = offset + patch.len();
    let extent = if old > patch_end { old } else { patch_end };
    let ghost expected = original@.take(offset as int) + patch@
        + original@.skip(if patch_end < old { patch_end as int } else { old as int });
    let mut bytes = Vec::<u8>::new();
    while bytes.len() < extent
        invariant
            old == original@.len(),
            patch_end as int == offset as int + patch@.len(),
            offset < old, patch@.len() > 0, capacity > 0,
            extent == if old > patch_end { old } else { patch_end },
            expected == original@.take(offset as int) + patch@
                + original@.skip(if patch_end < old { patch_end as int } else { old as int }),
            bytes@.len() <= extent, bytes@ == expected.take(bytes@.len() as int),
        decreases extent - bytes.len(),
    {
        let at = bytes.len();
        let read = |source: &&[u8], start: u64, count: u64| -> (result: Result<Vec<u8>, ()>)
            ensures match result {
                Ok(chunk) => start as int + count as int <= source@.len()
                    && chunk@ == source@.subrange(start as int, start as int + count as int),
                Err(()) => start as int + count as int > source@.len(),
            },
        {
            if start <= source.len() as u64 && count <= source.len() as u64 - start {
                let mut chunk = Vec::<u8>::new();
                let selected = storage_callback::patch_bytes(source, start as usize, count as usize);
                chunk.extend_from_slice(selected);
                assert(chunk@ =~= selected@);
                Ok(chunk)
            } else {
                Err(())
            }
        };
        let source = &original;
        let result = storage_callback::replacement_chunk(
            source, (old as u64, extent as u64, offset as u64),
            patch, at as u64, capacity, read,
        );
        let (end, chunk) = match result {
            Ok(Some(selected)) => selected,
            _ => { assert(false); unreached() },
        };
        let original_chunk;
        let part = match chunk {
            storage_callback::ReplacementChunk::Patch(part) => part,
            storage_callback::ReplacementChunk::Original(part) => {
                original_chunk = part;
                original_chunk.as_slice()
            },
            _ => { assert(false); unreached() },
        };
        let ghost end = end as int;
        proof {
            assert forall|i: int| 0 <= i < part@.len() implies
                part@[i] == expected[at as int + i] by {
                if at < offset {
                    assert(at as int + i < offset);
                } else if at < patch_end {
                    assert(offset <= at as int + i < patch_end);
                } else {
                    assert(patch_end <= at as int + i < old);
                }
            }
            assert(part@ =~= expected.subrange(at as int, end));
            assert(bytes@ + part@ =~= expected.take(end));
        }
        bytes.extend_from_slice(part);
    }
    assert(expected.len() == extent);
    assert(expected.take(extent as int) =~= expected);
    bytes
}

type GroupedWrite<W> = (crate::commit_outcome::Acknowledged<
    crate::group_receipt::Publication<crate::arena_frame::ArenaLocation, W>,
>, crate::ObjectId);

spec fn write_publication<Publish,W>(
    publish: Publish, issued: (u64,u64), operation: StorageFilesystemOperationV1,
    held: crate::ObjectId, original: Seq<u8>, extent: u64, commit: CommitOutcome, file: crate::ObjectId, journal_offset: u64,
) -> bool
    where Publish: FnOnce(&(u64,u64,String,crate::ObjectId),u64,u64,u64,&[u8]) -> Result<GroupedWrite<W>,u8>,
{
    match operation {
        StorageFilesystemOperationV1::Write { path, offset, data } =>
            exists|bytes: &[u8], receipt: GroupedWrite<W>| bytes@ == overwrite_bytes(original, data@, offset as int)
                && extent == bytes@.len()
                && selected_journal_receipt(receipt, commit, file, journal_offset)
                && #[trigger] publish.ensures((
                    &(issued.0, issued.1, path, held), original.len() as u64, extent, offset, bytes,
                ), Ok(receipt)),
        _ => false,
    }
}

spec fn selected_journal_receipt<W>(receipt: GroupedWrite<W>, commit: CommitOutcome, file: crate::ObjectId, offset: u64) -> bool {
    receipt.0.binding().0 == commit && receipt.1 == file
        && (receipt.0.binding().1 matches Some(crate::group_receipt::Publication::Journal(location))
            && location.offset == offset)
}

/// Publish through the same checked selection for a live or cancelled waiter.
fn publish_owner_overwrite<Publish,T>(
    selected: &(u64,u64,String,crate::ObjectId),
    original: &[u8], patch: &[u8], offset: u64, length: u64, budget: u64, publish: Publish,
) -> (out: Result<T,u8>)
    where Publish: FnOnce(&(u64,u64,String,crate::ObjectId),u64,u64,u64,&[u8]) -> Result<T,u8>,
    requires
        offset < original@.len(), patch@.len() > 0,
        offset as int + patch@.len() <= usize::MAX,
        length as int == overwrite_bytes(original@, patch@, offset as int).len(),
        forall|bytes: &[u8]| bytes@ == overwrite_bytes(original@, patch@, offset as int)
            ==> #[trigger] publish.requires((selected, original@.len() as u64, length, offset, bytes)),
    ensures exists|bytes: &[u8]| bytes@ == overwrite_bytes(original@, patch@, offset as int)
        && length == bytes@.len()
        && #[trigger] publish.ensures((selected, original@.len() as u64, length, offset, bytes), out),
{
    let old = original.len() as u64;
    let bytes = owner_overwrite_stream(original, patch, offset as usize, 1);
    let stream = bytes.as_slice();
    assert(offset as usize as int == offset as int);
    assert(stream@ =~= overwrite_bytes(original@, patch@, offset as int));
    assert(stream@ == overwrite_bytes(original@, patch@, offset as int));
    assert(old == original@.len() as u64);
    assert(stream@.len() == length);
    assert(publish.requires((selected, original@.len() as u64, length, offset, stream)));
    assert((if offset <= length { offset } else { length }) as int <= old as int + budget as int);
    let outcome = storage_callback::publish_replacement(
        selected, (old, length, offset), stream, budget,
        || -> (error: u8) ensures error == 1 { 1 }, publish,
    );
    assert(publish.ensures((selected, old, length, offset, stream), outcome));
    assert(exists|candidate:&[u8]| candidate@ == overwrite_bytes(original@, patch@, offset as int)
        && length == candidate@.len()
        && #[trigger] publish.ensures((selected, original@.len() as u64, length, offset, candidate), outcome)) by {
        assert(publish.ensures((selected, original@.len() as u64, length, offset, stream), outcome));
    }
    outcome
}

/// Read the publication's frame from the same journal used by cold startup.
fn reread_owner_publication<R,H>(
    reader: &mut R, recovered: &crate::hosted_recovered_roots::Loaded<u64>,
    publication: &crate::hosted_acknowledged_root::JournalCommit, acknowledged_offset: u64,
    name: &[u8], scheme: crate::root_wire::Scheme, predecessor: crate::RootState,
    limit: u64, hash: H,
) -> (out: Result<crate::journal_transition::Record,crate::frame_repair::FrameError<R::Error>>)
    where R: crate::frame_repair::FrameReader,
        H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires
        old(reader).target() == publication.target@,
        recovered.journal@ == Some((old(reader).target(), old(reader).image())),
        recovered.end == old(reader).image().len(),
        old(reader).position() == acknowledged_offset,
        acknowledged_offset == publication.offset,
        name.len() < u64::MAX,
        publication.payload@ == crate::journal_transition::wire(
            name@, scheme, Some(predecessor), publication.outcome.binding().0,
        ),
        crate::frame_scan::authentic(
            old(reader).image(), publication.offset, publication.payload@,
            crate::arena_frame::ROOT_MAGIC, crate::arena_frame::FRAME_VERSION, limit, hash,
        ),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
        forall|a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@ == b@
            && #[trigger] hash.ensures((crate::arena_frame::ROOT_MAGIC,publication.payload@.len() as u64,a),d)
            && #[trigger] hash.ensures((crate::arena_frame::ROOT_MAGIC,publication.payload@.len() as u64,b),e)
            ==> d == e,
    ensures
        final(reader).target() == old(reader).target(),
        final(reader).image() == old(reader).image(),
        out matches Ok(record) ==> record.principal@ == name@
            && record.expected == Some(predecessor)
            && record.replacement == publication.outcome.binding().0,
        out matches Err(error) ==> error is Io,
{
    let frame = crate::hosted_mount_reply::reread_mount_journal_frame(
        reader, acknowledged_offset, recovered.end, limit, hash,
        Ghost((publication.offset, publication.payload@)),
    )?;
    Ok(crate::hosted_acknowledged_root::parse_written(
        frame.body.as_slice(), name, scheme, Some(predecessor), publication.outcome.root(),
    ))
}

struct OwnerRestart<'a> {
    retired: u128,
    retired_sequence: u64,
    system: u64,
    watermark_point: Result<(Option<crate::RootState>, Option<Vec<u8>>), ()>,
    allocator_observed: (u64, u64),
    allocator_committed: Option<(u64, u64)>,
    next_sequence: u64,
    replacement: u128,
    replacement_allocation: u64,
    retired_digest: [u8; 32],
    replacement_digest: [u8; 32],
    replacement_operation: StorageFilesystemOperationV1,
    replacement_policy: crate::hosted_mount_restart_policy::RestartMountPolicy<'a>,
    replacement_requester: [u8; 32],
    replacement_caller: Option<[u8; 32]>,
    callback_gate_lease: u64,
    connection_gate_lease: u64,
    listener_lease: u64,
    listener_exit: Result<(), ()>,
    registry_allocation: Option<u64>,
    cleanup: Result<(), String>,
    removed: bool,
    absent: bool,
}

impl OwnerRestart<'_> {
    spec fn reservation_succeeded(self, system_root: Option<crate::RootState>) -> bool {
        self.watermark_point matches Ok((Some(root), Some(bytes)))
            && system_root == Some(root)
            && (crate::mount_watermark_codec::decoded_mount_watermark(bytes@) matches Some(floor)
                && self.confirms_reservation(floor))
    }

    spec fn confirms_reservation(self, floor: (u64, u64)) -> bool {
        &&& floor.0 < (1u64 << 58)
        &&& self.retired_sequence <= floor.1
        &&& (((self.retired >> 80) << 10) | ((self.retired >> 66) & 0x3ff)) == floor.0 as u128
        &&& self.allocator_observed.0 == floor.0
        &&& self.allocator_observed.1 >= floor.1
        &&& self.allocator_committed == Some((floor.0, self.next_sequence))
        &&& self.next_sequence as int == self.allocator_observed.1 as int + 1
        &&& (((self.replacement >> 80) << 10) | ((self.replacement >> 66) & 0x3ff))
            == floor.0 as u128
    }

    // For a principal mounting its own OwnerRoot with write access, the
    // management router requires this capability from the new request.
    spec fn replacement_permitted(self) -> bool {
        self.replacement_policy.permits(b"self:storage:mount:write"@)
            && (self.replacement_caller matches Some(uid)
                && uid@ == self.replacement_requester@)
    }

    spec fn retirement_succeeded(self, lease: u64) -> bool {
        self.callback_gate_lease == lease
            && self.connection_gate_lease == lease
            && self.listener_and_registry_retired(lease)
    }

    spec fn listener_and_registry_retired(self, lease: u64) -> bool {
        self.listener_lease == lease
            && self.listener_exit.is_err()
            && match self.registry_allocation {
                None => true,
                Some(allocation) => allocation == lease
                    && self.cleanup.is_ok() && self.removed && self.absent,
            }
    }
}

// Projection of the immutable LeaseScope carried by Issued::bind. The durable
// mount ID is represented by its generation and checked against the UUID below.
type OwnerScope = (crate::mount_destination::Target<u64, u64, u64>, [u8; 32]);

type RestartAdmission = crate::storage_callback::Admission<u64, StorageFilesystemOperationV1>;

/// A successful replacement acknowledgement is evidence of publication for
/// the admitted principal, backing, path, prior object, and exact write bytes.
fn selected_owner_write_publication<Publish,W,R,H,Decode,Encode>(
    request: u64, token: u64, expected: u64,
    issued: Destinations<u64, OwnerScope, u64>,
    operation: StorageFilesystemOperationV1,
    live: bool, writable: bool, guard: Option<u64>, live_after_wait: bool,
    retained: Option<u64>, fresh: Option<u64>,
    held: crate::ObjectId, original: &[u8], budget: u64, publish: Publish,
    gate: &crate::runtime_work_state::State, delivery: (bool, bool),
    stale: &str, prefix: &[u8;4], body: &[u8], counts: &[usize],
    recovered: &crate::hosted_recovered_roots::Loaded<u64>,
    predecessor: crate::RootState, catalog_file_at_publication: Option<crate::ObjectId>,
    observed_file: Option<crate::ObjectId>,
    cold_file: Option<crate::ObjectId>, cold_bytes: &[u8],
    reader: &mut R, journal: &crate::hosted_acknowledged_root::JournalCommit,
    journal_name: &[u8], scheme: crate::root_wire::Scheme, journal_limit: u64, hash: H,
    decode: Decode, encode: Encode,
    retirement: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    caller: [u8; 32],
    restart: OwnerRestart<'_>,
) -> (out: Option<((CommitOutcome,crate::ObjectId,u64),(u64,u64,crate::RootState,u64),Ghost<Seq<u8>>,
    Option<crate::root_transition::Replay>,Option<(RestartAdmission,RestartAdmission)>)>)
    where Publish: FnOnce(&(u64, u64, String, crate::ObjectId), u64, u64, u64, &[u8])
        -> Result<GroupedWrite<W>, u8>,
        R: crate::frame_repair::FrameReader,
        H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        Decode: FnOnce(&[u8])->Option<u64>, Encode: FnOnce(&u64)->Vec<u8>,
    requires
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
        operation.canonical_paths(), !operation.publication_mutation(),
        vstd::std_specs::btree::btree_map_inv(&recovered.roots),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        recovered.roots@ == recovered.history@.map_values(|entry:(crate::RootState,u64)| entry.0),
        issued.parts().1.0 is OwnerRoot,
        issued.parts().1.0->OwnerRoot_0 is Principal,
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
        (delivery.0 || !delivery.1 || gate.parts().0) ==> out.is_none(),
        out matches Some(((commit, _, journal_offset), ack, sent, _, _)) ==>
            ack.0 == issued.parts().0 && ack.1 == request
            && sent@ == prefix@ + body@ && ack.2 == commit.binding().0 && commit == journal.outcome && journal_offset == journal.offset,
        out.is_some() ==> catalog_file_at_publication == Some(held)
            && live && writable && token == expected && live_after_wait
            && guard == Some(issued.parts().2)
            && retained == Some(issued.parts().0) && fresh == Some(issued.parts().0),
        out matches Some(((commit, file, journal_offset), ack, _, _, _)) ==> write_publication(
            publish, (issued.parts().1.0->OwnerRoot_0->Principal_0, issued.parts().2),
            operation, held, original@, ack.3, commit, file, journal_offset,
        ),
        out matches Some(((commit, _, _), _, _, replay, _)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            let root = if recovered.history@.contains_key(owner) {
                Some(recovered.history@[owner].0)
            } else { None };
            &&& replay.is_some() == (observed_file == Some(held)
                && commit.binding().0.generation.value() as int == predecessor.generation.value() as int + 1)
            &&& replay matches Some(decision) ==> {
                &&& (decision is Apply) == (root == Some(predecessor))
                &&& (decision is AlreadyPublished) == (root == Some(commit.binding().0))
                &&& (decision is Conflict) == (root != Some(predecessor) && root != Some(commit.binding().0))
            }
        },
        out matches Some(((_, acknowledged_file, _), _, _, replay, admissions)) ==> {
            &&& admissions.is_some() == (retirement.parts() == (true, 0usize)
                && connections.parts() == (true, 0usize)
                && caller@ == issued.parts().1.1@
                && restart.retirement_succeeded(issued.parts().0)
                && restart.replacement_permitted()
                && restart.reservation_succeeded(recovered.roots@.get(restart.system))
                && (replay matches Some(decision) && decision is AlreadyPublished)
                && cold_file == Some(acknowledged_file)
                && (operation matches StorageFilesystemOperationV1::Write { offset, data, .. }
                    && cold_bytes@ == overwrite_bytes(original@, data@, offset as int)))
            &&& admissions.is_some() ==> cold_file == Some(acknowledged_file)
                && (operation matches StorageFilesystemOperationV1::Write { offset, data, .. }
                    && cold_bytes@ == overwrite_bytes(original@, data@, offset as int))
            &&& admissions matches Some((old, new)) ==> {
                &&& old is Unauthorized
                &&& new matches crate::storage_callback::Admission::Accepted(grant)
                &&& grant.binding().0 == restart.replacement_allocation
                &&& grant.binding().1 == restart.replacement_operation
            }
        },
{
    use crate::mount_destination::{Target, Backend};
    use crate::storage_subtree::Owner;
    let (lease, _, (target, requester), backing, effect, _) = decoded_mount_path_runs_with_its_own_permit(
        request, token, expected, issued, operation, live, writable, guard,
        live_after_wait, retained, fresh,
    )?;
    let (backing, backend) = target.backend_on(backing, effect);
    let Backend::Filesystem(Target::OwnerRoot(Owner::Principal(owner)), effect) = backend
        else { return None; };
    let StorageFilesystemOperationV1::Write { path, offset, data } = effect
        else { return None; };
    let old = original.len() as u64;
    if data.len() == 0 || data.len() as u64 > budget || offset >= old { return None; }
    let (_, length) = storage_callback::write_extent(old, offset, data.len() as u64)?;
    if offset.checked_add(data.len() as u64)? > usize::MAX as u64 { return None; }
    // The production publication checks the current catalog after staging.
    // Keep that check distinct from the file opened to assemble the stream.
    crate::commit_candidate::catalog_write_root(
        Some(predecessor), Some(held), catalog_file_at_publication,
    ).ok()?;
    let selected = (owner, backing, path, held);
    let publication = publish_owner_overwrite(
        &selected, original, data.as_slice(), offset, length, budget, publish,
    );
    let receipt = publication.ok()?;
    let ghost published = receipt;
    let (grouped, file) = receipt;
    let (commit, canonical_offset) = crate::group_receipt::journal_offset(grouped);
    let journal_offset = canonical_offset?;
    assert(selected_journal_receipt(published, commit, file, journal_offset));
    let (published_root, (acknowledged_file, completed_offset)) =
        crate::commit_candidate::complete_catalog_publication(
            commit, (file, journal_offset),
            |root: crate::RootState, _: u64, selected: (crate::ObjectId, u64)|
                -> (receipt: (crate::RootState, (crate::ObjectId, u64)))
                ensures receipt == (root, selected)
            { (root, selected) },
        );
    assert(published_root == commit.binding().0 && acknowledged_file == file);
    assert(completed_offset == journal_offset);
    proof {
        assert(exists|bytes: &[u8]|
            bytes@ == overwrite_bytes(original@, data@, offset as int)
            && length == bytes@.len()
            && #[trigger] publish.ensures((&selected, old, length, offset, bytes), Ok(published)));
    }
    let (ack, sent) = crate::hosted_mount_reply::flush_committed_mount_reply(
        gate, lease, request, (request, Ok(commit)), request,
        delivery.0, delivery.1, length, stale, prefix, body, counts,
    )?;
    assert(ack == (lease, request, commit.binding().0, length));
    assert(lease == issued.parts().0);
    assert(operation == (StorageFilesystemOperationV1::Write { path, offset, data }));
    assert(issued.parts().1.0 == Target::OwnerRoot(Owner::Principal(owner)));
    assert(selected == (issued.parts().1.0->OwnerRoot_0->Principal_0, issued.parts().2, path, held));
    assert(live && writable && token == expected && live_after_wait);
    assert(guard == Some(issued.parts().2));
    assert(retained == Some(issued.parts().0) && fresh == Some(issued.parts().0));
    proof {
        let bytes = choose|bytes: &[u8]|
            bytes@ == overwrite_bytes(original@, data@, offset as int) && length == bytes@.len()
            && #[trigger] publish.ensures((&selected, old, length, offset, bytes), Ok(published));
        assert(old == original@.len());
        assert(commit == journal.outcome && journal_offset == journal.offset);
        assert(publish.ensures((&selected, old, length, offset, bytes), Ok(published)));
        assert(write_publication(
            publish, (issued.parts().1.0->OwnerRoot_0->Principal_0, issued.parts().2),
            operation, held, original@, ack.3, commit, acknowledged_file, journal_offset,
        ));
    }
    let record = reread_owner_publication(
        reader, recovered, journal, completed_offset, journal_name, scheme, predecessor, journal_limit, hash,
    ).ok()?;
    let journal_owner = crate::journal_history::principal(record.principal.as_slice(), decode, encode)?;
    assert(journal_owner == owner);
    let recovered_root = match recovered.roots.get(&journal_owner) {
        Some(root) => Some(*root),
        None => None,
    };
    let replay = crate::lease_model::replay::mount_root_replay_preserves_the_admitted_transition(
        held, observed_file, record.expected.unwrap(), commit, recovered_root,
    );
    let content_recovered = recovered_owner_overwrite_bytes(
        published_root, acknowledged_file, recovered_root, cold_file,
        cold_bytes, original, data.as_slice(), offset as usize,
    );
    let admissions = if content_recovered
        && matches!(replay, Some(crate::root_transition::Replay::AlreadyPublished))
    {
        let system_root = recovered.roots.get(&restart.system).copied();
        authorize_replacement_after_owner_recovery(retirement, connections, requester, caller, lease, restart,
            system_root, StorageFilesystemOperationV1::Write { path: selected.2, offset, data },
        )
    } else {
        None
    };
    Some(((commit, acknowledged_file, completed_offset), ack, sent, replay, admissions))
}

/// Use the same retired allocation for the retirement receipt and the cold admission test.
fn authorize_replacement_after_owner_recovery(
    retirement: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requester: [u8; 32], caller: [u8; 32], lease: u64,
    restart: OwnerRestart<'_>, system_root: Option<crate::RootState>,
    old_operation: StorageFilesystemOperationV1,
) -> (out: Option<(RestartAdmission, RestartAdmission)>)
    requires
        restart.retired_sequence == lease,
        (restart.retired & 0x3fff_ffff_ffff_ffff) | (((restart.retired >> 64) & 3) << 62)
            == restart.retired_sequence as u128,
        (restart.replacement & 0x3fff_ffff_ffff_ffff) | (((restart.replacement >> 64) & 3) << 62)
            == restart.next_sequence as u128,
        restart.retired_digest@ != restart.replacement_digest@,
    ensures
        out.is_some() == (retirement.parts() == (true, 0usize)
            && connections.parts() == (true, 0usize) && caller@ == requester@
            && restart.retirement_succeeded(lease) && restart.replacement_permitted()
            && restart.reservation_succeeded(system_root)),
        out matches Some((old, new)) ==> {
            &&& old is Unauthorized
            &&& new matches crate::storage_callback::Admission::Accepted(grant)
            &&& grant.binding().0 == restart.replacement_allocation
            &&& grant.binding().1 == restart.replacement_operation
        },
{
    let retired = crate::storage_lease_requester::select_management_lease(
        restart.retired, Some(requester), false,
        || -> (uid: Option<[u8; 32]>) ensures uid == Some(caller) { Some(caller) },
    )?;
    let retired = crate::hosted_runtime_work::native_mount_revocation_receipt(
        retirement, connections,
        restart.callback_gate_lease == lease, restart.connection_gate_lease == lease, true, retired,
        lease, restart.listener_lease, &restart.listener_exit, restart.registry_allocation,
        String::new(), String::new(), restart.cleanup.clone(), restart.removed, restart.absent, String::new(),
    ).ok()?;
    admit_replacement_from_retirement(retired, restart, system_root, old_operation)
}

/// Admit a replacement using the allocation returned by completed retirement.
fn admit_replacement_from_retirement(
    retired: u128, restart: OwnerRestart<'_>, system_root: Option<crate::RootState>,
    old_operation: StorageFilesystemOperationV1,
) -> (out: Option<(RestartAdmission, RestartAdmission)>)
    requires
        retired == restart.retired,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
            == restart.retired_sequence as u128,
        (restart.replacement & 0x3fff_ffff_ffff_ffff) | (((restart.replacement >> 64) & 3) << 62)
            == restart.next_sequence as u128,
        restart.retired_digest@ != restart.replacement_digest@,
    ensures
        out.is_some() == (restart.replacement_permitted() && restart.reservation_succeeded(system_root)),
        out matches Some((old, new)) ==> {
            &&& old is Unauthorized
            &&& new matches crate::storage_callback::Admission::Accepted(grant)
            &&& grant.binding().0 == restart.replacement_allocation
            &&& grant.binding().1 == restart.replacement_operation
        },
{
    if !restart.replacement_policy.allows(b"self:storage:mount:write")
        || !crate::storage_lease_requester::same_requester(
            Some(restart.replacement_requester), restart.replacement_caller,
        )
    {
        return None;
    }
    let ghost evidence = restart.watermark_point;
    let decode = |row: Option<Vec<u8>>| -> (result: Result<Option<(u64, u64)>, ()>)
        ensures result == match row {
            None => Ok(None),
            Some(bytes) => match crate::mount_watermark_codec::decoded_mount_watermark(bytes@) {
                Some(value) => Ok(Some(value)),
                None => Err(()),
            },
        },
    {
        match row {
            Some(bytes) => match crate::mount_watermark_codec::read_mount_watermark_bytes(bytes.as_slice()) {
                Some(value) => Ok(Some(value)),
                None => Err(()),
            },
            None => Ok(None),
        }
    };
    let point = crate::mount_watermark_codec::admit_startup_watermark(
        system_root, restart.watermark_point, (), (), decode,
    );
    assert(evidence == restart.watermark_point);
    let (_, floor) = point.ok()?;
    let floor = floor?;
    if floor.1 < restart.retired_sequence
        || (((retired >> 80) << 10) | ((retired >> 66) & 0x3ff)) != floor.0 as u128
        || !crate::mount_watermark_codec::mount_watermark_covers(floor, restart.allocator_observed)
    {
        return None;
    }
    let committed = crate::mount_watermark_codec::confirm_mount_reservation(
        restart.allocator_observed, restart.allocator_committed,
    ).ok()?;
    if committed.1 != restart.next_sequence
        || (((restart.replacement >> 80) << 10) | ((restart.replacement >> 66) & 0x3ff))
            != committed.0 as u128
    {
        return None;
    }
    Some(crate::hosted_mount_restart_callbacks::cold_mount_replacement_accepts_its_own_callback(
        retired, restart.retired_sequence, floor.1, restart.next_sequence,
        restart.replacement, restart.replacement_allocation, restart.replacement_digest,
        restart.retired_digest, old_operation, restart.replacement_operation,
    ))
}


/// Check the cold catalog read for the exact published root and file.
fn recovered_owner_overwrite_bytes(
    acknowledged_root: crate::RootState, acknowledged_file: crate::ObjectId,
    cold_root: Option<crate::RootState>, cold_file: Option<crate::ObjectId>,
    recovered_bytes: &[u8], original: &[u8], patch: &[u8], offset: usize,
) -> (matches: bool)
    requires offset < original.len(), 0 < patch.len(),
        offset as int + patch.len() <= usize::MAX,
    ensures matches == (cold_root == Some(acknowledged_root)
        && cold_file == Some(acknowledged_file)
        && recovered_bytes@ == overwrite_bytes(original@, patch@, offset as int)),
{
    let Some(cold_root) = cold_root else { return false; };
    if !acknowledged_root.same(cold_root)
        || !crate::RootState::matches_entry(Some(acknowledged_file), cold_file)
    {
        return false;
    }
    let expected = owner_overwrite_stream(original, patch, offset, 1);
    let expected = expected.as_slice();
    if recovered_bytes != expected { return false; }
    assert(recovered_bytes@ =~= expected@);
    true
}

/// Reuse the already published root only when the staged replacement
/// resolves to the same held file. This path creates no new journal receipt.
fn acknowledge_identical_owner_overwrite(
    root: Option<crate::RootState>,
    held: crate::ObjectId, current: Option<crate::ObjectId>, staged: crate::ObjectId,
    length: u64,
    owner: u64, recovered: &crate::hosted_recovered_roots::Loaded<u64>,
) -> (out: Option<(crate::RootState, u64, bool)>)
    requires vstd::std_specs::btree::btree_map_inv(&recovered.roots),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures out == if current == Some(held) && staged == held {
        match root {
            Some(root) => Some((root, length, recovered.roots@.get(owner) == Some(root))),
            None => None,
        }
    } else { None },
{
    let expected = crate::commit_candidate::catalog_write_root(root, Some(held), current).ok()?;
    let crate::commit_candidate::IdenticalFile::Retained(Some(retained)) =
        crate::commit_candidate::retained_identical_file_root(expected, current, staged)
    else { return None; };
    let (root, written) = storage_callback::acknowledge_write(
        Ok::<_, ()>(retained), length,
        |root: crate::RootState, length: u64| -> (reply: (crate::RootState, u64))
            ensures reply == (root, length)
        { (root, length) },
    ).ok()?;
    let recovered_root = recovered.roots.get(&owner).copied();
    let retained_after_boot = match recovered_root {
        Some(recovered_root) => root.same(recovered_root),
        None => false,
    };
    Some((root, written, retained_after_boot))
}

/// Model the cancellation that happens after the worker acquired the write
/// permit. The worker completes the selected overwrite even if its waiter is
/// gone. Its result is internal and no callback reply is constructed here.
fn cancelled_owner_write_publication<Publish,T>(
    Ghost(issued): Ghost<Destinations<u64, OwnerScope, u64>>,
    issued_lease: u64, requester: [u8; 32], write: &(u64, u64, String, crate::ObjectId),
    original: &[u8], patch: &[u8], offset: usize, predecessor: crate::RootState, catalog_file: Option<crate::ObjectId>,
    callbacks: &mut crate::runtime_work_state::State,
    connections: &mut crate::runtime_work_state::State,
    peer_callbacks: usize, peer_connections: usize,
    publish: Publish, restart: &OwnerRestart<'_>, caller: [u8; 32],
) -> (out: (Result<T,u8>, Option<u128>))
    where Publish: FnOnce(&(u64, u64, String, crate::ObjectId), u64, u64, u64, &[u8])
        -> Result<T,u8>,
    requires issued.parts().1.0 is OwnerRoot,
        issued.parts().1.0->OwnerRoot_0 is Principal,
        issued_lease == issued.parts().0,
        write.0 == issued.parts().1.0->OwnerRoot_0->Principal_0,
        write.1 == issued.parts().2,
        requester == issued.parts().1.1,
        caller@ == requester@,
        restart.retired_sequence == issued_lease,
        (restart.retired & 0x3fff_ffff_ffff_ffff) | (((restart.retired >> 64) & 3) << 62)
            == issued_lease as u128,
        !old(callbacks).parts().0,
        old(callbacks).parts().1 as int == peer_callbacks as int + 2,
        old(connections).parts().1 == peer_connections,
        offset < original.len(), 0 < patch.len(),
        offset as int + patch.len() <= usize::MAX,
        original.len() <= i64::MAX, offset as int + patch.len() <= i64::MAX,
        forall|length:u64,bytes:&[u8]| bytes@ == overwrite_bytes(original@, patch@, offset as int)
            && length as int == bytes@.len()
            ==> #[trigger] publish.requires((write, original.len() as u64, length, offset as u64, bytes)),
    ensures out.0 matches Err(error) ==> catalog_file != Some(write.3)
            || exists|bytes:&[u8]| bytes@==overwrite_bytes(original@,patch@,offset as int)
                && #[trigger] publish.ensures((write,original.len() as u64,bytes.len() as u64,offset as u64,bytes),Err(error)),
        final(callbacks).parts() == (true, 0usize),
        final(connections).parts() == (true, 0usize),
        out.1 == if caller@ == issued.parts().1.1@ && restart.listener_and_registry_retired(issued_lease) {
            Some(restart.retired)
        } else { None },
        out.0 matches Ok(published) ==> catalog_file == Some(write.3)
            && exists|bytes:&[u8]|
                bytes@ == overwrite_bytes(original@, patch@, offset as int)
                && #[trigger] publish.ensures((write, original.len() as u64, bytes.len() as u64, offset as u64, bytes), Ok(published)),
{
    let selected = crate::storage_lease_requester::select_management_lease(
        restart.retired, Some(requester), false,
        || -> (uid: Option<[u8; 32]>) ensures uid == Some(caller) { Some(caller) },
    );
    assert(selected == Some(restart.retired));
    let effect = |allocation:u64, target:&(u64,u64,String,crate::ObjectId), at:u64, data:&[u8]|
        -> (result: Result<T,u8>)
        requires allocation == issued_lease, target == write, at == offset, data@ == patch@,
        ensures result matches Err(error) ==> catalog_file != Some(write.3)
            || exists|bytes:&[u8]| bytes@==overwrite_bytes(original@,patch@,offset as int)
                && #[trigger] publish.ensures((write,original.len() as u64,bytes.len() as u64,offset as u64,bytes),Err(error)),
            result matches Ok(published) ==> catalog_file == Some(write.3)
            && exists|bytes:&[u8]|
                bytes@ == overwrite_bytes(original@, data@, at as int)
                && #[trigger] publish.ensures((target, original.len() as u64, bytes.len() as u64, at, bytes), Ok(published)),
    {
        let _ = allocation;
        let (_, length) = storage_callback::write_extent(original.len() as u64, at, data.len() as u64).ok_or(1u8)?;
        crate::commit_candidate::catalog_write_root(Some(predecessor), Some(target.3), catalog_file).map_err(|_| 2u8)?;
        reveal(overwrite_bytes);
        assert(length as int == overwrite_bytes(original@, data@, at as int).len());
        assert forall|bytes:&[u8]| bytes@ == overwrite_bytes(original@, data@, at as int)
            implies #[trigger] publish.requires((target, original.len() as u64, length, at, bytes)) by {
            assert(target == write);
            assert(at == offset as u64);
            assert(data@ == patch@);
            assert(bytes@.len() == length);
            assert(publish.requires((write, original.len() as u64, length, offset as u64, bytes)));
        }
        let result = publish_owner_overwrite(target, original, data, at, length, data.len() as u64, publish);
        if let Ok(published) = &result {
            proof {
                let bytes = choose|bytes:&[u8]| bytes@ == overwrite_bytes(original@, data@, at as int)
                    && bytes@.len() == length
                    && #[trigger] publish.ensures((target, original.len() as u64, length, at, bytes), Ok(*published));
                assert(exists|candidate:&[u8]| candidate@ == overwrite_bytes(original@, data@, at as int)
                    && #[trigger] publish.ensures((target, original.len() as u64, candidate.len() as u64, at, candidate), Ok(*published))) by {
                    assert(publish.ensures((target, original.len() as u64, bytes.len() as u64, at, bytes), Ok(*published)));
                }
            }
        }
        if let Err(error)=&result {
            proof {
                let bytes=choose|bytes:&[u8]| bytes@==overwrite_bytes(original@,data@,at as int)
                    && length==bytes.len()
                    && #[trigger] publish.ensures((target,original.len() as u64,length,at,bytes),Err(*error));
                assert(target==write && at==offset as u64 && data@==patch@);
                assert(exists|candidate:&[u8]| candidate@==overwrite_bytes(original@,patch@,offset as int)
                    && #[trigger] publish.ensures((write,original.len() as u64,candidate.len() as u64,offset as u64,candidate),Err(*error))) by {
                    assert(publish.ensures((write,original.len() as u64,bytes.len() as u64,offset as u64,bytes),Err(*error)));
                }
            }
        }
        result
    };
    let (outcome, callback_receipt, connection_receipt) = drain_cancelled_owner_write(
        callbacks, connections, peer_callbacks, peer_connections, issued_lease,
        write, offset as u64, patch, effect,
    );
    let receipt = match selected {
        None => None,
        Some(retired) => crate::hosted_runtime_work::native_mount_revocation_receipt(
            callbacks, connections,
            callback_receipt == issued_lease, connection_receipt == issued_lease, true, retired,
            issued_lease, restart.listener_lease, &restart.listener_exit, restart.registry_allocation,
            String::new(), String::new(), restart.cleanup.clone(), restart.removed, restart.absent,
            String::new(),
        ).ok(),
    };
    (outcome, receipt)
}

// Once the write worker owns both permits, a cancelled waiter cannot make
// either count disappear. Only completion and explicit releases drain them.
fn drain_cancelled_owner_write<Effect, Outcome>(
    callbacks: &mut crate::runtime_work_state::State,
    connections: &mut crate::runtime_work_state::State,
    peer_callbacks: usize, peer_connections: usize,
    allocation: u64, write: &(u64, u64, String, crate::ObjectId),
    offset: u64, bytes: &[u8], effect: Effect,
) -> (out: (Outcome, u64, u64))
    where Effect: FnOnce(u64, &(u64, u64, String, crate::ObjectId), u64, &[u8]) -> Outcome,
    requires !old(callbacks).parts().0,
        old(callbacks).parts().1 as int == peer_callbacks as int + 2,
        old(connections).parts().1 == peer_connections,
        effect.requires((allocation, write, offset, bytes)),
    ensures final(callbacks).parts() == (true, 0usize),
        final(connections).parts() == (true, 0usize),
        out.1 == allocation && out.2 == allocation,
        effect.ensures((allocation, write, offset, bytes), out.0),
{
    callbacks.close();
    connections.close();
    let late_callback = callbacks.admit();
    let late_connection = connections.admit();
    assert(!late_callback && !late_connection);
    let cancelled = callbacks.observe_drain();
    assert(cancelled.is_none());

    let outcome = effect(allocation, write, offset, bytes);
    let released_effect = callbacks.release_for_drain();
    assert(released_effect == Some(false));
    let waiting_for_callback = callbacks.observe_drain();
    assert(waiting_for_callback.is_none());
    let released_callback = callbacks.release_for_drain();
    assert(released_callback == Some(peer_callbacks == 0));
    let callback_receipt = crate::hosted_runtime_work::drain_sealed_mount(
        callbacks, peer_callbacks, allocation, || (),
    );
    let connection_receipt = crate::hosted_runtime_work::drain_sealed_mount(
        connections, peer_connections, allocation, || (),
    );
    (outcome, callback_receipt, connection_receipt)
}


}
