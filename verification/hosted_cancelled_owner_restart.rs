//! Connect the cancelled worker's publication and retirement to cold startup.
use super::*;
use crate::mount_destination::{Backend, Target};
use crate::storage_subtree::Owner;
use crate::arena_frame;
use crate::group_frontier::JournalSink;
use crate::hosted_acknowledged_root::{AcceptedJournal, owner_publication::*};
use std::collections::BTreeMap;
use vstd::std_specs::btree::btree_map_inv;

verus! {

struct CancelledReplyObservations {
    cancelled: Option<Result<CommitOutcome, u64>>,
    after_drain: Option<(u64, u64, crate::RootState, u64)>,
    recovered: crate::hosted_recovered_roots::Loaded<u64>,
    cold_file: Option<crate::ObjectId>,
    cold_bytes: Vec<u8>,
}

/// Recover the internal result while preserving both reply refusal observations.
#[verifier::spinoff_prover]
fn restart_after_cancelled_owner_overwrite<Stage,S,R,M,A,H,Decode,Encode,MapError,Advance,Open,Identify,Project,NameDecode>(
    request: u64, token: u64, expected: u64,
    issued: Destinations<u64, OwnerScope, u64>,
    operation: StorageFilesystemOperationV1,
    live: bool, writable: bool, guard: Option<u64>, live_after_wait: bool,
    retained: Option<u64>, fresh: Option<u64>,
    held: crate::ObjectId, original: &[u8], budget: u64, stage: Stage,
    sink: S, buffers: (Vec<u8>,Vec<arena_frame::ArenaLocation>),
    map_error: MapError, advance: Advance,
    pending: &BTreeMap<u64,crate::RootState>, writer: BTreeMap<u64,crate::RootState>,
    peers: Vec<AcceptedJournal<u64,(),()>>,
    open: Open,
    callbacks: &mut crate::runtime_work_state::State,
    connections: &mut crate::runtime_work_state::State,
    peer_callbacks: usize, peer_connections: usize,
    arena: &A, index: &BTreeMap<crate::ObjectId,crate::ArenaLocation>,
    protected: u64, batch: u64, identify: Identify, project: Project,
    predecessor: crate::RootState, catalog_file: Option<crate::ObjectId>,
    cold_arena: &crate::read_admission::Reader<A>,
    content_name: &crate::ContentName, content_version: crate::ObjectFormatVersion,
    content_format: crate::indexed_frame::Format, name_decode: NameDecode,
    journal_name: &[u8], scheme: crate::root_wire::Scheme, journal_limit: u64, hash: H,
    decode: Decode, encode: Encode, caller: [u8; 32], restart: OwnerRestart<'_>,
) -> (out: Option<((CommitOutcome,crate::ObjectId,u64),u128,
    (RestartAdmission,RestartAdmission),CancelledReplyObservations)>)
    where Stage: FnOnce(&(u64,u64,String,crate::ObjectId),u64,u64,u64,&[u8])
        -> Result<(crate::ObjectId,crate::ObjectId),u8>,
        S: JournalSink + arena_frame::BatchFile<Error=<S as JournalSink>::Error>,
        MapError: FnOnce(arena_frame::BatchError<<S as JournalSink>::Error>)-><S as JournalSink>::Error,
        Advance: FnOnce()->Result<(),<S as JournalSink>::Error>,
        Open: FnOnce(Ghost<Seq<u8>>)->Option<(R,M,u64)>,
        M: crate::frame_repair::Medium, A: crate::positional_read::Media,
        Identify: Fn(&crate::ObjectRecord)->[u8;32]+Copy,
        Project: FnOnce(&BTreeMap<u64,(crate::RootState,u64)>)->BTreeMap<u64,crate::RootState>,
        R: crate::frame_repair::FrameReader,
        NameDecode: Fn(&[u8])->Option<crate::ContentName>+Copy,
        H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        Decode: Fn(&[u8])->Option<u64> + Copy, Encode: Fn(&u64)->Vec<u8> + Copy,
    requires
        cold_arena.file.image() == arena.image(),
        content_format.scheme == scheme,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((content_format.magic,n,b)),
        forall|b:&[u8]| #[trigger] name_decode.requires((b,)),
        forall|b:&[u8],key:crate::ContentName| #[trigger] name_decode.ensures((b,),Some(key)) ==>
            vstd::utf8::encode_utf8(key.spelling()) == b@,
        operation matches StorageFilesystemOperationV1::Write {path,..} ==> content_name.spelling() == path@,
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
        buffers.0.len() == 0, buffers.1.len() == 0,
        sink.target() == sink.journal_target(), sink.image() == sink.pending(),
        sink.image().len() <= u64::MAX,
        forall|s:S| s.target()==sink.target() && s.image()==sink.image()
            && s.cursor()==sink.image().len() ==> s.journal_target()==sink.journal_target()
                && s.pending()==sink.pending() && s.position()==s.cursor()
                && s.journal_calls()==sink.journal_calls(),
        forall|e:arena_frame::BatchError<<S as JournalSink>::Error>| #[trigger] map_error.requires((e,)),
        advance.requires(()),
        btree_map_inv(pending), btree_map_inv(&writer), btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        vstd::pervasive::obeys_clone_eq::<u64>(),
        forall|name:Vec<u8>| #[trigger] encode.ensures((&issued.parts().1.0->OwnerRoot_0->Principal_0,),name)
            ==> name@ == journal_name@,
        journal_name.len() < u64::MAX,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@ == b@
            && #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,n,a),d)
            && #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,n,b),e)
            ==> d == e,
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|m:[u8;8],n:u64,b:&[u8]| #[trigger] hash.requires((m,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|h:&BTreeMap<u64,(crate::RootState,u64)>| #[trigger] project.requires((h,)),
        forall|h:&BTreeMap<u64,(crate::RootState,u64)>,t:BTreeMap<u64,crate::RootState>|
            #[trigger] project.ensures((h,),t) ==> btree_map_inv(&t),
        forall|durable:Ghost<Seq<u8>>| #[trigger] open.requires((durable,)),
        forall|durable:Ghost<Seq<u8>>,reader:R,media:M,end:u64|
            open.ensures((durable,),Some((reader,media,end))) ==>
                reader.position()==0 && reader.target()==sink.journal_target()
                && media.target()==reader.target() && arena.target()!=reader.target()
                && media.bytes()==reader.image() && media.durable()==media.bytes()
                && media.syncs_file() && protected<=end==reader.image().len()
                && durable@.len()<=reader.image().len()
                && reader.image().take(durable@.len() as int)==durable@,
        operation matches StorageFilesystemOperationV1::Write { path, offset, data } ==>
            forall|length: u64, bytes: &[u8]|
                0 < data@.len() <= budget && offset < original@.len()
                && offset as int + data@.len() <= i64::MAX && original@.len() <= i64::MAX
                && bytes@ == overwrite_bytes(original@, data@, offset as int)
                && length == bytes@.len()
                ==> #[trigger] stage.requires((
                    &(issued.parts().1.0->OwnerRoot_0->Principal_0, issued.parts().2, path, held),
                    original@.len() as u64, length, offset, bytes,
                )),
    ensures
        out matches Some(((commit,file,position), retired, admissions,reply)) ==>
            crate::hosted_workspace_references::cold_file_content::file_bytes(
                reply.recovered.records@,file,reply.cold_bytes@),
        out matches Some(((commit,file,position), retired, admissions,reply)) ==>
            crate::hosted_workspace_references::cold_file_content::owner_file(
                reply.recovered.records@,commit.binding().0,content_name,file),
        out matches Some(((commit,file,position), retired, admissions,reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            &&& reply.recovered.history@.get(owner)==Some((commit.binding().0,position))
            &&& (exists|image:Seq<u8>| reply.recovered.journal@==Some((sink.journal_target(),image))
                && crate::hosted_journal_scan::recovered(reply.recovered.history@,image,
                    reply.recovered.end,journal_limit,scheme,decode,encode,hash))
            &&& crate::hosted_recovered_roots::retained(&reply.recovered,arena.image(),index@,scheme)
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            live && writable && token == expected && live_after_wait
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            guard == Some(issued.parts().2)
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            retained == Some(issued.parts().0) && fresh == Some(issued.parts().0)
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            caller@ == issued.parts().1.1@
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            catalog_file == Some(held)
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            commit.binding().0.generation.value() == predecessor.generation.value() + 1
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            (operation matches StorageFilesystemOperationV1::Write { path, offset, .. }
                && exists|bytes:&[u8]| bytes@ == reply.cold_bytes@
                    && stage.ensures((
                        &(owner, issued.parts().2, path, held),
                        original@.len() as u64, bytes@.len() as u64, offset, bytes,
                    ), Ok((commit.binding().0.commit,file))))
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            (exists|reader:R|
                reader.target() == sink.journal_target()
                && crate::frame_scan::authentic(reader.image(),position,
                    crate::journal_transition::wire(journal_name@,scheme,Some(predecessor),commit.binding().0),
                    arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,journal_limit,hash))
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            reply.recovered.roots@.get(owner) == Some(commit.binding().0)
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            reply.cold_file == Some(file)
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            (operation matches StorageFilesystemOperationV1::Write { offset, data, .. }
                && reply.cold_bytes@ == overwrite_bytes(original@, data@, offset as int))
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            final(callbacks).parts() == (true, 0usize)
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            final(connections).parts() == (true, 0usize)
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            retired == restart.retired && restart.listener_and_registry_retired(issued.parts().0)
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            reply.cancelled.is_none() && reply.after_drain.is_none()
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            restart.replacement_permitted()
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            restart.reservation_succeeded(reply.recovered.roots@.get(restart.system))
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            old is Unauthorized
        },
        out matches Some(((commit,file,position), retired, (old, new), reply)) ==> {
            let owner = issued.parts().1.0->OwnerRoot_0->Principal_0;
            new matches crate::storage_callback::Admission::Accepted(grant)
                && grant.binding().0 == restart.replacement_allocation
                && grant.binding().1 == restart.replacement_operation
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
    let ghost journal_target = sink.journal_target();
    let publish = |target: &(u64,u64,String,crate::ObjectId), old: u64, length: u64, at: u64, bytes: &[u8]|
        -> (out: Result<PublishedOwnerJournal,u8>)
        requires target == &write, stage.requires((target,old,length,at,bytes)),
        ensures out matches Ok(published) ==> {
            let commit = published.commit;
            &&& stage.ensures((target,old,length,at,bytes),Ok((commit.outcome.binding().0.commit,published.file)))
            &&& commit.target@ == journal_target
            &&& commit.outcome.binding().0.generation.value() == predecessor.generation.value() + 1
            &&& commit.payload@ == crate::journal_transition::wire(
                journal_name@,scheme,Some(predecessor),commit.outcome.binding().0,
            )
            &&& crate::frame_scan::authentic(published.durable@,commit.offset,commit.payload@,
                arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,journal_limit,hash)
        },
    {
        let (staged_commit, file) = stage(target,old,length,at,bytes)?;
        let mut native = sink;
        let (_, published) = publish_owner_journal(
            &mut native, hash, buffers, map_error, advance, pending, writer, peers, (), (),
            owner, predecessor, staged_commit, file, journal_name, scheme, encode, journal_limit,
        ).ok_or(3u8)?;
        Ok(published)
    };
    let (result, retired) = cancelled_owner_write_publication(
        Ghost(issued), lease, requester, &write, original, data.as_slice(), offset as usize,
        predecessor, catalog_file, callbacks, connections, peer_callbacks, peer_connections,
        publish, &restart, caller,
    );
    let published = result.ok()?;
    let retired = retired?;
    let commit = published.commit.outcome;
    let file = published.file;
    let position = published.commit.offset;
    let ghost bytes = choose|bytes:&[u8]|
        bytes@ == overwrite_bytes(original@, data@, offset as int)
        && #[trigger] publish.ensures((
            &write, original@.len() as u64, bytes@.len() as u64, offset, bytes,
        ), Ok(published));
    assert(publish.ensures((
        &write, original@.len() as u64, bytes@.len() as u64, offset, bytes,
    ), Ok(published)));
    let cancelled = crate::lease_model::replay::poll_mount_receipt(
        request, (request, Ok(commit)), true,
    );
    // Exercise the reply path with a live, uninterrupted poll. Only the
    // sealed gate returned by drain prevents delivery of the selected commit.
    let after_drain = crate::lease_model::replay::poll_committed_mount_reply(
        callbacks, lease, request, (request, Ok(commit)), request, false, true,
        original.len().max(end as usize) as u64, "",
    );
    assert(after_drain.is_none());
    let (mut reader,mut media,journal_end) = open(published.durable)?;
    let ghost cold_reader = reader;
    let recovered = crate::hosted_acknowledged_root::owner_publication::recovery::recover_published_owner(
        &mut reader,&mut media,arena,index,&published,owner,journal_end,protected,batch,
        journal_limit,scheme,hash,decode,encode,identify,project,
    )?;
    let (cold_file_id,cold_bytes) = crate::hosted_workspace_references::cold_file_content::recover_named_file(
        &recovered,cold_arena,index,&owner,content_name,content_version,content_format,hash,identify,name_decode,
    )?;
    let cold_file = Some(cold_file_id);
    let cold_root = recovered.roots.get(&owner).copied();
    if !recovered_owner_overwrite_bytes(
        commit.root(), file, cold_root, cold_file, cold_bytes.as_slice(), original, data.as_slice(), offset as usize,
    ) {
        return None;
    }
    assert(cold_file == Some(file));
    let system_root = recovered.roots.get(&restart.system).copied();
    let admissions = admit_replacement_from_retirement(
        retired, restart, system_root, StorageFilesystemOperationV1::Write { path: write.2, offset, data },
    )?;
    let replies = CancelledReplyObservations {cancelled,after_drain,recovered,cold_file,cold_bytes};
    proof {
        assert(bytes@ == replies.cold_bytes@);
        assert(stage.ensures((&write,original@.len() as u64,bytes@.len() as u64,offset,bytes),
            Ok((commit.binding().0.commit,file))));
        let finish = position as int + 52 + published.commit.payload@.len();
        assert(cold_reader.image().subrange(position as int,finish)
            =~= published.durable@.subrange(position as int,finish));
        assert(crate::frame_scan::authentic(cold_reader.image(),position,published.commit.payload@,
            arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,journal_limit,hash));
    }
    Some(((commit, file, position), retired, admissions, replies))
}

}
