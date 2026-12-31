//! Connect the cancelled worker's publication and retirement to cold startup.
use super::*;
use crate::mount_destination::{Backend, Target};
use crate::storage_subtree::Owner;
use crate::arena_frame;
use crate::group_frontier::JournalSink;
use crate::hosted_acknowledged_root::{AcceptedJournal, owner_publication::*};
use std::collections::BTreeMap;
use crate::hosted_workspace_references::cold_file_content as content;
use vstd::std_specs::btree::btree_map_inv;

#[path = "cancelled_owner_restart/witness.rs"]
mod witness;

verus! {

struct CancelledReplyObservations {
    cancelled: Option<Result<CommitOutcome, u64>>,
    after_drain: Option<(u64, u64, crate::RootState, u64)>,
    recovered: crate::hosted_recovered_roots::Loaded<u64>,
    cold_file: Option<crate::ObjectId>,
    cold_bytes: Vec<u8>,
}

/// Fresh identities for the selected staged layouts at the digest boundary.
#[verifier::opaque]
spec fn fresh_digest_ids<I:Fn(&crate::ObjectRecord)->[u8;32]+Copy>(
    records:Map<crate::ObjectId,crate::ObjectRecord>,graph_version:crate::ObjectFormatVersion,identify:I,ids:[crate::ObjectId;5]) -> bool {
(forall|i:int,j:int| 0<=i<j<5 ==> (#[trigger] ids@[i])!=(#[trigger] ids@[j]))
            && (forall|i:int| 0<=i<5 ==> !records.contains_key(#[trigger] ids@[i]))
            && forall|row:&crate::ObjectRecord,digest:[u8;32]| #[trigger] identify.ensures((row,),digest) ==> {
                &&& (row.contents().0 is Chunk ==> digest@==ids@[0].digest())
                &&& (row.contents().0 is File ==> digest@==ids@[1].digest())
                &&& (row.contents().0 is Directory ==> digest@==ids@[2].digest())
                &&& (content::staging::owner::selected_metadata(*row,graph_version) ==>
                    (row.contents().0 is PrincipalState ==> digest@==ids@[3].digest())
                    && (row.contents().0 is Commit ==> digest@==ids@[4].digest()))
            }
}

/// Stage the actual overwrite graph, persist it, and publish its selected root.
/// This boundary preserves the production calls while keeping construction
/// obligations separate from cancellation and cold-start orchestration.
#[verifier::spinoff_prover]
#[verifier::rlimit(40)]
fn stage_persist_publish<Persist,S,A,H,Encode,MapError,Advance,Identify>(
    original:&[u8],patch:&[u8],offset:u64,bytes:&[u8],owner:u64,
    records:BTreeMap<crate::ObjectId,crate::ObjectRecord>,arena_bytes:Vec<u8>,
    staged_index:BTreeMap<crate::ObjectId,crate::ArenaLocation>,
    ends:&[usize],profile:(u32,u32,u32,u64),catalog_path:&[(u64,crate::ObjectId,[u64;6])],
    components:Vec<crate::ObjectReference>,prior:Vec<crate::ObjectReference>,persist:Persist,
    sink:S,buffers:(Vec<u8>,Vec<arena_frame::ArenaLocation>),map_error:MapError,advance:Advance,
    pending:&BTreeMap<u64,crate::RootState>,writer:BTreeMap<u64,crate::RootState>,peers:Vec<AcceptedJournal<u64,(),()>>,
    predecessor:crate::RootState,content_name:&crate::ContentName,content_version:crate::ObjectFormatVersion,
    catalog_version:crate::ObjectFormatVersion,graph_version:crate::ObjectFormatVersion,content_format:crate::indexed_frame::Format,
    journal_name:&[u8],scheme:crate::root_wire::Scheme,journal_limit:u64,hash:H,encode:Encode,identify:Identify,
) -> (out:Result<(PublishedOwnerJournal,Ghost<Map<crate::ObjectId,crate::ObjectRecord>>,A,BTreeMap<crate::ObjectId,crate::ArenaLocation>,S),u8>)
    where Persist:FnOnce(&[u8])->Result<A,u8>,A:crate::positional_read::Media,
        S:JournalSink+arena_frame::BatchFile<Error=<S as JournalSink>::Error>,
        MapError:FnOnce(arena_frame::BatchError<<S as JournalSink>::Error>)-><S as JournalSink>::Error,
        Advance:FnOnce()->Result<(),<S as JournalSink>::Error>,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,Encode:Fn(&u64)->Vec<u8>+Copy,
        Identify:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires content_format.scheme==scheme,
        offset<original.len(),patch.len()>0,offset as int+patch.len()<=usize::MAX,
        original.len()<=u64::MAX,offset as int+patch.len()<=u64::MAX,
        bytes@==overwrite_bytes(original@,patch@,offset as int),
        btree_map_inv(&records),btree_map_inv(&staged_index),btree_map_inv(pending),btree_map_inv(&writer),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),vstd::laws_cmp::obeys_cmp::<crate::ObjectReference>(),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),vstd::pervasive::obeys_clone_eq::<u64>(),
        scheme.algorithm@!=seq![0u8,0u8],scheme.construction@!=seq![0u8,0u8],
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|m:[u8;8],n:u64,b:&[u8]| #[trigger] hash.requires((m,n,b)),
        forall|b:&[u8]| #[trigger] persist.requires((b,)),
        forall|b:&[u8],stable:A| #[trigger] persist.ensures((b,),Ok(stable)) ==>
            b.len()<=stable.image().len() && stable.image().take(b.len() as int)==b@ && stable.target()!=sink.journal_target(),
        buffers.0.len()==0,buffers.1.len()==0,sink.target()==sink.journal_target(),sink.image()==sink.pending(),sink.image().len()<=u64::MAX,
        forall|s:S| #[trigger] sink.same_seek_state(&s) && s.target()==sink.target() && s.image()==sink.image()
            && s.cursor()==sink.image().len() ==> s.journal_target()==sink.journal_target()
                && s.pending()==sink.pending() && s.position()==s.cursor() && s.journal_calls()==sink.journal_calls(),
        forall|e:arena_frame::BatchError<<S as JournalSink>::Error>| #[trigger] map_error.requires((e,)),advance.requires(()),
        encode.requires((&owner,)),forall|name:Vec<u8>| #[trigger] encode.ensures((&owner,),name) ==> name@==journal_name@,
        vstd::utf8::encode_utf8(content_name.spelling()).len()<=u64::MAX,
        forall|i:int,j:int| 0<=i<j<catalog_path.len() ==> (#[trigger] catalog_path@[i]).0<(#[trigger] catalog_path@[j]).0,
        0<ends.len()<=u64::MAX,
        ends@[ends.len() as int-1]==(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()}),
        forall|i:int| 0<=i<ends.len() ==> 0<(#[trigger] ends@[i])
            <=(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()})
            && (i>0 ==> ends@[i-1]<ends@[i]),
    ensures ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0
        && (exists|ids:[crate::ObjectId;5]| #[trigger] fresh_digest_ids(records@,graph_version,identify,ids))
        && arena_bytes.len() as int+(records@.len()+5)*(290+original.len()+patch.len()+vstd::utf8::encode_utf8(content_name.spelling()).len())<=isize::MAX
        && (forall|id:crate::ObjectId| records@.contains_key(id) ==> {
            let row=#[trigger] records@[id];
            &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(content_name.spelling()).len()
            &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
            &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
        })
        && (forall|data:&[u8],error:u8| !#[trigger] persist.ensures((data,),Err(error)))
        && S::uses_stable_file() && peers.len()==0
        && (if pending@.contains_key(owner) {Some(pending@[owner])} else {writer@.get(owner)})==Some(predecessor)
        && predecessor.generation.value()<u64::MAX && journal_name.len()<u64::MAX
        && journal_name.len() as int+105<=journal_limit && 52+journal_limit as int<=isize::MAX
        && sink.image().len()+52+journal_limit as int<=u64::MAX
        && (forall|error:<S as JournalSink>::Error| !sink.seek_failed(error)
            && !S::journal_write_failed(sink.journal_target(),error) && !S::journal_flush_failed(sink.journal_target(),error))
        && (forall|error:<S as JournalSink>::Error| !#[trigger] advance.ensures((),Err(error))) ==> out.is_ok(),
        out matches Ok((published,staged,arena,index,native)) ==> {
            let commit = published.commit;
            &&& btree_map_inv(&index) && arena.target()!=sink.journal_target()
            &&& native.journal_target()==sink.journal_target()
            &&& (S::uses_stable_file() ==> published.durable@==native.durable())
            &&& (ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0 ==>
                (crate::journal_preload::closed_on(records@,records@.dom()) ==> crate::journal_preload::closed_on(staged@,staged@.dom()))
                && staged@.len()<=records@.len()+5)
            &&& (forall|id:crate::ObjectId| #[trigger] records@.contains_key(id) ==> staged@.contains_key(id) && staged@[id]==records@[id])
            &&& (ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0
                && (exists|ids:[crate::ObjectId;5]| #[trigger] fresh_digest_ids(records@,graph_version,identify,ids)) ==>
                forall|rank:Map<crate::ObjectId,nat>,bound:nat| #[trigger] content::staging::rank::ranked_records(records@,rank,bound) ==>
                    exists|next:Map<crate::ObjectId,nat>| #[trigger] content::staging::rank::ranked_records(staged@,next,bound+5))
            &&& content::staging::owner_layout(staged@,commit.outcome.binding().0.commit,graph_version,components.len()==0)
            &&& (catalog_path.len()==0 && components.len()==0 ==> content::staging::single_leaf_owner(
                staged@,commit.outcome.binding().0.commit,content_name,published.file))
            &&& (ends.len()==1 && crate::file_wire::kv_profile_fields(profile.0,profile.1,profile.2,profile.3)
                && original.len()<=profile.2 && offset as int+patch.len()<=profile.2 ==>
                    content::packing::overwrite::selected_file_inputs(staged@,published.file,content_version))
            &&& (ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0
                && (forall|id:crate::ObjectId| records@.contains_key(id) ==> #[trigger] crate::hosted_journal_history::identified(identify,id,records@[id])) ==>
                forall|id:crate::ObjectId| staged@.contains_key(id) ==> #[trigger] crate::hosted_journal_history::identified(identify,id,staged@[id]))
            &&& (ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0
                && (forall|id:crate::ObjectId| records@.contains_key(id) ==> {
                    let row=#[trigger] records@[id];
                    &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(content_name.spelling()).len()
                    &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                    &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
                }) ==> forall|id:crate::ObjectId| staged@.contains_key(id) ==> {
                    let row=#[trigger] staged@[id];
                    &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(content_name.spelling()).len()
                    &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                    &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
                })
            &&& content::persistence::staged_index_domain(staged_index@.dom(),index@,staged@)
            &&& ((forall|data:&[u8],stable:A| #[trigger] persist.ensures((data,),Ok(stable)) ==> stable.image()==data@) ==>
                forall|bound:nat| #[trigger] content::persistence::record_encoding_bound(staged@,scheme,bound) ==>
                    arena.image().len()<=arena_bytes.len() as int+staged@.len()*(52+bound))
            &&& (records@.is_empty() && ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0 ==>
                staged@.len()<=5 && forall|id:crate::ObjectId| staged@.contains_key(id) ==> {
                    let row=#[trigger] staged@[id];
                    &&& (exists|digest:[u8;32]| identify.ensures((&row,),digest) && id.digest()==digest@)
                    &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(content_name.spelling()).len()
                    &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                    &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
                })
            &&& (arena.image().len()<=u64::MAX ==> forall|id:crate::ObjectId| staged@.contains_key(id) ==> {
                let loc=#[trigger] index@[id];
                &&& content::preload_success::framed_record(arena.image(),id,loc,content_format.magic,
                    content_format.version,scheme,staged@[id])
                &&& arena_frame::hashed(hash,content_format.magic,
                    crate::recovered_record::encoding(scheme,id,staged@[id]),loc.checksum)
            })
            &&& content::packing::constructed(staged@,commit.outcome.binding().0.commit,published.file,
                content_name,bytes@,ends.len() as nat)
            &&& crate::hosted_journal_history::backed_by_arena(arena.image(),index@,scheme,staged@)
            &&& (peers.len()==0 ==> singleton_append(sink.image(),&published,hash))
            &&& commit.target@ == sink.journal_target()
            &&& commit.outcome.binding().0.generation.value() == predecessor.generation.value() + 1
            &&& commit.payload@ == crate::journal_transition::wire(
                journal_name@,scheme,Some(predecessor),commit.outcome.binding().0,
            )
            &&& crate::frame_scan::authentic(published.durable@,commit.offset,commit.payload@,
                arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,journal_limit,hash)
        },

    {
        let ghost old_records=records@;
        let mut records=records;
        let mut arena_bytes=arena_bytes;
        let mut staged_index=staged_index;
        let mut delta=Vec::new();
        // Both construction and cold validation use this same identity boundary.
        // The adapter only wraps digest bytes in the typed object identifier.
        let derive=|record:&crate::ObjectRecord| -> (id:crate::ObjectId)
            ensures exists|digest:[u8;32]| identify.ensures((record,),digest)
                && id.digest()==digest@,
        {
            crate::ObjectId::new(identify(record))
        };
        proof {
            if exists|ids:[crate::ObjectId;5]| #[trigger] fresh_digest_ids(records@,graph_version,identify,ids) {
                let ids=choose|ids:[crate::ObjectId;5]| #[trigger] fresh_digest_ids(records@,graph_version,identify,ids);
                reveal(fresh_digest_ids);
                reveal(content::packing::overwrite::fresh_owner_identities);
                assert forall|row:crate::ObjectRecord,id:crate::ObjectId| #[trigger] derive.ensures((&row,),id) implies {
                    &&& (row.contents().0 is Chunk ==> id==ids@[0])
                    &&& (row.contents().0 is File ==> id==ids@[1])
                    &&& (row.contents().0 is Directory ==> id==ids@[2])
                    &&& (content::staging::owner::selected_metadata(row,graph_version) ==>
                        (row.contents().0 is PrincipalState ==> id==ids@[3]) && (row.contents().0 is Commit ==> id==ids@[4]))
                } by {
                    let digest=choose|digest:[u8;32]| identify.ensures((&row,),digest) && id.digest()==digest@;
                    if row.contents().0 is Chunk {crate::ObjectId::same_digest(id,ids[0]);}
                    if row.contents().0 is File {crate::ObjectId::same_digest(id,ids[1]);}
                    if row.contents().0 is Directory {crate::ObjectId::same_digest(id,ids[2]);}
                    if content::staging::owner::selected_metadata(row,graph_version) && row.contents().0 is PrincipalState {crate::ObjectId::same_digest(id,ids[3]);}
                    if content::staging::owner::selected_metadata(row,graph_version) && row.contents().0 is Commit {crate::ObjectId::same_digest(id,ids[4]);}
                }
                assert(exists|selected:[crate::ObjectId;5]| #[trigger] content::packing::overwrite::fresh_owner_identities(records@,graph_version,derive,selected)) by {
                    assert(content::packing::overwrite::fresh_owner_identities(records@,graph_version,derive,ids));
                }
            }
        }
        let (staged_commit,file)=content::packing::stage_and_encode_overwrite(
            &mut records,&mut arena_bytes,&mut staged_index,&mut delta,content_version,catalog_version,graph_version,
            original,patch,offset as usize,ends,profile,content_name,catalog_path,components,prior,
            Some(predecessor),derive,scheme,content_format.magic,content_format.version,hash,
        ).ok_or(4u8)?;
        proof {
            if ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0
                && (forall|id:crate::ObjectId| old_records.contains_key(id) ==> #[trigger] crate::hosted_journal_history::identified(identify,id,old_records[id])) {
                assert forall|id:crate::ObjectId| records@.contains_key(id) implies
                    #[trigger] crate::hosted_journal_history::identified(identify,id,records@[id]) by {
                    if old_records.contains_key(id) {assert(records@[id]==old_records[id]);}
                    else {
                        assert(derive.ensures((&records@[id],),id));
                        let digest=choose|digest:[u8;32]| identify.ensures((&records@[id],),digest) && id.digest()==digest@;
                    }
                }
            }
        }
        proof {
            if ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0
                && (forall|id:crate::ObjectId| old_records.contains_key(id) ==> {
                    let row=#[trigger] old_records[id];
                    &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(content_name.spelling()).len()
                    &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                    &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
                }) {
                assert forall|id:crate::ObjectId| records@.contains_key(id) implies {
                    let row=#[trigger] records@[id];
                    &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(content_name.spelling()).len()
                    &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                    &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
                } by {if old_records.contains_key(id) {assert(records@[id]==old_records[id]);}}
            }
        }
        let arena=persist(arena_bytes.as_slice())?;
        proof {
            content::persistence::persisted_staging_map(arena_bytes@,arena.image(),staged_index@,scheme,records@);
            if arena.image().len()<=u64::MAX {
                content::persistence::persisted_frame_map(arena_bytes@,arena.image(),staged_index@,records@,
                    content_format.magic,content_format.version,scheme,hash);
            }
        }
        let mut native = sink;
        let (_, published) = publish_owner_journal_if_available(
            &mut native, hash, buffers, map_error, advance, pending, writer, peers, (), (),
            owner, predecessor, staged_commit, file, journal_name, scheme, encode, journal_limit,
        ).ok_or(3u8)?;
        Ok((published,Ghost(records@),arena,staged_index,native))
    }

/// Recover the internal result while preserving both reply refusal observations.
#[verifier::spinoff_prover]
#[verifier::rlimit(40)]
fn restart_after_cancelled_owner_overwrite<Persist,S,R,M,A,H,Decode,Encode,MapError,Advance,Open,Identify,Project,NameDecode>(
    resources:crate::hosted_journal_history::stateful_batch::ColdResources,
    Ghost(progress):Ghost<bool>,
    request: u64, token: u64, expected: u64,
    issued: Destinations<u64, OwnerScope, u64>,
    operation: StorageFilesystemOperationV1,
    live: bool, writable: bool, guard: Option<u64>, live_after_wait: bool,
    retained: Option<u64>, fresh: Option<u64>,
    held: crate::ObjectId, original: &[u8], budget: u64,
    records:BTreeMap<crate::ObjectId,crate::ObjectRecord>,arena_bytes:Vec<u8>,
    staged_index:BTreeMap<crate::ObjectId,crate::ArenaLocation>,
    ends:&[usize],profile:(u32,u32,u32,u64),catalog_path:&[(u64,crate::ObjectId,[u64;6])],
    components:Vec<crate::ObjectReference>,prior:Vec<crate::ObjectReference>,
    persist:Persist,
    sink: S, buffers: (Vec<u8>,Vec<arena_frame::ArenaLocation>),
    map_error: MapError, advance: Advance,
    pending: &BTreeMap<u64,crate::RootState>, writer: BTreeMap<u64,crate::RootState>,
    peers: Vec<AcceptedJournal<u64,(),()>>,
    open: Open,
    callbacks: &mut crate::runtime_work_state::State,
    connections: &mut crate::runtime_work_state::State,
    peer_callbacks: usize, peer_connections: usize,
    protected: u64, batch: u64, identify: Identify, project: Project,
    predecessor: crate::RootState, catalog_file: Option<crate::ObjectId>,
    content_name: &crate::ContentName, content_version: crate::ObjectFormatVersion,
    catalog_version:crate::ObjectFormatVersion,graph_version:crate::ObjectFormatVersion,
    content_format: crate::indexed_frame::Format, name_decode: NameDecode,
    journal_name: &[u8], scheme: crate::root_wire::Scheme, journal_limit: u64, hash: H,
    decode: Decode, encode: Encode, caller: [u8; 32], restart: OwnerRestart<'_>,
) -> (out: Option<((CommitOutcome,crate::ObjectId,u64),u128,
    (RestartAdmission,RestartAdmission),CancelledReplyObservations)>)
    where Persist:FnOnce(&[u8])->Result<A,u8>,
        S: JournalSink + arena_frame::BatchFile<Error=<S as JournalSink>::Error>,
        MapError: FnOnce(arena_frame::BatchError<<S as JournalSink>::Error>)-><S as JournalSink>::Error,
        Advance: FnOnce()->Result<(),<S as JournalSink>::Error>,
        Open: FnOnce(&S,Ghost<Seq<u8>>)->Option<(R,M,u64)>,
        M: crate::frame_repair::Medium, A: crate::positional_read::Media,
        Identify: Fn(&crate::ObjectRecord)->[u8;32]+Copy,
        Project: FnOnce(&BTreeMap<u64,(crate::RootState,u64)>)->BTreeMap<u64,crate::RootState>,
        R: crate::frame_repair::FrameReader,
        NameDecode: Fn(&[u8])->Option<crate::ContentName>+Copy,
        H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        Decode: Fn(&[u8])->Option<u64> + Copy, Encode: Fn(&u64)->Vec<u8> + Copy,
    requires
        content_format.scheme == scheme,
        content_version.number()==1,catalog_version.number()==2,
        graph_version.number()==crate::header_graph::CURRENT_VERSION,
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
        forall|s:S| #[trigger] sink.same_seek_state(&s) && s.target()==sink.target() && s.image()==sink.image()
            && s.cursor()==sink.image().len() ==> s.journal_target()==sink.journal_target()
                && s.pending()==sink.pending() && s.position()==s.cursor()
                && s.journal_calls()==sink.journal_calls(),
        forall|e:arena_frame::BatchError<<S as JournalSink>::Error>| #[trigger] map_error.requires((e,)),
        advance.requires(()),
        btree_map_inv(pending), btree_map_inv(&writer),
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
        forall|h:&BTreeMap<u64,(crate::RootState,u64)>| btree_map_inv(h) ==> #[trigger] project.requires((h,)),
        forall|h:&BTreeMap<u64,(crate::RootState,u64)>,t:BTreeMap<u64,crate::RootState>|
            #[trigger] project.ensures((h,),t) ==> btree_map_inv(&t),
        forall|native:&S,durable:Ghost<Seq<u8>>| #[trigger] open.requires((native,durable,)),
        forall|native:&S,durable:Ghost<Seq<u8>>,reader:R,media:M,end:u64|
            open.ensures((native,durable,),Some((reader,media,end)))
            && native.journal_target()==sink.journal_target()
            && (S::uses_stable_file() ==> durable@==native.durable()) ==>
                reader.position()==0 && reader.target()==sink.journal_target()
                && media.target()==reader.target()
                && media.bytes()==reader.image() && media.durable()==media.bytes()
                && media.syncs_file() && protected<=end==reader.image().len()
                && durable@.len()<=reader.image().len()
                && reader.image().take(durable@.len() as int)==durable@,
        btree_map_inv(&records),btree_map_inv(&staged_index),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectReference>(),
        scheme.algorithm@ != seq![0u8,0u8],scheme.construction@ != seq![0u8,0u8],
        forall|bytes:&[u8]| #[trigger] persist.requires((bytes,)),
        forall|bytes:&[u8],stable:A| #[trigger] persist.ensures((bytes,),Ok(stable)) ==>
            bytes.len()<=stable.image().len() && stable.image().take(bytes.len() as int)==bytes@
            && stable.target()!=sink.journal_target(),
        vstd::utf8::encode_utf8(content_name.spelling()).len()<=u64::MAX,
        forall|i:int,j:int| 0<=i<j<catalog_path.len() ==> (#[trigger] catalog_path@[i]).0<(#[trigger] catalog_path@[j]).0,
        operation matches StorageFilesystemOperationV1::Write {offset,data,..} ==>
            0<ends.len()<=u64::MAX
            && ends@[ends.len() as int-1]==(if original.len()>offset as int+data.len() {original.len() as int} else {offset as int+data.len()})
            && forall|i:int| 0<=i<ends.len() ==> 0<(#[trigger] ends@[i])
                <=(if original.len()>offset as int+data.len() {original.len() as int} else {offset as int+data.len()})
                && (i>0 ==> ends@[i-1]<ends@[i]),
        progress ==> live && writable && token==expected && live_after_wait
            && guard==Some(issued.parts().2) && retained==Some(issued.parts().0) && fresh==Some(issued.parts().0)
            && caller@==issued.parts().1.1@ && catalog_file==Some(held)
            && restart.listener_and_registry_retired(issued.parts().0) && restart.replacement_permitted(),
        progress ==> (operation matches StorageFilesystemOperationV1::Write{offset,data,..}
            && 0<data.len()<=budget && offset<original.len() && original.len()<=i64::MAX
            && offset as int+data.len()<=i64::MAX && offset as int+data.len()<=usize::MAX
            && original.len()<=profile.2 && offset as int+data.len()<=profile.2
            && arena_bytes.len() as int+(records@.len()+5)*(290+original.len()+data.len()+vstd::utf8::encode_utf8(content_name.spelling()).len())<=isize::MAX
            && 238+original.len()+data.len()+vstd::utf8::encode_utf8(content_name.spelling()).len()<=journal_limit
            && resources.scratch.len()>=arena_bytes.len() as int+(records@.len()+5)*(290+original.len()+data.len()+vstd::utf8::encode_utf8(content_name.spelling()).len())
            && forall|id:crate::ObjectId| records@.contains_key(id) ==> {
                let row=#[trigger] records@[id];
                &&& row.contents().2.len()<=57+original.len()+data.len()+vstd::utf8::encode_utf8(content_name.spelling()).len()
                &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            }),
        progress ==> ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0
            && staged_index@.is_empty() && crate::file_wire::kv_profile_fields(profile.0,profile.1,profile.2,profile.3)
            && (exists|ids:[crate::ObjectId;5]| #[trigger] fresh_digest_ids(records@,graph_version,identify,ids))
            && crate::journal_preload::closed_on(records@,records@.dom())
            && (exists|rank:Map<crate::ObjectId,nat>,bound:nat| #[trigger] content::staging::rank::ranked_records(records@,rank,bound))
            && (forall|id:crate::ObjectId| records@.contains_key(id) ==> #[trigger] crate::hosted_journal_history::identified(identify,id,records@[id]))
            && resources.reads.sizes().len()>=records@.len()+10
            && content::prepared_preload::sized(resources.reads,journal_limit as nat,2nat),
        progress ==> (forall|data:&[u8],error:u8| !#[trigger] persist.ensures((data,),Err(error)))
            && (forall|data:&[u8],stable:A| #[trigger] persist.ensures((data,),Ok(stable)) ==> stable.image()==data@)
            && (forall|a:A,at:u64,error:A::Error| at<a.image().len() ==> !#[trigger] a.io_error(at,error))
            && S::uses_stable_file() && peers.len()==0
            && (if pending@.contains_key(issued.parts().1.0->OwnerRoot_0->Principal_0) {Some(pending@[issued.parts().1.0->OwnerRoot_0->Principal_0])}
                else {writer@.get(issued.parts().1.0->OwnerRoot_0->Principal_0)})==Some(predecessor)
            && predecessor.generation.value()<u64::MAX && journal_name.len() as int+105<=journal_limit
            && 52+journal_limit as int<=isize::MAX && sink.image().len()+52+journal_limit as int<=usize::MAX
            && (forall|error:<S as JournalSink>::Error| !sink.seek_failed(error)
                && !S::journal_write_failed(sink.journal_target(),error) && !S::journal_flush_failed(sink.journal_target(),error))
            && (forall|error:<S as JournalSink>::Error| !#[trigger] advance.ensures((),Err(error))),
        progress ==> content_format==(crate::indexed_frame::Format{magic:arena_frame::ARENA_MAGIC,
            version:arena_frame::FRAME_VERSION,scheme,limit:journal_limit}),
        progress ==> (forall|a:&crate::ObjectRecord,b:&crate::ObjectRecord,x:[u8;32],y:[u8;32]|
            crate::hosted_record_roundtrip::same_fields(*a,*b)
            && #[trigger] identify.ensures((a,),x) && #[trigger] identify.ensures((b,),y) ==> x==y)
            && (forall|n:u64,a:&[u8],b:&[u8],x:[u8;32],y:[u8;32]| a@==b@
                && #[trigger] hash.ensures((content_format.magic,n,a),x) && #[trigger] hash.ensures((content_format.magic,n,b),y) ==> x==y)
            && (forall|b:&[u8],p:Option<u64>| b@==journal_name@ && #[trigger] decode.ensures((b,),p) ==> p==Some(issued.parts().1.0->OwnerRoot_0->Principal_0))
            && (forall|b:&[u8],value:Option<crate::ContentName>| b@==vstd::utf8::encode_utf8(content_name.spelling())
                && #[trigger] name_decode.ensures((b,),value) ==> (value matches Some(key) && key.spelling()==content_name.spelling()))
            && (forall|h:&BTreeMap<u64,(crate::RootState,u64)>,candidate:BTreeMap<u64,crate::RootState>|
                #[trigger] project.ensures((h,),candidate) ==> candidate@==h@.map_values(|entry:(crate::RootState,u64)|entry.0)),
        progress ==> (forall|native:&S,durable:Ghost<Seq<u8>>| !#[trigger] open.ensures((native,durable,),None))
            && (forall|native:&S,durable:Ghost<Seq<u8>>,r:R,m:M,end:u64|
                #[trigger] open.ensures((native,durable,),Some((r,m,end)))
                && native.journal_target()==sink.journal_target() && durable@==native.durable()
                ==> r.image()==durable@)
            && (forall|r:R,pos:int,size:u64,error:R::Error| 0<=pos<=pos+size<=r.image().len() && pos+size<=usize::MAX
                ==> !#[trigger] r.failed(pos,size,error)),
        progress ==> exists|rows:Seq<crate::hosted_cold_journal::Row<u64>>|
            #[trigger] crate::hosted_cold_journal::readable(rows,sink.image(),sink.image().len() as u64,scheme,journal_limit,hash,decode,encode)
            && crate::hosted_cold_journal::consecutive(rows,rows.len())
            && (crate::hosted_cold_journal::prefix(rows,rows.len()).get(issued.parts().1.0->OwnerRoot_0->Principal_0) matches Some((root,_)) && root==predecessor)
            && restart.reservation_succeeded(crate::hosted_cold_journal::prefix(rows,rows.len()).map_values(|entry:(crate::RootState,u64)|entry.0).get(restart.system))
            && forall|p:u64| crate::hosted_cold_journal::prefix(rows,rows.len()).contains_key(p) ==> {
                let root=(#[trigger] crate::hosted_cold_journal::prefix(rows,rows.len())[p]).0;
                records@.contains_key(root.commit) && records@[root.commit].contents().0 is Commit
            },
    ensures progress ==> out.is_some(),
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
            &&& exists|image:Seq<u8>,locations:Map<crate::ObjectId,crate::ArenaLocation>|
                crate::hosted_recovered_roots::retained(&reply.recovered,image,locations,scheme)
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
    let ghost initial_records=records@;
    let ghost initial_arena_len=arena_bytes.len();
    let ghost initial_index=staged_index@;
    let ghost initial_resources=resources;
    let ghost initial_journal=sink.image();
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
    let ghost initial_journal=sink.image();
    let ghost no_peers=peers.len()==0;
    let patch=data.as_slice();
    let publish = move |target: &(u64,u64,String,crate::ObjectId), old: u64, length: u64, at: u64, bytes: &[u8]|
        -> (out: Result<(PublishedOwnerJournal,Ghost<Map<crate::ObjectId,crate::ObjectRecord>>,A,BTreeMap<crate::ObjectId,crate::ArenaLocation>,S),u8>)
        requires target == &write,old==original.len(),at==offset,
            bytes@==overwrite_bytes(original@,patch@,offset as int),length==bytes.len(),
        ensures ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0
        && (exists|ids:[crate::ObjectId;5]| #[trigger] fresh_digest_ids(records@,graph_version,identify,ids))
        && arena_bytes.len() as int+(records@.len()+5)*(290+original.len()+patch.len()+vstd::utf8::encode_utf8(content_name.spelling()).len())<=isize::MAX
        && (forall|id:crate::ObjectId| records@.contains_key(id) ==> {
            let row=#[trigger] records@[id];
            &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(content_name.spelling()).len()
            &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
            &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
        })
        && (forall|data:&[u8],error:u8| !#[trigger] persist.ensures((data,),Err(error)))
        && S::uses_stable_file() && peers.len()==0
        && (if pending@.contains_key(owner) {Some(pending@[owner])} else {writer@.get(owner)})==Some(predecessor)
        && predecessor.generation.value()<u64::MAX && journal_name.len()<u64::MAX
        && journal_name.len() as int+105<=journal_limit && 52+journal_limit as int<=isize::MAX
        && sink.image().len()+52+journal_limit as int<=u64::MAX
        && (forall|error:<S as JournalSink>::Error| !sink.seek_failed(error)
            && !S::journal_write_failed(sink.journal_target(),error) && !S::journal_flush_failed(sink.journal_target(),error))
        && (forall|error:<S as JournalSink>::Error| !#[trigger] advance.ensures((),Err(error))) ==> out.is_ok(),
            out matches Ok((published,staged,arena,index,native)) ==> {
            let commit = published.commit;
            &&& btree_map_inv(&index) && arena.target()!=journal_target
            &&& native.journal_target()==journal_target
            &&& (S::uses_stable_file() ==> published.durable@==native.durable())
            &&& (ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0 ==>
                (crate::journal_preload::closed_on(records@,records@.dom()) ==> crate::journal_preload::closed_on(staged@,staged@.dom()))
                && staged@.len()<=records@.len()+5)
            &&& (forall|id:crate::ObjectId| #[trigger] records@.contains_key(id) ==> staged@.contains_key(id) && staged@[id]==records@[id])
            &&& (ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0
                && (exists|ids:[crate::ObjectId;5]| #[trigger] fresh_digest_ids(records@,graph_version,identify,ids)) ==>
                forall|rank:Map<crate::ObjectId,nat>,bound:nat| #[trigger] content::staging::rank::ranked_records(records@,rank,bound) ==>
                    exists|next:Map<crate::ObjectId,nat>| #[trigger] content::staging::rank::ranked_records(staged@,next,bound+5))
            &&& content::staging::owner_layout(staged@,commit.outcome.binding().0.commit,graph_version,components.len()==0)
            &&& (catalog_path.len()==0 && components.len()==0 ==> content::staging::single_leaf_owner(
                staged@,commit.outcome.binding().0.commit,content_name,published.file))
            &&& (ends.len()==1 && crate::file_wire::kv_profile_fields(profile.0,profile.1,profile.2,profile.3)
                && original.len()<=profile.2 && offset as int+patch.len()<=profile.2 ==>
                    content::packing::overwrite::selected_file_inputs(staged@,published.file,content_version))
            &&& (ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0
                && (forall|id:crate::ObjectId| records@.contains_key(id) ==> #[trigger] crate::hosted_journal_history::identified(identify,id,records@[id])) ==>
                forall|id:crate::ObjectId| staged@.contains_key(id) ==> #[trigger] crate::hosted_journal_history::identified(identify,id,staged@[id]))
            &&& (ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0
                && (forall|id:crate::ObjectId| records@.contains_key(id) ==> {
                    let row=#[trigger] records@[id];
                    &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(content_name.spelling()).len()
                    &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                    &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
                }) ==> forall|id:crate::ObjectId| staged@.contains_key(id) ==> {
                    let row=#[trigger] staged@[id];
                    &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(content_name.spelling()).len()
                    &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                    &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
                })
            &&& content::persistence::staged_index_domain(staged_index@.dom(),index@,staged@)
            &&& ((forall|data:&[u8],stable:A| #[trigger] persist.ensures((data,),Ok(stable)) ==> stable.image()==data@) ==>
                forall|bound:nat| #[trigger] content::persistence::record_encoding_bound(staged@,scheme,bound) ==>
                    arena.image().len()<=arena_bytes.len() as int+staged@.len()*(52+bound))
            &&& (records@.is_empty() && ends.len()==1 && catalog_path.len()==0 && components.len()==0 && prior.len()==0 ==>
                staged@.len()<=5 && forall|id:crate::ObjectId| staged@.contains_key(id) ==> {
                    let row=#[trigger] staged@[id];
                    &&& (exists|digest:[u8;32]| identify.ensures((&row,),digest) && id.digest()==digest@)
                    &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(content_name.spelling()).len()
                    &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                    &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
                })
            &&& (arena.image().len()<=u64::MAX ==> forall|id:crate::ObjectId| staged@.contains_key(id) ==> {
                let loc=#[trigger] index@[id];
                &&& content::preload_success::framed_record(arena.image(),id,loc,content_format.magic,
                    content_format.version,scheme,staged@[id])
                &&& arena_frame::hashed(hash,content_format.magic,
                    crate::recovered_record::encoding(scheme,id,staged@[id]),loc.checksum)
            })
            &&& content::packing::constructed(staged@,commit.outcome.binding().0.commit,published.file,
                content_name,bytes@,ends.len() as nat)
            &&& crate::hosted_journal_history::backed_by_arena(arena.image(),index@,scheme,staged@)
            &&& (no_peers ==> singleton_append(initial_journal,&published,hash))
            &&& commit.target@ == journal_target
            &&& commit.outcome.binding().0.generation.value() == predecessor.generation.value() + 1
            &&& commit.payload@ == crate::journal_transition::wire(
                journal_name@,scheme,Some(predecessor),commit.outcome.binding().0,
            )
            &&& crate::frame_scan::authentic(published.durable@,commit.offset,commit.payload@,
                arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,journal_limit,hash)
        },
    {
        stage_persist_publish(original,patch,offset,bytes,owner,records,arena_bytes,staged_index,ends,profile,catalog_path,
            components,prior,persist,sink,buffers,map_error,advance,pending,writer,peers,predecessor,content_name,
            content_version,catalog_version,graph_version,content_format,journal_name,scheme,journal_limit,hash,encode,identify)

    };
    let (result, retired) = cancelled_owner_write_publication(
        Ghost(issued), lease, requester, &write, original, data.as_slice(), offset as usize,
        predecessor, catalog_file, callbacks, connections, peer_callbacks, peer_connections,
        publish, &restart, caller,
    );
    let (published,staged,arena,index,native) = result.ok()?;
    let cold_arena=crate::read_admission::Reader::recovered(arena,0);
    let retired = retired?;
    let commit = published.commit.outcome;
    let file = published.file;
    assert(file==published.file) by {};
    let position = published.commit.offset;
    let ghost bytes = choose|bytes:&[u8]|
        bytes@ == overwrite_bytes(original@, data@, offset as int)
        && #[trigger] publish.ensures((
            &write, original@.len() as u64, bytes@.len() as u64, offset, bytes,
        ), Ok((published,staged,cold_arena.file,index,native)));
    assert(publish.ensures((
        &write, original@.len() as u64, bytes@.len() as u64, offset, bytes,
    ), Ok((published,staged,cold_arena.file,index,native))));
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
    let (mut reader,mut media,journal_end) = open(&native,published.durable)?;
    let ghost cold_reader = reader;
    let ghost mut physical_rows=Seq::<crate::hosted_cold_journal::Row<u64>>::empty();
    proof {
        if progress {
            use crate::hosted_acknowledged_root::owner_publication::recovery as recovery;
            let rows=choose|rows:Seq<crate::hosted_cold_journal::Row<u64>>|
                #[trigger] crate::hosted_cold_journal::readable(rows,initial_journal,initial_journal.len() as u64,scheme,journal_limit,hash,decode,encode)
                && crate::hosted_cold_journal::consecutive(rows,rows.len())
                && (crate::hosted_cold_journal::prefix(rows,rows.len()).get(owner) matches Some((root,_)) && root==predecessor)
                && restart.reservation_succeeded(crate::hosted_cold_journal::prefix(rows,rows.len()).map_values(|entry:(crate::RootState,u64)|entry.0).get(restart.system))
                && forall|p:u64| crate::hosted_cold_journal::prefix(rows,rows.len()).contains_key(p) ==> {
                    let root=(#[trigger] crate::hosted_cold_journal::prefix(rows,rows.len())[p]).0;
                    initial_records.contains_key(root.commit) && initial_records[root.commit].contents().0 is Commit
                };
            reveal(singleton_append);
            recovery::published_physical_rows(initial_journal,rows,&published,owner,predecessor,journal_name@,
                journal_limit,scheme,hash,decode,encode);
            let extended=choose|extended:Seq<crate::hosted_cold_journal::Row<u64>>|
                #[trigger] recovery::publication_rows(extended,published.durable@,published.durable@.len() as u64,
                    journal_limit,scheme,hash,decode,encode,&published,owner)
                && crate::hosted_cold_journal::prefix(extended,extended.len())==crate::hosted_cold_journal::prefix(rows,rows.len()).insert(owner,
                    (published.commit.outcome.binding().0,published.commit.offset));
            physical_rows=extended;
            let (rank,bound)=choose|rank:Map<crate::ObjectId,nat>,bound:nat| #[trigger] content::staging::rank::ranked_records(initial_records,rank,bound);
            let next=choose|next:Map<crate::ObjectId,nat>| #[trigger] content::staging::rank::ranked_records(staged@,next,bound+5);
            reveal(content::persistence::staged_index_domain);
            assert(staged@.dom()==index@.dom());
            let limit=(238+original.len()+data.len()+vstd::utf8::encode_utf8(content_name.spelling()).len()) as nat;
            assert(content::persistence::record_encoding_bound(staged@,scheme,limit)) by {
                reveal(content::persistence::record_encoding_bound);
                assert forall|id:crate::ObjectId| staged@.contains_key(id) implies
                    #[trigger] crate::recovered_record::encoding(scheme,id,staged@[id]).len()<=limit by {
                    content::persistence::small_record_encoding(scheme,id,staged@[id]);
                }
            }
            assert(cold_arena.file.image().len()<=initial_arena_len as int+staged@.len()*(52+limit));
            assert(resources.scratch.len()>=cold_arena.file.image().len()) by(nonlinear_arith)
                requires resources.scratch.len()>=initial_arena_len as int+(initial_records.len()+5)*(52+limit),
                    staged@.len()<=initial_records.len()+5,
                    cold_arena.file.image().len()<=initial_arena_len as int+staged@.len()*(52+limit);
            assert forall|p:u64| crate::hosted_cold_journal::prefix(extended,extended.len()).contains_key(p) implies {
                let root=(#[trigger] crate::hosted_cold_journal::prefix(extended,extended.len())[p]).0;
                staged@.contains_key(root.commit) && staged@[root.commit].contents().0 is Commit
            } by {
                if p==owner {reveal(content::staging::owner_layout);}
            }
            recovery::prepare_file_restart(resources,&reader,&cold_arena.file,index@,staged@,&published,owner,journal_end,journal_limit,scheme,
                hash,decode,encode,identify,project,content_name,graph_version,content_version,content_format,name_decode,extended,next,bound+5);
            assert(restart.reservation_succeeded(crate::hosted_cold_journal::prefix(extended,extended.len()).map_values(|entry:(crate::RootState,u64)|entry.0).get(restart.system)));
        }
    }
    let (recovered,cold_file_id,cold_bytes) = crate::hosted_acknowledged_root::owner_publication::recovery::recover_published_file(
        resources,&mut reader,&mut media,&cold_arena,&index,&published,owner,journal_end,protected,batch,
        journal_limit,scheme,hash,decode,encode,identify,project,
        content_name,graph_version,content_version,content_format,name_decode,staged,Ghost((bytes@,ends.len() as nat)),
    )?;
    let cold_file = Some(cold_file_id);
    assert(cold_file == Some(file));
    proof {
        if progress {
            use crate::hosted_acknowledged_root::owner_publication::recovery as recovery;
            recovery::retained_other_owner(&recovered,cold_reader.image(),journal_end,journal_limit,scheme,hash,decode,encode,
                &published,owner,restart.system,physical_rows);
        }
    }
    let system_root = recovered.roots.get(&restart.system).copied();
    let admissions = admit_replacement_from_retirement(
        retired, restart, system_root, StorageFilesystemOperationV1::Write { path: write.2, offset, data },
    )?;
    let replies = CancelledReplyObservations {cancelled,after_drain,recovered,cold_file,cold_bytes};
    proof {
        assert(bytes@ == replies.cold_bytes@);
        let finish = position as int + 52 + published.commit.payload@.len();
        assert(cold_reader.image().subrange(position as int,finish)
            =~= published.durable@.subrange(position as int,finish));
        assert(crate::frame_scan::authentic(cold_reader.image(),position,published.commit.payload@,
            arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,journal_limit,hash));
    }
    Some(((commit, file, position), retired, admissions, replies))
}

}
