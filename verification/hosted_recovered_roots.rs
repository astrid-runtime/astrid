//! Join the actual recovered journal history to the physical retained arena.
use crate::{ArenaLocation,ObjectId,ObjectRecord,RootState,arena_frame,frame_repair,hosted_journal_scan as journal,
    hosted_journal_history as preload,indexed_frame::Format,journal_closure,positional_read,root_wire};
use crate::{frame_scan::{self,Call},journal_apply,arena_frame::{ROOT_MAGIC,FRAME_VERSION}};
use std::collections::{BTreeMap,BTreeSet};
use vstd::{prelude::*,laws_cmp::{obeys_cmp,obeys_cmp_concrete_eq},std_specs::btree::btree_map_inv};

verus! {
pub(super) fn project_recovered_roots<P:Ord>(
    history:&BTreeMap<P,(RootState,u64)>, candidate:BTreeMap<P,RootState>,
) -> (out:Option<BTreeMap<P,RootState>>)
    requires btree_map_inv(history),btree_map_inv(&candidate),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
    ensures match out {
        Some(roots) => btree_map_inv(&roots) && roots@ == history@.map_values(|entry:(RootState,u64)| entry.0),
        None => candidate@ != history@.map_values(|entry:(RootState,u64)| entry.0),
    },
{
    crate::journal_closure::project(history,candidate)
}

pub(crate) struct Loaded<P> {
    pub(crate) roots:BTreeMap<P,RootState>,
    pub(crate) records:BTreeMap<ObjectId,ObjectRecord>,
    pub(crate) known:BTreeSet<ObjectId>,
    pub(crate) history:Ghost<Map<P,(RootState,u64)>>,
    pub(crate) end:u64,
    pub(crate) journal:Ghost<Option<((int,Seq<u8>),Seq<u8>)>>,
}

pub(crate) open spec fn retained<P:Ord>(v:&Loaded<P>,image:Seq<u8>,index:Map<ObjectId,ArenaLocation>,scheme:root_wire::Scheme) -> bool {
    let h=v.history@;
    &&& btree_map_inv(&v.roots) && btree_map_inv(&v.records)
    &&& v.roots@.dom()==h.dom()
    &&& forall|p:P| #[trigger] h.contains_key(p) ==> v.roots@[p]==h[p].0
    &&& v.known@==v.records@.dom() && v.known@.subset_of(index.dom())
    &&& crate::journal_preload::closed_on(v.records@,v.known@)
    &&& preload::backed_by_arena(image,index,scheme,v.records@)
    &&& forall|p:P| #[trigger] h.contains_key(p) ==> exists|s:Set<ObjectId>| #[trigger] journal_closure::admitted(&v.records,h[p].0.commit,s) && s.subset_of(v.known@)
    &&& forall|k:ObjectId| #[trigger] v.known@.contains(k) ==> exists|p:P,s:Set<ObjectId>| h.contains_key(p) && #[trigger] journal_closure::admitted(&v.records,h[p].0.commit,s) && s.contains(k)
}

/// The opening handoff exposes roots only after publishing a view from the same map.
pub(super) fn open_and_sample_cold_root<P:Ord,V,E,Publish:FnOnce(&&BTreeMap<P,RootState>)->Result<V,E>>(
    recovered:&Loaded<P>, owner:&P, publish:Publish,
) -> (out:Result<Option<RootState>,E>)
    requires obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),btree_map_inv(&recovered.roots),
        publish.requires((&&recovered.roots,)),
    ensures match out {
        Ok(root) => root == recovered.roots@.get(*owner)
            && exists|view:V| #[trigger] publish.ensures((&&recovered.roots,),Ok(view)),
        Err(error) => publish.ensures((&&recovered.roots,),Err(error)),
    },
{
    let (installed,view) = crate::root_transition::install_open_roots(&recovered.roots,publish)?;
    assert(publish.ensures((&&recovered.roots,),Ok(view)));
    sample_cold_root(recovered,owner,Ok(installed))
}

/// A failed publication leaves no usable opening result for the writer.
fn reject_opening_without_a_published_view(
    recovered:&Loaded<u64>, owner:&u64,
) -> (out:Result<Option<RootState>,u8>)
    requires btree_map_inv(&recovered.roots),obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),
    ensures out == Err(1u8),
{
    let publish = |_:&&BTreeMap<u64,RootState>| -> (out:Result<(),u8>)
        ensures out == Err(1u8), {Err(1u8)};
    let out = open_and_sample_cold_root(recovered,owner,publish);
    proof {
        match out {
            Ok(_) => {
                let view = choose|view:()| #[trigger] publish.ensures((&&recovered.roots,),Ok(view));
                assert(publish.ensures((&&recovered.roots,),Ok(view)));
            },
            Err(error) => assert(publish.ensures((&&recovered.roots,),Err(error))),
        }
    }
    out
}

/// Sample the installed cold root through the production guarded root reader.
pub(super) fn sample_cold_root<P: Ord,E>(
    recovered: &Loaded<P>, owner: &P, acquired: Result<&BTreeMap<P,RootState>,E>,
) -> (out: Result<Option<RootState>,E>)
    requires obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(),
        acquired matches Ok(map) ==> btree_map_inv(map) && map@ == recovered.roots@,
    ensures out == match acquired {
        Err(error) => Err(error),
        Ok(_) => Ok(recovered.roots@.get(*owner)),
    },
{
    let read = |roots: &BTreeMap<P,RootState>, selected: &P| -> (out: Option<RootState>)
        requires btree_map_inv(roots),
        ensures out == roots@.get(*selected),
    { crate::root_transition::published(roots,selected) };
    crate::root_transition::read_guarded(owner,acquired,read)
}

/// Follow the recovered owner's exact commit through its owning state
/// and KV links. The selected records all belong to the retained arena.
pub(super) proof fn retained_system_kv_chain<P:Ord>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId,ArenaLocation>,
    scheme: root_wire::Scheme, owner: P, state: ObjectId, kv: ObjectId,
)
    requires
        retained(recovered,image,index,scheme), recovered.history@.contains_key(owner),
        crate::header_graph::state_edge(recovered.records@[recovered.history@[owner].0.commit])
            matches Some(edge) && edge.fields() == (b"state"@,state,crate::ReferenceKind::Owns),
        crate::header_graph::kv_edge(recovered.records@[state])
            matches Some(edge) && edge.fields() == (b"kv"@,kv,crate::ReferenceKind::Owns),
    ensures
        recovered.records@.contains_key(state), recovered.records@.contains_key(kv),
        index.contains_key(state), index.contains_key(kv),
{
    let commit = recovered.history@[owner].0.commit;
    let nodes = choose|nodes:Set<ObjectId>|
        #[trigger] journal_closure::admitted(&recovered.records,commit,nodes)
        && nodes.subset_of(recovered.known@);
    assert(recovered.records@.contains_key(commit));
    assert(recovered.known@.contains(commit));
    crate::hosted_kv_root_publication::selected_child(recovered.records@[commit],b"state"@,state);
    assert(crate::journal_preload::outgoing(recovered.records@,commit).subset_of(recovered.known@));
    assert(recovered.known@.contains(state));
    crate::hosted_kv_root_publication::selected_child(recovered.records@[state],b"kv"@,kv);
    assert(crate::journal_preload::outgoing(recovered.records@,state).subset_of(recovered.known@));
    assert(recovered.known@.contains(kv));
}

/// Select the System commit from the exact cold journal retained after
/// WAL retirement and carry its owning edges into the stable arena.
pub(crate) proof fn retired_system_kv_chain<P:Ord,S:crate::group_frontier::ResizeWal>(
    recovered:&Loaded<P>,sink:&S,image:Seq<u8>,index:Map<ObjectId,ArenaLocation>,
    scheme:root_wire::Scheme,owner:P,state:ObjectId,kv:ObjectId,
    folded:Map<P,RootState>,journal:Seq<u8>,prior_resizes:nat,
) -> (commit:ObjectId)
    requires
        crate::hosted_recovery_barrier::canonical_images_at_wal_retirement(sink,image,journal,prior_resizes),
        recovered.journal@==Some((sink.roots_target(),journal)),
        retained(recovered,image,index,scheme),
        recovered.history@.map_values(|entry:(RootState,u64)|entry.0)==folded,
        folded.contains_key(owner),
        crate::header_graph::state_edge(recovered.records@[folded[owner].commit])
            matches Some(edge) && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns),
        crate::header_graph::kv_edge(recovered.records@[state])
            matches Some(edge) && edge.fields()==(b"kv"@,kv,crate::ReferenceKind::Owns),
    ensures
        commit==folded[owner].commit,
        recovered.records@.contains_key(commit),
        recovered.records@.contains_key(state),recovered.records@.contains_key(kv),
        index.contains_key(commit),index.contains_key(state),index.contains_key(kv),
        preload::backed_by_arena(image,index,scheme,recovered.records@),
{
    let commit=recovered.history@[owner].0.commit;
    assert(commit==folded[owner].commit);
    retained_system_kv_chain(recovered,image,index,scheme,owner,state,kv);
    let nodes=choose|nodes:Set<ObjectId>| #[trigger] journal_closure::admitted(&recovered.records,commit,nodes)
        && nodes.subset_of(recovered.known@);
    assert(nodes.contains(commit));
    assert(recovered.known@.contains(commit));
    commit
}

/// Before the first live update, the installed root for this owner is exactly
/// its recovered journal row. The arena still certifies every reachable object.
fn publish_retained_root<P:Ord,S,F>(
    recovered:&Loaded<P>, arena:Ghost<Seq<u8>>, index:Ghost<Map<ObjectId,ArenaLocation>>,
    scheme:Ghost<root_wire::Scheme>, slots:BTreeMap<P,S>, owner:&P, read:F,
    value:Ghost<spec_fn(S)->RootState>,
) -> (out:Result<Option<RootState>,()>)
    where F:Fn(&S)->RootState+Copy,
    requires retained(recovered,arena@,index@,scheme@),btree_map_inv(&slots),
        obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|s:&S| #[trigger] read.requires((s,)),
        forall|s:&S,r:RootState| #[trigger] read.ensures((s,),r) ==> r == (value@)(*s),
    ensures out matches Ok(root) ==> root == recovered.history@.map_values(|row:(RootState,u64)| row.0).get(*owner),
        out matches Ok(Some(root)) ==> exists|nodes:Set<ObjectId>|
            #[trigger] journal_closure::admitted(&recovered.records,root.commit,nodes)
            && nodes.subset_of(recovered.known@),
{
    let out=crate::hosted_batch_slots::installed_sample(&recovered.roots,slots,owner,read,value);
    proof {
        if let Ok(root) = out {
            let h=recovered.history@;
            assert(root==recovered.roots@.get(*owner));
            if let Some(served) = root {
                assert(recovered.roots@.contains_key(*owner));
                assert(h.contains_key(*owner));
                assert(served==h[*owner].0);
                let nodes=choose|nodes:Set<ObjectId>|
                    #[trigger] journal_closure::admitted(&recovered.records,h[*owner].0.commit,nodes)
                    && nodes.subset_of(recovered.known@);
                assert(journal_closure::admitted(&recovered.records,served.commit,nodes));
                assert(exists|closure:Set<ObjectId>|
                    #[trigger] journal_closure::admitted(&recovered.records,served.commit,closure)
                    && closure.subset_of(recovered.known@));
            }
        }
    }
    out
}

/// Re-reading a retained object's same indexed frame preserves its contents.
pub(crate) proof fn reread_retained_record<P:Ord>(
    recovered:&Loaded<P>,image:Seq<u8>,index:Map<ObjectId,ArenaLocation>,
    scheme:root_wire::Scheme,id:ObjectId,read:&ObjectRecord,
)
    requires retained(recovered,image,index,scheme), recovered.records@.contains_key(id),
        crate::hosted_journal_history::media_record(image,(id,index[id]),scheme,*read),
    ensures read.same_contents(&recovered.records@[id]),
{
    assert(crate::hosted_journal_history::media_record(
        image,(id,index[id]),scheme,recovered.records@[id],
    ));
    crate::hosted_journal_history::same_media_record(
        image,(id,index[id]),scheme,*read,recovered.records@[id],
    );
}

/// The commit, state, and KV records read from the retained image must
/// agree with those selected by recovered-root closure validation.
proof fn reread_retained_system_kv_chain<P:Ord>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId,ArenaLocation>,
    scheme: root_wire::Scheme, owner: P, state: ObjectId, kv: ObjectId,
    commit_read: ObjectRecord, state_read: ObjectRecord, kv_read: ObjectRecord,
)
    requires
        retained(recovered,image,index,scheme), recovered.history@.contains_key(owner),
        crate::header_graph::state_edge(recovered.records@[recovered.history@[owner].0.commit])
            matches Some(edge) && edge.fields() == (b"state"@,state,crate::ReferenceKind::Owns),
        crate::header_graph::kv_edge(recovered.records@[state])
            matches Some(edge) && edge.fields() == (b"kv"@,kv,crate::ReferenceKind::Owns),
        crate::hosted_journal_history::media_record(
            image,(recovered.history@[owner].0.commit,index[recovered.history@[owner].0.commit]),scheme,commit_read),
        crate::hosted_journal_history::media_record(image,(state,index[state]),scheme,state_read),
        crate::hosted_journal_history::media_record(image,(kv,index[kv]),scheme,kv_read),
    ensures
        commit_read.same_contents(&recovered.records@[recovered.history@[owner].0.commit]),
        state_read.same_contents(&recovered.records@[state]),
        kv_read.same_contents(&recovered.records@[kv]),
{
    let commit = recovered.history@[owner].0.commit;
    retained_system_kv_chain(recovered,image,index,scheme,owner,state,kv);
    let nodes = choose|nodes:Set<ObjectId>|
        #[trigger] journal_closure::admitted(&recovered.records,commit,nodes)
        && nodes.subset_of(recovered.known@);
    assert(recovered.records@.contains_key(commit));
    reread_retained_record(recovered,image,index,scheme,commit,&commit_read);
    reread_retained_record(recovered,image,index,scheme,state,&state_read);
    reread_retained_record(recovered,image,index,scheme,kv,&kv_read);
}

/// The production current-generation indexed read agrees with retained recovery.
fn read_retained_frame<M,H,I>(
    recovered:&Loaded<u64>, reader:&crate::read_admission::Reader<M>, generation:u64,
    index:&BTreeMap<ObjectId,ArenaLocation>,id:ObjectId, format:crate::indexed_frame::Format,
    hash:H,identify:I,
) -> (out:Result<Option<ObjectRecord>,crate::indexed_frame::SingleError<M::Error>>)
    where M:positional_read::Media,H:FnOnce([u8;8],u64,&[u8])->[u8;32],
        I:FnOnce(&ObjectRecord)->[u8;32],
    requires retained(recovered,reader.file.image(),index@,format.scheme),
        recovered.records@.contains_key(id), btree_map_inv(index),
        obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        index@.contains_key(id),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures reader.generation != generation ==> out == Ok(None),
        out matches Ok(Some(read)) ==> generation == reader.generation && read.same_contents(&recovered.records@[id]),
{
    let loc = *index.get(&id).unwrap();
    let out = crate::indexed_frame::read_current(reader,generation,loc,id,format,hash,identify);
    proof {
        if let Ok(Some(read)) = &out {
            let bytes = choose|bytes:Vec<u8>| bytes.len() == loc.payload_len &&
                #[trigger] positional_read::authenticated(&reader.file,loc.offset,format.magic,
                    format.version,format.limit,hash,bytes,loc.checksum) &&
                crate::verified_record::tag(bytes@,0,format.scheme) &&
                id.digest() == bytes@.subrange(8,40) &&
                crate::verified_record::record_at(bytes@,40,format.scheme,*read);
            assert(bytes.len() >= 40);
            crate::hosted_journal_history::certify_media_record(reader.file.image(),(id,loc),format.scheme,*read);
            reread_retained_record(recovered,reader.file.image(),index@,format.scheme,id,read);
        }
    }
    out
}

/// An admitted cold snapshot can serve only the retained record contents.
fn read_retained_snapshot<M,H,I>(
    recovered:&Loaded<u64>, reader:&crate::read_admission::Reader<M>,
    index:&BTreeMap<ObjectId,ArenaLocation>,owner:&u64,
    snapshot:crate::ReadSnapshot<ObjectId,ArenaLocation>, current:u64,
    format:crate::indexed_frame::Format,hash:H,identify:I,
) -> (out:Result<crate::read_admission::Attempt<std::sync::Arc<ObjectRecord>>,
    crate::indexed_frame::SingleError<M::Error>>)
    where M:positional_read::Media,H:FnOnce([u8;8],u64,&[u8])->[u8;32],
        I:FnOnce(&ObjectRecord)->[u8;32],
    requires retained(recovered,reader.file.image(),index@,format.scheme),
        btree_map_inv(index), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        snapshot.pending.is_none(), recovered.records@.contains_key(snapshot.id),
        index@.contains_key(snapshot.id), snapshot.location == Some(index@[snapshot.id]),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(crate::read_admission::Attempt::Found(record)) ==>
        snapshot.generation == current && snapshot.generation == reader.generation
        && record.same_contents(&recovered.records@[snapshot.id]),
        snapshot.generation != reader.generation ==> out == Ok(crate::read_admission::Attempt::Retry),
        !(out matches Ok(crate::read_admission::Attempt::Missing)),
{
    let id = snapshot.id;
    let pending = BTreeMap::<ObjectId,()>::new();
    let read = |generation:u64,object:ObjectId,loc:ArenaLocation|
        -> (out:Result<Option<ObjectRecord>,crate::indexed_frame::SingleError<M::Error>>)
        requires object == id, loc == index@[id],
        ensures generation != reader.generation ==> out == Ok(None),
            out matches Ok(Some(found)) ==>
                generation == reader.generation && found.same_contents(&recovered.records@[id]),
    {
        read_retained_frame(recovered,reader,generation,index,object,format,hash,identify)
    };
    let keep = |_owner:&u64,object:ObjectId,generation:u64,record:ObjectRecord|
        -> (out:Result<Option<std::sync::Arc<ObjectRecord>>,crate::indexed_frame::SingleError<M::Error>>)
        ensures out.is_ok(), out matches Ok(Some(kept)) ==> generation == current && *kept == record,
    {
        Ok(crate::read_admission::retain_indexed(
            _owner,object,(generation,current),record,index,&pending,
            |_:&u64,_:ObjectId,row:ObjectRecord| -> (kept:std::sync::Arc<ObjectRecord>)
                ensures *kept == row,
            { std::sync::Arc::new(row) },
        ))
    };
    crate::read_admission::attempt_snapshot(owner,snapshot,read,keep)
}

/// Capture a cold arena read with the same index selector as the native engine.
pub(super) fn capture_retained_snapshot<M,H,I>(
    recovered:&Loaded<u64>, reader:&crate::read_admission::Reader<M>,
    index:&BTreeMap<ObjectId,ArenaLocation>,owner:&u64,id:ObjectId,
    generation:u64,current:u64,format:crate::indexed_frame::Format,hash:H,identify:I,
) -> (out:Result<crate::read_admission::Attempt<std::sync::Arc<ObjectRecord>>,
    crate::indexed_frame::SingleError<M::Error>>)
    where M:positional_read::Media,H:FnOnce([u8;8],u64,&[u8])->[u8;32],
        I:FnOnce(&ObjectRecord)->[u8;32],
    requires retained(recovered,reader.file.image(),index@,format.scheme),
        btree_map_inv(index), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        recovered.records@.contains_key(id), index@.contains_key(id),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(crate::read_admission::Attempt::Found(record)) ==>
        generation == current && generation == reader.generation
        && record.same_contents(&recovered.records@[id]),
        generation != reader.generation ==> out == Ok(crate::read_admission::Attempt::Retry),
{
    let pending = BTreeMap::<ObjectId,crate::overlay_object::Object<
        std::sync::Arc<ObjectRecord>,ArenaLocation,()>>::new();
    let capture = |_: (), requested: ObjectId|
        -> (out: Result<((),crate::ReadSnapshot<ObjectId,ArenaLocation>),crate::indexed_frame::SingleError<M::Error>>)
        requires requested == id, btree_map_inv(index),
            obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(), index@.contains_key(id),
        ensures out matches Ok((_,snapshot)) && snapshot.id == requested
            && snapshot.generation == generation && snapshot.pending.is_none()
            && snapshot.location == Some(index@[requested]),
    {
        let snapshot = crate::read_admission::capture_guarded(
            Ok::<_,crate::indexed_frame::SingleError<M::Error>>(index),
            requested,
            |guard: &BTreeMap<ObjectId,ArenaLocation>, object: ObjectId|
                -> (out: crate::ReadSnapshot<ObjectId,ArenaLocation>)
                requires guard == index, object == requested, requested == id,
                    btree_map_inv(index), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
                ensures out.id == object && out.generation == generation && out.pending.is_none()
                    && out.location == Some(index@[object]),
            {
                crate::overlay_object::read_snapshot(&pending,guard,generation,object)
            },
        )?;
        Ok(((),snapshot))
    };
    let read = |_: (), snapshot: crate::ReadSnapshot<ObjectId,ArenaLocation>|
        -> (out: Result<crate::read_admission::Attempt<std::sync::Arc<ObjectRecord>>,
            crate::indexed_frame::SingleError<M::Error>>)
        requires retained(recovered,reader.file.image(),index@,format.scheme),
            btree_map_inv(index), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
            recovered.records@.contains_key(id), index@.contains_key(id),
            forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
            forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
            snapshot.id == id, snapshot.generation == generation,
            snapshot.pending.is_none(), snapshot.location == Some(index@[id]),
        ensures out matches Ok(crate::read_admission::Attempt::Found(record)) ==>
            generation == current && generation == reader.generation
                && record.same_contents(&recovered.records@[id]),
            generation != reader.generation ==> out == Ok(crate::read_admission::Attempt::Retry),
    {
        read_retained_snapshot(recovered,reader,index,owner,snapshot,current,format,hash,identify)
    };
    crate::read_admission::with_object_snapshot(id,(),capture,read)
}

/// Admit a generation-confirmed retained read through the vacant resident path.
pub(super) fn cache_retained_snapshot<M,H,I,Members>(
    recovered:&Loaded<u64>, reader:&crate::read_admission::Reader<M>,
    index:&BTreeMap<ObjectId,ArenaLocation>,owner:&u64,id:ObjectId,
    generation:u64,current:u64,format:Format,hash:H,identify:I,
    objects:&mut BTreeMap<ObjectId,crate::resident::CachedObject<Members>>,
    weight:u64,tick:u64,members:Members,
) -> (out:Result<crate::read_admission::Attempt<std::sync::Arc<ObjectRecord>>,
    crate::indexed_frame::SingleError<M::Error>>)
    where M:positional_read::Media,H:FnOnce([u8;8],u64,&[u8])->[u8;32],
        I:FnOnce(&ObjectRecord)->[u8;32],
    requires retained(recovered,reader.file.image(),index@,format.scheme),
        btree_map_inv(index), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        recovered.records@.contains_key(id), index@.contains_key(id),
        btree_map_inv(old(objects)), !old(objects)@.contains_key(id),
        crate::resident::agrees_with(old(objects)@,recovered.records@),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures btree_map_inv(final(objects)),
        crate::resident::agrees_with(final(objects)@,recovered.records@),
        match out {
            Ok(crate::read_admission::Attempt::Found(record)) =>
                generation == current && generation == reader.generation
                && record.same_contents(&recovered.records@[id])
                && final(objects)@ == old(objects)@.insert(id,crate::resident::CachedObject {
                    record,weight,last_access:tick,principals:members,
                }),
            _ => final(objects)@ == old(objects)@,
        },
{
    let out = capture_retained_snapshot(
        recovered,reader,index,owner,id,generation,current,format,hash,identify,
    );
    if let Ok(crate::read_admission::Attempt::Found(record)) = &out {
        let ghost prior = objects@;
        crate::resident::install(objects,id,std::sync::Arc::clone(record),weight,tick,members);
        proof {
            crate::resident::install_preserves_contents(prior,id,objects@[id],recovered.records@);
        }
    }
    out
}

/// The published payload belongs to this exact retained arena interval.
spec fn published_interval(
    commit:&crate::read_admission::PublishedCommitPayload,image:Seq<u8>,
) -> bool {
    let at = commit.location.offset as int + 52;
    &&& at + commit.location.payload_len <= image.len()
    &&& (*commit.payload)@ == image.subrange(at,at+commit.location.payload_len)
}

/// Preserve an appended payload through later appends to the same arena.
proof fn packed_commit_interval<'a,T:'a,F:Fn(&'a T)->&'a [u8],H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    commit:&crate::read_admission::PublishedCommitPayload,prefix:Seq<u8>,encoded:Seq<u8>,
    image:Seq<u8>,input:&'a [T],select:F,hash:H,rows:Seq<ArenaLocation>,slot:int,
)
    requires 0 <= slot < rows.len(),rows.len() == input.len(), prefix.len() <= u64::MAX,
        arena_frame::packed(input,select,hash,prefix.len() as u64,arena_frame::ARENA_MAGIC,
            arena_frame::FRAME_VERSION,Seq::empty(),encoded,rows),
        image == prefix + encoded + image.skip(prefix.len() as int+encoded.len()),
        prefix.len()+encoded.len() <= image.len(),
        commit.location == rows[slot],
        forall|bytes:&[u8]| #[trigger] select.ensures((&input@[slot],),bytes) ==>
            bytes@ == (*commit.payload)@,
    ensures published_interval(commit,image),
{
    crate::hosted_acknowledged_root::packed_row(input,select,hash,prefix.len() as u64,
        arena_frame::ARENA_MAGIC,arena_frame::FRAME_VERSION,Seq::empty(),encoded,rows,slot);
    let loc = rows[slot];
    let start = loc.offset as int-prefix.len();
    let header = arena_frame::header_bytes(arena_frame::ARENA_MAGIC,arena_frame::FRAME_VERSION,
        loc.payload_len,loc.checksum);
    let bytes = choose|bytes:&[u8]| #[trigger] select.ensures((&input@[slot],),bytes)
        && bytes.len() == loc.payload_len
        && hash.ensures((arena_frame::ARENA_MAGIC,loc.payload_len,bytes),loc.checksum)
        && encoded.subrange(start,start+52+loc.payload_len) == header+bytes@;
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert(header.len() == 52);
    let frame = encoded.subrange(start,start+52+loc.payload_len);
    let body = image.subrange(loc.offset as int+52,loc.offset as int+52+loc.payload_len);
    assert(body.len() == bytes.len());
    assert forall|i:int| 0 <= i < bytes.len() implies body[i] == bytes@[i] by {
        let absolute = loc.offset as int+52+i;
        assert(image[absolute] == encoded[start+52+i]);
        assert(encoded[start+52+i] == frame[52+i]);
        assert(frame[52+i] == bytes@[i]);
    }
    assert(body =~= bytes@);
}

/// Confirm and offer the published commit by its canonical retained bytes.
fn retained_warm_candidate<H,I>(
    recovered:&Loaded<u64>,image:Ghost<Seq<u8>>,index:&BTreeMap<ObjectId,ArenaLocation>,
    owner:&u64,commit:&crate::read_admission::PublishedCommitPayload,generation:u64,
    scheme:root_wire::Scheme,checksum:H,identify:I,
) -> (out:Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>)
    where H:FnOnce(u64,&[u8])->[u8;32], I:FnOnce(&ObjectRecord)->[u8;32],
    requires retained(recovered,image@,index@,scheme), btree_map_inv(index),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),
        published_interval(commit,image@),
        recovered.records@.contains_key(commit.root.commit),
        checksum.requires(((*commit.payload).len() as u64,&*commit.payload)),
        forall|record:&ObjectRecord| #[trigger] identify.requires((record,)),
    ensures out matches Some((p,id,record)) ==> p == *owner && id == commit.root.commit
        && commit.current(*owner,generation,recovered.roots@,index@)
        && record.same_contents(&recovered.records@[id]),
{
    let confirm = |bytes:&[u8],id:ObjectId| -> (out:Option<ObjectRecord>)
        ensures out matches Some(record) ==> crate::verified_record::tag(bytes@,0,scheme)
            && id.digest() == bytes@.subrange(8,40)
            && crate::verified_record::record_at(bytes@,40,scheme,record),
    {
        crate::verified_record::confirmed(bytes,scheme,id,identify).ok()
    };
    let candidate = commit.prepare(checksum,confirm)?;
    let offer = |p:&u64,key:ObjectId,record:ObjectRecord|
        -> (out:(u64,ObjectId,std::sync::Arc<ObjectRecord>))
        ensures out.0 == *p && out.1 == key && *out.2 == record,
    {
        (*p,key,std::sync::Arc::new(record))
    };
    let ghost decoded = candidate.parts().1;
    let out = candidate.warm(owner,generation,&recovered.roots,index,offer);
    proof {
        if let Some((_,id,record)) = &out {
            let loc = commit.location;
            let bytes = (*commit.payload)@;
            assert(**record == decoded);
            assert(40 <= bytes.len());
            assert(crate::verified_record::tag(bytes,0,scheme));
            assert(id.digest() == bytes.subrange(8,40));
            assert(crate::verified_record::record_at(bytes,40,scheme,decoded));
            crate::hosted_journal_history::certify_media_record(image@,(*id,loc),scheme,decoded);
            reread_retained_record(recovered,image@,index@,scheme,*id,&decoded);
        }
    }
    out
}

/// Publish the confirmed value on the vacant physical-cache branch.
fn cache_retained_warm_commit<H,I,Members>(
    recovered:&Loaded<u64>,image:Ghost<Seq<u8>>,index:&BTreeMap<ObjectId,ArenaLocation>,
    owner:&u64,commit:&crate::read_admission::PublishedCommitPayload,generation:u64,
    scheme:root_wire::Scheme,checksum:H,identify:I,
    objects:&mut BTreeMap<ObjectId,crate::resident::CachedObject<Members>>,
    weight:u64,tick:u64,members:Members,
) -> (out:bool)
    where H:FnOnce(u64,&[u8])->[u8;32], I:FnOnce(&ObjectRecord)->[u8;32],
    requires retained(recovered,image@,index@,scheme), btree_map_inv(index),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),
        published_interval(commit,image@),
        recovered.records@.contains_key(commit.root.commit),
        checksum.requires(((*commit.payload).len() as u64,&*commit.payload)),
        forall|record:&ObjectRecord| #[trigger] identify.requires((record,)),
        btree_map_inv(old(objects)), !old(objects)@.contains_key(commit.root.commit),
        crate::resident::agrees_with(old(objects)@,recovered.records@),
    ensures btree_map_inv(final(objects)),
        crate::resident::agrees_with(final(objects)@,recovered.records@),
        out ==> commit.current(*owner,generation,recovered.roots@,index@)
            && final(objects)@.contains_key(commit.root.commit),
        !out ==> final(objects)@ == old(objects)@,
{
    let Some((_,id,record)) = retained_warm_candidate(
        recovered,image,index,owner,commit,generation,scheme,checksum,identify,
    ) else { return false; };
    let ghost prior = objects@;
    crate::resident::install(objects,id,record,weight,tick,members);
    proof {
        crate::resident::install_preserves_contents(prior,id,objects@[id],recovered.records@);
    }
    true
}

/// A resident hit uses the requested key in the sampled cache table.
pub(super) fn read_retained_resident<Members,Projection,Check>(
    recovered:&Loaded<u64>, owner:&u64,id:ObjectId,
    partitions:&mut BTreeMap<std::sync::Arc<u64>,crate::resident::Partition<Projection>>,
    objects:&mut BTreeMap<ObjectId,crate::resident::CachedObject<Members>>,
    clock:&mut u64,recency:&mut BTreeSet<(u64,ObjectId)>,check:Check,
) -> (out:Option<std::sync::Arc<ObjectRecord>>)
    where Check:FnOnce(&Members),
    requires recovered.records@.contains_key(id),
        btree_map_inv(old(partitions)),btree_map_inv(old(objects)),
        vstd::std_specs::btree::btree_set_inv(old(recency)),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        obeys_cmp::<std::sync::Arc<u64>>(),obeys_cmp::<&u64>(),
        obeys_cmp_concrete_eq::<&u64>(),obeys_cmp_concrete_eq::<u64>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        forall|key:std::sync::Arc<u64>| #[trigger] old(partitions)@.contains_key(key)
            && *key == *owner ==> btree_map_inv(&old(partitions)@[key].entries)
                && vstd::std_specs::btree::btree_set_inv(&old(partitions)@[key].lru),
        old(objects)@.contains_key(id) && crate::resident::member(old(partitions)@,*owner,id)
            ==> check.requires((&old(objects)@[id].principals,)),
        crate::resident::agrees_with(old(objects)@,recovered.records@),
    ensures crate::resident::agrees_with(final(objects)@,recovered.records@),
        out matches Some(row) ==> row.same_contents(&recovered.records@[id]),
{
    let ghost before = objects@;
    let result = crate::resident::visit(owner,id,partitions,objects,clock,recency,check);
    proof {
        crate::resident::preserve_surviving_contents(before,objects@,recovered.records@);
    }
    result
}

/// Returning a previously resident row after an insertion race preserves the
/// exact object just as returning the fetched allocation does.
fn reuse_retained_or_fetched<Members,Projection,Check>(
    recovered:&Loaded<u64>,owner:&u64,id:ObjectId,fetched:&std::sync::Arc<ObjectRecord>,
    partitions:&mut BTreeMap<std::sync::Arc<u64>,crate::resident::Partition<Projection>>,
    objects:&mut BTreeMap<ObjectId,crate::resident::CachedObject<Members>>,
    clock:&mut u64,recency:&mut BTreeSet<(u64,ObjectId)>,check:Check,
) -> (out:std::sync::Arc<ObjectRecord>)
    where Check:FnOnce(&Members),
    requires recovered.records@.contains_key(id),fetched.same_contents(&recovered.records@[id]),
        btree_map_inv(old(partitions)),btree_map_inv(old(objects)),
        vstd::std_specs::btree::btree_set_inv(old(recency)),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        obeys_cmp::<std::sync::Arc<u64>>(),obeys_cmp::<&u64>(),
        obeys_cmp_concrete_eq::<&u64>(),obeys_cmp_concrete_eq::<u64>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        forall|key:std::sync::Arc<u64>| #[trigger] old(partitions)@.contains_key(key)
            && *key == *owner ==> btree_map_inv(&old(partitions)@[key].entries)
                && vstd::std_specs::btree::btree_set_inv(&old(partitions)@[key].lru),
        old(objects)@.contains_key(id) && crate::resident::member(old(partitions)@,*owner,id)
            ==> check.requires((&old(objects)@[id].principals,)),
        crate::resident::agrees_with(old(objects)@,recovered.records@),
    ensures crate::resident::agrees_with(final(objects)@,recovered.records@),
        out.same_contents(&recovered.records@[id]),
{
    let resident = read_retained_resident(recovered,owner,id,partitions,objects,clock,recency,check);
    crate::resident::reuse_or_fetched(resident,fetched)
}

/// Any terminal reply from the point-read loop preserves the recovered row,
/// provided later probes and retries continue to refine the same immutable object.
fn read_retained_until_current<S,Probe,Read,E>(
    recovered:&Loaded<u64>,owner:&u64,id:ObjectId,state:S,probe:Probe,read:Read,
) -> (out:Result<Option<std::sync::Arc<ObjectRecord>>,E>)
    where Probe:Fn(S,&u64,ObjectId)->Result<(S,Option<std::sync::Arc<ObjectRecord>>),E>,
        Read:Fn(S,&u64,ObjectId)->Result<(S,crate::read_admission::Attempt<std::sync::Arc<ObjectRecord>>),E>,
    requires recovered.records@.contains_key(id),
        forall|s:S| #[trigger] probe.requires((s,owner,id)),
        forall|s:S| #[trigger] read.requires((s,owner,id)),
        forall|before:S,after:S,row:std::sync::Arc<ObjectRecord>|
            #[trigger] probe.ensures((before,owner,id),Ok((after,Some(row)))) ==>
                row.same_contents(&recovered.records@[id]),
        forall|before:S,after:S,row:std::sync::Arc<ObjectRecord>|
            #[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Found(row)))) ==>
                row.same_contents(&recovered.records@[id]),
    ensures out matches Ok(Some(row)) ==> row.same_contents(&recovered.records@[id]),
{
    crate::read_admission::read_until_current(owner,id,state,probe,read)
}

/// Serve an admitted resident record or read the same immutable arena record.
pub(super) fn read_retained_with_cache<M,H,I,Probe,Recover,Closed>(
    recovered:&Loaded<u64>,reader:&crate::read_admission::Reader<M>,
    index:&BTreeMap<ObjectId,ArenaLocation>,owner:&u64,id:ObjectId,
    format:crate::indexed_frame::Format,hash:H,identify:I,
    observed:u8, recover:Recover, cache:Probe, closed:Closed,
) -> (out:Result<Option<std::sync::Arc<ObjectRecord>>,crate::indexed_frame::SingleError<M::Error>>)
    where M:positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,
        Probe:Fn(&u64,ObjectId)->Option<std::sync::Arc<ObjectRecord>>+Copy,
        Recover:Fn()->Result<(),crate::indexed_frame::SingleError<M::Error>>+Copy,
        Closed:Fn()->crate::indexed_frame::SingleError<M::Error>,
    requires retained(recovered,reader.file.image(),index@,format.scheme),
        btree_map_inv(index), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        recovered.records@.contains_key(id), index@.contains_key(id),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        recover.requires(()), closed.requires(()), cache.requires((owner,id)),
        forall|row:std::sync::Arc<ObjectRecord>| #[trigger] cache.ensures((owner,id),Some(row))
            ==> row.same_contents(&recovered.records@[id]),
    ensures out matches Ok(Some(row)) ==> row.same_contents(&recovered.records@[id]),
{
    let probe = |_:(),p:&u64,object:ObjectId| -> (out:Result<
        ((),Option<std::sync::Arc<ObjectRecord>>),crate::indexed_frame::SingleError<M::Error>>)
        requires p == owner, object == id,
        ensures out matches Ok(((),Some(row))) ==> row.same_contents(&recovered.records@[id]),
    {
        let result = crate::read_admission::probe_object(observed,closed(),p,object,recover,cache)?;
        Ok(((),result))
    };
    let read = |_:(),p:&u64,object:ObjectId| -> (out:Result<
        ((),crate::read_admission::Attempt<std::sync::Arc<ObjectRecord>>),
        crate::indexed_frame::SingleError<M::Error>>)
        requires object == id,
        ensures out matches Ok(((),crate::read_admission::Attempt::Found(row))) ==>
            row.same_contents(&recovered.records@[id]),
    {
        let current = reader.generation();
        let attempt = capture_retained_snapshot(
            recovered,reader,index,p,object,current,current,format,hash,identify,
        )?;
        Ok(((),attempt))
    };
    read_retained_until_current(recovered,owner,id,(),probe,read)
}

/// The first point read over a recovered arena uses the captured cold path.
pub(super) fn cold_read_retained<M,H,I>(
    recovered:&Loaded<u64>,reader:&crate::read_admission::Reader<M>,
    index:&BTreeMap<ObjectId,ArenaLocation>,owner:&u64,id:ObjectId,
    format:crate::indexed_frame::Format,hash:H,identify:I,
) -> (out:Result<Option<std::sync::Arc<ObjectRecord>>,crate::indexed_frame::SingleError<M::Error>>)
    where M:positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires retained(recovered,reader.file.image(),index@,format.scheme),
        btree_map_inv(index), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        recovered.records@.contains_key(id), index@.contains_key(id),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(Some(row)) ==> row.same_contents(&recovered.records@[id]),
{
    read_retained_with_cache(recovered,reader,index,owner,id,format,hash,identify,
        crate::read_admission::LIFECYCLE_USABLE,
        || Ok(()),
        |_: &u64, _: ObjectId| -> (out: Option<std::sync::Arc<ObjectRecord>>)
            ensures out.is_none(),
        { None },
        || crate::indexed_frame::SingleError::Placement,
    )
}

proof fn source_in_trace<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>>(
    calls:Seq<Call>,states:Seq<Map<P,(RootState,u64)>>,scheme:root_wire::Scheme,
    decode:D,recode:C,owner:P,n:nat,
) -> (source:int)
    requires n<=calls.len(),states.len()==calls.len()+1,states[0].is_empty(),
        states[n as int].contains_key(owner),
        forall|i:int| 0<=i<calls.len() ==> #[trigger] journal_apply::step(
            calls[i].1,calls[i].0,scheme,states[i],states[i+1],decode,recode),
    ensures 0<=source<n, calls[source].0==states[n as int][owner].1,
        states[source+1].contains_key(owner),states[source+1][owner]==states[n as int][owner],
        !states[source].contains_key(owner) || states[source][owner]!=states[n as int][owner],
    decreases n,
{
    assert(n>0);
    let i=n as int-1;
    if states[i].contains_key(owner) && states[i][owner]==states[n as int][owner] {
        source_in_trace(calls,states,scheme,decode,recode,owner,i as nat)
    } else {
        journal_apply::changed_at(calls[i].1,calls[i].0,scheme,states[i],states[i+1],decode,recode,owner);
        i
    }
}

/// Recover the exact payload from retained bytes at the offset of a selected owner row.
#[verifier::spinoff_prover]
pub(crate) proof fn recovered_owner_frame<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    table:Map<P,(RootState,u64)>,image:Seq<u8>,end:u64,limit:u64,
    scheme:root_wire::Scheme,decode:D,recode:C,hash:H,owner:P,
) -> (body:Seq<u8>)
    requires table.contains_key(owner),journal::recovered(table,image,end,limit,scheme,decode,recode,hash),
    ensures frame_scan::authentic(image,table[owner].1,body,ROOT_MAGIC,FRAME_VERSION,limit,hash),
        table[owner].1 as int+52+body.len()<=end,
        image.subrange(table[owner].1 as int+52,table[owner].1 as int+52+body.len())==body,
{
    let (calls,states)=journal::successful_trace(table,image,end,limit,scheme,decode,recode,hash);
    let i=source_in_trace(calls,states,scheme,decode,recode,owner,calls.len());
    let (at,body)=calls[i];
    let next=at as int+52+body.len();
    assert(frame_scan::boundary(calls,(i+1) as nat,0)==next);
    frame_before_end(calls,(i+1) as nat,calls.len());
    assert(next<=end);
    assert(frame_scan::authentic(image,at,body,ROOT_MAGIC,FRAME_VERSION,limit,hash));
    authenticated_payload(image,at,body,limit,hash);
    body
}

proof fn authenticated_payload<H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    image:Seq<u8>,at:u64,body:Seq<u8>,limit:u64,hash:H,
)
    requires frame_scan::authentic(image,at,body,ROOT_MAGIC,FRAME_VERSION,limit,hash),
    ensures image.subrange(at as int+52,at as int+52+body.len())==body,
{
    let next=at as int+52+body.len();
    let (bytes,sum)=choose|bytes:&[u8],sum:[u8;32]| bytes@==body
        && #[trigger] hash.ensures((ROOT_MAGIC,body.len() as u64,bytes),sum)
        && image.subrange(at as int,next)==crate::arena_frame::header_bytes(ROOT_MAGIC,FRAME_VERSION,body.len() as u64,sum)+body;
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    let header=crate::arena_frame::header_bytes(ROOT_MAGIC,FRAME_VERSION,body.len() as u64,sum);
    assert(header.len()==52);
    assert forall|j:int| 0<=j<body.len() implies image[at as int+52+j]==#[trigger] body[j] by {
        assert(image.subrange(at as int,next)[52+j]==(header+body)[52+j]);
    }
    assert(image.subrange(at as int+52,next)=~=body);
}

proof fn frame_before_end(calls:Seq<Call>,n:nat,last:nat)
    requires 0<n<=last<=calls.len(),
        forall|i:int| 0<=i<calls.len() ==> (#[trigger] calls[i]).0==frame_scan::boundary(calls,i as nat,0),
    ensures frame_scan::boundary(calls,n,0)<=frame_scan::boundary(calls,last,0),
    decreases last-n,
{
    if n<last {
        frame_before_end(calls,n,(last-1) as nat);
        assert(calls[last-1].0==frame_scan::boundary(calls,(last-1) as nat,0));
    }
}

/// Match a delivered native journal acknowledgement against its exact recovered owner row.
#[verifier::spinoff_prover]
pub(crate) proof fn acknowledged_owner_frame<P,D,C,H,W>(
    table:Map<P,(RootState,u64)>,image:Seq<u8>,end:u64,limit:u64,
    scheme:root_wire::Scheme,decode:D,recode:C,hash:H,owner:P,
    ack:crate::commit_outcome::Acknowledged<crate::group_receipt::Publication<ArenaLocation,W>>,
    frame:ArenaLocation,body:Seq<u8>,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        journal::recovered(table,image,end,limit,scheme,decode,recode,hash),
        table.contains_key(owner),
        ack.binding().1==Some(crate::group_receipt::Publication::Journal(frame)),
        table[owner]==(ack.binding().0.binding().0,frame.offset),
        frame.payload_len==body.len(),
        frame.offset as int+52+frame.payload_len<=image.len(),
        image.subrange(frame.offset as int,frame.offset as int+52+frame.payload_len)
            ==arena_frame::header_bytes(ROOT_MAGIC,FRAME_VERSION,frame.payload_len,frame.checksum)+body,
    ensures
        frame_scan::authentic(image,frame.offset,body,ROOT_MAGIC,FRAME_VERSION,limit,hash),
        frame.offset as int+52+frame.payload_len<=end,
        image.subrange(frame.offset as int+52,frame.offset as int+52+frame.payload_len)==body,
{
    let recovered_body=recovered_owner_frame(table,image,end,limit,scheme,decode,recode,hash,owner);
    let at=frame.offset as int;
    let (bytes,checksum)=choose|bytes:&[u8],checksum:[u8;32]| bytes@==recovered_body
        && #[trigger] hash.ensures((ROOT_MAGIC,recovered_body.len() as u64,bytes),checksum)
        && image.subrange(at,at+52+recovered_body.len())
            ==arena_frame::header_bytes(ROOT_MAGIC,FRAME_VERSION,recovered_body.len() as u64,checksum)+recovered_body;
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    let published_header=arena_frame::header_bytes(ROOT_MAGIC,FRAME_VERSION,frame.payload_len,frame.checksum);
    let recovered_header=arena_frame::header_bytes(ROOT_MAGIC,FRAME_VERSION,recovered_body.len() as u64,checksum);
    assert(published_header.len()==52 && recovered_header.len()==52);
    assert(image.subrange(at,at+52)=~=published_header);
    assert(image.subrange(at,at+52)=~=recovered_header);
    assert(published_header.subrange(12,20)=~=vstd::bytes::spec_u64_to_le_bytes(frame.payload_len));
    assert(recovered_header.subrange(12,20)=~=vstd::bytes::spec_u64_to_le_bytes(recovered_body.len() as u64));
    assert(recovered_body.len()==frame.payload_len);
    assert forall|j:int| 0<=j<body.len() implies image[at+52+j]==#[trigger] body[j] by {
        assert(image.subrange(at,at+52+frame.payload_len)[52+j]==(published_header+body)[52+j]);
    }
    assert(image.subrange(at+52,at+52+frame.payload_len)=~=body);
    assert(body==recovered_body);
}

/// Identify the acknowledged entry in the ordered batch whose persisted bytes startup retained.
#[verifier::spinoff_prover]
pub(crate) proof fn acknowledged_owner_in_batch<'a,P,D,C,H,T,F,W>(
    table:Map<P,(RootState,u64)>,image:Seq<u8>,end:u64,limit:u64,
    scheme:root_wire::Scheme,decode:D,recode:C,hash:H,owner:P,
    ack:crate::commit_outcome::Acknowledged<crate::group_receipt::Publication<ArenaLocation,W>>,
    input:&'a [T],select:F,prior:Seq<u8>,encoded:Seq<u8>,rows:Seq<ArenaLocation>,index:int,
) -> (payload:Seq<u8>)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
        T:'a,F:Fn(&'a T)->&'a [u8],
    requires
        journal::recovered(table,image,end,limit,scheme,decode,recode,hash),
        table.contains_key(owner), 0<=index<rows.len(), prior.len()<=u64::MAX,
        ack.binding().1==Some(crate::group_receipt::Publication::Journal(rows[index])),
        table[owner]==(ack.binding().0.binding().0,rows[index].offset),
        image.take((prior.len()+encoded.len()) as int)==prior+encoded,
        prior.len()+encoded.len()<=image.len(),
        arena_frame::packed(input,select,hash,prior.len() as u64,ROOT_MAGIC,FRAME_VERSION,
            Seq::empty(),encoded,rows),
    ensures frame_scan::authentic(image,rows[index].offset,payload,ROOT_MAGIC,FRAME_VERSION,limit,hash),
        exists|body:&[u8]| #[trigger] select.ensures((&input@[index],),body) && body@==payload,
        rows[index].offset as int+52+payload.len()<=end,
{
    crate::hosted_acknowledged_root::packed_row(input,select,hash,prior.len() as u64,
        ROOT_MAGIC,FRAME_VERSION,Seq::empty(),encoded,rows,index);
    let loc=rows[index];
    let at=loc.offset as int;
    let start=at-prior.len();
    let finish=start+52+loc.payload_len;
    let body=choose|body:&[u8]| #[trigger] select.ensures((&input@[index],),body)
        && body.len()==loc.payload_len && hash.ensures((ROOT_MAGIC,loc.payload_len,body),loc.checksum)
        && encoded.subrange(start,finish)==arena_frame::header_bytes(
            ROOT_MAGIC,FRAME_VERSION,loc.payload_len,loc.checksum)+body@;
    assert(0<=start && finish<=encoded.len());
    let prefix_len=(prior.len()+encoded.len()) as int;
    assert(at==prior.len()+start);
    assert(at+52+loc.payload_len==prior.len()+finish);
    assert forall|i:int| 0<=i<finish-start implies image[at+i]==#[trigger] encoded[start+i] by {
        assert(0<=at+i<prefix_len && 0<=start+i<encoded.len());
        vstd::seq_lib::lemma_seq_take_index(image,prefix_len,at+i);
        assert((prior+encoded)[at+i]==encoded[start+i]);
    }
    let original=encoded.subrange(start,finish);
    let retained=image.subrange(at,at+52+loc.payload_len);
    assert(retained.len()==original.len());
    assert forall|j:int| 0<=j<original.len() implies retained[j]==#[trigger] original[j] by {
        assert(j<finish-start);
        assert(encoded[start+j]==original[j]);
        assert(image[at+j]==encoded[start+j]);
        assert(retained[j]==image[at+j]);
    }
    assert(retained=~=original);
    acknowledged_owner_frame(table,image,end,limit,scheme,decode,recode,hash,owner,ack,loc,body@);
    body@
}

/// Reopen a native journal and read the closure of precisely its recovered
/// roots from a distinct arena. Even an arbitrary index must pass the reads,
/// record checks, graph validation and checked root projection.
pub(crate) fn recover_indexed<R:frame_repair::FrameReader,M:frame_repair::Medium,A:positional_read::Media,
    P:Ord,D,C,H,I,F>(reader:&mut R,media:&mut M,arena:&A,index:&BTreeMap<ObjectId,ArenaLocation>,end:u64,
    protected:u64,batch:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H,identify:I,project:F)
    -> (out:Option<Loaded<P>>)
    where D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,F:FnOnce(&BTreeMap<P,(RootState,u64)>)->BTreeMap<P,RootState>,
    requires old(reader).target()==old(media).target(),arena.target()!=old(reader).target(),
        old(reader).image()==old(media).bytes(),old(media).syncs_file(),old(media).durable()==old(media).bytes(),
        old(reader).position()==0,protected<=end==old(reader).image().len(),btree_map_inv(index),
        obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),forall|p:&P| #[trigger] recode.requires((p,)),
        forall|m:[u8;8],n:u64,b:&[u8]| #[trigger] hash.requires((m,n,b)),forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|h:&BTreeMap<P,(RootState,u64)>| #[trigger] project.requires((h,)),
        forall|h:&BTreeMap<P,(RootState,u64)>,t:BTreeMap<P,RootState>| #[trigger] project.ensures((h,),t) ==> btree_map_inv(&t),
    ensures out matches Some(v) ==> final(media).target()==old(reader).target() && arena.target()!=final(media).target() &&
        protected<=v.end<=end && final(media).durable()==old(reader).image().take(v.end as int) &&
        v.journal@ == Some((final(media).target(),final(media).durable())) &&
        journal::recovered(v.history@,final(media).durable(),v.end,limit,scheme,decode,recode,hash) &&
        retained(&v,arena.image(),index@,scheme)
        && preload::identified_by(v.records@,identify)
        && forall|owner:P| #[trigger] v.history@.contains_key(owner) ==> exists|body:Seq<u8>|
            #[trigger] crate::frame_scan::authentic(final(media).durable(),v.history@[owner].1,body,
                arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,limit,hash)
            && v.history@[owner].1 as int+52+body.len()<=v.end
            && final(media).durable().subrange(v.history@[owner].1 as int+52,
                v.history@[owner].1 as int+52+body.len())==body,
{
    let (at,history)=match journal::recover_live(reader,media,end,protected,limit,scheme,decode,recode,hash) {
        journal::Live::Complete(t)=>{assert(media.durable().take(end as int) =~= media.durable());(end,t)},
        journal::Live::Repaired(at,_,t)=>(at,t),
        _=>return None,
    };
    let mut loaded = load_history(history,at,arena,index,batch,limit,scheme,hash,identify,project)?;
    loaded.journal = Ghost(Some((media.target(),media.durable())));
    proof {
        assert forall|owner:P| #[trigger] loaded.history@.contains_key(owner) implies exists|body:Seq<u8>|
            #[trigger] crate::frame_scan::authentic(media.durable(),loaded.history@[owner].1,body,
                arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,limit,hash)
            && loaded.history@[owner].1 as int+52+body.len()<=loaded.end
            && media.durable().subrange(loaded.history@[owner].1 as int+52,
                loaded.history@[owner].1 as int+52+body.len())==body by {
            let body=recovered_owner_frame(loaded.history@,media.durable(),at,limit,
                scheme,decode,recode,hash,owner);
        }
    }
    Some(loaded)
}

/// Both file and volume recovery validate the same projection and physical records.
pub(crate) fn load_history<A:positional_read::Media,P:Ord,H,I,F>(history:BTreeMap<P,(RootState,u64)>,at:u64,arena:&A,
    index:&BTreeMap<ObjectId,ArenaLocation>,batch:u64,limit:u64,scheme:root_wire::Scheme,hash:H,identify:I,project:F)
    -> (out:Option<Loaded<P>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&ObjectRecord)->[u8;32]+Copy,F:FnOnce(&BTreeMap<P,(RootState,u64)>)->BTreeMap<P,RootState>,
    requires btree_map_inv(&history),btree_map_inv(index),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        forall|m:[u8;8],n:u64,b:&[u8]| #[trigger] hash.requires((m,n,b)),forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|h:&BTreeMap<P,(RootState,u64)>| #[trigger] project.requires((h,)),
        forall|h:&BTreeMap<P,(RootState,u64)>,t:BTreeMap<P,RootState>| #[trigger] project.ensures((h,),t) ==> btree_map_inv(&t),
    ensures out matches Some(v) ==> v.end==at && v.history@==history@ && retained(&v,arena.image(),index@,scheme)
        && preload::identified_by(v.records@,identify),
{
    let candidate=project(&history);
    let format=Format{magic:arena_frame::ARENA_MAGIC,version:arena_frame::FRAME_VERSION,scheme,limit};
    let (roots,(records,known))=preload::preload_closure(index,&history,arena,batch,format,hash,identify,candidate)?;
    assert(format.scheme==scheme);
    assert(preload::backed_by_arena(arena.image(),index@,format.scheme,records@));
    let v=Loaded{roots,records,known,history:Ghost(history@),end:at,journal:Ghost(None)};
    proof {
        let h=v.history@;
        assert(v.roots@.dom()==h.dom());
        assert(forall|p:P| #[trigger] h.contains_key(p) ==> v.roots@[p]==h[p].0);
        assert(v.known@==v.records@.dom() && v.known@.subset_of(index@.dom()));
        assert(crate::journal_preload::closed_on(v.records@,v.known@));
        assert(preload::backed_by_arena(arena.image(),index@,scheme,v.records@));
        assert(forall|p:P| #[trigger] h.contains_key(p) ==> exists|s:Set<ObjectId>| #[trigger] journal_closure::admitted(&v.records,h[p].0.commit,s) && s.subset_of(v.known@));
        assert(forall|k:ObjectId| #[trigger] v.known@.contains(k) ==> exists|p:P,s:Set<ObjectId>| h.contains_key(p) && #[trigger] journal_closure::admitted(&v.records,h[p].0.commit,s) && s.contains(k));
    }
    assert(retained(&v,arena.image(),index@,scheme));
    Some(v)
}
}
