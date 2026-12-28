//! Workspace promotion and rollback operate on concrete durable object references.
use crate::{ObjectId,ObjectReference,ReferenceKind,workspace_references as refs};
use vstd::prelude::*;

#[path = "hosted_cold_file_content.rs"]
pub(crate) mod cold_file_content;

verus! {
/// Both observed records must match the supplied loader for this owner and selected ID.
fn decoded_graph<P,E,L>(owner:&P,root:crate::RootState,v:crate::ObjectFormatVersion,load:L,
    table:Ghost<spec_fn(P,ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,E>>)
    -> (out:Result<crate::header_graph::Graph,crate::header_graph::Error<E>>)
    where L:Fn(&P,ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,E>,
    requires forall|id:ObjectId| #[trigger] load.requires((owner,id)),
        forall|id:ObjectId,x:Result<std::sync::Arc<crate::ObjectRecord>,E>| #[trigger] load.ensures((owner,id),x) ==> x == (table@)(*owner,id),
    ensures out matches Ok(g) ==> {
        &&& (table@)(*owner,root.commit) == Ok(g.commit)
        &&& g.commit.contents().0 == crate::ObjectKind::Commit && g.commit.contents().1 == v.number()
        &&& g.commit.contents().2.len() == 0 && g.commit.contents().4 == 0 && g.commit.contents().5 == crate::ObjectClass::Metadata
        &&& exists|edge:ObjectReference| g.commit.contents().3.contains(edge) && crate::header_graph::state_edge(*g.commit) == Some(edge) && #[trigger] edge.fields() == (b"state"@,g.state_id,ReferenceKind::Owns)
        &&& (table@)(*owner,g.state_id) == Ok(g.state)
        &&& g.state.contents().0 == crate::ObjectKind::PrincipalState && g.state.contents().1 == v.number()
        &&& g.state.contents().2.len() == 0 && g.state.contents().4 == 0 && g.state.contents().5 == crate::ObjectClass::Metadata
    },
        out matches Err(crate::header_graph::Error::Read(e)) ==> (table@)(*owner,root.commit) == Err(e) ||
            exists|c:std::sync::Arc<crate::ObjectRecord>,edge:ObjectReference|
                (table@)(*owner,root.commit) == Ok(c) && #[trigger] c.contents().3.contains(edge) &&
                crate::header_graph::state_edge(*c) == Some(edge) && edge.fields().0 == b"state"@ && edge.fields().2 == ReferenceKind::Owns && (table@)(*owner,edge.fields().1) == Err(e),
{
    crate::header_graph::read(owner,root,v,load)
}

// A captured owner/commit and its owning state edge determine the exact KV
// component used for ordinary reads and handoff. A valid graph must succeed.
fn captured_kv<P,E,L>(owner:&P,root:crate::RootState,v:crate::ObjectFormatVersion,
    commit:std::sync::Arc<crate::ObjectRecord>,state_id:ObjectId,state:std::sync::Arc<crate::ObjectRecord>,load:L,
    table:Ghost<spec_fn(P,ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,E>>)
    -> (out:Result<(crate::header_graph::Graph,Option<ObjectId>),crate::header_graph::KvError<E>>)
    where L:Fn(&P,ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,E>,
    requires forall|id:ObjectId| #[trigger] load.requires((owner,id)),
        forall|id:ObjectId,x:Result<std::sync::Arc<crate::ObjectRecord>,E>|
            #[trigger] load.ensures((owner,id),x) ==> x == (table@)(*owner,id),
        (table@)(*owner,root.commit)==Ok(commit), (table@)(*owner,state_id)==Ok(state),
        crate::header_graph::structural(*commit,crate::ObjectKind::Commit,v),
        crate::header_graph::structural(*state,crate::ObjectKind::PrincipalState,v),
        crate::header_graph::state_edge(*commit) matches Some(edge) && edge.fields() == (b"state"@,state_id,ReferenceKind::Owns),
    ensures match crate::header_graph::kv_edge(*state) {
        None => out matches Ok((g,None)) && g.commit == commit && g.state_id == state_id && g.state == state,
        Some(edge) => if edge.fields().2 == ReferenceKind::Owns {
            out matches Ok((g,Some(id))) && g.commit == commit && g.state_id == state_id && g.state == state &&
                edge.fields() == (b"kv"@,id,ReferenceKind::Owns)
        } else {out matches Err(crate::header_graph::KvError::NonOwning(id)) && id == state_id},
    },
{
    crate::header_graph::read_kv(owner,root,v,load)
}

// Start with physical rows in the canonical record arrays, without assuming
// the component selected by either binary search.
pub(super) fn kv_from_canonical_rows<P,E,L>(owner:&P,root:crate::RootState,v:crate::ObjectFormatVersion,
    commit:std::sync::Arc<crate::ObjectRecord>,state_id:ObjectId,state:std::sync::Arc<crate::ObjectRecord>,
    head:ObjectId,load:L,table:Ghost<spec_fn(P,ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,E>>,
    Ghost(ci):Ghost<int>,Ghost(si):Ghost<int>)
    -> (out:Result<(crate::header_graph::Graph,Option<ObjectId>),crate::header_graph::KvError<E>>)
    where L:Fn(&P,ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,E>,
    requires forall|id:ObjectId| #[trigger] load.requires((owner,id)),
        forall|id:ObjectId,x:Result<std::sync::Arc<crate::ObjectRecord>,E>|
            #[trigger] load.ensures((owner,id),x) ==> x == (table@)(*owner,id),
        (table@)(*owner,root.commit)==Ok(commit), (table@)(*owner,state_id)==Ok(state),
        crate::header_graph::structural(*commit,crate::ObjectKind::Commit,v),
        crate::header_graph::structural(*state,crate::ObjectKind::PrincipalState,v),
        crate::ObjectRecord::labels_ordered(commit.contents().3),crate::ObjectRecord::labels_ordered(state.contents().3),
        0<=ci<commit.contents().3.len(),commit.contents().3[ci].fields()==(b"state"@,state_id,ReferenceKind::Owns),
        0<=si<state.contents().3.len(),state.contents().3[si].fields()==(b"kv"@,head,ReferenceKind::Owns),
    ensures out matches Ok((g,Some(id))) && id == head && g.commit == commit && g.state_id == state_id && g.state == state,
{
    proof {
        crate::reference_lookup::canonical_row(commit.contents().3,ci,0,commit.contents().3.len() as int);
        crate::reference_lookup::canonical_row(state.contents().3,si,0,state.contents().3.len() as int);
    }
    captured_kv(owner,root,v,commit,state_id,state,load,table)
}

// Bind the real header dispatch to the physical component row, including resolver errors.
fn projection_from_canonical_root<P,T,E,L,D>(owner:&P,root:crate::RootState,v:crate::ObjectFormatVersion,
    commit:std::sync::Arc<crate::ObjectRecord>,state_id:ObjectId,state:std::sync::Arc<crate::ObjectRecord>,
    head:ObjectId,load:L,table:Ghost<spec_fn(P,ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,E>>,
    Ghost(ci):Ghost<int>,Ghost(si):Ghost<int>,empty:T,resolve:D)
    -> (out:Result<(crate::header_graph::Graph,T),crate::header_graph::KvError<E>>)
    where L:Fn(&P,ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,E>,
        D:FnOnce(&P,ObjectId)->Result<T,crate::header_graph::KvError<E>>,
    requires forall|id:ObjectId| #[trigger] resolve.requires((owner,id)), forall|id:ObjectId| #[trigger] load.requires((owner,id)),
        forall|id:ObjectId,x:Result<std::sync::Arc<crate::ObjectRecord>,E>|
            #[trigger] load.ensures((owner,id),x) ==> x == (table@)(*owner,id),
        (table@)(*owner,root.commit)==Ok(commit), (table@)(*owner,state_id)==Ok(state),
        crate::header_graph::structural(*commit,crate::ObjectKind::Commit,v),
        crate::header_graph::structural(*state,crate::ObjectKind::PrincipalState,v),
        crate::ObjectRecord::labels_ordered(commit.contents().3),crate::ObjectRecord::labels_ordered(state.contents().3),
        0<=ci<commit.contents().3.len(),commit.contents().3[ci].fields()==(b"state"@,state_id,ReferenceKind::Owns),
        0<=si<state.contents().3.len(),state.contents().3[si].fields()==(b"kv"@,head,ReferenceKind::Owns),
    ensures match out {
        Ok((g,t)) => g.commit==commit && g.state==state && g.state_id==state_id &&
            resolve.ensures((owner,head),Ok(t)),
        Err(e) => resolve.ensures((owner,head),Err(e)),
    },
{
    let read=|p:&P,r:crate::RootState| -> (out:Result<(crate::header_graph::Graph,Option<ObjectId>),crate::header_graph::KvError<E>>)
        requires *p==*owner && r==root,
        ensures out matches Ok((g,Some(id))) && id==head && g.commit==commit && g.state==state && g.state_id==state_id,
    { kv_from_canonical_rows(p,r,v,commit,state_id,state,head,load,table,Ghost(ci),Ghost(si)) };
    crate::memo_projection::read_root(owner,root,read,||empty,resolve)
}

fn find_canonical_state(refs:&[ObjectReference],i:Ghost<int>) -> (out:Option<&ObjectReference>)
    requires crate::ObjectRecord::labels_ordered(refs@), 0 <= i@ < refs.len(), refs@[i@].fields().0 == b"state"@,
    ensures out matches Some(r) && *r == refs@[i@],
{
    proof {
        assert forall|j:int| 0 <= j < i@ implies #[trigger] refs@[j].fields().0 != b"state"@ &&
            crate::ObjectRecord::label_before(refs@[j].fields().0,b"state"@) by {
            crate::ObjectRecord::ordered_pair(refs@,j,i@);
        }
        assert forall|j:int| i@ < j < refs.len() implies #[trigger] refs@[j].fields().0 != b"state"@ &&
            !crate::ObjectRecord::label_before(refs@[j].fields().0,b"state"@) by {
            crate::ObjectRecord::ordered_pair(refs@,i@,j);
        }
    }
    assert(crate::reference_lookup::positioned(refs@,b"state"@,i@));
    crate::reference_lookup::find(refs,b"state")
}

/// Starting at the writer's published root map, distinguish an exact cache
/// hit from every fallback. A miss or stale value must preserve decode errors.
fn sampled_header<P:Ord,H,E,L,D>(roots:&std::collections::BTreeMap<P,crate::RootState>,owner:&P,
    lookup:L,decode:D, entries:Ghost<spec_fn(P,ObjectId)->Option<(Option<crate::RootState>,H)>>)
    -> (out:Result<H,E>)
    where L:FnOnce(&P,ObjectId)->Option<(Option<crate::RootState>,H)>,
          D:FnOnce(&P,Option<crate::RootState>)->Result<H,E>,
    requires vstd::laws_cmp::obeys_cmp::<P>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        vstd::std_specs::btree::btree_map_inv(roots),
        forall|p:&P,id:ObjectId| #[trigger] lookup.requires((p,id)),
        forall|p:&P,id:ObjectId,x:Option<(Option<crate::RootState>,H)>| #[trigger] lookup.ensures((p,id),x) ==> x == (entries@)(*p,id),
        forall|p:&P,r:Option<crate::RootState>| #[trigger] decode.requires((p,r)),
    ensures ({
        let root = if roots@.contains_key(*owner) { Some(roots@[*owner]) } else { None };
        match root {
            Some(r) => match (entries@)(*owner,r.commit) {
                Some((Some(cached),header)) if cached == r => out == Ok(header),
                _ => decode.ensures((owner,root),out),
            },
            None => decode.ensures((owner,None),out),
        }
    }),
{
    let root = crate::root_transition::published(roots,owner);
    crate::header_cache::read(owner,root,lookup,decode)
}

/// A fresh engine decodes the caller's recovered root on its first read.
fn cold_recovered_header<H,E,D>(
    roots:&std::collections::BTreeMap<u64,crate::RootState>, owner:&u64, decode:D,
) -> (out:Result<H,E>)
    where D:FnOnce(&u64,Option<crate::RootState>)->Result<H,E>,
    requires vstd::std_specs::btree::btree_map_inv(roots),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|p:&u64,r:Option<crate::RootState>| #[trigger] decode.requires((p,r)),
    ensures ({
        let root = if roots@.contains_key(*owner) { Some(roots@[*owner]) } else { None };
        decode.ensures((owner,root),out)
    }),
{
    let root = crate::root_transition::published(roots,owner);
    let lookup = |p:&u64,id:ObjectId| -> (entry:Option<(Option<crate::RootState>,H)>)
        ensures entry.is_none(),
    {
        let absent = crate::hosted_batch_slots::cold_projection_table(p,id);
        assert(absent.is_none());
        None
    };
    crate::header_cache::read(owner,root,lookup,decode)
}

/// The recovered header uses the owner's replayed journal root.
fn cold_header_from_journal<H,E,D>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>, owner:&u64, decode:D,
    image:Ghost<Seq<u8>>, index:Ghost<Map<ObjectId,crate::ArenaLocation>>, scheme:crate::root_wire::Scheme,
) -> (out:Result<H,E>)
    where D:FnOnce(&u64,Option<crate::RootState>)->Result<H,E>,
    requires crate::hosted_recovered_roots::retained(recovered,image@,index@,scheme),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|p:&u64,r:Option<crate::RootState>| #[trigger] decode.requires((p,r)),
    ensures ({
        let history = recovered.history@;
        let root = if history.contains_key(*owner) { Some(history[*owner].0) } else { None };
        decode.ensures((owner,root),out)
    }),
{
    cold_recovered_header(&recovered.roots,owner,decode)
}

/// Cold reconstruction follows the owning state edge of the replayed commit.
fn cold_graph_from_journal<L>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>, owner:&u64,
    version:crate::ObjectFormatVersion, load:L, image:Ghost<Seq<u8>>,
    index:Ghost<Map<ObjectId,crate::ArenaLocation>>, scheme:crate::root_wire::Scheme,
) -> (out:Option<crate::header_graph::Graph>)
    where L:Fn(&u64,ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,()>,
    requires crate::hosted_recovered_roots::retained(recovered,image@,index@,scheme),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|owner:&u64,id:ObjectId| #[trigger] load.requires((owner,id)),
        forall|id:ObjectId,row:std::sync::Arc<crate::ObjectRecord>|
            #[trigger] load.ensures((owner,id),Ok(row)) ==>
                recovered.records@.contains_key(id) && row.same_contents(&recovered.records@[id]),
    ensures out matches Some(g) ==> ({
        let h = recovered.history@;
        let id = h[*owner].0.commit;
        &&& h.contains_key(*owner)
        &&& recovered.records@.contains_key(id) && g.commit.same_contents(&recovered.records@[id])
        &&& recovered.records@.contains_key(g.state_id) && g.state.same_contents(&recovered.records@[g.state_id])
        &&& crate::header_graph::state_edge(*g.commit) matches Some(edge)
            && edge.fields() == (b"state"@,g.state_id,crate::ReferenceKind::Owns)
    }),
{
    let decode = |p:&u64,root:Option<crate::RootState>| -> (out:Result<Option<crate::header_graph::Graph>,()>)
        ensures out matches Ok(Some(g)) ==> root matches Some(r)
            && load.ensures((p,r.commit),Ok(g.commit))
            && load.ensures((p,g.state_id),Ok(g.state))
            && (crate::header_graph::state_edge(*g.commit) matches Some(edge)
                && edge.fields() == (b"state"@,g.state_id,crate::ReferenceKind::Owns)),
    {
        let Some(root) = root else { return Ok(None) };
        match crate::header_graph::read(p,root,version,load) {
            Ok(graph) => Ok(Some(graph)),
            Err(_) => Err(()),
        }
    };
    cold_header_from_journal(recovered,owner,decode,image,index,scheme).ok()?
}

/// Supply the cold decoder with the verified records retained by recovery.
fn cold_graph_from_retained_records(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>, owner:&u64,
    version:crate::ObjectFormatVersion, image:Ghost<Seq<u8>>,
    index:Ghost<Map<ObjectId,crate::ArenaLocation>>, scheme:crate::root_wire::Scheme,
) -> (out:Option<crate::header_graph::Graph>)
    requires crate::hosted_recovered_roots::retained(recovered,image@,index@,scheme),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
    ensures out matches Some(g) ==> ({
        let h = recovered.history@;
        let id = h[*owner].0.commit;
        &&& h.contains_key(*owner)
        &&& recovered.records@.contains_key(id) && g.commit.same_contents(&recovered.records@[id])
        &&& recovered.records@.contains_key(g.state_id) && g.state.same_contents(&recovered.records@[g.state_id])
        &&& crate::header_graph::state_edge(*g.commit) matches Some(edge)
            && edge.fields() == (b"state"@,g.state_id,ReferenceKind::Owns)
    }),
{
    let load = |_owner:&u64,id:ObjectId| -> (out:Result<std::sync::Arc<crate::ObjectRecord>,()>)
        ensures out matches Ok(record) ==> recovered.records@.contains_key(id)
            && record.same_contents(&recovered.records@[id]),
    {
        let record = recovered.records.get(&id).ok_or(())?;
        Ok(std::sync::Arc::new(record.owned_record()))
    };
    cold_graph_from_journal(recovered,owner,version,load,image,index,scheme)
}

/// Reconstruct the first header graph with authenticated cold arena reads.
fn cold_graph_from_arena<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>, owner:&u64,
    version:crate::ObjectFormatVersion, reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    format:crate::indexed_frame::Format,hash:H,identify:I,
) -> (out:Option<crate::header_graph::Graph>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Some(g) ==> ({
        let h = recovered.history@;
        let id = h[*owner].0.commit;
        &&& h.contains_key(*owner)
        &&& recovered.records@.contains_key(id) && g.commit.same_contents(&recovered.records@[id])
        &&& recovered.records@.contains_key(g.state_id) && g.state.same_contents(&recovered.records@[g.state_id])
        &&& crate::header_graph::state_edge(*g.commit) matches Some(edge)
            && edge.fields() == (b"state"@,g.state_id,ReferenceKind::Owns)
    }),
{
    let load = |p:&u64,id:ObjectId| -> (out:Result<std::sync::Arc<crate::ObjectRecord>,()>)
        ensures out matches Ok(record) ==> recovered.records@.contains_key(id)
            && record.same_contents(&recovered.records@[id]),
    {
        if !recovered.records.contains_key(&id) { return Err(()); }
        match crate::hosted_recovered_roots::cold_read_retained(
            recovered,reader,index,p,id,format,hash,identify,
        ) {
            Ok(Some(record)) => Ok(record),
            _ => Err(()),
        }
    };
    cold_graph_from_journal(recovered,owner,version,load,Ghost(reader.file.image()),Ghost(index@),format.scheme)
}

spec fn recovered_catalog_edge<F>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>, owner:&u64,
    catalog:F, value:ObjectId,
) -> bool
    where F:Fn(&u64,ObjectId,crate::RootState)->Result<ObjectId,()>,
{
    let h = recovered.history@;
    let root = h[*owner].0;
    &&& h.contains_key(*owner)
    &&& exists|commit:crate::ObjectRecord,state:crate::ObjectRecord,sid:ObjectId,i:int|
        #![trigger state.contents().3[i], recovered.records@[sid], crate::header_graph::state_edge(commit)]
        recovered.records@.contains_key(root.commit)
        && commit.same_contents(&recovered.records@[root.commit])
        && recovered.records@.contains_key(sid) && state.same_contents(&recovered.records@[sid])
        && (crate::header_graph::state_edge(commit) matches Some(edge)
            && edge.fields() == (b"state"@,sid,ReferenceKind::Owns))
        && 0 <= i < state.contents().3.len()
        && (state.contents().3[i].fields() matches (label,id,kind)
            && label == b"content"@ && kind == ReferenceKind::Owns
            && catalog.ensures((owner,id,root),Ok(value)))
}

/// Recover a catalog only through the authenticated owner's state reference.
fn cold_catalog_from_arena<M,H,I,F,Q>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,owner:&u64,
    version:crate::ObjectFormatVersion,reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    format:crate::indexed_frame::Format,hash:H,identify:I,catalog:F,charge:Q,
) -> (out:Option<ObjectId>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
        F:Fn(&u64,ObjectId,crate::RootState)->Result<ObjectId,()>,
        Q:Fn(&u64,crate::header_components::Charge,&ObjectReference,crate::RootState)->Result<u64,()>,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|id:ObjectId,root:crate::RootState| #[trigger] catalog.requires((owner,id,root)),
        forall|k:crate::header_components::Charge,r:&ObjectReference,root:crate::RootState|
            #[trigger] charge.requires((owner,k,r,root)),
    ensures out matches Some(value) ==> recovered_catalog_edge(recovered,owner,catalog,value),
{
    let root = crate::root_transition::published(&recovered.roots,owner)?;
    let graph = cold_graph_from_arena(recovered,owner,version,reader,index,format,hash,identify)?;
    let out = crate::hosted_header_components::catalog_from_state(owner,root,&graph.state,catalog,charge);
    proof {
        if let Some(value) = out {
            assert(exists|i:int| 0 <= i < graph.state.contents().3.len()
                && ((#[trigger] graph.state.contents().3[i]).fields() matches (label,id,kind)
                    && label == b"content"@ && kind == ReferenceKind::Owns
                    && catalog.ensures((owner,id,root),Ok(value))));
        }
    }
    out
}

/// Resolve a file from the recovered catalog edge and exact decoded leaf.
fn cold_file_from_arena<M,H,I,F,Q,Fetch,Decode>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,owner:&u64,name:&crate::ContentName,
    version:crate::ObjectFormatVersion,reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    format:crate::indexed_frame::Format,hash:H,identify:I,catalog:F,charge:Q,fetch:Fetch,decode:Decode,
) -> (out:Option<(ObjectId,ObjectId)>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
        F:Fn(&u64,ObjectId,crate::RootState)->Result<ObjectId,()>,
        Q:Fn(&u64,crate::header_components::Charge,&ObjectReference,crate::RootState)->Result<u64,()>,
        Fetch:Fn(&u64,ObjectId)->Result<Option<crate::ObjectRecord>,()>+Copy,
        Decode:Fn(&[u8])->Option<crate::ContentName>+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|id:ObjectId,root:crate::RootState| #[trigger] catalog.requires((owner,id,root)),
        forall|k:crate::header_components::Charge,r:&ObjectReference,root:crate::RootState|
            #[trigger] charge.requires((owner,k,r,root)),
        forall|id:ObjectId| #[trigger] fetch.requires((owner,id)),
        forall|bytes:&[u8]| #[trigger] decode.requires((bytes,)),
        forall|bytes:&[u8],key:crate::ContentName| #[trigger] decode.ensures((bytes,),Some(key)) ==>
            vstd::utf8::encode_utf8(key.spelling()) == bytes@,
    ensures out matches Some((leaf,file)) ==> {
        &&& exists|record:crate::ObjectRecord| #[trigger] fetch.ensures((owner,leaf),Ok(Some(record)))
            && crate::hosted_catalog_charge::catalog_leaf_file(record,name,file)
        &&& exists|root:ObjectId,hops:Seq<crate::hosted_catalog_charge::BranchHop>|
            #[trigger] crate::hosted_catalog_charge::fetched_catalog_path(fetch,owner,name,root,leaf,hops)
            && recovered_catalog_edge(recovered,owner,catalog,root)
    },
{
    let root = cold_catalog_from_arena(recovered,owner,version,reader,index,format,hash,identify,catalog,charge)?;
    let out = crate::hosted_catalog_charge::catalog_lookup_from_scoped_records(owner,root,name,fetch,decode);
    proof {
        if let Some((leaf,_)) = out {
            assert(exists|hops:Seq<crate::hosted_catalog_charge::BranchHop>|
                #[trigger] crate::hosted_catalog_charge::fetched_catalog_path(fetch,owner,name,root,leaf,hops));
        }
    }
    out
}

pub(crate) open spec fn retained_path_ids(
    records:Map<ObjectId,crate::ObjectRecord>,root:ObjectId,leaf:ObjectId,
    hops:Seq<crate::hosted_catalog_charge::BranchHop>,
) -> bool {
    &&& if hops.len() == 0 {root == leaf} else {hops[0].0 == root && hops.last().2 == leaf}
    &&& forall|i:int| 0 <= i < hops.len() ==> records.contains_key((#[trigger] hops[i]).0)
}

/// Tie the successful branch and leaf loads to retained arena records.
fn cold_file_from_retained_arena<M,H,I,F,Q,Decode>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,owner:&u64,name:&crate::ContentName,
    version:crate::ObjectFormatVersion,reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    format:crate::indexed_frame::Format,hash:H,identify:I,catalog:F,charge:Q,decode:Decode,
) -> (out:Option<(ObjectId,ObjectId)>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
        F:Fn(&u64,ObjectId,crate::RootState)->Result<ObjectId,()>,
        Q:Fn(&u64,crate::header_components::Charge,&ObjectReference,crate::RootState)->Result<u64,()>,
        Decode:Fn(&[u8])->Option<crate::ContentName>+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|id:ObjectId,root:crate::RootState| #[trigger] catalog.requires((owner,id,root)),
        forall|k:crate::header_components::Charge,r:&ObjectReference,root:crate::RootState|
            #[trigger] charge.requires((owner,k,r,root)),
        forall|bytes:&[u8]| #[trigger] decode.requires((bytes,)),
        forall|bytes:&[u8],key:crate::ContentName| #[trigger] decode.ensures((bytes,),Some(key)) ==>
            vstd::utf8::encode_utf8(key.spelling()) == bytes@,
    ensures out matches Some((leaf,file)) ==> {
        &&& recovered.records@.contains_key(leaf)
        &&& exists|record:crate::ObjectRecord| #[trigger] crate::hosted_catalog_charge::catalog_leaf_file(record,name,file)
            && record.same_contents(&recovered.records@[leaf])
        &&& exists|root:ObjectId,hops:Seq<crate::hosted_catalog_charge::BranchHop>|
            #[trigger] retained_path_ids(recovered.records@,root,leaf,hops)
            && recovered_catalog_edge(recovered,owner,catalog,root)
    },
{
    let fetch = |p:&u64,id:ObjectId| -> (out:Result<Option<crate::ObjectRecord>,()>)
        ensures out matches Ok(Some(record)) ==> recovered.records@.contains_key(id)
            && record.same_contents(&recovered.records@[id]),
    {
        if !recovered.records.contains_key(&id) { return Ok(None); }
        match crate::hosted_recovered_roots::cold_read_retained(
            recovered,reader,index,p,id,format,hash,identify,
        ) {
            Ok(Some(record)) => {
                let copy = record.owned_record();
                proof {
                    let retained = recovered.records@[id];
                    assert forall|i:int| 0 <= i < copy.contents().3.len() implies
                        (#[trigger] copy.contents().3[i]).fields() == retained.contents().3[i].fields() by {
                        assert(copy.contents().3[i].fields() == record.contents().3[i].fields());
                        assert(record.contents().3[i].fields() == retained.contents().3[i].fields());
                    };
                    assert(copy.same_contents(&retained));
                }
                Ok(Some(copy))
            },
            Ok(None) => Ok(None),
            Err(_) => Err(()),
        }
    };
    let out = cold_file_from_arena(recovered,owner,name,version,reader,index,format,hash,identify,catalog,charge,fetch,decode);
    proof {
        if let Some((leaf,_)) = out {
            let (root,hops) = choose|root:ObjectId,hops:Seq<crate::hosted_catalog_charge::BranchHop>|
                #[trigger] crate::hosted_catalog_charge::fetched_catalog_path(fetch,owner,name,root,leaf,hops)
                && recovered_catalog_edge(recovered,owner,catalog,root);
            crate::hosted_catalog_charge::fetched_path_records(fetch,owner,name,root,leaf,hops,recovered.records@);
            assert(retained_path_ids(recovered.records@,root,leaf,hops));
        }
    }
    out
}

/// A cache offer preserves the catalog attached to this owner and committed root.
fn retain_sampled_catalog<S>(
    owner:&u64, published:crate::RootState, catalog:Option<ObjectId>, store:S,
    canonical:Ghost<spec_fn(u64,crate::RootState)->Option<ObjectId>>,
) -> (out:bool)
    where S:FnOnce(&u64,ObjectId,(Option<crate::RootState>,Option<ObjectId>))->bool,
    requires catalog == (canonical@)(*owner,published),
        store.requires((owner,published.commit,(Some(published),catalog))),
    ensures store.ensures((owner,published.commit,(Some(published),(canonical@)(*owner,published))),out),
{
    crate::header_cache::retain(owner,published,(Some(published),catalog),store)
}

/// Each attempted mutation immediately follows its own sample. Only an explicit
/// commit conflict may be followed by another sample in the same operation.
fn checked_retry<P,I:Copy,H,T,E,B:crate::workspace_retry::Backend<P,I,H,T,E>>(b:&mut B,owner:&P,id:I) -> (out:Result<T,E>)
    ensures ({
        let log = final(b).events();
        let start = old(b).events().len() as int;
        let calls = log.skip(start);
        &&& log.take(start) == old(b).events()
        &&& calls.len() > 0
        &&& forall|k:int| 0 <= k && 2*k+1 < calls.len() ==> match (#[trigger] calls[2*k],calls[2*k+1]) {
            (crate::workspace_retry::Event::Read(p,Ok(header)),crate::workspace_retry::Event::Apply(q,branch,used,result)) =>
                p == *owner && q == *owner && branch == id && used == header &&
                if 2*k+2 < calls.len() { result == Ok(crate::workspace_retry::Step::Conflict) }
                else { result == match out { Ok(t)=>Ok(crate::workspace_retry::Step::Done(t)), Err(e)=>Err(e) } },
            _ => false,
        }
        &&& calls.len()%2 == 1 ==> match out {
            Err(e) => calls.last() == crate::workspace_retry::Event::Read(*owner,Err(e)),
            Ok(_) => false,
        }
    }),
{
    use crate::workspace_retry::{self as retry,Event,Step};
    let ghost start = b.events().len() as int;
    let out = retry::run(b,owner,id);
    proof {
        let calls = b.events().skip(start);
        let n = choose|n:nat| #[trigger] retry::complete(calls,*owner,id,n,out);
        let before = calls.take(2*(n as int));
        assert forall|k:int| 0 <= k && 2*k+1 < calls.len() implies match (#[trigger] calls[2*k],calls[2*k+1]) {
            (Event::Read(p,Ok(header)),Event::Apply(q,branch,used,result)) =>
                p == *owner && q == *owner && branch == id && used == header &&
                if 2*k+2 < calls.len() { result == Ok(Step::Conflict) }
                else { result == match out { Ok(t)=>Ok(Step::Done(t)), Err(e)=>Err(e) } },
            _ => false,
        } by { if k < n { assert(before[2*k] == calls[2*k]); assert(before[2*k+1] == calls[2*k+1]); } }
    }
    out
}

spec fn commit_links(before:Seq<ObjectReference>,links:Seq<ObjectReference>,r:Option<crate::RootState>,state:ObjectId) -> bool {
    &&& links.take(before.len() as int) == before
    &&& links.last().fields() == (b"state"@,state,ReferenceKind::Owns)
    &&& match r {
        None => links.len() == before.len() + 1,
        Some(parent) => links.len() == before.len() + 2 &&
            links[before.len() as int].fields() == (b"parent"@,parent.commit,ReferenceKind::Lineage),
    }
}

/// The pending commit points to the actual staged state record and retains the
/// owner and expected root from this attempt. An invalid list or collision leaves
/// the staging map unchanged, including entries for unrelated objects.
fn stage_candidate<P,F:FnOnce(&crate::ObjectRecord)->ObjectId>(
    map:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,owner:P,
    expected:Option<crate::RootState>,prior:Vec<ObjectReference>,version:crate::ObjectFormatVersion,
    refs:Vec<ObjectReference>,identify:F) -> (out:Result<crate::commit_candidate::Candidate<P>,crate::commit_candidate::MetadataError>)
    requires vstd::std_specs::btree::btree_map_inv(old(map)),vstd::laws_cmp::obeys_cmp::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures match out {
        Ok(candidate) => {
            let (p,r,links) = candidate.parts();
            let state = links@.last().fields().1;
            let record = final(map)@[state];
            &&& p == owner && r == expected && commit_links(prior@,links@,expected,state)
            &&& final(map)@.contains_key(state) && final(map)@ == old(map)@.insert(state,record)
            &&& !old(map)@.contains_key(state) || old(map)@[state] == record
            &&& record.contents() == (crate::ObjectKind::PrincipalState,version.number(),Seq::empty(),refs@,0,crate::ObjectClass::Metadata)
            &&& crate::ObjectRecord::labels_ordered(refs@) && identify.ensures((&record,),state)
        },
        Err(crate::commit_candidate::MetadataError::NonCanonicalReferences) =>
            !crate::ObjectRecord::labels_ordered(refs@) && final(map)@ == old(map)@,
        Err(crate::commit_candidate::MetadataError::Collision(id)) => final(map)@ == old(map)@ && old(map)@.contains_key(id) &&
            exists|r:crate::ObjectRecord| r.contents() == (crate::ObjectKind::PrincipalState,version.number(),Seq::empty(),refs@,0,crate::ObjectClass::Metadata)
                && old(map)@[id] != r && #[trigger] identify.ensures((&r,),id),
    },
{
    let state = crate::commit_candidate::stage_metadata(map,crate::ObjectKind::PrincipalState,version,refs,identify)?;
    Ok(crate::commit_candidate::Candidate::new(owner,expected,prior,state))
}

/// Check the arguments observed by the native transaction constructor against
/// the header from which the candidate commit references were prepared.
fn encoded_candidate<P,B,E,S>(owner:P,expected:Option<crate::RootState>,prior:Vec<ObjectReference>,state:ObjectId,seal:S)
    -> (out:Result<(P,Option<crate::RootState>,ObjectId,B),E>)
    where S:FnOnce(Vec<ObjectReference>)->Result<(ObjectId,B),E>,
    requires forall|refs:Vec<ObjectReference>| #[trigger] seal.requires((refs,)),
    ensures match out {
        Ok((p,root,commit,records)) => p == owner && root == expected
            && exists|refs:Vec<ObjectReference>| commit_links(prior@,refs@,expected,state)
                && #[trigger] seal.ensures((refs,),Ok((commit,records))),
        Err(e) => exists|refs:Vec<ObjectReference>| commit_links(prior@,refs@,expected,state)
            && #[trigger] seal.ensures((refs,),Err(e)),
    },
{
    let candidate = crate::commit_candidate::Candidate::new(owner,expected,prior,state);
    assert(commit_links(prior@,candidate.parts().2@,expected,state));
    candidate.seal(seal)
}

proof fn normalized(input:Seq<ObjectReference>, id:[u8;16])
    ensures ({
        let keep = |r:ObjectReference| refs::keep(r,id);
        input.filter(keep).filter(keep) == input.filter(keep)
    }),
    decreases input.len(),
{
    reveal_with_fuel(Seq::<_>::filter,3);
    if input.len() > 0 {
        let keep = |r:ObjectReference| refs::keep(r,id);
        normalized(input.drop_last(),id);
        if keep(input.last()) {
            let filtered = input.drop_last().filter(keep);
            assert(filtered.push(input.last()).drop_last() =~= filtered);
            assert(filtered.push(input.last()).last() == input.last());
        }
    }
}

// Operate on an arbitrary (possibly recovered) header with duplicate labels,
// unrelated targets, or several labels referring to one immutable object.
fn promote_then_drop(records: &mut Vec<ObjectReference>, id:[u8;16], target:ObjectId)
    -> (published: ObjectId)
    ensures ({
        let keep = |r:ObjectReference| !refs::branch_label(r.fields().0,id) && !refs::receipt_label(r.fields().0,id);
        final(records)@ == old(records)@.filter(keep) && published == target
    }),
{
    let ghost original = records@;
    let ghost keep = |r:ObjectReference| refs::keep(r,id);
    refs::rewrite(records,id,Some(target));
    let ghost receipt = choose|r:ObjectReference| refs::promotion(r,id,target)
        && records@ == #[trigger] original.filter(keep).push(r);
    let last = &records[records.len()-1];
    let published = last.target();
    assert(last.fields().2 == ReferenceKind::Owns);
    assert(refs::receipt_label(last.fields().0,id));
    let ghost with_receipt = records@;
    refs::rewrite(records,id,None);
    proof {
        reveal_with_fuel(Seq::<_>::filter,2);
        normalized(original,id);
        assert(!keep(receipt));
        assert(with_receipt.drop_last() =~= original.filter(keep));
        assert(with_receipt.last() == receipt);
        assert(records@ == original.filter(keep));
        assert(keep =~= |r:ObjectReference| !refs::branch_label(r.fields().0,id) && !refs::receipt_label(r.fields().0,id));

    }
    published
}

/// Decode the exact durable edge appended by branch creation and catalog publication.
fn recover_live(records:&mut Vec<ObjectReference>,id:[u8;16],target:ObjectId)
    -> (out:(Option<[u8;16]>,Option<[u8;16]>,ObjectId))
    ensures out == (Some(id),None,target),
        final(records)@.len() == old(records)@.len()+1,
        final(records)@.drop_last() == old(records)@,
        final(records)@.last().fields().2 == ReferenceKind::Owns,
{
    refs::push_live(records,id,target);
    let edge = &records[records.len()-1];
    let bytes = edge.label_bytes();
    assert forall|other:[u8;16]| !refs::receipt_label(bytes@,other) by {
        if refs::receipt_label(bytes@,other) {
            assert(bytes@.take(19).take(10) =~= bytes@.take(10));
        }
    }
    let receipt = refs::receipt(bytes);
    if let Some(other) = receipt { assert(refs::receipt_label(bytes@,other)); }
    (refs::branch(bytes),receipt,edge.target())
}

// Canonical encoding and actual recovery lookup must agree and a generated
// receipt must never be accepted as a live branch label.
fn recover_promoted(id:[u8;16]) -> (out:(Option<[u8;16]>,Option<[u8;16]>))
    ensures out == (None,Some(id)),
{
    let label = refs::encode_receipt(id);
    let live = refs::branch(&label);
    assert forall|other:[u8;16]| !refs::branch_label(label@,other) by {}
    if let Some(other) = live { assert(refs::branch_label(label@,other)); }
    (live,refs::receipt(&label))
}
}
