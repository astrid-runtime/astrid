//! Carry distinct point-read resources through native owning-frontier preload.
use vstd::prelude::*;
use crate::closure_walk::Source;
use std::collections::{BTreeMap,BTreeSet};
use crate::{ObjectId,ObjectRecord,ArenaLocation,indexed_frame::PreparedReads};
use super::preload_success::{framed_record,stable_checksum,pins_record};
use vstd::{laws_cmp::{obeys_cmp,obeys_cmp_concrete_eq},std_specs::btree::{btree_map_inv,btree_set_inv}};
verus! {
pub(crate) open spec fn sized(resources:PreparedReads,bytes:nat,refs:nat) -> bool {
    forall|i:int| 0<=i<resources.sizes().len() ==> (#[trigger] resources.sizes()[i]).0>=bytes
        && resources.sizes()[i].1>=refs
}

/// Each selected row consumes exactly one separately owned resource. No record
/// is taken from the staged map: it is decoded from the physical arena bytes.
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) fn read_wave<M,H,I>(
    mut resources:PreparedReads,mut table:BTreeMap<ObjectId,ObjectRecord>,rows:&[(ObjectId,ArenaLocation)],
    media:&M,format:crate::indexed_frame::Format,hash:H,identify:I,
    Ghost(staged):Ghost<Map<ObjectId,ObjectRecord>>,Ghost(bounds):Ghost<(nat,nat)>,
) -> (out:(PreparedReads,BTreeMap<ObjectId,ObjectRecord>,BTreeSet<ObjectId>))
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires btree_map_inv(&table),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        table@.dom().disjoint(crate::journal_preload::selected(rows@)),
        rows@.map(|_,row:(ObjectId,ArenaLocation)|row.0).no_duplicates(),
        resources.sizes().len()>=rows.len(),sized(resources,bounds.0,bounds.1),
        forall|i:int| 0<=i<rows.len() ==> {
            let row=#[trigger] rows@[i];
            &&& staged.contains_key(row.0)
            &&& framed_record(media.image(),row.0,row.1,format.magic,format.version,format.scheme,staged[row.0])
            &&& row.1.payload_len<=format.limit && row.1.payload_len<=bounds.0
            &&& staged[row.0].contents().3.len()<=bounds.1
            &&& stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,row.0,staged[row.0]),row.1.payload_len,row.1.checksum)
            &&& pins_record(identify,row.0,staged[row.0])
        },
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
    ensures out.0.sizes().len()+rows.len()==resources.sizes().len(),sized(out.0,bounds.0,bounds.1),
        btree_map_inv(&out.1),btree_set_inv(&out.2),
        crate::journal_preload::wave(table@,crate::journal_preload::selected(rows@),out.1@,out.2@),
        forall|k:ObjectId| table@.contains_key(k) ==> #[trigger] out.1@[k]==table@[k],
        forall|i:int| 0<=i<rows.len() ==> {
            let row=#[trigger] rows@[i];
            &&& crate::hosted_record_roundtrip::same_fields(out.1@[row.0],staged[row.0])
            &&& crate::hosted_journal_history::identified(identify,row.0,out.1@[row.0])
            &&& crate::hosted_journal_history::media_record(media.image(),row,format.scheme,out.1@[row.0])
        },
{
    let ghost initial=table@;
    let ghost available=resources.sizes().len();
    let mut next=BTreeSet::new();
    let mut i=0usize;
    while i<rows.len()
        invariant i<=rows.len(),btree_map_inv(&table),btree_set_inv(&next),
            available>=rows.len(),initial.dom().disjoint(crate::journal_preload::selected(rows@)),
            rows@.map(|_,row:(ObjectId,ArenaLocation)|row.0).no_duplicates(),
            forall|j:int| 0<=j<rows.len() ==> {
                let row=#[trigger] rows@[j];
                &&& staged.contains_key(row.0)
                &&& framed_record(media.image(),row.0,row.1,format.magic,format.version,format.scheme,staged[row.0])
                &&& row.1.payload_len<=format.limit && row.1.payload_len<=bounds.0
                &&& staged[row.0].contents().3.len()<=bounds.1
                &&& stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,row.0,staged[row.0]),row.1.payload_len,row.1.checksum)
                &&& pins_record(identify,row.0,staged[row.0])
            },
            forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
            obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
            resources.sizes().len()+i==available,sized(resources,bounds.0,bounds.1),
            initial.submap_of(table@),
            table@.dom()==initial.dom().union(crate::journal_preload::selected(rows@.take(i as int))),
            forall|k:ObjectId| initial.contains_key(k) ==> #[trigger] table@[k]==initial[k],
            forall|j:int| 0<=j<i ==> {
                let row=#[trigger] rows@[j];
                &&& crate::hosted_record_roundtrip::same_fields(table@[row.0],staged[row.0])
                &&& crate::hosted_journal_history::identified(identify,row.0,table@[row.0])
                &&& crate::hosted_journal_history::media_record(media.image(),row,format.scheme,table@[row.0])
                &&& crate::journal_preload::outgoing(table@,row.0).subset_of(table@.dom().union(next@))
            },
            forall|c:ObjectId| #[trigger] next@.contains(c) ==> exists|j:int| 0<=j<i
                && #[trigger] crate::journal_preload::outgoing(table@,rows@[j].0).contains(c),
        decreases rows.len()-i,
    {
        let (id,loc)=rows[i];
        proof {
            let ids=rows@.map(|_,row:(ObjectId,ArenaLocation)|row.0);
            let prefix=rows@.take(i as int).map(|_,row:(ObjectId,ArenaLocation)|row.0);
            assert(prefix =~= ids.take(i as int));
            assert(ids[i as int]==id);
            prefix.to_set_ensures();
            assert(!prefix.contains(id)) by {
                if prefix.contains(id) {let j=choose|j:int| 0<=j<prefix.len() && prefix[j]==id;assert(ids[j]==ids[i as int]);}
            }
            ids.to_set_ensures();assert(ids.contains(id));
            assert(!initial.contains_key(id));assert(!table@.contains_key(id));
        }
        let prepared=resources.take();
        let record=super::prepared_read::point_read_prepared(media,id,loc,format,hash,identify,prepared,Ghost(staged[id]));
        let ghost prior=table@;
        let ghost pending=next@;
        crate::journal_preload::accept(&mut table,&mut next,id,record);
        proof {
            let prefix=rows@.take(i as int).map(|_,row:(ObjectId,ArenaLocation)|row.0);
            let extended=rows@.take(i as int+1).map(|_,row:(ObjectId,ArenaLocation)|row.0);
            assert(extended =~= prefix.push(id));
            assert(prefix.push(id) =~= prefix+seq![id]);
            let one=seq![id];one.to_set_ensures();
            assert(one[0]==id);
            assert forall|k:ObjectId| one.to_set().contains(k)==(k==id) by {
                if one.contains(k) {let j=choose|j:int| 0<=j<one.len() && one[j]==k;assert(j==0);}
            }
            assert(one.to_set() =~= Set::<ObjectId>::empty().insert(id));
            vstd::seq_lib::seq_to_set_distributes_over_add(prefix,seq![id]);
            assert(extended.to_set() =~= prefix.to_set().insert(id));
            assert forall|j:int| 0<=j<i+1 implies {
                let row=#[trigger] rows@[j];
                &&& crate::hosted_record_roundtrip::same_fields(table@[row.0],staged[row.0])
                &&& crate::hosted_journal_history::identified(identify,row.0,table@[row.0])
                &&& crate::hosted_journal_history::media_record(media.image(),row,format.scheme,table@[row.0])
                &&& crate::journal_preload::outgoing(table@,row.0).subset_of(table@.dom().union(next@))
            } by {
                let row=rows@[j];
                if j<i {
                    let ids=rows@.take(i as int).map(|_,row:(ObjectId,ArenaLocation)|row.0);
                    ids.to_set_ensures();assert(ids[j]==row.0);assert(ids.contains(row.0));
                    assert(prior.contains_key(row.0));assert(table@[row.0]==prior[row.0]);
                }
            }
            assert forall|c:ObjectId| next@.contains(c) implies exists|j:int| 0<=j<i+1
                && #[trigger] crate::journal_preload::outgoing(table@,rows@[j].0).contains(c) by {
                if pending.contains(c) {
                    let j=choose|j:int| 0<=j<i && #[trigger] crate::journal_preload::outgoing(prior,rows@[j].0).contains(c);
                    let ids=rows@.take(i as int).map(|_,row:(ObjectId,ArenaLocation)|row.0);
                    ids.to_set_ensures();assert(ids[j]==rows@[j].0);assert(ids.contains(rows@[j].0));
                    assert(prior.contains_key(rows@[j].0));
                    assert(table@[rows@[j].0]==prior[rows@[j].0]);
                } else {assert(crate::journal_preload::outgoing(table@,id).contains(c));}
            }
        }
        i=i.saturating_add(1);
    }
    proof {
        assert(rows@.take(i as int) =~= rows@);
        assert forall|k:ObjectId| crate::journal_preload::selected(rows@).contains(k) implies
            #[trigger] crate::journal_preload::outgoing(table@,k).subset_of(table@.dom().union(next@)) by {
            let ids=rows@.map(|_,row:(ObjectId,ArenaLocation)|row.0);ids.to_set_ensures();
            let j=choose|j:int| 0<=j<rows.len() && ids[j]==k;assert(rows@[j].0==k);
        }
        assert forall|c:ObjectId| next@.contains(c) implies exists|k:ObjectId|
            crate::journal_preload::selected(rows@).contains(k) && #[trigger] crate::journal_preload::outgoing(table@,k).contains(c) by {
            let j=choose|j:int| 0<=j<rows.len() && #[trigger] crate::journal_preload::outgoing(table@,rows@[j].0).contains(c);
            let ids=rows@.map(|_,row:(ObjectId,ArenaLocation)|row.0);ids.to_set_ensures();assert(ids[j]==rows@[j].0);assert(ids.contains(rows@[j].0));
        }
    }
    (resources,table,next)
}

/// Resource accounting is tied to the number of resident objects, so a failed
/// read cannot be hidden behind an unconstrained callback outcome.
pub(crate) open spec fn resident(resources:PreparedReads,table:Map<ObjectId,ObjectRecord>,
    staged:Map<ObjectId,ObjectRecord>,bounds:(nat,nat)) -> bool {
    &&& table.dom().subset_of(staged.dom())
    &&& resources.sizes().len()+table.dom().len()>=staged.dom().len()
    &&& sized(resources,bounds.0,bounds.1)
    &&& forall|k:ObjectId| table.contains_key(k) ==> #[trigger] crate::hosted_record_roundtrip::same_fields(table[k],staged[k])
}

#[verifier::spinoff_prover]
pub(crate) proof fn requested_budget(table:Map<ObjectId,ObjectRecord>,rows:Seq<(ObjectId,ArenaLocation)>,
    staged:Map<ObjectId,ObjectRecord>,available:nat)
    requires table.dom().subset_of(staged.dom()),available+table.dom().len()>=staged.dom().len(),
        table.dom().disjoint(crate::journal_preload::selected(rows)),
        rows.map(|_,row:(ObjectId,ArenaLocation)|row.0).no_duplicates(),
        forall|i:int| 0<=i<rows.len() ==> staged.contains_key(#[trigger] rows[i].0),
    ensures available>=rows.len(),
{
    let ids=rows.map(|_,row:(ObjectId,ArenaLocation)|row.0);
    ids.to_set_ensures();
    assert forall|k:ObjectId| ids.to_set().contains(k) implies staged.contains_key(k) by {
        let i=choose|i:int| 0<=i<ids.len() && ids[i]==k;assert(rows[i].0==k);
    }
    assert(ids.to_set().subset_of(staged.dom().difference(table.dom())));
    ids.unique_seq_to_set();
    vstd::set_lib::lemma_len_subset(ids.to_set(),staged.dom().difference(table.dom()));
    vstd::set_lib::lemma_len_subset(table.dom(),staged.dom());
    assert(staged.dom().difference(table.dom()).disjoint(table.dom()));
    assert(staged.dom().difference(table.dom()).union(table.dom()) =~= staged.dom());
    vstd::set_lib::lemma_set_disjoint_lens(staged.dom().difference(table.dom()),table.dom());
    assert(staged.dom().difference(table.dom()).len()+table.dom().len()==staged.dom().len());
}

/// Invoke the actual shared frontier loop with a concrete successful decoder.
/// Physical/index/staging conditions inhabit its resource invariant; no caller
/// supplies a recovered table or a promise that the callback returns Ok.
#[verifier::spinoff_prover]
#[verifier::rlimit(80)]
pub(crate) fn preload_prepared<M,H,I>(
    resources:PreparedReads,index:&BTreeMap<ObjectId,ArenaLocation>,roots:BTreeSet<ObjectId>,
    media:&M,format:crate::indexed_frame::Format,hash:H,identify:I,
    Ghost(staged):Ghost<Map<ObjectId,ObjectRecord>>,Ghost(bounds):Ghost<(nat,nat)>,
) -> (out:(PreparedReads,BTreeMap<ObjectId,ObjectRecord>))
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires btree_map_inv(index),btree_set_inv(&roots),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        staged.dom()==index@.dom(),roots@.subset_of(staged.dom()),
        crate::journal_preload::closed_on(staged,staged.dom()),
        resources.sizes().len()>=staged.dom().len(),sized(resources,bounds.0,bounds.1),
        forall|id:ObjectId| staged.contains_key(id) ==> {
            let loc=#[trigger] index@[id];
            &&& framed_record(media.image(),id,loc,format.magic,format.version,format.scheme,staged[id])
            &&& loc.payload_len<=format.limit && loc.payload_len<=bounds.0
            &&& staged[id].contents().3.len()<=bounds.1
            &&& stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,staged[id]),loc.payload_len,loc.checksum)
            &&& pins_record(identify,id,staged[id])
        },
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
    ensures resident(out.0,out.1@,staged,bounds),btree_map_inv(&out.1),
        out.0.sizes().len()+out.1@.dom().len()==resources.sizes().len(),
        crate::journal_preload::covered(roots@,out.1@,Set::empty()),
        crate::journal_preload::reachable_only(roots@,out.1@,Set::empty()),
        crate::hosted_journal_history::backed_by_arena(media.image(),index@,format.scheme,out.1@),
        crate::hosted_journal_history::identified_by(out.1@,identify),
{
    let ghost total=resources.sizes().len();
    let ghost valid=|r:PreparedReads,t:Map<ObjectId,ObjectRecord>| resident(r,t,staged,bounds)
        && r.sizes().len()+t.dom().len()==total;
    let source_view=Ghost(staged);
    let bound_view=Ghost(bounds);
    let read=|resources:PreparedReads,t:BTreeMap<ObjectId,ObjectRecord>,r:&[(ObjectId,ArenaLocation)]|
        -> (out:Result<(PreparedReads,BTreeMap<ObjectId,ObjectRecord>,BTreeSet<ObjectId>),()>)
        requires resident(resources,t@,source_view@,bound_view@),resources.sizes().len()+t@.dom().len()==total,btree_map_inv(&t),
            t@.dom().disjoint(crate::journal_preload::selected(r@)),
            r@.map(|_,row:(ObjectId,ArenaLocation)|row.0).no_duplicates(),
            forall|i:int| 0<=i<r.len() ==> index@.contains_key(#[trigger] r@[i].0) && index@[r@[i].0]==r@[i].1,
        ensures out matches Ok((z,u,n)) && resident(z,u@,source_view@,bound_view@)
            && z.sizes().len()+u@.dom().len()==total
            && btree_map_inv(&u) && btree_set_inv(&n)
            && crate::journal_preload::wave(t@,crate::journal_preload::selected(r@),u@,n@)
            && forall|j:int| 0<=j<r.len() ==> {
                let row=#[trigger] r@[j];
                &&& crate::hosted_journal_history::media_record(media.image(),row,format.scheme,u@[row.0])
                &&& crate::hosted_journal_history::identified(identify,row.0,u@[row.0])
            },
    {
        proof {requested_budget(t@,r@,source_view@,resources.sizes().len());}
        let (z,u,n)=read_wave(resources,t,r,media,format,hash,identify,source_view,bound_view);
        proof {
            let ids=r@.map(|_,row:(ObjectId,ArenaLocation)|row.0);ids.to_set_ensures();ids.unique_seq_to_set();
            assert forall|k:ObjectId| u@.contains_key(k) implies source_view@.contains_key(k)
                && #[trigger] crate::hosted_record_roundtrip::same_fields(u@[k],source_view@[k]) by {
                if !t@.contains_key(k) {let j=choose|j:int| 0<=j<ids.len() && ids[j]==k;assert(r@[j].0==k);}
            }
            vstd::set_lib::lemma_set_disjoint_lens(t@.dom(),ids.to_set());
            assert(u@.dom().len()==t@.dom().len()+ids.to_set().len());
        }
        Ok((z,u,n))
    };
    let result=crate::journal_preload::preload_state(index,roots,resources,read,Ghost(valid));
    match result {
        Ok((remaining,table))=>{
            proof {
                assert forall|k:ObjectId| table@.contains_key(k) implies
                    #[trigger] crate::hosted_journal_history::media_record(media.image(),(k,index@[k]),format.scheme,table@[k])
                    && crate::hosted_journal_history::identified(identify,k,table@[k]) by {
                    assert(crate::journal_preload::state_record((k,index@[k]),table@[k],read));
                    let (s,prior,batch,z,after,next,j)=choose|s:PreparedReads,prior:BTreeMap<ObjectId,ObjectRecord>,batch:&[(ObjectId,ArenaLocation)],z:PreparedReads,after:BTreeMap<ObjectId,ObjectRecord>,next:BTreeSet<ObjectId>,j:int|
                        0<=j<batch.len() && #[trigger] batch@[j]==(k,index@[k]) && after@.contains_key(k) && after@[k]==table@[k]
                        && #[trigger] read.ensures((s,prior,batch),Ok((z,after,next)));
                }
                assert forall|k:ObjectId| table@.contains_key(k) implies
                    #[trigger] crate::hosted_journal_history::identified(identify,k,table@[k]) by {
                    assert(crate::hosted_journal_history::media_record(media.image(),(k,index@[k]),format.scheme,table@[k])
                        && crate::hosted_journal_history::identified(identify,k,table@[k]));
                }
            }
            (remaining,table)
        },
        Err(crate::journal_preload::Error::Read(()))=>{assert(false);vstd::pervasive::unreached()},
        Err(crate::journal_preload::Error::Missing(id))=>{
            proof {
                let (s,t,f)=choose|s:PreparedReads,t:Map<ObjectId,ObjectRecord>,f:Set<ObjectId>|
                    #![trigger valid(s,t),crate::journal_preload::pending_failure(roots@,index@,t,f)]
                    valid(s,t) && crate::journal_preload::pending_failure(roots@,index@,t,f)
                    && crate::journal_preload::discovered(roots@,t,id);
                super::preload_success::staged_discovery_is_indexed(roots@,staged,t,index@,id);
            }
            assert(false);vstd::pervasive::unreached()
        },
    }
}

/// A cycle refusal cannot arise in a graph with the staged construction's
/// descending owning-edge ranks. This lemma checks a path, not hash hardness.
#[verifier::spinoff_prover]
pub(crate) proof fn ranked_path_decreases(
    graph:Map<ObjectId,Set<ObjectId>>,rank:Map<ObjectId,nat>,vertices:Seq<ObjectId>,
)
    requires crate::closure_walk::ranked(graph,Set::empty(),rank),
        vertices.len()>=2,rank.contains_key(vertices.first()),
        crate::closure_walk::path(graph,Set::empty(),vertices.first(),vertices.last(),vertices),
    ensures rank.contains_key(vertices.last()),rank[vertices.last()]<rank[vertices.first()],
    decreases vertices.len(),
{
    let last=vertices.len() as int-1;
    assert(last>=1);
    assert forall|j:int| 1<=j<vertices.len() implies rank.contains_key(vertices[j])
        && rank[vertices[j]]<rank[vertices[0]] by {
        ranked_prefix(graph,rank,vertices,j);
    }
    assert(vertices.first()==vertices[0]);
    assert(vertices.last()==vertices[last]);
}

#[verifier::spinoff_prover]
proof fn ranked_prefix(graph:Map<ObjectId,Set<ObjectId>>,rank:Map<ObjectId,nat>,vertices:Seq<ObjectId>,j:int)
    requires crate::closure_walk::ranked(graph,Set::empty(),rank),vertices.len()>=2,
        rank.contains_key(vertices.first()),1<=j<vertices.len(),
        crate::closure_walk::path(graph,Set::empty(),vertices.first(),vertices.last(),vertices),
    ensures rank.contains_key(vertices[j]),rank[vertices[j]]<rank[vertices[0]],
    decreases j,
{
    let i=j-1;
    assert(0<=i<vertices.len()-1);
    assert(crate::closure_walk::owning_step(graph,Set::<ObjectId>::empty(),vertices[i],vertices[i+1]));
    assert(graph.contains_key(vertices[i]) && graph[vertices[i]].contains(vertices[j]));
    if j>1 {ranked_prefix(graph,rank,vertices,j-1);}
    else {assert(vertices[i]==vertices.first());}
}

/// Validate the decoded table through the native closure checker. A descending
/// rank is a structural graph condition; staging must provide its construction.
/// Interpret native closure validation without performing a second traversal.
#[verifier::spinoff_prover]
pub(crate) proof fn validate_result<P:Ord>(
    history:&BTreeMap<P,(crate::RootState,u64)>,table:&BTreeMap<ObjectId,ObjectRecord>,
    rank:Map<ObjectId,nat>,result:Result<BTreeSet<ObjectId>,crate::journal_closure::Failure>,
)
    requires btree_map_inv(history),btree_map_inv(table),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        rank.dom()==table@.dom(),
        crate::journal_preload::closed_on(table@,table@.dom()),
        crate::closure_walk::ranked(crate::closure_load::Preload(table).edges(),Set::empty(),rank),
        forall|p:P| history@.contains_key(p) ==> table@.contains_key(#[trigger] history@[p].0.commit)
            && table@[history@[p].0.commit].contents().0 is Commit,
        crate::journal_closure::validate::<P>.ensures((history,table),result),
    ensures result.is_ok(),
{
    if let Err(error)=result {
                let p=choose|p:P| history@.contains_key(p)
                    && #[trigger] crate::journal_closure::refused(table,history@[p].0.commit,history@[p].1,error);
                let root=history@[p].0.commit;
                let graph=crate::closure_load::Preload(table).edges();
                match error {
                    crate::journal_closure::Failure::Walk(_,crate::closure_walk::Failure::Cycle(id))=>{
                        assert(crate::closure_walk::closed(root,Set::empty(),graph,table@.dom()));
                        assert(table@.contains_key(id));
                        let chain=choose|v:Seq<ObjectId>| #[trigger] crate::closure_walk::path(graph,Set::empty(),id,id,v);
                        ranked_path_decreases(graph,rank,chain);
                    },
                    crate::journal_closure::Failure::Walk(_,crate::closure_walk::Failure::Source(id,missing))=>{
                        assert(crate::closure_walk::closed(root,Set::empty(),graph,table@.dom()));
                        assert(table@.contains_key(id));
                    },
                    _=>{},
                }
        assert(false);
    }
}

#[verifier::spinoff_prover]
#[verifier::rlimit(40)]
pub(crate) fn validate_prepared<P:Ord>(
    history:&BTreeMap<P,(crate::RootState,u64)>,table:&BTreeMap<ObjectId,ObjectRecord>,
    Ghost(rank):Ghost<Map<ObjectId,nat>>,
) -> (known:BTreeSet<ObjectId>)
    requires btree_map_inv(history),btree_map_inv(table),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        rank.dom()==table@.dom(),
        crate::journal_preload::closed_on(table@,table@.dom()),
        crate::closure_walk::ranked(crate::closure_load::Preload(table).edges(),Set::empty(),rank),
        forall|p:P| history@.contains_key(p) ==> table@.contains_key(#[trigger] history@[p].0.commit)
            && table@[history@[p].0.commit].contents().0 is Commit,
    ensures btree_set_inv(&known),
        (forall|p:P| #[trigger] history@.contains_key(p) ==> exists|s:Set<ObjectId>|
            #[trigger] crate::journal_closure::admitted(table,history@[p].0.commit,s) && s.subset_of(known@)),
        forall|k:ObjectId| #[trigger] known@.contains(k) ==> exists|p:P,s:Set<ObjectId>|
            history@.contains_key(p) && #[trigger] crate::journal_closure::admitted(table,history@[p].0.commit,s) && s.contains(k),
{
    let result=crate::journal_closure::validate(history,table);
    proof {validate_result(history,table,rank,result);}
    match result {
        Ok(known)=>known,
        Err(_)=>{assert(false);vstd::pervasive::unreached()},
    }
}

/// Construct the descending rank for the inhabited five-record small-file
/// witness (chunk, file, catalog leaf, state, commit) from its actual edges.
pub(crate) proof fn single_owner_rank(
    table:Map<ObjectId,ObjectRecord>,ids:Seq<ObjectId>,
) -> (rank:Map<ObjectId,nat>)
    requires ids.len()==5,ids.no_duplicates(),table.dom()==ids.to_set(),
        forall|i:int| 0<=i<5 ==> crate::journal_preload::outgoing(table,#[trigger] ids[i])==
            if i==0 {Set::empty()} else {Set::empty().insert(ids[i-1])},
    ensures rank.dom()==table.dom(),
        crate::closure_walk::ranked(table.map_values(|r:ObjectRecord|crate::closure_walk::children(r.contents().3)),Set::empty(),rank),
{
    let rank=Map::new(table.dom(),|id:ObjectId| ids.index_of(id) as nat);
    let graph=table.map_values(|r:ObjectRecord|crate::closure_walk::children(r.contents().3));
    assert forall|p:ObjectId,k:ObjectId| rank.contains_key(p) && graph[p].contains(k)
        implies rank.contains_key(k) && rank[k]<rank[p] by {
        ids.to_set_ensures();
        let i=ids.index_of(p);
        assert(0<=i<5 && ids[i]==p);
        assert(i>0 && k==ids[i-1]);
        assert(ids.contains(k));
        let j=ids.index_of(k);
        assert(ids[j]==ids[i-1]);
        assert(j==i-1);
    }
    rank
}

pub(crate) proof fn same_owned_targets(a:Seq<crate::ObjectReference>,b:Seq<crate::ObjectReference>)
    requires a.len()==b.len(),forall|i:int| 0<=i<a.len() ==> (#[trigger] a[i]).fields()==b[i].fields(),
    ensures crate::closure_walk::children(a)==crate::closure_walk::children(b),
    decreases a.len(),
{
    reveal_with_fuel(crate::closure_walk::children,1);
    if a.len()>0 {
        assert(a.first().fields()==b.first().fields());
        assert forall|i:int| 0<=i<a.skip(1).len() implies (#[trigger] a.skip(1)[i]).fields()==b.skip(1)[i].fields() by {
            assert(a.skip(1)[i]==a[i+1] && b.skip(1)[i]==b[i+1]);
        }
        same_owned_targets(a.skip(1),b.skip(1));
    }
}

/// Restrict a constructed staged rank to the physically decoded owning closure.
/// Record-field correspondence supplies the edges; no recovered rank is given.
#[verifier::spinoff_prover]
pub(crate) proof fn decoded_rank(
    staged:Map<ObjectId,ObjectRecord>,decoded:Map<ObjectId,ObjectRecord>,rank:Map<ObjectId,nat>,
) -> (out:Map<ObjectId,nat>)
    requires rank.dom()==staged.dom(),decoded.dom().subset_of(staged.dom()),
        crate::journal_preload::closed_on(decoded,decoded.dom()),
        crate::closure_walk::ranked(staged.map_values(|r:ObjectRecord|crate::closure_walk::children(r.contents().3)),Set::empty(),rank),
        forall|id:ObjectId| decoded.contains_key(id) ==> #[trigger] crate::hosted_record_roundtrip::same_fields(decoded[id],staged[id]),
    ensures out.dom()==decoded.dom(),
        crate::closure_walk::ranked(decoded.map_values(|r:ObjectRecord|crate::closure_walk::children(r.contents().3)),Set::empty(),out),
{
    let out=rank.restrict(decoded.dom());
    assert forall|p:ObjectId,k:ObjectId| out.contains_key(p) &&
        crate::closure_walk::children(decoded[p].contents().3).contains(k)
        implies out.contains_key(k) && out[k]<out[p] by {
        assert(decoded.contains_key(p));
        assert(staged.contains_key(p));
        assert(crate::hosted_record_roundtrip::same_fields(decoded[p],staged[p]));
        let left=decoded[p].contents().3;
        let right=staged[p].contents().3;
        assert(left.len()==right.len());
        assert(left.map(|_,r:crate::ObjectReference|r.fields()) =~= right.map(|_,r:crate::ObjectReference|r.fields()));
        same_owned_targets(left,right);
        assert(crate::journal_preload::outgoing(decoded,p).contains(k));
        assert(crate::journal_preload::outgoing(decoded,p).subset_of(decoded.dom()));
        assert(decoded.dom().contains(k));
        assert(decoded.contains_key(k));
        assert(crate::journal_preload::outgoing(staged,p).contains(k));
        let graph=staged.map_values(|r:ObjectRecord|crate::closure_walk::children(r.contents().3));
        assert(graph[p]==crate::journal_preload::outgoing(staged,p));
        assert(graph[p].contains(k));
        assert(rank.contains_key(p));
        assert(rank.contains_key(k) && rank[k]<rank[p]);
        assert(out[k]==rank[k] && out[p]==rank[p]);
    }
    out
}

/// Assemble a recovered owner table only after the actual preload, native
/// closure validation and checked root projection have all executed.
#[verifier::spinoff_prover]
#[verifier::rlimit(80)]
pub(crate) fn load_prepared<P:Ord+Copy,M,H,I>(
    resources:PreparedReads,index:&BTreeMap<ObjectId,ArenaLocation>,
    history:BTreeMap<P,(crate::RootState,u64)>,end:u64,
    media:&M,format:crate::indexed_frame::Format,hash:H,identify:I,
    Ghost(staged):Ghost<Map<ObjectId,ObjectRecord>>,Ghost(bounds):Ghost<(nat,nat)>,
    Ghost(rank):Ghost<Map<ObjectId,nat>>,
) -> (out:(PreparedReads,crate::hosted_recovered_roots::Loaded<P>))
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires btree_map_inv(index),btree_map_inv(&history),
        obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        staged.dom()==index@.dom(),rank.dom()==staged.dom(),
        crate::journal_preload::closed_on(staged,staged.dom()),
        crate::closure_walk::ranked(staged.map_values(|r:ObjectRecord|crate::closure_walk::children(r.contents().3)),Set::empty(),rank),
        forall|p:P| history@.contains_key(p) ==> staged.contains_key(#[trigger] history@[p].0.commit)
            && staged[history@[p].0.commit].contents().0 is Commit,
        resources.sizes().len()>=staged.dom().len(),sized(resources,bounds.0,bounds.1),
        forall|id:ObjectId| staged.contains_key(id) ==> {
            let loc=#[trigger] index@[id];
            &&& framed_record(media.image(),id,loc,format.magic,format.version,format.scheme,staged[id])
            &&& loc.payload_len<=format.limit && loc.payload_len<=bounds.0
            &&& staged[id].contents().3.len()<=bounds.1
            &&& stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,staged[id]),loc.payload_len,loc.checksum)
            &&& pins_record(identify,id,staged[id])
        },
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
    ensures out.1.history@==history@,out.1.end==end,
        out.0.sizes().len()+out.1.records@.dom().len()==resources.sizes().len(),
        out.1.records@.dom().subset_of(staged.dom()),sized(out.0,bounds.0,bounds.1),
        crate::hosted_recovered_roots::retained(&out.1,media.image(),index@,format.scheme),
        crate::hosted_journal_history::identified_by(out.1.records@,identify),
{
    let roots=crate::journal_closure::commits(&history);
    proof {
        assert forall|id:ObjectId| roots@.contains(id) implies staged.contains_key(id) by {
            let p=choose|p:P| history@.contains_key(p) && #[trigger] history@[p].0.commit==id;
        }
    }
    let (resources,table)=preload_prepared(resources,index,roots,media,format,hash,identify,Ghost(staged),Ghost(bounds));
    proof {
        assert(table@.dom().union(Set::empty()) =~= table@.dom());
        assert(crate::journal_preload::closed_on(table@,table@.dom()));
    }
    let ghost decoded_order=decoded_rank(staged,table@,rank);
    proof {
        assert(table@.dom().union(Set::empty()) =~= table@.dom());
        assert(crate::journal_preload::closed_on(table@,table@.dom()));
        assert forall|p:P| history@.contains_key(p) implies table@.contains_key(#[trigger] history@[p].0.commit)
            && table@[history@[p].0.commit].contents().0 is Commit by {
            let id=history@[p].0.commit;
            assert(roots@.contains(id));assert(table@.contains_key(id));
            assert(crate::hosted_record_roundtrip::same_fields(table@[id],staged[id]));
        }
    }
    let known=validate_prepared(&history,&table,Ghost(decoded_order));
    proof {
        let graph=crate::closure_load::Preload(&table).edges();
        assert forall|id:ObjectId| roots@.contains(id) implies known@.contains(id) by {
            let p=choose|p:P| history@.contains_key(p) && #[trigger] history@[p].0.commit==id;
            let nodes=choose|s:Set<ObjectId>| #[trigger] crate::journal_closure::admitted(&table,id,s) && s.subset_of(known@);
            assert(nodes.contains(id));
        }
        assert forall|id:ObjectId| table@.contains_key(id) && known@.contains(id) implies
            #[trigger] crate::journal_preload::outgoing(table@,id).subset_of(known@) by {
            let (p,nodes)=choose|p:P,s:Set<ObjectId>| history@.contains_key(p)
                && #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,s) && s.contains(id);
            let whole=choose|s:Set<ObjectId>| #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,s) && s.subset_of(known@);
            assert(nodes.subset_of(whole));
            assert(graph[id]==crate::journal_preload::outgoing(table@,id));
            assert forall|child:ObjectId| crate::journal_preload::outgoing(table@,id).contains(child)
                implies known@.contains(child) by {assert(whole.contains(child));}
        }
        assert(crate::journal_preload::closed_on(table@,known@));
        assert(table@.dom().subset_of(known@));
        assert forall|id:ObjectId| known@.contains(id) implies table@.contains_key(id) by {
            let (p,nodes)=choose|p:P,s:Set<ObjectId>| history@.contains_key(p)
                && #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,s) && s.contains(id);
        }
        assert(known@ =~= table@.dom());
    }
    let candidate=project_history(&history);
    let roots=match crate::hosted_recovered_roots::project_recovered_roots(&history,candidate) {
        Some(roots)=>roots,None=>{assert(false);vstd::pervasive::unreached()},
    };
    let loaded=crate::hosted_recovered_roots::Loaded{roots,records:table,known,history:Ghost(history@),end,journal:Ghost(None)};
    (resources,loaded)
}

/// Materialize the candidate from the scanned history itself. The later native
/// projection check still validates this map before it becomes authoritative.
pub(crate) fn project_history<P:Ord+Copy>(history:&BTreeMap<P,(crate::RootState,u64)>)
    -> (roots:BTreeMap<P,crate::RootState>)
    requires btree_map_inv(history),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
    ensures btree_map_inv(&roots),roots@==history@.map_values(|entry:(crate::RootState,u64)|entry.0),
{
    use vstd::std_specs::iter::IteratorSpec;
    let mut roots=BTreeMap::new();
    let mut it=history.iter();
    let ghost all=it.remaining();
    let ghost mut n:int=0;
    loop
        invariant all.len()==history.len(),0<=n<=all.len(),it.remaining()==all.skip(n),all.unref().to_set()==history@.kv_pairs(),
            btree_map_inv(&roots),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
            forall|j:int| 0<=j<n ==> roots@.contains_key(*((#[trigger] all[j]).0)) && roots@[*all[j].0]==all[j].1.0,
            forall|p:P| #[trigger] roots@.contains_key(p) ==> history@.contains_key(p) && roots@[p]==history@[p].0,
        decreases history.len()-n,
    {
        let Some((p,row))=it.next() else {
            assert(n==all.len());
            assert forall|p:P| history@.contains_key(p) implies roots@.contains_key(p) by {
                let pair=(p,history@[p]);assert(all.unref().to_set().contains(pair));
                let j=all.unref().index_of(pair);assert(all.unref()[j]==pair && *all[j].0==p);
            }
            assert forall|p:P| roots@.dom().contains(p)==history@.dom().contains(p) by {
                assert(roots@.contains_key(p)==history@.contains_key(p));
            }
            assert(roots@.dom() =~= history@.dom());
            assert forall|p:P| roots@.contains_key(p) implies #[trigger] roots@[p]==history@[p].0 by {}
            assert(roots@ =~= history@.map_values(|entry:(crate::RootState,u64)|entry.0));
            return roots;
        };
        proof {
            assert(all[n]==(p,row));
            all.unref().to_set_ensures();
            assert(all.unref()[n]==(*p,*row));
            assert(all.unref().contains((*p,*row)));
            assert(all.unref().to_set().contains((*p,*row)));
            assert(history@[*p]==*row);
        }
        assert(history@.contains_key(*p));
        let ghost prior=roots@;
        roots.insert(*p,row.0);
        proof {
            assert forall|key:P| roots@.contains_key(key) implies history@.contains_key(key)
                && #[trigger] roots@[key]==history@[key].0 by {
                if key==*p {assert(history@.contains_key(*p));assert(history@[*p]==*row);}
                else {assert(prior.contains_key(key));assert(history@.contains_key(key));assert(prior[key]==history@[key].0);}
            }
            assert forall|j:int| 0<=j<n+1 implies roots@.contains_key(*((#[trigger] all[j]).0))
                && roots@[*all[j].0]==all[j].1.0 by {
                if j<n {assert(prior.contains_key(*all[j].0));}
                else {assert(all[j]==(p,row));}
            }
            n=n+1;
        }
    }
}
}
