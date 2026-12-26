//! Rebuild root ownership from the authenticated arena during restart.
use super::*;

verus! {
pub(crate) open spec fn backed_by_arena(image:Seq<u8>,index:Map<crate::ObjectId,crate::ArenaLocation>,scheme:root_wire::Scheme,table:Map<crate::ObjectId,crate::ObjectRecord>) -> bool {
    forall|k:crate::ObjectId| table.contains_key(k) ==> #[trigger] media_record(image,(k,index[k]),scheme,table[k])
}

pub(crate) open spec fn identified_by<I: Fn(&crate::ObjectRecord) -> [u8; 32]>(
    table: Map<crate::ObjectId,crate::ObjectRecord>, identify: I,
) -> bool {
    forall|id:crate::ObjectId| #[trigger] table.contains_key(id) ==> identified(identify,id,table[id])
}

/// Read a batch through the shared ordered spans, preserving exact frame provenance.
#[verifier::rlimit(20)]
pub(crate) fn read_arena_batch<M,H,I>(
    t:PreloadTable,r:&[ReadRow],media:&M,target:u64,format:crate::indexed_frame::Format,hash:H,identify:I,
) -> (out:Result<WaveState,()>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires btree_map_inv(&t),t@.dom().disjoint(crate::journal_preload::selected(r@)),
        r@.map(|_,row:ReadRow|row.0).no_duplicates(),
        obeys_cmp::<crate::ObjectId>(),obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|row:&crate::ObjectRecord| #[trigger] identify.requires((row,)),
    ensures out matches Ok((u,n)) ==> btree_map_inv(&u) && vstd::std_specs::btree::btree_set_inv(&n)
        && crate::journal_preload::wave(t@,crate::journal_preload::selected(r@),u@,n@)
        && forall|j:int| 0 <= j < r.len() ==> media_record(media.image(),#[trigger] r@[j],format.scheme,u@[r@[j].0])
            && identified(identify,r@[j].0,u@[r@[j].0]),
{
    use crate::journal_preload::selected;
    let limit = format.limit;
    let ordered = crate::indexed_frame::ordered(r);
    proof { permute_frontier(r@,ordered@); }
    let next = PendingIds::new();
    assert(next@ =~= Set::empty());
    assert(t@.dom().union(Set::empty()) =~= t@.dom());
    assert(t@.submap_of(t@));
    assert(Set::empty().union(selected(ordered@)) =~= selected(ordered@));
    let origin = Ghost(t@);
    let start = (t,next);
    assert(span_state(origin@,Set::empty(),start));
    let visit = |s:WaveState,p:&[ReadRow],base:u64,len:u64| -> (out:Result<WaveState,()>)
        requires span_state(origin@,s.0@.dom().difference(origin@.dom()),s),
            s.0@.dom().disjoint(selected(p@)),p@.map(|_,r:ReadRow|r.0).no_duplicates(),
        ensures out matches Ok(v) ==> span_state(origin@,s.0@.dom().difference(origin@.dom()).union(selected(p@)),v) && s.0@.submap_of(v.0@) &&
            forall|j:int| 0 <= j < p.len() ==> { let row = #[trigger] p@[j]; v.0@.contains_key(row.0) && media_record(media.image(),row,format.scheme,v.0@[row.0])
                && identified(identify,row.0,v.0@[row.0]) },
    {
        let consume = |span:&[u8],at:u64| -> (out:Result<WaveState,()>)
            requires at == base,crate::positional_read::interval(media,base,len,span),
            ensures out matches Ok(v) ==> span_state(origin@,s.0@.dom().difference(origin@.dom()).union(selected(p@)),v) && s.0@.submap_of(v.0@) &&
                forall|j:int| 0 <= j < p.len() ==> { let row = #[trigger] p@[j]; v.0@.contains_key(row.0) && media_record(media.image(),row,format.scheme,v.0@[row.0])
                && identified(identify,row.0,v.0@[row.0]) },
        { install_buffer(s,p,span,at,format,hash,identify,origin,Ghost(media.image())) };
        match crate::positional_read::with_span(media,base,len,consume) {
            Ok(v) => {
                proof {
                    let bytes = choose|bytes:&[u8]| crate::positional_read::interval(media,base,len,bytes) &&
                        #[trigger] consume.ensures((bytes,base),Ok(v));
                }
                Ok(v)
            },
            Err(_) => Err(()),
        }
    };
    assert forall|lo:int,hi:int,s:WaveState,p:&[ReadRow],n:u64| #[trigger] crate::indexed_frame::batch(ordered@,lo,hi,limit) &&
        #[trigger] crate::indexed_frame::dispatched(ordered@,lo,start,s,limit,visit) && p@ == ordered@.subrange(lo,hi) &&
        n as int == crate::indexed_frame::frame_end(ordered@[hi-1].1)-ordered@[lo].1.offset implies
        #[trigger] visit.requires((s,p,ordered@[lo].1.offset,n)) by {
        dispatched_wave(ordered@,lo,start,s,limit,visit);
        split_ids(ordered@,lo,hi);
        assert(s.0@.dom().difference(t@.dom()) =~= selected(ordered@.take(lo)));
    }
    match crate::indexed_frame::dispatch(&ordered,target,limit,start,visit) {
        Ok(v) => {
            proof { dispatched_wave(ordered@,ordered.len() as int,start,v,limit,visit); }
            assert(ordered@.take(ordered.len() as int) =~= ordered@);
            proof {
                r@.to_multiset_ensures();
                ordered@.to_multiset_ensures();
                assert forall|j:int| 0 <= j < r.len() implies media_record(media.image(),#[trigger] r@[j],format.scheme,v.0@[r@[j].0])
                    && identified(identify,r@[j].0,v.0@[r@[j].0]) by {
                    let row = r@[j];
                    assert(r@.contains(row));
                    assert(ordered@.to_multiset().count(row)>0);
                    assert(ordered@.contains(row));
                    let i = choose|i:int| 0 <= i < ordered.len() && ordered@[i]==row;
                    dispatched_record(ordered@,i,ordered.len() as int,start,v,limit,visit,media.image(),format.scheme,identify);
                }
            }
            Ok(v)
        },
        Err(_) => Err(()),
    }
}

#[verifier::rlimit(20)]
pub(crate) fn preload_closure<P:Ord,M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&crate::ObjectRecord)->[u8;32]+Copy>(
    index:&BTreeMap<crate::ObjectId,crate::ArenaLocation>,history:&BTreeMap<P,(RootState,u64)>,media:&M,target:u64,format:crate::indexed_frame::Format,hash:H,identify:I,candidate:BTreeMap<P,RootState>) -> (out:Option<(BTreeMap<P,RootState>,WaveState)>)
    requires btree_map_inv(&candidate),btree_map_inv(index),btree_map_inv(history),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        obeys_cmp::<crate::ObjectId>(),obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Some((roots,(table,known))) ==> btree_map_inv(&roots) && btree_map_inv(&table) && roots@.dom() == history@.dom() &&
        (forall|p:P| #[trigger] history@.contains_key(p) ==> roots@[p] == history@[p].0) && known@ == table@.dom() && known@.subset_of(index@.dom()) &&
        (forall|k:crate::ObjectId| #[trigger] known@.contains(k) ==> exists|p:P,s:Set<crate::ObjectId>|
            history@.contains_key(p) && #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,s) && s.contains(k)) &&
        crate::journal_preload::closed_on(table@,table@.dom()) &&
        backed_by_arena(media.image(),index@,format.scheme,table@) && identified_by(table@,identify) &&
        (forall|p:P| #[trigger] history@.contains_key(p) ==> exists|s:Set<crate::ObjectId>|
            #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,s) && s.subset_of(known@)),
{
    use crate::journal_preload::{preload,closed_on,selected,wave,outgoing,Error};
    let roots = crate::journal_closure::commits(history);
    let read = |t:PreloadTable,r:&[ReadRow]| -> (out:Result<(PreloadTable,PendingIds),()>)
        requires btree_map_inv(&t), t@.dom().disjoint(selected(r@)),r@.map(|_,row:ReadRow|row.0).no_duplicates(),
        ensures out matches Ok((u,n)) ==> btree_map_inv(&u) && vstd::std_specs::btree::btree_set_inv(&n) &&
            wave(t@,selected(r@),u@,n@) &&
            forall|j:int| 0 <= j < r.len() ==> media_record(media.image(),#[trigger] r@[j],format.scheme,u@[r@[j].0])
                && identified(identify,r@[j].0,u@[r@[j].0]),
    {
        read_arena_batch(t,r,media,target,format,hash,identify)
    };
    match preload(index,roots,read) {
        Ok(table) => {
            assert(table@.dom().union(Set::empty()) =~= table@.dom());
            assert(crate::journal_preload::covered(roots@,table@,Set::empty()));
            assert forall|k:crate::ObjectId| table@.contains_key(k) implies
                #[trigger] media_record(media.image(),(k,index@[k]),format.scheme,table@[k])
                && identified(identify,k,table@[k]) by {
                assert(crate::journal_preload::read_record((k,index@[k]),table@[k],read));
                let (prior,batch,after,next,j) = choose|prior:PreloadTable,batch:&[ReadRow],after:PreloadTable,next:PendingIds,j:int|
                    0 <= j < batch.len() && #[trigger] batch@[j] == (k,index@[k]) && after@.contains_key(k) && after@[k]==table@[k] &&
                    #[trigger] read.ensures((prior,batch),Ok((after,next)));
                assert(media_record(media.image(),batch@[j],format.scheme,after@[k]));
            }
            assert forall|p:P| #[trigger] history@.contains_key(p) implies table@.contains_key(history@[p].0.commit) by {};
            assert(roots@.subset_of(table@.dom()));
            assert(table@.dom().subset_of(index@.dom()));
            assert forall|k:crate::ObjectId| table@.contains_key(k) implies #[trigger] outgoing(table@,k).subset_of(table@.dom()) by {};
            assert forall|scope:Set<crate::ObjectId>| roots@.subset_of(scope) && #[trigger] closed_on(table@,scope)
                implies table@.dom().subset_of(scope) by {};
            match crate::journal_closure::validate(history,&table) {
                Ok(known) => { proof {
                    let graph = crate::closure_load::Preload(&table).edges();
                    assert forall|k:crate::ObjectId| #[trigger] roots@.contains(k) implies known@.contains(k) by {
                        let p = choose|p:P| history@.contains_key(p) && #[trigger] history@[p].0.commit == k;
                        let nodes = choose|nodes:Set<crate::ObjectId>|
                            #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,nodes) && nodes.subset_of(known@);
                        assert(nodes.contains(k));
                    }
                    assert forall|k:crate::ObjectId| table@.contains_key(k) && known@.contains(k) implies
                        #[trigger] outgoing(table@,k).subset_of(known@) by {
                        let (p,nodes) = choose|p:P,nodes:Set<crate::ObjectId>| history@.contains_key(p) &&
                            #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,nodes) && nodes.contains(k);
                        let whole = choose|s:Set<crate::ObjectId>| #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,s) && s.subset_of(known@);
                        assert(nodes.subset_of(whole));
                        assert(graph.contains_key(k) && graph[k]==outgoing(table@,k));
                        assert forall|child:crate::ObjectId| #[trigger] outgoing(table@,k).contains(child) implies known@.contains(child) by {
                            assert(graph[k].contains(child) && whole.contains(k));
                            assert(whole.contains(child));
                        }
                    }
                    assert(closed_on(table@,known@));
                    assert(roots@.subset_of(known@) && table@.dom().subset_of(known@));
                    assert forall|k:crate::ObjectId| #[trigger] known@.contains(k) implies
                        table@.contains_key(k) && media_record(media.image(),(k,index@[k]),format.scheme,table@[k]) by {
                        let (p,s) = choose|p:P,s:Set<crate::ObjectId>| history@.contains_key(p) &&
                            #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,s) && s.contains(k);
                    }
                    assert(known@ =~= table@.dom());
                }
                    let Some(projected) = crate::hosted_recovered_roots::project_recovered_roots(history,candidate) else {
                        assert(candidate@ != history@.map_values(|entry:(RootState,u64)| entry.0));
                        return None;
                    };
                    Some((projected,(table,known)))
                },
                Err(e) => {
                    assert(exists|p:P| history@.contains_key(p) &&
                        #[trigger] crate::journal_closure::refused(&table,history@[p].0.commit,history@[p].1,e));
                    None
                },
            }

        },
        Err(Error::Missing(id)) => { proof {
            assert(!index@.contains_key(id));
            assert(exists|t:Map<crate::ObjectId,crate::ObjectRecord>,f:Set<crate::ObjectId>|
                #[trigger] crate::journal_preload::pending_failure(roots@,index@,t,f) &&
                f.contains(id) && !t.contains_key(id) && (roots@.contains(id) ||
                    exists|parent:crate::ObjectId| t.contains_key(parent) && #[trigger] outgoing(t,parent).contains(id)));
        } None },
        Err(Error::Read(e)) => {
            assert(crate::journal_preload::read_failure(roots@,index@,read,e));
            assert(exists|t:PreloadTable,r:&[ReadRow]| r.len()>0 &&
                (forall|i:int| 0 <= i < r.len() ==> index@.contains_key(#[trigger] r@[i].0) &&
                    index@[r@[i].0] == r@[i].1) && #[trigger] read.ensures((t,r),Err(e)));
            None
        },
    }
}
}
