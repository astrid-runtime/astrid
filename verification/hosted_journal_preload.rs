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
    let resources=stateful_batch::ColdResources {scratch:Vec::new(),reads:crate::indexed_frame::PreparedReads::open(Vec::new())};
    let (_,wave)=stateful_batch::read_arena_batch(resources,t,r,media,target,format,hash,identify)?;
    Ok(wave)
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
    let resources=stateful_batch::ColdResources {scratch:Vec::new(),reads:crate::indexed_frame::PreparedReads::open(Vec::new())};
    let (_,roots,wave)=stateful_batch::preload_closure(resources,index,history,media,target,format,hash,identify,candidate)?;
    Some((roots,wave))
}
}
