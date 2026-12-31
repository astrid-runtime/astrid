//! Bind cold mount watermark reads to the System closure retained at WAL retirement.
use super::*;

verus! {

fn read_retired_system_watermark<P:Ord,S:crate::group_frontier::ResizeWal,Load>(
    recovered:&crate::hosted_recovered_roots::Loaded<P>,graph:&Graph<P>,sink:&S,
    system:&P,load:Load,predecessor:&crate::delta_writer::DeltaPredecessor,
    totals:crate::checkpoint_totals::NodeTotals,version:ObjectFormatVersion,scheme:crate::root_wire::Scheme,
    Ghost(image):Ghost<Seq<u8>>,Ghost(index):Ghost<Map<ObjectId,crate::ArenaLocation>>,
    Ghost(folded):Ghost<Map<P,RootState>>,Ghost(rows):Ghost<Seq<crate::delta_mutation::Mutation>>,
    Ghost(expected):Ghost<Seq<u8>>,namespace:u64,minimum:u64,
) -> (out:Result<(u64,u64),()>)
    where Load:Fn(&P,ObjectId)->Result<std::sync::Arc<ObjectRecord>,()>+Copy,
    requires
        sink.stable_image()==Seq::<u8>::empty(),
        sink.canonical_stable().get(crate::recovery_barrier::Target::Arena)==Some(image),
        sink.canonical_stable().contains_key(crate::recovery_barrier::Target::Roots),
        recovered.journal@==Some((sink.roots_target(),
            sink.canonical_stable()[crate::recovery_barrier::Target::Roots])),
        crate::hosted_recovered_roots::retained(recovered,image,index,scheme),
        obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        recovered.history@.map_values(|entry:(RootState,u64)|entry.0)==folded,
        folded.contains_key(*system),
        graph.selected.binding().2==folded[*system],
        graph.links(*system,graph.selected.binding().1,graph.records@[graph.component],version),
        graph.records@.dom().subset_of(recovered.records@.dom()),
        forall|id:ObjectId| #[trigger] graph.records@.contains_key(id) ==>
            recovered.records@[id]==graph.records@[id],
        forall|id:ObjectId| #[trigger] load.requires((system,id)),
        forall|id:ObjectId,r:std::sync::Arc<ObjectRecord>|
            graph.records@.contains_key(id) && #[trigger] load.ensures((system,id),Ok(r))
            ==> crate::hosted_journal_history::media_record(image,(id,index[id]),scheme,*r),
        crate::delta_writer::encodes(graph.records@[graph.component],version,
            predecessor.head,predecessor.depth,predecessor.bytes,rows,totals),
        rows.len()==1,rows[0].key@==crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(value))
            && value@==expected && expected.len()==16,
        crate::mount_watermark_codec::decoded_mount_watermark(expected)
            matches Some((ns,sequence)) && ns==namespace && sequence>=minimum,
    ensures out matches Ok((ns,sequence)) ==> ns==namespace && sequence>=minimum
        && crate::mount_watermark_codec::decoded_mount_watermark(expected)==Some((ns,sequence))
        && index.contains_key(folded[*system].commit) && index.contains_key(graph.component)
        && exists|record:std::sync::Arc<ObjectRecord>|
            #[trigger] load.ensures((system,graph.component),Ok(record))
            && crate::hosted_journal_history::media_record(
                image,(graph.component,index[graph.component]),scheme,*record),
{
    proof {
        assert(recovered.history@.contains_key(*system));
        assert(graph.records@.contains_key(graph.component));
        assert(graph.records@.contains_key(graph.state));
        assert(graph.records@.contains_key(folded[*system].commit));
        assert(recovered.records@[folded[*system].commit]==graph.records@[folded[*system].commit]);
        assert(recovered.records@[graph.state]==graph.records@[graph.state]);
        assert(header_graph::STATE@ =~= b"state"@);
        assert(header_graph::KV@ =~= b"kv"@);
        let commit=crate::hosted_recovered_roots::retired_system_kv_chain(
            recovered,sink,image,index,scheme,*system,graph.state,graph.component,folded,
            sink.canonical_stable()[crate::recovery_barrier::Target::Roots],sink.resizes().len());
        assert(commit==graph.selected.binding().2.commit);
    }
    let (_, watermark) = read_watermark_from_retained_arena(
        recovered,graph,system,load,predecessor,totals,version,
        scheme,Ghost(image),Ghost(index),Ghost(rows),Ghost(expected))?;
    Ok(watermark)
}

/// A watermark can occupy any row in a measured delta. The selected
/// wire interval must be the one produced by the delta writer.
fn read_packed_watermark_row(
    component:&ObjectRecord,predecessor:&crate::delta_writer::DeltaPredecessor,
    totals:crate::checkpoint_totals::NodeTotals,version:ObjectFormatVersion,
    at:usize,ordinal:usize,Ghost(rows):Ghost<Seq<crate::delta_mutation::Mutation>>,
    Ghost(expected):Ghost<Seq<u8>>,
) -> (out:Result<(u64,u64),()>)
    requires
        crate::delta_writer::encodes(*component,version,predecessor.head,
            predecessor.depth,predecessor.bytes,rows,totals),
        ordinal<rows.len(),
        at as int==37+crate::delta_writer::body_prefix(rows,ordinal as nat).len(),
        rows[ordinal as int].key@==crate::hosted_mount_generation::mount_watermark_address(),
        rows[ordinal as int].value matches Some(crate::checkpoint_value::ValueSlot::Inline(value))
            && value@==expected && expected.len()==16,
    ensures out.is_ok() ==> out.ok()==crate::mount_watermark_codec::decoded_mount_watermark(expected),
{
    use crate::{checkpoint_key_field,checkpoint_value::ValueSlot,delta_mutation,storage_words};
    let bytes=component.canonical_bytes();
    let refs=component.references();
    let ghost wire=rows[ordinal as int];
    let ghost address=crate::hosted_mount_generation::mount_watermark_address();
    let ghost width=address.len() as int;
    let ghost tag=at as int+4+width;
    proof {
        packed_delta_interval(rows,ordinal as nat,rows.len() as nat);
        let body=crate::delta_writer::body_prefix(rows,rows.len() as nat);
        let charge=crate::delta_batch::usage(rows,rows.len() as nat).0;
        let header=crate::delta_header::Header {
            depth:(predecessor.depth+1) as u64,delta_bytes:(predecessor.bytes+charge) as u64,
            entries:totals.entries,quota_bytes:totals.quota_bytes,count:rows.len() as u32,
        };
        opaque_delta_header_length(header);
        let prefix=seq![crate::projection_record::DELTA]+header.wire();
        assert(prefix.len()==37);
        assert(bytes@ =~= prefix+body);
        let start=crate::delta_writer::body_prefix(rows,ordinal as nat).len() as int;
        translate_packed_interval(prefix,body,start,wire.payload());
        assert(bytes@.subrange(at as int,at as int+wire.payload().len())==wire.payload());
        assert(wire.payload().subrange(4,4+width) =~= address);
        assert(bytes@.subrange(at as int+4,tag) =~= wire.payload().subrange(4,4+width));
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(bytes@.subrange(at as int,at as int+4) =~= storage_words::word32(width as u32));
        checkpoint_key_field::encoded_length(bytes@,at as int,width as u32);
        assert(bytes@.subrange(at as int+4,tag) =~= address);
        let value=wire.value.unwrap()->Inline_0;
        let payload=wire.payload();
        let ending=seq![delta_mutation::INLINE]+vstd::bytes::spec_u64_to_le_bytes(16)+expected;
        let key=storage_words::word32(width as u32)+address;
        assert(value@==expected);
        assert(payload =~= key+ending);
        assert(key.len()==4+width);
        assert(payload.len()==width+29);
        assert(bytes@.subrange(tag,tag+25) =~= payload.subrange(key.len() as int,payload.len() as int));
        assert(payload.subrange(key.len() as int,payload.len() as int) =~= ending);
        inline_watermark_fields(bytes@,tag,expected);
    }
    let mut cursor=at;
    let row=delta_mutation::Mutation::decode(bytes,&mut cursor,refs,ordinal,
        |_:&[u8]| -> (out:Option<()>) ensures out.is_none() { None },
    ).map_err(|_| ())?;
    assert(row.key@==address);
    assert(row.value matches Some(ValueSlot::Inline(value)) && value@==expected);
    let Some(ValueSlot::Inline(value))=row.value else {return Err(());};
    crate::mount_watermark_codec::read_mount_watermark_bytes(value.as_slice()).ok_or(())
}

proof fn inline_watermark_fields(bytes:Seq<u8>,tag:int,value:Seq<u8>)
    requires 0<=tag && tag+25<=bytes.len(),value.len()==16,
        bytes.subrange(tag,tag+25)==seq![crate::delta_mutation::INLINE]
            +vstd::bytes::spec_u64_to_le_bytes(16)+value,
    ensures bytes[tag]==crate::delta_mutation::INLINE,
        bytes.subrange(tag+1,tag+9)==vstd::bytes::spec_u64_to_le_bytes(16),
        bytes.subrange(tag+9,tag+25)==value,
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    let raw=bytes.subrange(tag,tag+25);
    assert(raw[0]==bytes[tag]);
    assert(bytes.subrange(tag+1,tag+9) =~= raw.subrange(1,9));
    assert(bytes.subrange(tag+9,tag+25) =~= raw.subrange(9,25));
}

proof fn opaque_delta_header_length(header:crate::delta_header::Header)
    ensures header.wire().len()==36,
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert(crate::storage_words::word32(header.count).len()==4);
}

proof fn translate_packed_interval(prefix:Seq<u8>,body:Seq<u8>,start:int,selected:Seq<u8>)
    requires 0<=start && start+selected.len()<=body.len(),body.subrange(start,start+selected.len())==selected,
    ensures (prefix+body).subrange(prefix.len() as int+start,
        prefix.len() as int+start+selected.len())==selected,
{
    assert((prefix+body).subrange(prefix.len() as int+start,
        prefix.len() as int+start+selected.len()) =~= body.subrange(start,start+selected.len()));
}

proof fn packed_delta_interval(rows:Seq<crate::delta_mutation::Mutation>,ordinal:nat,n:nat)
    requires ordinal<n<=rows.len(),
    ensures ({
        let before=crate::delta_writer::body_prefix(rows,ordinal).len() as int;
        let body=crate::delta_writer::body_prefix(rows,n);
        let selected=rows[ordinal as int].payload();
        &&& before+selected.len()<=body.len()
        &&& body.subrange(before,before+selected.len())==selected
    }),
    decreases n-ordinal,
{
    let before=crate::delta_writer::body_prefix(rows,ordinal).len() as int;
    let selected=rows[ordinal as int].payload();
    let prior=crate::delta_writer::body_prefix(rows,(n-1) as nat);
    let body=crate::delta_writer::body_prefix(rows,n);
    assert(body==prior+rows[n-1].payload());
    if n>ordinal+1 {
        packed_delta_interval(rows,ordinal,(n-1) as nat);
        assert(body.subrange(before,before+selected.len()) =~= prior.subrange(before,before+selected.len()));
    } else {
        assert(prior.len()==before);
        assert(body.subrange(before,body.len() as int) =~= selected);
    }
}

/// Fold all newer deltas that never touch the watermark address, then
/// use the same overlay-first point read as the native tree context.
fn read_inherited_checkpoint_watermark<C,E,L,V,Read>(
    chain:&crate::delta_chain::Chain,overlay:&crate::overlay::OverlayMap,
    key:&[u8],lookup:L,value:V,read_checkpoint:Read,
    Ghost(history):Ghost<Seq<crate::delta_replay::Cursor<(C,crate::overlay::OverlayMap)>>>,
    Ghost(expected):Ghost<Seq<u8>>,
) -> (out:Result<(u64,u64),()>)
    where L:Fn(C,Option<ObjectId>,&Vec<u8>)->Result<(C,Option<Vec<u8>>),E>,
        V:Fn(C,&crate::checkpoint_value::ValueSlot)->Result<(C,Vec<u8>),E>,
        Read:FnOnce(&[u8])->Result<Option<Vec<u8>>,E>,
    requires
        key@==crate::hosted_mount_generation::mount_watermark_address(),
        history.len()==chain.newest_first.len()+1,history[0].state.1.is_empty_snapshot(),
        history.last().state.1==*overlay,
        forall|i:int| 0<=i<history.len()-1 ==> {
            let before=#[trigger] history[i];
            let after=history[i+1];
            let row=chain.newest_first@[chain.newest_first.len()-1-i];
            before.state.1.recovered_batch((before.state.0,before.totals),chain.tree,
                row.object,row.mutations@,lookup,value,(after.state.0,after.state.1,after.totals))
        },
        forall|i:int,j:int| 0<=i<chain.newest_first.len()
            && 0<=j<chain.newest_first@[i].mutations.len()
            ==> (#[trigger] chain.newest_first@[i].mutations@[j]).key@!=key@,
        read_checkpoint.requires((key,)),
        forall|bytes:Vec<u8>| #[trigger] read_checkpoint.ensures((key,),Ok(Some(bytes)))
            ==> bytes@==expected,
    ensures out matches Ok(value) ==> crate::mount_watermark_codec::decoded_mount_watermark(expected)==Some(value)
        && overlay.value_at(key@).is_none()
        && exists|bytes:Vec<u8>| #[trigger] read_checkpoint.ensures((key,),Ok(Some(bytes))) && bytes@==expected,
{
    proof {
        inherit_overlay_value(chain,history,lookup,value,(history.len()-1) as nat,key@);
        assert(history.last().state.1.value_at(key@)==history[0].state.1.value_at(key@));
        assert(history[0].state.1.value_at(key@).is_none());
    }
    let bytes=crate::related_selection::read_projected(overlay,key,read_checkpoint)
        .map_err(|_| ())?.ok_or(())?;
    crate::mount_watermark_codec::read_mount_watermark_bytes(bytes.as_slice()).ok_or(())
}

proof fn inherit_overlay_value<C,E,L,V>(
    chain:&crate::delta_chain::Chain,
    history:Seq<crate::delta_replay::Cursor<(C,crate::overlay::OverlayMap)>>,
    lookup:L,value:V,n:nat,key:Seq<u8>,
)
    where L:Fn(C,Option<ObjectId>,&Vec<u8>)->Result<(C,Option<Vec<u8>>),E>,
        V:Fn(C,&crate::checkpoint_value::ValueSlot)->Result<(C,Vec<u8>),E>,
    requires
        n<history.len()==chain.newest_first.len()+1,
        forall|i:int| 0<=i<history.len()-1 ==> {
            let before=#[trigger] history[i];
            let after=history[i+1];
            let row=chain.newest_first@[chain.newest_first.len()-1-i];
            before.state.1.recovered_batch((before.state.0,before.totals),chain.tree,
                row.object,row.mutations@,lookup,value,(after.state.0,after.state.1,after.totals))
        },
        forall|i:int,j:int| 0<=i<chain.newest_first.len()
            && 0<=j<chain.newest_first@[i].mutations.len()
            ==> (#[trigger] chain.newest_first@[i].mutations@[j]).key@!=key,
    ensures history[n as int].state.1.value_at(key)==history[0].state.1.value_at(key),
    decreases n,
{
    if n==0 {return;}
    let i=(n-1) as nat;
    inherit_overlay_value(chain,history,lookup,value,i,key);
    let before=history[i as int];
    let after=history[n as int];
    let ordinal=chain.newest_first.len()-n;
    let row=chain.newest_first@[ordinal];
    assert(before.state.1.recovered_batch((before.state.0,before.totals),chain.tree,
        row.object,row.mutations@,lookup,value,(after.state.0,after.state.1,after.totals)));
    assert forall|j:int| 0<=j<row.mutations.len() implies (#[trigger] row.mutations@[j]).key@!=key by {
        assert(row.mutations@[j]==chain.newest_first@[ordinal].mutations@[j]);
    }
    before.state.1.preserves_untouched_value((before.state.0,before.totals),chain.tree,
        row.object,row.mutations@,lookup,value,(after.state.0,after.state.1,after.totals),key);
}

/// An untouched delta chain falls through to a physical leaf of the
/// retained checkpoint. The leaf supplies the exact bytes to the decoder.
fn read_inherited_retained_watermark<P:Ord,C,E,K,L,V,Load,Validate>(
    recovered:&crate::hosted_recovered_roots::Loaded<P>,system:&P,
    chain:&crate::delta_chain::Chain,overlay:&crate::overlay::OverlayMap,
    root:ObjectId,leaf:ObjectId,key:&[u8],version:ObjectFormatVersion,scheme:crate::root_wire::Scheme,
    lookup:L,value:V,load:Load,validate:Validate,
    Ghost(history):Ghost<Seq<crate::delta_replay::Cursor<(C,crate::overlay::OverlayMap)>>>,
    Ghost(image):Ghost<Seq<u8>>,Ghost(index):Ghost<Map<ObjectId,crate::ArenaLocation>>,
    Ghost(rows):Ghost<Seq<crate::checkpoint_entries::Row>>,
    namespace:u64,minimum:u64,
) -> (out:Result<(u64,u64),()>)
    where L:Fn(C,Option<ObjectId>,&Vec<u8>)->Result<(C,Option<Vec<u8>>),E>,
        V:Fn(C,&crate::checkpoint_value::ValueSlot)->Result<(C,Vec<u8>),E>,
        Load:Fn(&P,ObjectId)->Result<ObjectRecord,E>+Copy,Validate:Fn(&[u8])->Result<(),K>+Copy,
    requires
        chain.tree==Some(root),
        crate::hosted_recovered_roots::retained(recovered,image,index,scheme),
        key@==crate::hosted_mount_generation::mount_watermark_address(),
        history.len()==chain.newest_first.len()+1,history[0].state.1.is_empty_snapshot(),
        history.last().state.1==*overlay,
        forall|i:int| 0<=i<history.len()-1 ==> {
            let before=#[trigger] history[i];
            let after=history[i+1];
            let row=chain.newest_first@[chain.newest_first.len()-1-i];
            before.state.1.recovered_batch((before.state.0,before.totals),chain.tree,
                row.object,row.mutations@,lookup,value,(after.state.0,after.state.1,after.totals))
        },
        forall|i:int,j:int| 0<=i<chain.newest_first.len()
            && 0<=j<chain.newest_first@[i].mutations.len()
            ==> (#[trigger] chain.newest_first@[i].mutations@[j]).key@!=key@,
        forall|p:&P,id:ObjectId| #[trigger] load.requires((p,id)),
        forall|key:&[u8]| #[trigger] validate.requires((key,)),
        forall|p:&P,id:ObjectId,r:ObjectRecord|
            #[trigger] load.ensures((p,id),Ok(r)) ==> recovered.records@.contains_key(id)
            && crate::hosted_journal_history::media_record(image,(id,index[id]),scheme,r),
        forall|r:ObjectRecord|
            #[trigger] crate::hosted_checkpoint_cold_slot::retained_page(recovered,image,index,scheme,leaf,r)
            && r.contents().0==crate::ObjectKind::KvLeaf ==>
                crate::checkpoint_leaf_record::encoded(r,version,rows)
                && crate::hosted_checkpoint_cold_slot::contains_watermark(rows,namespace,minimum),
    ensures out matches Ok((ns,sequence)) ==> ns==namespace && sequence>=minimum
        && overlay.value_at(key@).is_none()
        && (exists|record:ObjectRecord| #[trigger] load.ensures((system,leaf),Ok(record))
            && crate::hosted_checkpoint_cold_slot::retained_page(recovered,image,index,scheme,leaf,record)),
{
    proof {
        inherit_overlay_value(chain,history,lookup,value,(history.len()-1) as nat,key@);
        assert(history.last().state.1.value_at(key@)==history[0].state.1.value_at(key@));
        assert(history[0].state.1.value_at(key@).is_none());
    }
    let ghost stable=&image;
    let ghost locations=&index;
    let ghost source=&rows;
    let read=|address:&[u8]| -> (selected:Result<Option<Vec<u8>>,()>)
        requires address@==crate::hosted_mount_generation::mount_watermark_address(),
        ensures selected matches Ok(Some(bytes)) ==>
            crate::mount_watermark_codec::decoded_mount_watermark(bytes@) matches Some((ns,sequence))
                && ns==namespace && sequence>=minimum
            && (exists|record:ObjectRecord| #[trigger] load.ensures((system,leaf),Ok(record))
                && crate::hosted_checkpoint_cold_slot::retained_page(
                    recovered,*stable,*locations,scheme,leaf,record)),
    {
        let bytes=crate::hosted_checkpoint_cold_slot::read_retained_mount_bytes(
            recovered,system,root,leaf,address,version,scheme,load,validate,
            Ghost(stable),Ghost(locations),Ghost(source),namespace,minimum)?;
        Ok(Some(bytes))
    };
    let bytes=crate::related_selection::read_projected(overlay,key,&read)?.ok_or(())?;
    assert(read.ensures((key,),Ok(Some(bytes))));
    crate::mount_watermark_codec::read_mount_watermark_bytes(bytes.as_slice()).ok_or(())
}

}
