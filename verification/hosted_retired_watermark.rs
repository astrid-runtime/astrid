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
            recovered,sink,image,index,scheme,*system,graph.state,graph.component,folded);
        assert(commit==graph.selected.binding().2.commit);
    }
    read_watermark_from_retained_arena(recovered,graph,system,load,predecessor,totals,version,
        scheme,Ghost(image),Ghost(index),Ghost(rows),Ghost(expected))
}

}
