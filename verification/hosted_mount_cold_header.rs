//! Bind cold mount header capture to the retained projection record.
use vstd::prelude::*;

verus! {
pub(super) struct ColdMountHeader<'a> {
    pub(super) root: crate::RootState,
    pub(super) component: crate::ObjectId,
    pub(super) tree: Option<crate::ObjectId>,
    pub(super) overlay: &'a crate::overlay::OverlayMap,
}

pub(super) open spec fn retained_projection_read<Check>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, version: crate::ObjectFormatVersion, check: Check,
    address: crate::ObjectId, head: crate::delta_chain::Head,
) -> bool
    where Check: Fn(&[u8]) -> Option<()> + Copy,
{
    recovered.records@.contains_key(address)
        && exists|record: crate::ObjectRecord| #[trigger] crate::projection_record::valid(
            &record,version,crate::projection_record::ROOT_LABEL,check,Ok(head))
            && record.same_contents(&recovered.records@[address])
}

pub(super) open spec fn retained_projection_chain<Check>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, version: crate::ObjectFormatVersion, check: Check,
    chain: crate::delta_chain::Chain, end: Option<crate::ObjectId>,
) -> bool
    where Check: Fn(&[u8]) -> Option<()> + Copy,
{
    &&& (forall|i: int| 0 <= i < chain.newest_first@.len() ==> {
        let row = #[trigger] chain.newest_first@[i];
        let previous = if i + 1 < chain.newest_first@.len() {
            Some(chain.newest_first@[i + 1].object)
        } else { end };
        retained_projection_read(recovered, version, check, row.object,
            crate::delta_chain::Head::Delta {
                previous, depth: row.depth, delta_bytes: row.delta_bytes,
                mutations: row.mutations, totals: row.totals,
            })
    })
    &&& match end {
        Some(address) => retained_projection_read(recovered, version, check,
            address, crate::delta_chain::Head::Checkpoint { tree: chain.tree, totals: chain.totals }),
        None => chain.tree.is_none() && crate::delta_chain::zero(chain.totals),
    }
}

fn decode_cold_projection_head<Check>(
    record: &crate::ObjectRecord, version: crate::ObjectFormatVersion, check: Check,
) -> (out: Result<crate::delta_chain::Head, String>)
    where Check: Fn(&[u8]) -> Option<()> + Copy,
    requires forall|key: &[u8]| #[trigger] check.requires((key,)),
    ensures out matches Ok(head) ==> crate::projection_record::valid(
        record, version, crate::projection_record::ROOT_LABEL, check, Ok(head)),
{
    crate::projection_record::decode(record, version, crate::projection_record::ROOT_LABEL, check)
        .map_err(|_| String::new())
}

#[verifier::rlimit(20)]
pub(super) fn walk_retained_projection<Check,Load>(
    component: crate::ObjectId, owner: &u64, version: crate::ObjectFormatVersion,
    malformed_header: String, check: Check, recovered: &crate::hosted_recovered_roots::Loaded<u64>, load: Load,
) -> (out: Result<(crate::delta_chain::Chain,Ghost<Option<crate::ObjectId>>), String>)
    where Check: Fn(&[u8]) -> Option<()> + Copy,
        Load: Fn(&u64,crate::ObjectId) -> Result<crate::delta_chain::Head,String>,
    requires
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|selected: &u64,address: crate::ObjectId| #[trigger] load.requires((selected,address)),
        forall|address: crate::ObjectId,head: crate::delta_chain::Head|
            #[trigger] load.ensures((owner,address),Ok(head)) ==>
                retained_projection_read(recovered,version,check,address,head),
    ensures
        out matches Ok((chain,witness)) ==>
            { let end = witness@;
            retained_projection_chain(recovered, version, check, chain, end)
            && (if chain.newest_first@.len() > 0 {
                chain.newest_first@[0].object == component
            } else { end == Some(component) }) },
        out matches Err(error) ==> error == malformed_header,
{
    let chain = match crate::delta_chain::walk(owner, component, load) {
        Ok(chain) => chain,
        Err(_) => return Err(malformed_header),
    };
    let ghost end = choose|end: Option<crate::ObjectId>|
        #[trigger] crate::delta_chain::complete(owner, component, chain, end, load);
    proof {
        assert forall|i: int| 0 <= i < chain.newest_first@.len() implies {
            let row = #[trigger] chain.newest_first@[i];
            let previous = if i + 1 < chain.newest_first@.len() {
                Some(chain.newest_first@[i + 1].object)
            } else { end };
            retained_projection_read(recovered, version, check, row.object,
                crate::delta_chain::Head::Delta {
                    previous, depth: row.depth, delta_bytes: row.delta_bytes,
                    mutations: row.mutations, totals: row.totals,
                })
        } by {
            crate::delta_chain::at(owner, component, chain.newest_first@, end, load, i);
        }
        if chain.newest_first@.len() > 0 {
            crate::delta_chain::at(owner, component, chain.newest_first@, end, load, 0);
        } else {
            crate::delta_chain::empty_end(owner, component, chain.newest_first@, end, load);
        }
        assert(retained_projection_chain(recovered, version, check, chain, end));
    }
    Ok((chain,Ghost(end)))
}

/// Recompute checkpoint totals from retained pages before admitting replay.
pub(super) fn measure_retained_checkpoint<F,Chunk,Load>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, tree: Option<crate::ObjectId>,
    version: crate::ObjectFormatVersion, chunked: crate::ObjectFormatVersion,
    validate: F, chunk: Chunk, load: Load,
) -> (out: Result<crate::projection_recovery::Measured<(),()>, ()>)
    where F: Fn(&[u8]) -> Result<(), ()> + Copy,
        Chunk: Fn(crate::ObjectId,u64,&crate::ObjectRecord) -> Result<Vec<u8>, ()> + Copy,
        Load: Fn(crate::ObjectId) -> Result<std::sync::Arc<crate::ObjectRecord>, ()> + Copy,
    requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|address: &[u8]| #[trigger] validate.requires((address,)),
        forall|id: crate::ObjectId,n: u64,r: &crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
        forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
        forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
            #[trigger] load.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                && record.same_contents(&recovered.records@[id]),
    ensures out matches Ok(measured) ==> measured.root == tree
        && (tree.is_none() ==> crate::delta_chain::zero(measured.totals)),
{
    use crate::{checkpoint_descent, checkpoint_summary, checkpoint_totals::NodeTotals};
    let page = |_: (), id: crate::ObjectId|
        -> (out: Result<((),checkpoint_descent::Loaded), ()>)
        requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|address: &[u8]| #[trigger] validate.requires((address,)),
            forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
            forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
                #[trigger] load.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                    && record.same_contents(&recovered.records@[id]),
    {
        Ok(((),read_retained_checkpoint_page(recovered,id,version,validate,load)?))
    };
    let check = |slot: &crate::checkpoint_value::ValueSlot| -> (out: Result<(), ()>)
        requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|id: crate::ObjectId,n: u64,r: &crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
    {
        resolve_retained_checkpoint_slot(recovered,slot,version,chunked,chunk,load)?;
        Ok(())
    };
    let totals = if let Some(root) = tree {
        let summary = checkpoint_summary::validate_checkpoint((),root,page,check,
            |_: crate::ObjectId, _: checkpoint_summary::PageValidationError<()>| ())
            .map_err(|_| ())?;
        summary.totals
    } else {
        NodeTotals { entries: 0, logical_bytes: 0, quota_bytes: 0 }
    };
    Ok(crate::projection_recovery::Measured { root: tree, totals, boundary: (), validation: () })
}

/// Build the cold projection with the storage replay engine and the same batch
/// applicator used by native header recovery.
pub(super) fn replay_cold_mount_projection<F,Chunk,Load>(
    owner: &u64, component: crate::ObjectId, chain: crate::delta_chain::Chain,
    recovered: &crate::hosted_recovered_roots::Loaded<u64>,
    version: crate::ObjectFormatVersion, chunked: crate::ObjectFormatVersion,
    validate: F, chunk: Chunk, load: Load,
) -> (out: Result<(crate::memo_projection::Projection<()>,()),crate::projection_recovery::Error<()>>)
    where
        F: Fn(&[u8]) -> Result<(), ()> + Copy,
        Chunk: Fn(crate::ObjectId,u64,&crate::ObjectRecord) -> Result<Vec<u8>, ()> + Copy,
        Load: Fn(crate::ObjectId) -> Result<std::sync::Arc<crate::ObjectRecord>, ()> + Copy,
    requires
        vstd::std_specs::btree::btree_map_inv(&recovered.records),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|address: &[u8]| #[trigger] validate.requires((address,)),
        forall|id: crate::ObjectId,n: u64,r: &crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
        forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
        forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
            #[trigger] load.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                && record.same_contents(&recovered.records@[id]),
    ensures out matches Ok((projection,_)) ==>
        projection.head == Some(component)
        && projection.tree == chain.tree
        && projection.overlay.ordered_snapshot()
        && forall|key: Seq<u8>| #[trigger] projection.overlay.presence(key) ==
            crate::projection_recovery::after_chain(chain.newest_first@,chain.newest_first@.len() as nat,key),
{
    let lookup = |_: (), tree: Option<crate::ObjectId>, key: &Vec<u8>|
        -> (out: Result<((),Option<Vec<u8>>), ()>)
        requires
            vstd::std_specs::btree::btree_map_inv(&recovered.records),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|address: &[u8]| #[trigger] validate.requires((address,)),
            forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
            forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
                #[trigger] load.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                    && record.same_contents(&recovered.records@[id]),
            forall|id: crate::ObjectId,n: u64,r: &crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
    {
        let bytes = read_retained_checkpoint_bytes(recovered,tree,key.as_slice(),version,chunked,validate,chunk,load)?;
        Ok(((),bytes))
    };
    let value = |_: (), slot: &crate::checkpoint_value::ValueSlot| -> (out: Result<((),Vec<u8>), ()>)
        requires
            vstd::std_specs::btree::btree_map_inv(&recovered.records),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|id: crate::ObjectId,n: u64,r: &crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
    {
        let bytes = resolve_retained_checkpoint_slot(recovered,slot,version,chunked,chunk,load)?;
        Ok(((),bytes))
    };
    let apply = |state: ((),crate::overlay::OverlayMap), tree: Option<crate::ObjectId>,
                 id: crate::ObjectId, rows: &Vec<crate::delta_mutation::Mutation>,
                 totals: crate::checkpoint_totals::NodeTotals|
        -> (out: Result<(((),crate::overlay::OverlayMap),crate::checkpoint_totals::NodeTotals),()>)
        requires state.1.ordered_snapshot(),
            forall|t: Option<crate::ObjectId>,key: &Vec<u8>| #[trigger] lookup.requires(((),t,key)),
            forall|v: &crate::checkpoint_value::ValueSlot| #[trigger] value.requires(((),v)),
        ensures out matches Ok(((next,overlay),measured)) ==> overlay.ordered_snapshot()
            && (forall|key: Seq<u8>| #[trigger] overlay.presence(key) ==
                crate::overlay_batch::after_rows(rows@,rows@.len() as nat,key,state.1.presence(key))),
    {
        crate::projection_recovery::apply_recovered_batch(state,tree,id,rows,totals,lookup,value,
            &|_: crate::ObjectId, _: crate::delta_totals::ApplyError<()>| ())
    };
    let measure = |_: &u64, tree: Option<crate::ObjectId>|
        -> (out: Result<crate::projection_recovery::Measured<(),()>, ()>)
        requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|address: &[u8]| #[trigger] validate.requires((address,)),
            forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
            forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
                #[trigger] load.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                    && record.same_contents(&recovered.records@[id]),
            forall|id: crate::ObjectId,n: u64,r: &crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
    {
        measure_retained_checkpoint(recovered,tree,version,chunked,validate,chunk,load)
    };
    crate::projection_recovery::replay_chain(owner,component,chain,measure,|_: &u64| (),apply)
}

pub(super) fn retain_replayed_projection<T,E>(result: Result<T,E>, replay_error: String)
    -> (out: Result<T,String>)
    ensures match result {
        Ok(projection) => out == Ok(projection),
        Err(_) => out == Err(replay_error),
    },
{
    match result {
        Ok(projection) => Ok(projection),
        Err(_) => Err(replay_error),
    }
}

pub(super) fn capture_replayed_mount_header<'a,B>(
    root: crate::RootState, component: crate::ObjectId,
    projection: &'a crate::memo_projection::Projection<B>,
) -> (out: ColdMountHeader<'a>)
    requires projection.head == Some(component),
    ensures out.root == root, out.component == component, out.tree == projection.tree,
        out.overlay == &projection.overlay,
{
    ColdMountHeader { root, component, tree: projection.tree, overlay: &projection.overlay }
}

pub(super) open spec fn retained_page_decode<F>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, id: crate::ObjectId,
    node: crate::checkpoint_page::Node<crate::ObjectId,crate::checkpoint_totals::NodeTotals,crate::checkpoint_value::ValueSlot>,
    validate: F,
) -> bool where F: Fn(&[u8]) -> Result<(), ()> + Copy {
    exists|record: crate::ObjectRecord| #[trigger] crate::checkpoint_record::parsed(&record,node,validate)
        && record.same_contents(&recovered.records@[id])
}

/// Decode the exact retained page selected by validation or descent.
fn read_retained_checkpoint_page<F,Load>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, id: crate::ObjectId,
    version: crate::ObjectFormatVersion, validate: F, load: Load,
) -> (out: Result<crate::checkpoint_descent::Loaded, ()>)
    where F: Fn(&[u8]) -> Result<(), ()> + Copy,
        Load: Fn(crate::ObjectId) -> Result<std::sync::Arc<crate::ObjectRecord>, ()> + Copy,
    requires forall|address: &[u8]| #[trigger] validate.requires((address,)),
        load.requires((id,)),
        forall|address: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
            #[trigger] load.ensures((address,),Ok(record)) ==> recovered.records@.contains_key(address)
                && record.same_contents(&recovered.records@[address]),
    ensures out matches Ok(page) ==> recovered.records@.contains_key(id)
        && page.object == id
        && recovered.records@[id].contents().1 == version.number()
        && retained_page_decode(recovered,id,page.node,validate),
{
    let record = load(id)?;
    let page = crate::checkpoint_record::read(id,&record,version,validate).map_err(|_| ())?;
    assert(record.same_contents(&recovered.records@[id]));
    Ok(page)
}

pub(super) fn read_retained_checkpoint_slot<F,Load>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, tree: Option<crate::ObjectId>,
    key: &[u8], version: crate::ObjectFormatVersion, validate: F, load: Load,
) -> (out: Result<Option<crate::checkpoint_value::ValueSlot>, ()>)
    where F: Fn(&[u8]) -> Result<(), ()> + Copy,
        Load: Fn(crate::ObjectId) -> Result<std::sync::Arc<crate::ObjectRecord>, ()> + Copy,
    requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|address: &[u8]| #[trigger] validate.requires((address,)),
        forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
        forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
            #[trigger] load.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                && record.same_contents(&recovered.records@[id]),
    ensures tree.is_none() ==> out == Ok(None),
        tree.is_some() ==> (out matches Ok(slot) ==>
            exists|id: crate::ObjectId, page: crate::checkpoint_descent::Loaded,
                rows: Vec<crate::checkpoint_entries::Row>|
                #[trigger] crate::checkpoint_descent::slot(rows@, key@, slot)
                && recovered.records@.contains_key(id)
                && page.object == id
                && #[trigger] retained_page_decode(recovered,id,page.node,validate)
                && page.node.contents() == crate::checkpoint_walk::Contents::Leaf(rows)),
{
    use crate::checkpoint_descent as descent;
    let read = |_: (), id: crate::ObjectId| -> (out: Result<((),descent::Loaded), ()>)
        requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|address: &[u8]| #[trigger] validate.requires((address,)),
            forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
            forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
                #[trigger] load.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                    && record.same_contents(&recovered.records@[id]),
        ensures out matches Ok((_,page)) ==> recovered.records@.contains_key(id)
            && page.object == id
            && retained_page_decode(recovered,id,page.node,validate),
    {
        let page = read_retained_checkpoint_page(recovered,id,version,validate,load)?;
        Ok(((),page))
    };
    let (_,slot) = descent::lookup_with_state((),tree,key,read).map_err(|_| ())?;
    proof {
        if let Some(root) = tree {
            use crate::checkpoint_walk::Contents;
            let (path, at, rows) = choose|path: Seq<descent::Hop<()>>, at: ((),descent::Address),
                rows: Vec<crate::checkpoint_entries::Row>|
                #![trigger descent::reached(path,(),root,at,key@,read),
                    descent::accepted(at,(),Contents::Leaf(rows),read)]
                descent::reached(path,(),root,at,key@,read)
                && descent::accepted(at,(),Contents::Leaf(rows),read)
                && descent::slot(rows@,key@,slot);
            let id = descent::id(at.1);
            let page = choose|page: descent::Loaded|
                #[trigger] read.ensures(((),id),Ok(((),page)))
                && crate::checkpoint_page::agrees(at.1,page)
                && page.node.contents() == Contents::Leaf(rows);
            assert(exists|at: crate::ObjectId, leaf: descent::Loaded, actual: Vec<crate::checkpoint_entries::Row>|
                #[trigger] descent::slot(actual@,key@,slot)
                && recovered.records@.contains_key(at) && leaf.object == at
                && #[trigger] retained_page_decode(recovered,at,leaf.node,validate)
                && leaf.node.contents() == Contents::Leaf(actual)) by {
                assert(recovered.records@.contains_key(id) && page.object == id);
            }
        }
    }
    Ok(slot)
}

/// Resolve the owning edges through a loader tied to the retained records.
fn read_mount_component_with<Load>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, owner: &u64,
    root: crate::RootState, version: crate::ObjectFormatVersion, load: Load,
) -> (out: Result<(crate::ObjectId, crate::ObjectId), ()>)
    where Load: Fn(&u64,crate::ObjectId) -> Result<std::sync::Arc<crate::ObjectRecord>, ()>,
    requires
        forall|id: crate::ObjectId| #[trigger] load.requires((owner,id)),
        forall|id: crate::ObjectId, record: std::sync::Arc<crate::ObjectRecord>|
            #[trigger] load.ensures((owner,id),Ok(record)) ==> recovered.records@.contains_key(id)
                && record.same_contents(&recovered.records@[id]),
    ensures out matches Ok((state, component)) ==> {
        &&& recovered.records@.contains_key(root.commit)
        &&& recovered.records@.contains_key(state)
        &&& crate::header_graph::state_edge(recovered.records@[root.commit]) matches Some(edge)
            && edge.fields() == (b"state"@,state,crate::ReferenceKind::Owns)
        &&& crate::header_graph::kv_edge(recovered.records@[state]) matches Some(edge)
            && edge.fields() == (b"kv"@,component,crate::ReferenceKind::Owns)
    },
{
    use crate::header_graph::{self, KV, STATE};
    use crate::hosted_kv_root_publication::same_selected_reference;
    let (graph, component) = header_graph::read_kv(owner,root,version,load).map_err(|_| ())?;
    let component = component.ok_or(())?;
    proof {
        assert(load.ensures((owner,root.commit),Ok(graph.commit)));
        assert(load.ensures((owner,graph.state_id),Ok(graph.state)));
        same_selected_reference(graph.commit.contents().3, recovered.records@[root.commit].contents().3,
            STATE@, 0, graph.commit.contents().3.len() as int);
        same_selected_reference(graph.state.contents().3, recovered.records@[graph.state_id].contents().3,
            KV@, 0, graph.state.contents().3.len() as int);
        assert(header_graph::state_edge(recovered.records@[root.commit]) matches Some(edge)
            && edge.fields() == (STATE@,graph.state_id,crate::ReferenceKind::Owns));
        assert(header_graph::kv_edge(recovered.records@[graph.state_id]) matches Some(edge)
            && edge.fields() == (KV@,component,crate::ReferenceKind::Owns));
    }
    Ok((graph.state_id,component))
}

pub(super) fn read_indexed_mount_record<M,H,I>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, owner: &u64, id: crate::ObjectId,
    reader: &crate::read_admission::Reader<M>, index: &std::collections::BTreeMap<crate::ObjectId,crate::ArenaLocation>,
    format: crate::indexed_frame::Format, hash: H, identify: I,
) -> (out: Result<std::sync::Arc<crate::ObjectRecord>, ()>)
    where M: crate::positional_read::Media,
        H: Fn([u8;8],u64,&[u8]) -> [u8;32] + Copy,
        I: Fn(&crate::ObjectRecord) -> [u8;32] + Copy,
    requires
        crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(record) ==> recovered.records@.contains_key(id)
        && record.same_contents(&recovered.records@[id]),
{
    recovered.records.get(&id).ok_or(())?;
    assert(index@.contains_key(id));
    crate::hosted_recovered_roots::cold_read_retained(recovered,reader,index,owner,id,format,hash,identify)
        .map_err(|_| ())?.ok_or(())
}

/// Resolve the mount component using the cold generation-checked arena reader.
pub(super) fn read_indexed_mount_component<M,H,I>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, owner: &u64,
    root: crate::RootState, version: crate::ObjectFormatVersion,
    reader: &crate::read_admission::Reader<M>, index: &std::collections::BTreeMap<crate::ObjectId,crate::ArenaLocation>,
    format: crate::indexed_frame::Format, hash: H, identify: I,
) -> (out: Result<(crate::ObjectId, crate::ObjectId), ()>)
    where M: crate::positional_read::Media,
        H: Fn([u8;8],u64,&[u8]) -> [u8;32] + Copy,
        I: Fn(&crate::ObjectRecord) -> [u8;32] + Copy,
    requires
        crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok((state, component)) ==> {
        &&& recovered.records@.contains_key(root.commit)
        &&& recovered.records@.contains_key(state)
        &&& crate::header_graph::state_edge(recovered.records@[root.commit]) matches Some(edge)
            && edge.fields() == (b"state"@,state,crate::ReferenceKind::Owns)
        &&& crate::header_graph::kv_edge(recovered.records@[state]) matches Some(edge)
            && edge.fields() == (b"kv"@,component,crate::ReferenceKind::Owns)
    },
{
    let load = |selected: &u64, id: crate::ObjectId|
        -> (out: Result<std::sync::Arc<crate::ObjectRecord>, ()>)
        requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
            vstd::std_specs::btree::btree_map_inv(index),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
            forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        ensures out matches Ok(record) ==> recovered.records@.contains_key(id)
            && record.same_contents(&recovered.records@[id]),
    {
        read_indexed_mount_record(recovered,selected,id,reader,index,format,hash,identify)
    };
    read_mount_component_with(recovered,owner,root,version,load)
}

pub(super) fn walk_indexed_mount_projection<M,H,I,Check>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, owner: &u64,
    component: crate::ObjectId, version: crate::ObjectFormatVersion, check: Check, malformed_header: String,
    reader: &crate::read_admission::Reader<M>, index: &std::collections::BTreeMap<crate::ObjectId,crate::ArenaLocation>,
    format: crate::indexed_frame::Format, hash: H, identify: I,
) -> (out: Result<(crate::delta_chain::Chain,Ghost<Option<crate::ObjectId>>), String>)
    where M: crate::positional_read::Media,
        H: Fn([u8;8],u64,&[u8]) -> [u8;32] + Copy,
        I: Fn(&crate::ObjectRecord) -> [u8;32] + Copy,
        Check: Fn(&[u8]) -> Option<()> + Copy,
    requires
        crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
    ensures out matches Ok((chain,witness)) ==> {
        let end = witness@;
        retained_projection_chain(recovered,version,check,chain,end)
            && (if chain.newest_first@.len() > 0 { chain.newest_first@[0].object == component }
                else { end == Some(component) })
    },
    out matches Err(error) ==> error == malformed_header,
{
    let load = |selected: &u64, address: crate::ObjectId|
        -> (out: Result<crate::delta_chain::Head, String>)
        requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
            vstd::std_specs::btree::btree_map_inv(index),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
            forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
            forall|key: &[u8]| #[trigger] check.requires((key,)),
        ensures out matches Ok(head) ==> retained_projection_read(recovered,version,check,address,head),
    {
        let record = read_indexed_mount_record(recovered,selected,address,reader,index,format,hash,identify)
            .map_err(|_| String::new())?;
        let head = decode_cold_projection_head(&record,version,check)?;
        assert(retained_projection_read(recovered,version,check,address,head));
        Ok(head)
    };
    walk_retained_projection(component,owner,version,malformed_header,check,recovered,load)
}

proof fn copy_retains_contents(
    copy: &crate::ObjectRecord, loaded: &crate::ObjectRecord, retained: &crate::ObjectRecord,
)
    requires copy.same_contents(loaded), loaded.same_contents(retained),
    ensures copy.same_contents(retained),
{
    let a = copy.contents().3;
    let b = loaded.contents().3;
    let c = retained.contents().3;
    assert forall|i:int| 0 <= i < a.len() implies
        (#[trigger] a[i]).fields() == (#[trigger] c[i]).fields() by {
        assert(a[i].fields() == b[i].fields());
        assert(b[i].fields() == c[i].fields());
    }
}

fn retained_record_batch<Provider>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, ids: Vec<crate::ObjectId>, provider: Provider,
) -> (out: Result<Vec<Option<crate::ObjectRecord>>, ()>)
    where Provider: Fn(crate::ObjectId) -> Result<std::sync::Arc<crate::ObjectRecord>, ()> + Copy,
    requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|id: crate::ObjectId| #[trigger] provider.requires((id,)),
        forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
            #[trigger] provider.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                && record.same_contents(&recovered.records@[id]),
    ensures out matches Ok(rows) ==> rows.len() == ids.len()
        && forall|i: int| 0 <= i < ids.len() ==> (#[trigger] rows@[i]).is_some()
            && rows@[i].unwrap().same_contents(&recovered.records@[ids@[i]]),

{
    let mut rows = Vec::<Option<crate::ObjectRecord>>::with_capacity(ids.len());
    let mut i = 0;
    while i < ids.len()
        invariant i <= ids.len(), rows.len() == i,
            forall|id: crate::ObjectId| #[trigger] provider.requires((id,)),
            forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
                #[trigger] provider.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                    && record.same_contents(&recovered.records@[id]),
            forall|j: int| 0 <= j < i ==> (#[trigger] rows@[j]).is_some()
                && rows@[j].unwrap().same_contents(&recovered.records@[ids@[j]]),
        decreases ids.len() - i,
    {
        let id = ids[i];
        let loaded = provider(id)?;
        let record = loaded.owned_record();
        assert(provider.ensures((id,),Ok(loaded)));
        proof { copy_retains_contents(&record,&loaded,&recovered.records@[id]); }
        rows.push(Some(record));
        i += 1;
    }
    Ok(rows)
}

pub(super) open spec fn retained_chunk_bytes(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, wrapper: &crate::ObjectRecord,
    length: u64, maximum: u32, bytes: Vec<u8>,
) -> bool {
    let source: spec_fn(crate::ObjectId) -> crate::ObjectRecord = |id| recovered.records@[id];
    exists|file: crate::ObjectId, visit: crate::child_range::Visit, root: crate::ObjectRecord, depth: u32|
        #![trigger recovered.records@[file],
            crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,
                root,(0u64,length),source)]
    {
        &&& crate::spill_record::file_target(wrapper,length,maximum) == Ok(file)
        &&& recovered.records@.contains_key(file)
        &&& recovered.records@[file].contents().3.len() == 1
        &&& recovered.records@[file].contents().3[0].fields() ==
            (crate::file_wire::CONTENT@,visit.object,crate::ReferenceKind::Owns)
        &&& recovered.records@.contains_key(visit.object)
        &&& root.same_contents(&recovered.records@[visit.object])
        &&& visit.base == 0 && visit.length == length
        &&& bytes@ == crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,
            root,(0u64,length),source)
    }
}

/// Reconstruct a spilled value against the same recovered map as its wrapper.
pub(super) fn read_retained_chunked_value<Provider>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, wrapper: &crate::ObjectRecord,
    length: u64, maximum: u32, file_version: crate::ObjectFormatVersion, provider: Provider,
) -> (out: Result<Vec<u8>, ()>)
    where Provider: Fn(crate::ObjectId) -> Result<std::sync::Arc<crate::ObjectRecord>, ()> + Copy,
    requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|id: crate::ObjectId| #[trigger] provider.requires((id,)),
        forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
            #[trigger] provider.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                && record.same_contents(&recovered.records@[id]),
    ensures out matches Ok(bytes) ==> retained_chunk_bytes(recovered,wrapper,length,maximum,bytes),
{
    let load = |id: crate::ObjectId| -> (out: Result<Option<crate::ObjectRecord>,u8>)
        requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|id: crate::ObjectId| #[trigger] provider.requires((id,)),
            forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
                #[trigger] provider.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                    && record.same_contents(&recovered.records@[id]),
        ensures out matches Ok(Some(record)) ==> recovered.records@.contains_key(id)
            && record.same_contents(&recovered.records@[id]),
    {
        let record = provider(id).map_err(|_| 0u8)?;
        let copy = record.owned_record();
        assert(provider.ensures((id,),Ok(record)));
        proof { copy_retains_contents(&copy,&record,&recovered.records@[id]); }
        Ok(Some(copy))
    };
    let read = |ids: Vec<crate::ObjectId>| -> (out: Result<Vec<Option<crate::ObjectRecord>>,u8>)
        requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|id: crate::ObjectId| #[trigger] provider.requires((id,)),
            forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
                #[trigger] provider.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                    && record.same_contents(&recovered.records@[id]),
        ensures out matches Ok(rows) ==> rows.len() == ids.len()
            && forall|i: int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some() ==>
                rows@[i].unwrap().same_contents(&recovered.records@[ids@[i]]),
    { retained_record_batch(recovered,ids,provider).map_err(|_| 0u8) };
    let bytes = crate::hosted_audit_replay::recovery_row::reconstruct_chunked_slot(
        wrapper,length,maximum,file_version,load,read,0,Ghost(|id| recovered.records@[id]),
    ).map_err(|_| ())?;
    proof {
        let source = |id: crate::ObjectId| recovered.records@[id];
        let (file,descriptor,visit,root,depth) = choose|
            file: crate::ObjectId, descriptor: crate::ObjectRecord, visit: crate::child_range::Visit,
            root: crate::ObjectRecord, depth: u32|
            #![trigger load.ensures((file,),Ok(Some(descriptor))),
                crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),source)]
            crate::spill_record::file_target(wrapper,length,maximum) == Ok(file)
            && load.ensures((file,),Ok(Some(descriptor)))
            && descriptor.contents().3.len() == 1
            && descriptor.contents().3[0].fields() ==
                (crate::file_wire::CONTENT@,visit.object,crate::ReferenceKind::Owns)
            && load.ensures((visit.object,),Ok(Some(root)))
            && visit.base == 0 && visit.length == length
            && bytes@ == crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),source);
        assert(root.same_contents(&recovered.records@[visit.object]));
        assert(retained_chunk_bytes(recovered,wrapper,length,maximum,bytes));
    }
    Ok(bytes)
}

pub(super) open spec fn retained_slot_bytes<Chunk>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>,
    slot: crate::checkpoint_value::ValueSlot, plain: crate::ObjectFormatVersion,
    chunked: crate::ObjectFormatVersion, chunk: Chunk, bytes: Vec<u8>,
) -> bool
    where Chunk: FnOnce(crate::ObjectId,u64,&crate::ObjectRecord) -> Result<Vec<u8>, ()>,
{
    match slot {
        crate::checkpoint_value::ValueSlot::Inline(data) => bytes@ == data@,
        crate::checkpoint_value::ValueSlot::Spilled { object, length } => {
            &&& recovered.records@.contains_key(object)
            &&& if recovered.records@[object].contents().1 == chunked.number() {
                exists|record: crate::ObjectRecord| #[trigger] chunk.ensures((object,length,&record),Ok(bytes))
                    && record.same_contents(&recovered.records@[object])
            } else {
                crate::spill_record::valid_payload(&recovered.records@[object],plain,length)
                    && bytes@ == recovered.records@[object].contents().2
            }
        },
    }
}

/// Resolve the selected checkpoint slot through the production value decoder.
pub(super) fn resolve_retained_checkpoint_slot<Chunk,Provider>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>,
    slot: &crate::checkpoint_value::ValueSlot, plain: crate::ObjectFormatVersion,
    chunked: crate::ObjectFormatVersion, chunk: Chunk, provider: Provider,
) -> (out: Result<Vec<u8>, ()>)
    where Chunk: FnOnce(crate::ObjectId,u64,&crate::ObjectRecord) -> Result<Vec<u8>, ()>,
        Provider: Fn(crate::ObjectId) -> Result<std::sync::Arc<crate::ObjectRecord>, ()> + Copy,
    requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|id: crate::ObjectId,n: u64,r: &crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
        forall|id: crate::ObjectId| #[trigger] provider.requires((id,)),
        forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
            #[trigger] provider.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                && record.same_contents(&recovered.records@[id]),
    ensures out matches Ok(bytes) ==>
        retained_slot_bytes(recovered,*slot,plain,chunked,chunk,bytes),
{
    let load = |id: crate::ObjectId| -> (out: Result<crate::ObjectRecord, ()>)
        requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|id: crate::ObjectId| #[trigger] provider.requires((id,)),
            forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
                #[trigger] provider.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                    && record.same_contents(&recovered.records@[id]),
        ensures out matches Ok(record) ==> recovered.records@.contains_key(id)
            && record.same_contents(&recovered.records@[id]),
    {
        let record = provider(id)?;
        let copy = record.owned_record();
        assert(provider.ensures((id,),Ok(record)));
        proof { copy_retains_contents(&copy,&record,&recovered.records@[id]); }
        Ok(copy)
    };
    let bytes = crate::spill_record::resolve(slot,plain,chunked,load,chunk).map_err(|_| ())?;
    proof {
        if let crate::checkpoint_value::ValueSlot::Spilled { object, length } = *slot {
            let record = choose|r: crate::ObjectRecord| #[trigger] load.ensures((object,),Ok(r)) &&
                if r.contents().1 == chunked.number() {chunk.ensures((object,length,&r),Ok(bytes))}
                else {crate::spill_record::valid_payload(&r,plain,length) && bytes@ == r.contents().2};
            assert(record.same_contents(&recovered.records@[object]));
        }
    }
    Ok(bytes)
}

pub(super) open spec fn retained_checkpoint_bytes<F,Chunk>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, key: Seq<u8>,
    version: crate::ObjectFormatVersion, chunked: crate::ObjectFormatVersion,
    validate: F, chunk: Chunk, bytes: Vec<u8>,
) -> bool
    where F: Fn(&[u8]) -> Result<(), ()> + Copy,
        Chunk: FnOnce(crate::ObjectId,u64,&crate::ObjectRecord) -> Result<Vec<u8>, ()>,
{
    exists|id: crate::ObjectId, page: crate::checkpoint_descent::Loaded,
        rows: Vec<crate::checkpoint_entries::Row>, slot: crate::checkpoint_value::ValueSlot|
        #[trigger] crate::checkpoint_descent::slot(rows@,key,Some(slot))
        && recovered.records@.contains_key(id) && page.object == id
        && #[trigger] retained_page_decode(recovered,id,page.node,validate)
        && page.node.contents() == crate::checkpoint_walk::Contents::Leaf(rows)
        && retained_slot_bytes(recovered,slot,version,chunked,chunk,bytes)
}

/// Retained leaf and value provenance independent of the decoder closure type.
pub(super) open spec fn retained_checkpoint_value<F>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, key: Seq<u8>,
    version: crate::ObjectFormatVersion, chunked: crate::ObjectFormatVersion,
    validate: F, maximum: u32, bytes: Vec<u8>,
) -> bool
    where F: Fn(&[u8]) -> Result<(), ()> + Copy,
{
    exists|id: crate::ObjectId, page: crate::checkpoint_descent::Loaded,
        rows: Vec<crate::checkpoint_entries::Row>, slot: crate::checkpoint_value::ValueSlot|
        #[trigger] crate::checkpoint_descent::slot(rows@,key,Some(slot))
        && recovered.records@.contains_key(id) && page.object == id
        && #[trigger] retained_page_decode(recovered,id,page.node,validate)
        && page.node.contents() == crate::checkpoint_walk::Contents::Leaf(rows)
        && match slot {
            crate::checkpoint_value::ValueSlot::Inline(data) => bytes@ == data@,
            crate::checkpoint_value::ValueSlot::Spilled { object, length } => {
                &&& recovered.records@.contains_key(object)
                &&& if recovered.records@[object].contents().1 == chunked.number() {
                    exists|wrapper: crate::ObjectRecord|
                        #[trigger] retained_chunk_bytes(recovered,&wrapper,length,maximum,bytes)
                        && wrapper.same_contents(&recovered.records@[object])
                } else {
                    crate::spill_record::valid_payload(&recovered.records@[object],version,length)
                        && bytes@ == recovered.records@[object].contents().2
                }
            },
        }
}

pub(super) proof fn forget_chunk_adapter<F,Chunk>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, key: Seq<u8>,
    version: crate::ObjectFormatVersion, chunked: crate::ObjectFormatVersion,
    validate: F, chunk: Chunk, maximum: u32, bytes: Vec<u8>,
)
    where F: Fn(&[u8]) -> Result<(), ()> + Copy,
        Chunk: FnOnce(crate::ObjectId,u64,&crate::ObjectRecord) -> Result<Vec<u8>, ()>,
    requires retained_checkpoint_bytes(recovered,key,version,chunked,validate,chunk,bytes),
        forall|id: crate::ObjectId,length: u64,record: &crate::ObjectRecord,value: Vec<u8>|
            #[trigger] chunk.ensures((id,length,record),Ok(value)) ==>
                retained_chunk_bytes(recovered,record,length,maximum,value),
    ensures retained_checkpoint_value(recovered,key,version,chunked,validate,maximum,bytes),
{
}

pub(super) fn read_retained_checkpoint_bytes<F,Chunk,Load>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, tree: Option<crate::ObjectId>,
    key: &[u8], version: crate::ObjectFormatVersion, chunked: crate::ObjectFormatVersion,
    validate: F, chunk: Chunk, load: Load,
) -> (out: Result<Option<Vec<u8>>, ()>)
    where F: Fn(&[u8]) -> Result<(), ()> + Copy,
        Chunk: FnOnce(crate::ObjectId,u64,&crate::ObjectRecord) -> Result<Vec<u8>, ()>,
        Load: Fn(crate::ObjectId) -> Result<std::sync::Arc<crate::ObjectRecord>, ()> + Copy,
    requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|address: &[u8]| #[trigger] validate.requires((address,)),
        forall|id: crate::ObjectId,n: u64,r: &crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
        forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
        forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
            #[trigger] load.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                && record.same_contents(&recovered.records@[id]),
    ensures tree.is_none() ==> out == Ok(None),
        out matches Ok(Some(bytes)) ==> tree.is_some()
            && retained_checkpoint_bytes(recovered,key@,version,chunked,validate,chunk,bytes),
{
    let slot = read_retained_checkpoint_slot(recovered,tree,key,version,validate,load)?;
    let Some(value) = slot else { return Ok(None); };
    let bytes = resolve_retained_checkpoint_slot(recovered,&value,version,chunked,chunk,load)?;
    proof {
        assert(tree.is_some());
        assert(retained_checkpoint_bytes(recovered,key@,version,chunked,validate,chunk,bytes));
    }
    Ok(Some(bytes))
}

pub(super) fn read_cold_projected_watermark<'a,F,Chunk,Load>(
    header: &'a ColdMountHeader<'a>, key: &[u8],
    recovered: &crate::hosted_recovered_roots::Loaded<u64>,
    version: crate::ObjectFormatVersion, chunked: crate::ObjectFormatVersion,
    validate: F, chunk: Chunk, load: Load, checkpoint_error: String,
) -> (out: Result<Option<Vec<u8>>, String>)
    where F: Fn(&[u8]) -> Result<(), ()> + Copy,
        Chunk: FnOnce(crate::ObjectId,u64,&crate::ObjectRecord) -> Result<Vec<u8>, ()>,
        Load: Fn(crate::ObjectId) -> Result<std::sync::Arc<crate::ObjectRecord>, ()> + Copy,
    requires
        key@ == crate::hosted_mount_generation::mount_watermark_address(),
        vstd::std_specs::btree::btree_map_inv(&recovered.records),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|address: &[u8]| #[trigger] validate.requires((address,)),
        forall|id: crate::ObjectId,n: u64,r: &crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
        forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
        forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
            #[trigger] load.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                && record.same_contents(&recovered.records@[id]),
    ensures match header.overlay.value_at(key@) {
        Some(None) => out == Ok(None),
        Some(Some(value)) => out matches Ok(Some(bytes)) && bytes@ == value@,
        None => {
            &&& (header.tree.is_none() ==> out == Ok(None))
            &&& (out matches Ok(Some(bytes)) ==> header.tree.is_some()
                && retained_checkpoint_bytes(recovered,key@,version,chunked,validate,chunk,bytes))
        },
    },
{
    let select_overlay = |captured: &'a ColdMountHeader<'a>| -> (rows: &'a crate::overlay::OverlayMap)
        requires captured == header,
        ensures rows == header.overlay,
    { captured.overlay };
    let checkpoint = |captured: &'a ColdMountHeader<'a>, address: &[u8]|
        -> (out: Result<Option<Vec<u8>>, String>)
        requires captured == header, address@ == crate::hosted_mount_generation::mount_watermark_address(),
            vstd::std_specs::btree::btree_map_inv(&recovered.records),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|address: &[u8]| #[trigger] validate.requires((address,)),
            forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
            forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
                #[trigger] load.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                    && record.same_contents(&recovered.records@[id]),
            forall|id: crate::ObjectId,n: u64,r: &crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
        ensures captured.tree.is_none() ==> out == Ok(None),
            out matches Ok(Some(bytes)) ==> captured.tree.is_some()
                && retained_checkpoint_bytes(recovered,address@,version,chunked,validate,chunk,bytes),
    {
        match read_retained_checkpoint_bytes(recovered, captured.tree, address, version, chunked, validate, chunk, load) {
            Ok(row) => Ok(row),
            Err(()) => Err(checkpoint_error),
        }
    };
    let observed = crate::related_selection::read_captured_projection(
        header, key, select_overlay, checkpoint,
    );
    proof {
        let rows = choose|rows: &'a crate::overlay::OverlayMap|
            #[trigger] select_overlay.ensures((header,), rows)
            && match rows.value_at(key@) {
                None => checkpoint.ensures((header, key), observed),
                Some(None) => observed == Ok(None),
                Some(Some(value)) => observed matches Ok(Some(bytes)) && bytes@ == value@,
            };
        assert(rows == header.overlay);
    }
    observed
}

/// The native point-read helper pairs the watermark with its captured root.
pub(super) fn observe_cold_mount_watermark<'a,F,Chunk,Load>(
    header: &'a ColdMountHeader<'a>, key: &[u8],
    recovered: &crate::hosted_recovered_roots::Loaded<u64>,
    version: crate::ObjectFormatVersion, chunked: crate::ObjectFormatVersion,
    validate: F, chunk: Chunk, load: Load, checkpoint_error: String,
) -> (out: Result<(Option<crate::RootState>,Option<Vec<u8>>),String>)
    where F: Fn(&[u8]) -> Result<(), ()> + Copy,
        Chunk: FnOnce(crate::ObjectId,u64,&crate::ObjectRecord) -> Result<Vec<u8>, ()>,
        Load: Fn(crate::ObjectId) -> Result<std::sync::Arc<crate::ObjectRecord>, ()> + Copy,
    requires key@ == crate::hosted_mount_generation::mount_watermark_address(),
        vstd::std_specs::btree::btree_map_inv(&recovered.records),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|address: &[u8]| #[trigger] validate.requires((address,)),
        forall|id: crate::ObjectId,n: u64,r: &crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
        forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
        forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
            #[trigger] load.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                && record.same_contents(&recovered.records@[id]),
    ensures out matches Ok((root,row)) ==> root == Some(header.root)
        && match header.overlay.value_at(key@) {
            Some(None) => row.is_none(),
            Some(Some(value)) => row matches Some(bytes) && bytes@ == value@,
            None => (header.tree.is_none() ==> row.is_none())
                && (row matches Some(bytes) ==> header.tree.is_some()
                    && retained_checkpoint_bytes(recovered,key@,version,chunked,validate,chunk,bytes)),
        },
{
    let root = |captured: &&ColdMountHeader<'a>| -> (out: Option<crate::RootState>)
        ensures out == Some(captured.root),
    { Some(captured.root) };
    let read = |captured: &&'a ColdMountHeader<'a>, address: &[u8]|
        -> (out: Result<Option<Vec<u8>>,String>)
        requires address@ == key@,
            vstd::std_specs::btree::btree_map_inv(&recovered.records),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|key: &[u8]| #[trigger] validate.requires((key,)),
            forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
            forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
                #[trigger] load.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                    && record.same_contents(&recovered.records@[id]),
            forall|id: crate::ObjectId,n: u64,r: &crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
        ensures out matches Ok(row) ==> match captured.overlay.value_at(address@) {
            Some(None) => row.is_none(),
            Some(Some(value)) => row matches Some(bytes) && bytes@ == value@,
            None => (captured.tree.is_none() ==> row.is_none())
                && (row matches Some(bytes) ==> captured.tree.is_some()
                    && retained_checkpoint_bytes(recovered,address@,version,chunked,validate,chunk,bytes)),
        },
    {
        read_cold_projected_watermark(*captured,address,recovered,version,chunked,validate,chunk,load,checkpoint_error)
    };
    let observed = crate::hot_lookup::observe_point(&header,key,root,read);
    observed
}


/// Check owner capture before reading the replayed startup watermark.
pub(super) fn read_captured_cold_mount_watermark<'a,F,Chunk,Load>(
    system: u64, header: &'a ColdMountHeader<'a>, key: &[u8],
    recovered: &crate::hosted_recovered_roots::Loaded<u64>,
    version: crate::ObjectFormatVersion, chunked: crate::ObjectFormatVersion,
    validate: F, chunk: Chunk, load: Load, checkpoint_error: String, missing_root: String,
) -> (out: Result<(Option<crate::RootState>,Option<Vec<u8>>),String>)
    where F: Fn(&[u8]) -> Result<(), ()> + Copy,
        Chunk: FnOnce(crate::ObjectId,u64,&crate::ObjectRecord) -> Result<Vec<u8>, ()>,
        Load: Fn(crate::ObjectId) -> Result<std::sync::Arc<crate::ObjectRecord>, ()> + Copy,
    requires key@ == crate::hosted_mount_generation::mount_watermark_address(),
        vstd::std_specs::btree::btree_map_inv(&recovered.records),
        vstd::std_specs::btree::btree_map_inv(&recovered.roots),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        recovered.roots@.contains_key(system) ==> recovered.roots@[system] == header.root,
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|address: &[u8]| #[trigger] validate.requires((address,)),
        forall|id: crate::ObjectId,n: u64,r: &crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
        forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
        forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
            #[trigger] load.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                && record.same_contents(&recovered.records@[id]),
    ensures !recovered.roots@.contains_key(system) ==> out == Err(missing_root),
        out matches Ok((root,row)) ==> recovered.roots@.contains_key(system)
        && root == Some(recovered.roots@[system]) && root == Some(header.root)
        && match header.overlay.value_at(key@) {
            Some(None) => row.is_none(),
            Some(Some(value)) => row matches Some(bytes) && bytes@ == value@,
            None => (header.tree.is_none() ==> row.is_none())
                && (row matches Some(bytes) ==> header.tree.is_some()
                    && retained_checkpoint_bytes(recovered,key@,version,chunked,validate,chunk,bytes)),
        },
{
    let capture = |owner: u64| -> (out: Result<&'a ColdMountHeader<'a>,String>)
        requires owner == system,
            vstd::std_specs::btree::btree_map_inv(&recovered.roots),
            vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        ensures out matches Ok(captured) ==> captured == header && recovered.roots@.contains_key(owner),
            out matches Err(error) ==> error == missing_root,
    {
        recovered.roots.get(&owner).ok_or(missing_root)?;
        Ok(header)
    };
    let root = |captured: &&ColdMountHeader<'a>| -> (out: Option<crate::RootState>)
        ensures out == Some(captured.root),
    { Some(captured.root) };
    let read = |captured: &&'a ColdMountHeader<'a>, address: &[u8]|
        -> (out: Result<Option<Vec<u8>>,String>)
        requires *captured == header, address@ == key@,
            vstd::std_specs::btree::btree_map_inv(&recovered.records),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|key: &[u8]| #[trigger] validate.requires((key,)),
            forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
            forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
                #[trigger] load.ensures((id,),Ok(record)) ==> recovered.records@.contains_key(id)
                    && record.same_contents(&recovered.records@[id]),
            forall|id: crate::ObjectId,n: u64,r: &crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
        ensures out matches Ok(row) ==> match captured.overlay.value_at(address@) {
            Some(None) => row.is_none(),
            Some(Some(value)) => row matches Some(bytes) && bytes@ == value@,
            None => (captured.tree.is_none() ==> row.is_none())
                && (row matches Some(bytes) ==> captured.tree.is_some()
                    && retained_checkpoint_bytes(recovered,address@,version,chunked,validate,chunk,bytes)),
        },
    {
        read_cold_projected_watermark(*captured,address,recovered,version,chunked,validate,chunk,load,checkpoint_error)
    };
    let observed = crate::hot_lookup::read_captured_point(system,key,capture,root,read);
    proof {
        if let Ok((selected,row)) = &observed {
            let witness = choose|captured: &&'a ColdMountHeader<'a>|
                #[trigger] capture.ensures((system,),Ok(*captured))
                && root.ensures((captured,),*selected)
                && read.ensures((captured,key),Ok(*row));
            assert(*witness == header);
        }
    }
    observed
}



}
