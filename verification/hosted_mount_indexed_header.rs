//! Load the cold mount projection from the recovered arena index.
use vstd::prelude::*;

use crate::hosted_mount_cold_header::{
    decode_cold_projection_head, retained_projection_chain, retained_projection_read,
    walk_retained_projection,
};

verus! {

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

/// A retained memo installed after recovery must name the component in the
/// recovered owner graph. This composes the indexed graph and handoff gates.
fn rebind_from_recovered_mount_graph<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,owner:u64,
    root:crate::RootState,version:crate::ObjectFormatVersion,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<crate::ObjectId,crate::ArenaLocation>,
    format:crate::indexed_frame::Format,hash:H,identify:I,
    table:&mut std::collections::BTreeMap<u64,crate::memo_projection::Projection<u64>>,
    projection:crate::memo_projection::Projection<u64>,
    tree:Option<crate::ObjectId>,certificate:u64,
    epoch:crate::memo_admission::MemoEpoch,current_epoch:crate::memo_admission::MemoEpoch,
    rechecked_root:Result<Option<crate::RootState>,u8>,
) -> (out:Option<crate::ObjectId>)
    where M:crate::positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32] + Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32] + Copy,
    requires recovered.roots@.get(owner) == Some(root),
        crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|record:&crate::ObjectRecord| #[trigger] identify.requires((record,)),
        vstd::std_specs::btree::btree_map_inv(old(table)),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(table)),
        final(table)@ == if out.is_some() { old(table)@.insert(owner,projection) } else { old(table)@ },
        out matches Some(state) ==> rechecked_root == Ok(Some(root))
            && projection.tree == tree && projection.boundary == Some(certificate)
            && projection.head.is_some()
            && recovered.records@.contains_key(root.commit) && recovered.records@.contains_key(state)
            && (crate::header_graph::state_edge(recovered.records@[root.commit]) matches Some(edge)
                && edge.fields() == (b"state"@,state,crate::ReferenceKind::Owns))
            && (crate::header_graph::kv_edge(recovered.records@[state]) matches Some(edge)
                && edge.fields() == (b"kv"@,projection.head.unwrap(),crate::ReferenceKind::Owns)),
{
    let (state,component) = read_indexed_mount_component(
        recovered,&owner,root,version,reader,index,format,hash,identify,
    ).ok()?;
    let accepted = crate::hosted_checkpoint_record::rebind_checkpoint_projection(
        table,owner,Ok(Some(root)),Ok(Some(component)),projection,tree,certificate,
        epoch,current_epoch,rechecked_root,
    );
    proof {
        if accepted {
            assert(projection.head == Some(component)) by {
                assert(Ok::<Option<crate::ObjectId>,u8>(Some(component)) == Ok(projection.head));
            }
            assert(crate::header_graph::state_edge(recovered.records@[root.commit]) matches Some(edge)
                && edge.fields() == (b"state"@,state,crate::ReferenceKind::Owns));
        }
    }
    if accepted { Some(state) } else { None }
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
    let indexed = |principal:&u64, address:crate::ObjectId|
        -> (out:Result<Option<std::sync::Arc<crate::ObjectRecord>>,()>)
        ensures out matches Ok(Some(record)) ==> recovered.records@.contains_key(address)
            && record.same_contents(&recovered.records@[address]),
    {
        if recovered.records.get(&address).is_none() {
            return Ok(None);
        }
        assert(index@.contains_key(address));
        crate::hosted_recovered_roots::cold_read_retained(
            recovered,reader,index,principal,address,format,hash,identify,
        ).map_err(|_| ())
    };
    let record = crate::header_graph::require_address(owner,id,indexed,
        |_:()| -> (out:()) ensures out == (), {()},
        |_:crate::ObjectId| -> (out:()) ensures out == (), {()},
    )?;
    assert(indexed.ensures((owner,id),Ok(Some(record))));
    Ok(record)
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

}
