//! Leaf byte provenance across staged, pending, indexed, and warmed records.
use crate::{ObjectFormatVersion, ObjectId, ObjectRecord, child_range, chunk_range};
use super::{append_chunk_siblings, append_siblings, contribution, load_bound_visits, sibling_bytes, sibling_extent};
use vstd::prelude::*;

#[path = "hosted_indexed_neighbor.rs"]
mod indexed_neighbor;

mod projection {
    use super::*;
    verus! {
/// Decode the exact record supplied by the addressed audit graph reader.
fn captured_projection_head<F,L>(id:ObjectId,owner:&u64,version:ObjectFormatVersion,
    check:F,load:L,source:Ghost<spec_fn(u64,ObjectId,ObjectRecord)->bool>)
    -> (out:Result<crate::delta_chain::Head,u8>)
    where F:Fn(&[u8])->Option<u8>+Copy,
        L:Fn(&u64,ObjectId)->Result<std::sync::Arc<ObjectRecord>,u8>,
    requires load.requires((owner,id)),
        forall|r:std::sync::Arc<ObjectRecord>| #[trigger] load.ensures((owner,id),Ok(r)) ==>
            (source@)(*owner,id,*r),
        forall|key:&[u8]| #[trigger] check.requires((key,)),
    ensures out matches Ok(head) ==>
        crate::hosted_audit_replay::recovery_row::admitted_projection_record(owner,id,version,check,head,source@),
{
    match crate::projection_record::read_at(owner,id,version,crate::projection_record::ROOT_LABEL,load,check) {
        Ok(head) => {
            proof {
                let record = choose|r:std::sync::Arc<ObjectRecord>| #[trigger] load.ensures((owner,id),Ok(r))
                    && crate::projection_record::valid(&*r,version,crate::projection_record::ROOT_LABEL,check,Ok(head));
                assert((source@)(*owner,id,*record));
            }
            Ok(head)
        },
        Err(crate::projection_record::LoadError::Source(e)) => Err(e),
        Err(crate::projection_record::LoadError::Record(..)) => Err(2u8),
    }
}

spec fn captured_source<D>(warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,
    pending:Map<ObjectId,crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    members:Set<ObjectId>,generation:u64,current:u64,index:Map<ObjectId,crate::ArenaLocation>,image:Seq<u8>,
    scheme:crate::root_wire::Scheme,digest:spec_fn(ObjectRecord)->Seq<u8>,
) -> spec_fn(u64,ObjectId,ObjectRecord)->bool {
    |p:u64,k:ObjectId,r:ObjectRecord|
        staged_or_durable(k,r,Map::empty(),warm,p,pending_records(pending),members,generation,current,index,image,scheme,digest)
}

/// Replay every predecessor from the same addressed graph as the selected root.
pub(super) fn replay_captured_projection<'a,F,L,S,Measure,Start,K,W,A>(id:ObjectId,owner:&'a u64,
    version:ObjectFormatVersion,check:F,load:L,source:Ghost<spec_fn(u64,ObjectId,ObjectRecord)->bool>,
    measure:Measure,start:Start,values:(K,W),translate:A)
    -> (out:Result<crate::memo_projection::Projection<()>,u8>)
    where F:Fn(&[u8])->Option<u8>+Copy,
        L:Fn(&u64,ObjectId)->Result<std::sync::Arc<ObjectRecord>,u8>+Copy,
        Measure:FnOnce(&u64,Option<ObjectId>)->Result<crate::projection_recovery::Measured<(),()>,u8>,
        Start:FnOnce(&'a u64)->S,
        K:Fn(S,Option<ObjectId>,&Vec<u8>)->Result<(S,Option<Vec<u8>>),u8>+Copy,
        W:Fn(S,&crate::checkpoint_value::ValueSlot)->Result<(S,Vec<u8>),u8>+Copy,
        A:Fn(ObjectId,crate::delta_totals::ApplyError<u8>)->u8,
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|p:&u64,k:ObjectId| #[trigger] load.requires((p,k)),
        forall|p:&u64,k:ObjectId,r:std::sync::Arc<ObjectRecord>| #[trigger] load.ensures((p,k),Ok(r)) ==>
            (source@)(*p,k,*r),
        forall|key:&[u8]| #[trigger] check.requires((key,)),
        forall|tree:Option<ObjectId>| #[trigger] measure.requires((owner,tree)),
        start.requires((owner,)),
        forall|s:S,t:Option<ObjectId>,key:&Vec<u8>| #[trigger] values.0.requires((s,t,key)),
        forall|s:S,v:&crate::checkpoint_value::ValueSlot| #[trigger] values.1.requires((s,v)),
        forall|id:ObjectId,e:crate::delta_totals::ApplyError<u8>| #[trigger] translate.requires((id,e)),
    ensures out matches Ok(projection) ==> exists|chain:crate::delta_chain::Chain,end:Option<ObjectId>,
        m:crate::projection_recovery::Measured<(),()>,cursor:crate::delta_replay::Cursor<(S,crate::overlay::OverlayMap)>|
        #![trigger crate::hosted_audit_replay::recovery_row::admitted_chain(owner,id,version,check,chain,end,projection,source@),
            crate::projection_recovery::assembled(id,chain,m,cursor,(projection,()))]
        crate::hosted_audit_replay::recovery_row::admitted_chain(owner,id,version,check,chain,end,projection,source@)
        && crate::projection_recovery::assembled(id,chain,m,cursor,(projection,())),
        out matches Ok(projection) ==> exists|chain:crate::delta_chain::Chain,end:Option<ObjectId>|
        #[trigger] crate::hosted_audit_replay::recovery_row::admitted_chain(owner,id,version,check,chain,end,projection,source@)
        && (exists|m:crate::projection_recovery::Measured<(),()>,history:Seq<crate::delta_replay::Cursor<(S,crate::overlay::OverlayMap)>>|
            #[trigger] measure.ensures((owner,chain.tree),Ok(m)) && m.root == chain.tree && m.totals == chain.totals
            && #[trigger] crate::projection_recovery::chain_batches(owner,id,chain,m,start,values.0,values.1,history,(projection,()))),
{
    use crate::hosted_audit_replay::recovery_row::{admitted_chain,admitted_projection_record,replay_audit_projection,step_head};
    let fetch = |p:&u64,k:ObjectId| -> (result:Result<crate::delta_chain::Head,u8>)
        ensures result matches Ok(head) ==> admitted_projection_record(p,k,version,check,head,source@),
    {
        captured_projection_head(k,p,version,check,load,source)
    };
    let result = replay_audit_projection(owner,id,fetch,measure,start,values,translate);
    proof {
        if let Ok(projection) = &result {
            let (chain,end,measurement,history) = choose|chain:crate::delta_chain::Chain,end:Option<ObjectId>,
                measurement:crate::projection_recovery::Measured<(),()>,history:Seq<crate::delta_replay::Cursor<(S,crate::overlay::OverlayMap)>>|
                #[trigger] crate::delta_chain::complete(owner,id,chain,end,fetch)
                && #[trigger] measure.ensures((owner,chain.tree),Ok(measurement))
                && #[trigger] crate::projection_recovery::chain_batches(owner,id,chain,measurement,start,
                    values.0,values.1,history,(*projection,()))
                && projection.overlay.ordered_snapshot()
                && (forall|key:Seq<u8>| #[trigger] projection.overlay.presence(key) ==
                    crate::projection_recovery::after_chain(chain.newest_first@,chain.newest_first.len() as nat,key));
            assert(crate::projection_recovery::assembled(id,chain,measurement,history.last(),(*projection,())));
            let steps = chain.newest_first@;
            if steps.len() == 0 {
                crate::delta_chain::empty_end(owner,id,steps,end,fetch);
            } else {
                crate::delta_chain::at(owner,id,steps,end,fetch,0);
            }
            assert forall|i:int| 0 <= i < steps.len() implies
                #[trigger] admitted_projection_record(owner,steps[i].object,version,check,step_head(steps,end,i),source@) by {
                crate::delta_chain::at(owner,id,steps,end,fetch,i);
            }
            if let Some(last) = end {
                assert(admitted_projection_record(owner,last,version,check,
                    crate::delta_chain::Head::Checkpoint {tree:chain.tree,totals:chain.totals},source@));
            }
            assert(admitted_chain(owner,id,version,check,chain,end,*projection,source@));
        }
    }
    result
}

spec fn valid_captured_value(
    slot:crate::checkpoint_value::ValueSlot,versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),
    maximum:u32,source:spec_fn(ObjectId,ObjectRecord)->bool,
    stable:spec_fn(ObjectId)->ObjectRecord,
) -> bool {
    match slot {
        crate::checkpoint_value::ValueSlot::Inline(_) => true,
        crate::checkpoint_value::ValueSlot::Spilled {object,length} => exists|record:ObjectRecord|
            #[trigger] source(object,record)
            && if record.contents().1 == versions.1.number() {
                exists|file:ObjectId,descriptor:ObjectRecord,root:ObjectRecord,visit:child_range::Visit,depth:u32|
                    #![trigger source(file,descriptor), source(visit.object,root),
                        crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),stable)]
                    crate::spill_record::file_target(&record,length,maximum) == Ok(file)
                    && source(file,descriptor)
                    && (exists|h:crate::file_wire::Header| #[trigger] h.wire() == descriptor.contents().2
                        && crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed)
                        && h.logical == length && h.chunks == visit.chunks)
                    && descriptor.contents().3.len() == 1
                    && descriptor.contents().3[0].fields() == (crate::file_wire::CONTENT@,visit.object,crate::ReferenceKind::Owns)
                    && source(visit.object,root)
                    && visit.base == 0 && visit.length == length && visit.chunks > 0
                    && crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),stable).len() == length
            } else {
                crate::spill_record::valid_payload(&record,versions.0,length)
            },
    }
}

/// Check a leaf value against the same captured view used to decode its page.
fn check_captured_value<L,B>(
    slot:&crate::checkpoint_value::ValueSlot,
    versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),maximum:u32,
    load:L,read:B,reject:u8,source:Ghost<spec_fn(ObjectId)->ObjectRecord>,
    captured:Ghost<spec_fn(ObjectId,ObjectRecord)->bool>,
) -> (out:Result<(),u8>)
    where L:Fn(ObjectId)->Result<Option<ObjectRecord>,u8>+Copy,
        B:Fn(Vec<ObjectId>)->Result<Vec<Option<ObjectRecord>>,u8>+Copy,
    requires forall|id:ObjectId| #[trigger] load.requires((id,)),
        forall|ids:Vec<ObjectId>| #[trigger] read.requires((ids,)),
        forall|ids:Vec<ObjectId>,rows:Vec<Option<ObjectRecord>>,i:int|
            #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
            && (#[trigger] rows@[i]).is_some() ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
        forall|id:ObjectId,r:ObjectRecord| #[trigger] load.ensures((id,),Ok(Some(r))) ==> (captured@)(id,r),
    ensures out.is_ok() ==> valid_captured_value(*slot,versions,maximum,captured@,source@),
{
    let crate::checkpoint_value::ValueSlot::Spilled {object,length} = *slot else {
        return Ok(());
    };
    let record = load(object)?.ok_or(reject)?;
    if record.format_version().get() == versions.1.get() {
        if length == 0 {
            return Err(reject);
        }
        let validate = |_:&Vec<u8>| -> (out:Result<(),u8>)
            ensures out == Ok(()),
        { Ok(()) };
        let out = crate::hosted_audit_replay::spill_root::decode_loaded_spill(
            &record,length,maximum,versions.2,load,read,validate,reject,source,
        )?.ok_or(reject);
        proof {
            assert(load.ensures((object,),Ok(Some(record))));
            if out.is_ok() {
                let (file,descriptor,root,visit,depth) = choose|file:ObjectId,descriptor:ObjectRecord,root:ObjectRecord,visit:child_range::Visit,depth:u32|
                    #![trigger load.ensures((file,),Ok(Some(descriptor))), load.ensures((visit.object,),Ok(Some(root))),
                        crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),source@)]
                    crate::spill_record::file_target(&record,length,maximum) == Ok(file)
                    && load.ensures((file,),Ok(Some(descriptor)))
                    && (exists|h:crate::file_wire::Header| #[trigger] h.wire() == descriptor.contents().2
                        && crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed)
                        && h.logical == length && h.chunks == visit.chunks)
                    && descriptor.contents().3.len() == 1
                    && descriptor.contents().3[0].fields() == (crate::file_wire::CONTENT@,visit.object,crate::ReferenceKind::Owns)
                    && load.ensures((visit.object,),Ok(Some(root)))
                    && visit.base == 0 && visit.length == length && visit.chunks > 0
                    && crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),source@).len() == length;
                assert((captured@)(file,descriptor) && (captured@)(visit.object,root));
                assert(exists|f:ObjectId,d:ObjectRecord,r:ObjectRecord,v:child_range::Visit,tier:u32|
                    #![trigger (captured@)(f,d), (captured@)(v.object,r),
                        crate::hosted_chunk_tree_range::sourced_range(tier as nat,v,r,(0u64,length),source@)]
                    crate::spill_record::file_target(&record,length,maximum) == Ok(f)
                    && (captured@)(f,d)
                    && (exists|h:crate::file_wire::Header| #[trigger] h.wire() == d.contents().2
                        && crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed)
                        && h.logical == length && h.chunks == v.chunks)
                    && d.contents().3.len() == 1
                    && d.contents().3[0].fields() == (crate::file_wire::CONTENT@,v.object,crate::ReferenceKind::Owns)
                    && (captured@)(v.object,r)
                    && v.base == 0 && v.length == length && v.chunks > 0
                    && crate::hosted_chunk_tree_range::sourced_range(tier as nat,v,r,(0u64,length),source@).len() == length);
            }
        }
        out
    } else {
        if crate::spill_record::payload(&record,versions.0,length).is_none() {
            return Err(reject);
        }
        assert(load.ensures((object,),Ok(Some(record))));
        Ok(())
    }
}

spec fn after_leaf(
    leaf:&crate::checkpoint_page::Leaf<crate::checkpoint_value::ValueSlot,crate::checkpoint_totals::NodeTotals>,
    summary:crate::checkpoint_summary::ValidatedNode,
    before:Map<ObjectId,crate::checkpoint_summary::ValidatedNode>,
    after:Map<ObjectId,crate::checkpoint_summary::ValidatedNode>,
    check:spec_fn(crate::checkpoint_value::ValueSlot)->bool,
) -> bool {
    &&& after == before && leaf.entries.len() > 0
    &&& (forall|i:int| 0 <= i < leaf.entries.len() ==> check((#[trigger] leaf.entries@[i]).value))
    &&& summary.minimum_key@ == leaf.entries@.first().key@
    &&& summary.maximum_key@ == leaf.entries@.last().key@
    &&& summary.level == 0 && summary.totals == leaf.totals
}

spec fn captured_measurement(
    owner:&u64,tree:Option<ObjectId>,totals:crate::checkpoint_totals::NodeTotals,value_check:spec_fn(crate::checkpoint_value::ValueSlot)->bool,
    version:ObjectFormatVersion,
    source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
) -> bool {
    match tree {
        None => crate::delta_chain::zero(totals),
        Some(root) => exists|history:Seq<crate::checkpoint_summary::Completion<(),crate::checkpoint_summary::ValidatedNode>>,r:int|
            0 <= r < history.len() && (#[trigger] history[r]).0 == root && history[r].1.totals == totals
            && (forall|i:int| 0 <= i < history.len() ==> {
                let (id,value,_,_,_,page,prior,remaining) = #[trigger] history[i];
                &&& page.object == id
                &&& crate::checkpoint_record::ordered(page.node)
                &&& crate::checkpoint_record::descending(page.node)
                &&& (exists|record:ObjectRecord| #[trigger] source(*owner,id,record)
                    && record.contents().1 == version.number()
                    && record.contents().4 == 0
                    && record.contents().5 == crate::ObjectClass::Metadata && checkpoint_wire_body(record,page))
                &&& match &page.node {
                    crate::checkpoint_page::Node::Leaf(leaf) => after_leaf(leaf,value,prior@,remaining@,value_check),
                    crate::checkpoint_page::Node::Branch(branch) => exists|children:Seq<crate::checkpoint_summary::ValidatedNode>|
                        #[trigger] crate::checkpoint_summary::consumed(prior@,branch.children@,branch.children.len() as int,remaining@,children)
                        && #[trigger] crate::checkpoint_summary::summarized_branch(branch,children,value),
                }
                &&& (forall|key:ObjectId| #[trigger] prior@.contains_key(key) ==>
                    exists|j:int| 0 <= j < i && (#[trigger] history[j]).0 == key && history[j].1 == prior@[key])
            }),
    }
}

/// Lift the production checkpoint validator's history into the captured-source relation.
proof fn bind_captured_measurement<Page,F>(
    owner:&u64,root:ObjectId,summary:crate::checkpoint_summary::ValidatedNode,page:Page,check:F,
    version:ObjectFormatVersion,source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
    value_check:spec_fn(crate::checkpoint_value::ValueSlot)->bool,
)
    where Page:Fn((),ObjectId)->Result<((),crate::checkpoint_descent::Loaded),u8>,
        F:Fn(&crate::checkpoint_value::ValueSlot)->Result<(),u8>,
    requires crate::checkpoint_summary::validated_checkpoint(root,summary,page,check),
        forall|slot:&crate::checkpoint_value::ValueSlot| #[trigger] check.ensures((slot,),Ok(())) ==> value_check(*slot),
        forall|before:(),next:(),id:ObjectId,h:crate::checkpoint_descent::Loaded|
            #[trigger] page.ensures((before,id),Ok((next,h))) ==> h.object == id
            && crate::checkpoint_record::ordered(h.node) && crate::checkpoint_record::descending(h.node)
            && (exists|record:ObjectRecord| #[trigger] source(*owner,id,record)
                && record.contents().1 == version.number()
                && record.contents().4 == 0
                && record.contents().5 == crate::ObjectClass::Metadata && checkpoint_wire_body(record,h)),
    ensures captured_measurement(owner,Some(root),summary.totals,value_check,version,source),
{
    hide(checkpoint_wire_body);
    let (history,r) = choose|history:Seq<crate::checkpoint_summary::Completion<(),crate::checkpoint_summary::ValidatedNode>>,r:int|
        0 <= r < history.len() && (#[trigger] history[r]).0 == root && history[r].1 == summary
        && (forall|i:int| 0 <= i < history.len() ==> {
            let (id,value,before,next,_,h,prior,remaining) = #[trigger] history[i];
            &&& page.ensures((before,id),Ok((next,h)))
            &&& crate::checkpoint_summary::validated_page(&h,prior@,remaining@,value,check)
            &&& (forall|key:ObjectId| #[trigger] prior@.contains_key(key) ==>
                exists|j:int| 0 <= j < i && (#[trigger] history[j]).0 == key && history[j].1 == prior@[key])
        });
    assert forall|i:int| 0 <= i < history.len() implies {
        let (id,value,_,_,_,h,prior,remaining) = #[trigger] history[i];
        &&& h.object == id
        &&& crate::checkpoint_record::ordered(h.node)
        &&& crate::checkpoint_record::descending(h.node)
        &&& (exists|record:ObjectRecord| #[trigger] source(*owner,id,record)
            && record.contents().1 == version.number()
            && record.contents().4 == 0
            && record.contents().5 == crate::ObjectClass::Metadata && checkpoint_wire_body(record,h))
        &&& match &h.node {
            crate::checkpoint_page::Node::Leaf(leaf) => after_leaf(leaf,value,prior@,remaining@,value_check),
            crate::checkpoint_page::Node::Branch(branch) => exists|children:Seq<crate::checkpoint_summary::ValidatedNode>|
                #[trigger] crate::checkpoint_summary::consumed(prior@,branch.children@,branch.children.len() as int,remaining@,children)
                && #[trigger] crate::checkpoint_summary::summarized_branch(branch,children,value),
        }
        &&& (forall|key:ObjectId| #[trigger] prior@.contains_key(key) ==>
            exists|j:int| 0 <= j < i && (#[trigger] history[j]).0 == key && history[j].1 == prior@[key])
    } by {
        let (id,_,before,next,_,h,_,_) = history[i];
        assert(page.ensures((before,id),Ok((next,h))));
        if let crate::checkpoint_page::Node::Leaf(leaf) = &h.node {
            assert forall|i:int| 0 <= i < leaf.entries.len() implies value_check((#[trigger] leaf.entries@[i]).value) by {
                assert(check.ensures((&leaf.entries@[i].value,),Ok(())));
            }
        }
    }
    assert(captured_measurement(owner,Some(root),summary.totals,value_check,version,source));
}

spec fn captured_slots(
    owner:&u64,slot:crate::checkpoint_value::ValueSlot,bytes:Vec<u8>,
    versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),maximum:u32,
    source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
) -> bool {
    captured_slot_contents(owner,slot,bytes@,versions,maximum,source)
}

spec fn captured_slot_contents(
    owner:&u64,slot:crate::checkpoint_value::ValueSlot,bytes:Seq<u8>,
    versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),maximum:u32,
    source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
) -> bool {
    let stable:spec_fn(ObjectId)->ObjectRecord = |id:ObjectId| choose|r:ObjectRecord| #[trigger] source(*owner,id,r);
    match slot {
        crate::checkpoint_value::ValueSlot::Inline(data) => bytes == data@,
        crate::checkpoint_value::ValueSlot::Spilled {object,length} => exists|record:ObjectRecord|
            #[trigger] source(*owner,object,record)
            && if record.contents().1 == versions.1.number() {
                exists|file:ObjectId,descriptor:ObjectRecord,root:ObjectRecord,visit:child_range::Visit,depth:u32|
                    #![trigger source(*owner,file,descriptor), source(*owner,visit.object,root),
                        crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),stable)]
                    crate::spill_record::file_target(&record,length,maximum) == Ok(file)
                    && source(*owner,file,descriptor)
                    && descriptor.contents().3.len() == 1
                    && descriptor.contents().3[0].fields() == (crate::file_wire::CONTENT@,visit.object,crate::ReferenceKind::Owns)
                    && source(*owner,visit.object,root)
                    && visit.base == 0 && visit.length == length
                    && bytes == crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),stable)
            } else {
                crate::spill_record::valid_payload(&record,versions.0,length) && bytes == record.contents().2
            },
    }
}

proof fn bind_captured_slot<L>(
    owner:&u64,slot:&crate::checkpoint_value::ValueSlot,bytes:Vec<u8>,
    versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),maximum:u32,
    load:L,source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
)
    where L:Fn(ObjectId)->Result<Option<ObjectRecord>,u8>,
    requires replay_value_bytes(slot,bytes,versions,maximum,load,
        |id| choose|r:ObjectRecord| #[trigger] source(*owner,id,r)),
        forall|id:ObjectId,r:ObjectRecord| #[trigger] load.ensures((id,),Ok(Some(r))) ==> source(*owner,id,r),
    ensures captured_slots(owner,*slot,bytes,versions,maximum,source),
{
    if let crate::checkpoint_value::ValueSlot::Spilled {object,length} = *slot {
        let stable = |id| choose|r:ObjectRecord| #[trigger] source(*owner,id,r);
        let record = choose|record:ObjectRecord| #[trigger] load.ensures((object,),Ok(Some(record)))
            && if record.contents().1 == versions.1.number() {
                crate::hosted_audit_replay::recovery_row::chunked_intent_bytes(&record,length,maximum,bytes,load,stable)
            } else {
                crate::spill_record::valid_payload(&record,versions.0,length) && bytes@ == record.contents().2
            };
        assert(source(*owner,object,record));
        if record.contents().1 == versions.1.number() {
            let (file,descriptor,visit,root,depth) =
                choose|file:ObjectId,descriptor:ObjectRecord,visit:child_range::Visit,root:ObjectRecord,depth:u32|
                #![trigger load.ensures((file,),Ok(Some(descriptor))),
                    crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),stable)]
                crate::spill_record::file_target(&record,length,maximum) == Ok(file)
                && load.ensures((file,),Ok(Some(descriptor)))
                && descriptor.contents().3.len() == 1
                && descriptor.contents().3[0].fields() == (crate::file_wire::CONTENT@,visit.object,crate::ReferenceKind::Owns)
                && load.ensures((visit.object,),Ok(Some(root)))
                && visit.base == 0 && visit.length == length
                && bytes@ == crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),stable);
            assert(source(*owner,file,descriptor) && source(*owner,visit.object,root));
        }
    }
}

spec fn leaf_wire_row(
    bytes:Seq<u8>,refs:Seq<crate::ObjectReference>,path:Seq<(usize,usize)>,i:int,
    row:crate::checkpoint_leaf::Entry<crate::checkpoint_value::ValueSlot>,
) -> bool {
    let body = path[i].0 as int + 4 + crate::checkpoint_key_field::length(bytes,path[i].0 as int);
    &&& body <= bytes.len() && row.key@ == bytes.subrange(path[i].0 as int+4,body)
    &&& crate::checkpoint_value::decoded(bytes,body,path[i+1].0 as int,refs,path[i].1,path[i+1].1,i as usize,row.value)
}

spec fn leaf_wire_rows(
    record:ObjectRecord,leaf:crate::checkpoint_leaf_record::DecodedLeaf,path:Seq<(usize,usize)>,start:usize,
) -> bool {
    let bytes = record.contents().2;
    let refs = record.contents().3;
    &&& path.len() == leaf.entries@.len()+1 && path[0] == (start,0usize)
    &&& path.last() == (bytes.len() as usize,refs.len() as usize)
    &&& forall|i:int| 0 <= i < leaf.entries@.len() ==> #[trigger] leaf_wire_row(bytes,refs,path,i,leaf.entries@[i])
}

spec fn leaf_wire_body(record:ObjectRecord,leaf:crate::checkpoint_leaf_record::DecodedLeaf) -> bool {
    let bytes = record.contents().2;
    &&& record.contents().0 == crate::ObjectKind::KvLeaf
    &&& exists|h:crate::checkpoint_branch::Header,start:usize,path:Seq<(usize,usize)>|
        #![trigger crate::checkpoint_header::present(bytes,crate::checkpoint_header::Kind::Leaf,h,start),
            leaf_wire_rows(record,leaf,path,start)]
        crate::checkpoint_header::present(bytes,crate::checkpoint_header::Kind::Leaf,h,start)
        && leaf.entries@.len() == h.count && leaf.totals == h.totals
        && leaf_wire_rows(record,leaf,path,start)
}

proof fn project_leaf_layout<V>(
    record:&ObjectRecord,leaf:&crate::checkpoint_leaf_record::DecodedLeaf,start:usize,path:Seq<(usize,usize)>,validate:V,
)
    where V:Fn(&[u8])->Result<(),u8>,
    requires crate::checkpoint_entries::layout(record.contents().2,record.contents().3,start,
        (record.contents().2.len() as usize,record.contents().3.len() as usize),leaf.entries@,path,validate),
    ensures leaf_wire_rows(*record,*leaf,path,start),
{
    let bytes = record.contents().2;
    let refs = record.contents().3;
    assert(path.len() == leaf.entries@.len()+1);
    assert(path[0] == (start,0usize));
    assert(path.last() == (bytes.len() as usize,refs.len() as usize));
    assert forall|i:int| 0 <= i < leaf.entries@.len() implies #[trigger]
        leaf_wire_row(bytes,refs,path,i,leaf.entries@[i]) by {
        assert(crate::checkpoint_entries::row_at(bytes,refs,i,path[i],path[i+1],leaf.entries@[i],validate));
    }
    assert(leaf_wire_rows(*record,*leaf,path,start));
}

proof fn bind_leaf_wire<V>(record:&ObjectRecord,leaf:&crate::checkpoint_leaf_record::DecodedLeaf,validate:V)
    where V:Fn(&[u8])->Result<(),u8>,
    requires crate::checkpoint_record::parsed(record,crate::checkpoint_page::Node::Leaf(*leaf),validate),
    ensures leaf_wire_body(*record,*leaf),
{
    let bytes = record.contents().2;
    let refs = record.contents().3;
    let (h,start) = choose|h:crate::checkpoint_branch::Header,start:usize|
        #[trigger] crate::checkpoint_header::present(bytes,crate::checkpoint_header::Kind::Leaf,h,start)
        && crate::checkpoint_leaf_record::body(bytes,refs,start,h,validate,Ok(*leaf));
    let path = choose|path:Seq<(usize,usize)>|
        #[trigger] crate::checkpoint_entries::layout(bytes,refs,start,(bytes.len() as usize,refs.len() as usize),
            leaf.entries@,path,validate);
    project_leaf_layout(record,leaf,start,path,validate);
    assert(leaf_wire_body(*record,*leaf));
}

spec fn branch_wire_row(
    bytes:Seq<u8>,refs:Seq<crate::ObjectReference>,path:Seq<usize>,i:int,level:u16,
    child:crate::checkpoint_range::Child<ObjectId,crate::checkpoint_totals::NodeTotals>,
) -> bool {
    let pos = path[i] as int + 4 + crate::checkpoint_key_field::length(bytes,path[i] as int);
    &&& i < refs.len() && i <= u16::MAX && path[i+1] as int == pos+24
    &&& child.level as int + 1 == level && child.lower_bound@ == bytes.subrange(path[i] as int+4,pos)
    &&& child.totals.entries > 0 && crate::storage_fields::at(bytes,pos,child.totals.wire())
    &&& refs[i].fields() == (
        crate::checkpoint_reference::wire(crate::checkpoint_reference::Relation::Child,i as usize),
        child.object,crate::ReferenceKind::Owns)
}

spec fn branch_wire_rows(
    record:ObjectRecord,branch:crate::checkpoint_page::Branch<ObjectId,crate::checkpoint_totals::NodeTotals>,
    path:Seq<usize>,start:usize,
) -> bool {
    let bytes = record.contents().2;
    let refs = record.contents().3;
    &&& path.len() == branch.children@.len()+1 && path[0] == start
    &&& path.last() == bytes.len() as usize
    &&& forall|i:int| 0 <= i < branch.children@.len() ==>
        #[trigger] branch_wire_row(bytes,refs,path,i,branch.level,branch.children@[i])
}

spec fn branch_wire_body(
    record:ObjectRecord,branch:crate::checkpoint_page::Branch<ObjectId,crate::checkpoint_totals::NodeTotals>,
) -> bool {
    let bytes = record.contents().2;
    &&& record.contents().0 == crate::ObjectKind::KvBranch
    &&& exists|h:crate::checkpoint_branch::Header,start:usize,path:Seq<usize>|
        #![trigger crate::checkpoint_header::present(bytes,crate::checkpoint_header::Kind::Branch,h,start),
            branch_wire_rows(record,branch,path,start)]
        crate::checkpoint_header::present(bytes,crate::checkpoint_header::Kind::Branch,h,start)
        && branch.children@.len() == h.count && branch.level == h.level && branch.totals == h.totals
        && branch_wire_rows(record,branch,path,start)
}

proof fn project_branch_layout<V>(
    record:&ObjectRecord,branch:&crate::checkpoint_page::Branch<ObjectId,crate::checkpoint_totals::NodeTotals>,
    start:usize,path:Seq<usize>,validate:V,
)
    where V:Fn(&[u8])->Result<(),u8>,
    requires crate::checkpoint_branch::layout(record.contents().2,record.contents().3,start,
        record.contents().2.len() as usize,branch.level,branch.children@,path,validate),
    ensures branch_wire_rows(*record,*branch,path,start),
{
    let bytes = record.contents().2;
    let refs = record.contents().3;
    assert forall|i:int| 0 <= i < branch.children@.len() implies #[trigger]
        branch_wire_row(bytes,refs,path,i,branch.level,branch.children@[i]) by {
        assert(crate::checkpoint_branch::row_at(bytes,refs,i,path[i],path[i+1],branch.level,branch.children@[i],validate));
    }
    assert(branch_wire_rows(*record,*branch,path,start));
}

proof fn bind_branch_wire<V>(
    record:&ObjectRecord,branch:&crate::checkpoint_page::Branch<ObjectId,crate::checkpoint_totals::NodeTotals>,validate:V,
)
    where V:Fn(&[u8])->Result<(),u8>,
    requires crate::checkpoint_record::parsed(record,crate::checkpoint_page::Node::Branch(*branch),validate),
    ensures branch_wire_body(*record,*branch),
{
    let bytes = record.contents().2;
    let refs = record.contents().3;
    let (h,start) = choose|h:crate::checkpoint_branch::Header,start:usize|
        #[trigger] crate::checkpoint_header::present(bytes,crate::checkpoint_header::Kind::Branch,h,start)
        && h.field_outcome(bytes,refs,start,validate,Ok(*branch));
    let path = choose|path:Seq<usize>| #[trigger] crate::checkpoint_branch::layout(
        bytes,refs,start,bytes.len() as usize,branch.level,branch.children@,path,validate);
    project_branch_layout(record,branch,start,path,validate);
    assert(branch_wire_body(*record,*branch));
}

pub(super) closed spec fn checkpoint_wire_body(record:ObjectRecord,handle:crate::checkpoint_descent::Loaded) -> bool {
    match handle.node {
        crate::checkpoint_page::Node::Leaf(leaf) => leaf_wire_body(record,leaf),
        crate::checkpoint_page::Node::Branch(branch) => branch_wire_body(record,branch),
    }
}

pub(super) proof fn bind_checkpoint_wire<V>(record:&ObjectRecord,handle:&crate::checkpoint_descent::Loaded,validate:V)
    where V:Fn(&[u8])->Result<(),u8>,
    requires crate::checkpoint_record::parsed(record,handle.node,validate),
    ensures checkpoint_wire_body(*record,*handle),
{
    hide(leaf_wire_body);
    hide(branch_wire_body);
    match &handle.node {
        crate::checkpoint_page::Node::Branch(branch) => bind_branch_wire(record,branch,validate),
        crate::checkpoint_page::Node::Leaf(leaf) => bind_leaf_wire(record,leaf,validate),
    }
}

spec fn captured_page_at(
    owner:&u64,address:crate::checkpoint_descent::Address,body:crate::checkpoint_descent::Body,
    version:ObjectFormatVersion,source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
) -> bool {
    let id = crate::checkpoint_descent::id(address);
    exists|record:ObjectRecord,h:crate::checkpoint_descent::Loaded|
        #![trigger source(*owner,id,record), crate::checkpoint_page::agrees(address,h)]
        source(*owner,id,record)
        && record.contents().1 == version.number() && record.contents().4 == 0
        && record.contents().5 == crate::ObjectClass::Metadata
        && crate::checkpoint_page::agrees(address,h)
        && h.node.contents() == body
        && checkpoint_wire_body(record,h)
}

pub(super) closed spec fn captured_checkpoint_slot(
    owner:&u64,root:ObjectId,key:Seq<u8>,slot:Option<crate::checkpoint_value::ValueSlot>,
    version:ObjectFormatVersion,source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
) -> bool {
    exists|path:Seq<crate::checkpoint_descent::Hop<()>>,at:crate::checkpoint_descent::Address,
        rows:Vec<crate::checkpoint_leaf::Entry<crate::checkpoint_value::ValueSlot>>|
        #![trigger captured_page_at(owner,at,crate::checkpoint_walk::Contents::Leaf(rows),version,source),path.len()]
        (if path.len() == 0 {at} else {path[0].0.1}) == crate::checkpoint_range::Page::Root(root)
        && (forall|i:int| 0 <= i < path.len() ==> {
            let hop = #[trigger] path[i];
            let next = if i+1 < path.len() {path[i+1].0.1} else {at};
            &&& crate::checkpoint_descent::edge(hop.0.1,next,key,hop.1,hop.2,hop.3)
            &&& captured_page_at(owner,hop.0.1,crate::checkpoint_walk::Contents::Branch(hop.1,hop.2),version,source)
        })
        && captured_page_at(owner,at,crate::checkpoint_walk::Contents::Leaf(rows),version,source)
        && crate::checkpoint_descent::slot(rows@,key,slot)
}

proof fn capture_accepted_page<Page>(
    owner:&u64,address:crate::checkpoint_descent::Address,body:crate::checkpoint_descent::Body,
    version:ObjectFormatVersion,source:spec_fn(u64,ObjectId,ObjectRecord)->bool,page:Page,
)
    where Page:Fn((),ObjectId)->Result<((),crate::checkpoint_descent::Loaded),u8>,
    requires crate::checkpoint_descent::accepted(((),address),(),body,page),
        forall|id:ObjectId,h:crate::checkpoint_descent::Loaded|
            #[trigger] page.ensures(((),id),Ok(((),h))) ==>
                exists|record:ObjectRecord| #[trigger] source(*owner,id,record)
                    && record.contents().1 == version.number() && record.contents().4 == 0
                    && record.contents().5 == crate::ObjectClass::Metadata && checkpoint_wire_body(record,h),
    ensures captured_page_at(owner,address,body,version,source),
{
    hide(checkpoint_wire_body);
    let id = crate::checkpoint_descent::id(address);
    let handle = choose|handle:crate::checkpoint_descent::Loaded|
        #[trigger] page.ensures(((),id),Ok(((),handle))) && crate::checkpoint_page::agrees(address,handle)
        && handle.node.contents() == body;
    assert(page.ensures(((),id),Ok(((),handle))));
}

pub(super) proof fn bind_captured_checkpoint_slot<Page>(
    owner:&u64,root:ObjectId,key:Seq<u8>,slot:Option<crate::checkpoint_value::ValueSlot>,
    version:ObjectFormatVersion,source:spec_fn(u64,ObjectId,ObjectRecord)->bool,page:Page,
)
    where Page:Fn((),ObjectId)->Result<((),crate::checkpoint_descent::Loaded),u8>,
    requires crate::checkpoint_descent::finished((),root,key,page,Ok(slot)),
        forall|id:ObjectId,h:crate::checkpoint_descent::Loaded|
            #[trigger] page.ensures(((),id),Ok(((),h))) ==>
                exists|record:ObjectRecord| #[trigger] source(*owner,id,record)
                    && record.contents().1 == version.number() && record.contents().4 == 0
                    && record.contents().5 == crate::ObjectClass::Metadata && checkpoint_wire_body(record,h),
    ensures captured_checkpoint_slot(owner,root,key,slot,version,source),
{
    hide(checkpoint_wire_body);
    reveal(crate::checkpoint_descent::finished);
    let (path,at) = choose|path:Seq<crate::checkpoint_descent::Hop<()>>,at:((),crate::checkpoint_descent::Address)|
        #[trigger] crate::checkpoint_descent::reached(path,(),root,at,key,page)
        && crate::checkpoint_descent::terminal(at,key,page,Ok(slot));
    let rows = choose|rows:Vec<crate::checkpoint_leaf::Entry<crate::checkpoint_value::ValueSlot>>|
        #[trigger] crate::checkpoint_descent::accepted(at,(),crate::checkpoint_walk::Contents::Leaf(rows),page)
        && crate::checkpoint_descent::slot(rows@,key,slot);
    capture_accepted_page(owner,at.1,crate::checkpoint_walk::Contents::Leaf(rows),version,source,page);
    reveal(crate::checkpoint_descent::reached);
    assert forall|i:int| 0 <= i < path.len() implies {
        let hop = #[trigger] path[i];
        let next = if i+1 < path.len() {path[i+1].0.1} else {at.1};
        &&& crate::checkpoint_descent::edge(hop.0.1,next,key,hop.1,hop.2,hop.3)
        &&& captured_page_at(owner,hop.0.1,crate::checkpoint_walk::Contents::Branch(hop.1,hop.2),version,source)
    } by {
        let hop = path[i];
        let next = if i+1 < path.len() {path[i+1].0} else {at};
        assert(crate::checkpoint_descent::step(hop,next,key,page));
        capture_accepted_page(owner,hop.0.1,crate::checkpoint_walk::Contents::Branch(hop.1,hop.2),version,source,page);
    }
    assert(captured_checkpoint_slot(owner,root,key,slot,version,source));
}

spec fn captured_checkpoint_bytes(
    owner:&u64,tree:Option<ObjectId>,key:Seq<u8>,bytes:Option<Vec<u8>>,version:ObjectFormatVersion,
    versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),maximum:u32,
    source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
) -> bool {
    match tree {
        None => bytes.is_none(),
        Some(root) => match bytes {
            None => captured_checkpoint_slot(owner,root,key,None,version,source),
            Some(raw) => exists|slot:crate::checkpoint_value::ValueSlot|
                #[trigger] captured_checkpoint_slot(owner,root,key,Some(slot),version,source)
                && captured_slots(owner,slot,raw,versions,maximum,source),
        },
    }
}

/// The exact positive point result from the recovered overlay or checkpoint.
spec fn captured_point_bytes(
    owner:&u64,projection:&crate::memo_projection::Projection<()>,address:Seq<u8>,version:ObjectFormatVersion,
    versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),maximum:u32,
    source:spec_fn(u64,ObjectId,ObjectRecord)->bool,bytes:Vec<u8>,
) -> bool {
    match projection.overlay.value_at(address) {
        Some(Some(stored)) => bytes@ == stored@,
        Some(None) => false,
        None => exists|root:ObjectId,slot:crate::checkpoint_value::ValueSlot|
            #[trigger] captured_checkpoint_slot(owner,root,address,Some(slot),version,source)
            && projection.tree == Some(root) && captured_slots(owner,slot,bytes,versions,maximum,source),
    }
}

proof fn bind_captured_point_bytes<Page,L,D>(
    owner:&u64,projection:&crate::memo_projection::Projection<()>,address:Seq<u8>,version:ObjectFormatVersion,
    versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),maximum:u32,
    source:spec_fn(u64,ObjectId,ObjectRecord)->bool,page:Page,load:L,decode:D,observed:Vec<u8>,
)
    where Page:Fn((),ObjectId)->Result<((),crate::checkpoint_descent::Loaded),u8>,
        L:Fn(ObjectId)->Result<Option<ObjectRecord>,u8>,
        D:FnOnce(&Vec<u8>)->Result<Vec<u8>,u8>,
    requires crate::hosted_audit_replay::recovery_row::selected_overlay_decode(&projection.overlay,address,decode,observed),
        crate::hosted_audit_replay::recovery_row::selected_checkpoint_decode(projection,address,(),page,versions,maximum,load,
            |id| choose|r:ObjectRecord| #[trigger] source(*owner,id,r),decode,observed),
        forall|id:ObjectId,r:ObjectRecord| #[trigger] load.ensures((id,),Ok(Some(r))) ==> source(*owner,id,r),
        forall|id:ObjectId,h:crate::checkpoint_descent::Loaded| #[trigger] page.ensures(((),id),Ok(((),h))) ==>
            exists|record:ObjectRecord| #[trigger] source(*owner,id,record)
                && record.contents().1 == version.number() && record.contents().4 == 0
                && record.contents().5 == crate::ObjectClass::Metadata && checkpoint_wire_body(record,h),
        forall|bytes:&Vec<u8>| #[trigger] decode.ensures((bytes,),Ok(observed)) ==> bytes@ == observed@,
    ensures captured_point_bytes(owner,projection,address,version,versions,maximum,source,observed),
{
    hide(checkpoint_wire_body);
    hide(captured_slot_contents);
    hide(captured_checkpoint_slot);
    hide(crate::hosted_audit_replay::recovery_row::chunked_intent_bytes);
    if projection.overlay.value_at(address).is_none() {
        let stable = |id:ObjectId| choose|r:ObjectRecord| #[trigger] source(*owner,id,r);
        let (root,slot,bytes) = choose|root:ObjectId,slot:&crate::checkpoint_value::ValueSlot,bytes:Vec<u8>|
            #![trigger crate::checkpoint_descent::finished((),root,address,page,Ok(Some(*slot))),
                decode.ensures((&bytes,),Ok(observed))]
            projection.tree == Some(root)
            && crate::checkpoint_descent::finished((),root,address,page,Ok(Some(*slot)))
            && crate::hosted_audit_replay::recovery_row::checkpoint_spill_bytes(slot,bytes,versions.0,versions.1,maximum,load,stable)
            && decode.ensures((&bytes,),Ok(observed));
        assert(replay_value_bytes(slot,bytes,versions,maximum,load,stable));
        bind_captured_checkpoint_slot(owner,root,address,Some(*slot),version,source,page);
        bind_captured_slot(owner,slot,bytes,versions,maximum,load,source);
        assert(bytes@ == observed@);
        assert(captured_slots(owner,*slot,observed,versions,maximum,source));
        assert(exists|key:ObjectId,value:crate::checkpoint_value::ValueSlot|
            #[trigger] captured_checkpoint_slot(owner,key,address,Some(value),version,source)
            && projection.tree == Some(key) && captured_slots(owner,value,observed,versions,maximum,source));
    } else if let Some(Some(stored)) = projection.overlay.value_at(address) {
        let input = choose|input:Vec<u8>| #[trigger] decode.ensures((&input,),Ok(observed)) && input@ == stored@;
        assert(decode.ensures((&input,),Ok(observed)));
        assert(observed@ == stored@);
    }
}

spec fn captured_replay_bytes(
    owner:&u64,chain:crate::delta_chain::Chain,projection:crate::memo_projection::Projection<()>,
    versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),maximum:u32,
    source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
    version:ObjectFormatVersion,
) -> bool {
    let replacement:spec_fn(crate::checkpoint_value::ValueSlot,Vec<u8>)->bool =
        |slot,bytes| captured_slots(owner,slot,bytes,versions,maximum,source);
    let checkpoint:spec_fn(Option<ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool =
        |tree,key,bytes| captured_checkpoint_bytes(owner,tree,key,bytes,version,versions,maximum,source);
    accounted_replay(chain,projection,checkpoint,replacement)
}

spec fn captured_audit_selection<F:Fn(&[u8])->Option<u8>>(
    owner:&u64,root:crate::RootState,g:crate::header_graph::Graph,projection:crate::memo_projection::Projection<()>,
    version:ObjectFormatVersion,check:F,source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
    versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),maximum:u32,
) -> bool {
    &&& source(*owner,root.commit,*g.commit)
    &&& source(*owner,g.state_id,*g.state)
    &&& (crate::header_graph::state_edge(*g.commit) matches Some(edge)
        && edge.fields() == (b"state"@,g.state_id,crate::ReferenceKind::Owns))
    &&& match crate::header_graph::kv_edge(*g.state) {
        Some(edge) => exists|chain:crate::delta_chain::Chain,end:Option<ObjectId>|
            #[trigger] crate::hosted_audit_replay::recovery_row::admitted_chain(
                owner,edge.fields().1,version,check,chain,end,projection,source)
            && captured_measurement(owner,chain.tree,chain.totals,
                |slot| valid_captured_value(slot,versions,maximum,|id,record| source(*owner,id,record),
                    |id| choose|record:ObjectRecord| #[trigger] source(*owner,id,record)),version,source)
            && captured_replay_bytes(owner,chain,projection,versions,maximum,source,version),
        None => projection.overlay.is_empty_snapshot() && projection.tree.is_none(),
    }
}

/// Measure the selected checkpoint using the same captured page loader as point reads.
pub(super) fn measure_checkpoint<Page,F>(
    tree:Option<ObjectId>,page:Page,check:F,error:u8,
) -> (out:Result<crate::projection_recovery::Measured<(),()>,u8>)
    where Page:Fn((),ObjectId)->Result<((),crate::checkpoint_descent::Loaded),u8>+Copy,
        F:Fn(&crate::checkpoint_value::ValueSlot)->Result<(),u8>+Copy,
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|id:ObjectId| #[trigger] page.requires(((),id)),
        forall|slot:&crate::checkpoint_value::ValueSlot| #[trigger] check.requires((slot,)),
    ensures out matches Ok(m) ==> m.root == tree && (match tree {
        None => crate::delta_chain::zero(m.totals),
        Some(root) => exists|summary:crate::checkpoint_summary::ValidatedNode|
            #[trigger] crate::checkpoint_summary::validated_checkpoint(root,summary,page,check) && m.totals == summary.totals,
    }),
{
    let totals = if let Some(root) = tree {
        let translate = |_:ObjectId,e:crate::checkpoint_summary::PageValidationError<u8>| -> u8 {
            match e {
                crate::checkpoint_summary::PageValidationError::Leaf(
                    crate::checkpoint_summary::LeafSummaryError::Value {error,..}) => error,
                _ => error,
            }
        };
        match crate::checkpoint_summary::validate_checkpoint((),root,page,check,translate) {
            Ok(summary) => {
                assert(exists|s:crate::checkpoint_summary::ValidatedNode|
                    #[trigger] crate::checkpoint_summary::validated_checkpoint(root,s,page,check)
                        && s.totals == summary.totals);
                summary.totals
            },
            Err(_) => return Err(error),
        }
    } else {
        crate::checkpoint_totals::NodeTotals {entries:0,logical_bytes:0,quota_bytes:0}
    };
    Ok(crate::projection_recovery::Measured {root:tree,totals,boundary:(),validation:()})
}

spec fn replay_value_bytes<L>(
    slot:&crate::checkpoint_value::ValueSlot,bytes:Vec<u8>,
    versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),maximum:u32,
    load:L,source:spec_fn(ObjectId)->ObjectRecord,
) -> bool where L:Fn(ObjectId)->Result<Option<ObjectRecord>,u8> {
    match *slot {
        crate::checkpoint_value::ValueSlot::Inline(data) => bytes@ == data@,
        crate::checkpoint_value::ValueSlot::Spilled {object,length} => exists|record:ObjectRecord|
            #[trigger] load.ensures((object,),Ok(Some(record)))
            && if record.contents().1 == versions.1.number() {
                crate::hosted_audit_replay::recovery_row::chunked_intent_bytes(&record,length,maximum,bytes,load,source)
            } else {
                crate::spill_record::valid_payload(&record,versions.0,length) && bytes@ == record.contents().2
            },
    }
}

/// Reconstruct the exact bytes of a checkpoint or delta slot before replay accounts for it.
fn resolve_replay_value<L,B>(
    slot:&crate::checkpoint_value::ValueSlot,
    versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),maximum:u32,
    load:L,read:B,reject:u8,source:Ghost<spec_fn(ObjectId)->ObjectRecord>,
) -> (out:Result<Vec<u8>,u8>)
    where L:Fn(ObjectId)->Result<Option<ObjectRecord>,u8>+Copy,
        B:Fn(Vec<ObjectId>)->Result<Vec<Option<ObjectRecord>>,u8>+Copy,
    requires forall|id:ObjectId| #[trigger] load.requires((id,)),
        forall|ids:Vec<ObjectId>| #[trigger] read.requires((ids,)),
        forall|ids:Vec<ObjectId>,rows:Vec<Option<ObjectRecord>>,i:int|
            #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
            && (#[trigger] rows@[i]).is_some() ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
    ensures out matches Ok(bytes) ==> replay_value_bytes(slot,bytes,versions,maximum,load,source@),
{
    let load_slot = |id:ObjectId| -> (out:Result<ObjectRecord,u8>)
        ensures out matches Ok(record) ==> load.ensures((id,),Ok(Some(record))),
    { load(id)?.ok_or(reject) };
    let chunk = |_:ObjectId,length:u64,record:&ObjectRecord| -> (out:Result<Vec<u8>,u8>)
        ensures out matches Ok(bytes) ==>
            crate::hosted_audit_replay::recovery_row::chunked_intent_bytes(record,length,maximum,bytes,load,source@),
    {
        crate::hosted_audit_replay::recovery_row::reconstruct_chunked_slot(
            record,length,maximum,versions.2,load,read,reject,source,
        )
    };
    match crate::spill_record::resolve(slot,versions.0,versions.1,load_slot,chunk) {
        Ok(bytes) => {
            proof {
                if let crate::checkpoint_value::ValueSlot::Spilled {object,length} = *slot {
                    let record = choose|r:ObjectRecord| #[trigger] load_slot.ensures((object,),Ok(r))
                        && if r.contents().1 == versions.1.number() {
                            chunk.ensures((object,length,&r),Ok(bytes))
                        } else {
                            crate::spill_record::valid_payload(&r,versions.0,length) && bytes@ == r.contents().2
                        };
                    assert(load.ensures((object,),Ok(Some(record))));
                }
            }
            Ok(bytes)
        },
        Err(crate::spill_record::ResolveError::Source(error)) => Err(error),
        Err(crate::spill_record::ResolveError::Invalid(_)) => Err(reject),
    }
}

spec fn accounted_replay(
    chain:crate::delta_chain::Chain,projection:crate::memo_projection::Projection<()>,
    checkpoint:spec_fn(Option<ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool,
    replacement:spec_fn(crate::checkpoint_value::ValueSlot,Vec<u8>)->bool,
) -> bool {
    exists|history:Seq<crate::delta_replay::Cursor<((),crate::overlay::OverlayMap)>>|
        #![trigger history.last()]
        history.len() == chain.newest_first.len()+1
        && history[0].state.1.is_empty_snapshot() && history[0].totals == chain.totals
        && history.last().state.1 == projection.overlay && history.last().totals == projection.totals
        && (forall|i:int| 0 <= i < history.len()-1 ==> {
            let before = #[trigger] history[i];
            let after = history[i+1];
            let row = chain.newest_first@[chain.newest_first.len()-1-i];
            before.state.1.accounted_batch(((),before.totals),chain.tree,row.mutations@,
                ((),after.state.1,after.totals),checkpoint,replacement)
        })
}

proof fn account_captured_replay<Start,Lookup,Value>(
    owner:&u64,head:ObjectId,chain:crate::delta_chain::Chain,m:crate::projection_recovery::Measured<(),()>,
    start:Start,lookup:Lookup,value:Value,history:Seq<crate::delta_replay::Cursor<((),crate::overlay::OverlayMap)>>,
    projection:crate::memo_projection::Projection<()>,
    checkpoint:spec_fn(Option<ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool,
    replacement:spec_fn(crate::checkpoint_value::ValueSlot,Vec<u8>)->bool,
)
    where Start:FnOnce(&u64)->(),Lookup:Fn((),Option<ObjectId>,&Vec<u8>)->Result<((),Option<Vec<u8>>),u8>,
        Value:Fn((),&crate::checkpoint_value::ValueSlot)->Result<((),Vec<u8>),u8>,
    requires crate::projection_recovery::chain_batches(owner,head,chain,m,start,lookup,value,history,(projection,())),
        forall|tree:Option<ObjectId>,key:&Vec<u8>,bytes:Option<Vec<u8>>|
            #[trigger] lookup.ensures(((),tree,key),Ok(((),bytes))) ==> checkpoint(tree,key@,bytes),
        forall|slot:&crate::checkpoint_value::ValueSlot,bytes:Vec<u8>|
            #[trigger] value.ensures(((),slot),Ok(((),bytes))) ==> replacement(*slot,bytes),
    ensures accounted_replay(chain,projection,checkpoint,replacement),
{
    hide(crate::overlay::OverlayMap::recovered_batch);
    hide(crate::overlay::OverlayMap::accounted_batch);
    assert forall|i:int| 0 <= i < history.len()-1 implies {
        let before = #[trigger] history[i];
        let after = history[i+1];
        let row = chain.newest_first@[chain.newest_first.len()-1-i];
        before.state.1.accounted_batch(((),before.totals),chain.tree,row.mutations@,
            ((),after.state.1,after.totals),checkpoint,replacement)
    } by {
        let before = history[i];
        let after = history[i+1];
        let row = chain.newest_first@[chain.newest_first.len()-1-i];
        before.state.1.account_recovered_batch(((),before.totals),m.root,row.object,row.mutations@,lookup,value,
            ((),after.state.1,after.totals),checkpoint,replacement);
    }
    assert(accounted_replay(chain,projection,checkpoint,replacement));
}

proof fn bind_measured_checkpoint<Page,F,Measure>(
    owner:&u64,chain:crate::delta_chain::Chain,measure:Measure,page:Page,check_value:F,
    version:ObjectFormatVersion,source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
    value_check:spec_fn(crate::checkpoint_value::ValueSlot)->bool,
)
    where Page:Fn((),ObjectId)->Result<((),crate::checkpoint_descent::Loaded),u8>,
        F:Fn(&crate::checkpoint_value::ValueSlot)->Result<(),u8>,
        Measure:FnOnce(&u64,Option<ObjectId>)->Result<crate::projection_recovery::Measured<(),()>,u8>,
    requires
        exists|m:crate::projection_recovery::Measured<(),()>|
            #[trigger] measure.ensures((owner,chain.tree),Ok(m)) && m.root == chain.tree && m.totals == chain.totals,
        forall|t:Option<ObjectId>,m:crate::projection_recovery::Measured<(),()>|
            #[trigger] measure.ensures((owner,t),Ok(m)) ==> match t {
                None => crate::delta_chain::zero(m.totals),
                Some(root) => exists|summary:crate::checkpoint_summary::ValidatedNode|
                    #[trigger] crate::checkpoint_summary::validated_checkpoint(root,summary,page,check_value)
                        && m.totals == summary.totals,
            },
        forall|slot:&crate::checkpoint_value::ValueSlot| #[trigger] check_value.ensures((slot,),Ok(())) ==> value_check(*slot),
        forall|before:(),next:(),id:ObjectId,h:crate::checkpoint_descent::Loaded|
            #[trigger] page.ensures((before,id),Ok((next,h))) ==> h.object == id
            && crate::checkpoint_record::ordered(h.node) && crate::checkpoint_record::descending(h.node)
            && (exists|record:ObjectRecord| #[trigger] source(*owner,id,record)
                && record.contents().1 == version.number()
                && record.contents().4 == 0
                && record.contents().5 == crate::ObjectClass::Metadata && checkpoint_wire_body(record,h)),
    ensures captured_measurement(owner,chain.tree,chain.totals,value_check,version,source),
{
    hide(checkpoint_wire_body);
    let m = choose|m:crate::projection_recovery::Measured<(),()>|
        #[trigger] measure.ensures((owner,chain.tree),Ok(m)) && m.root == chain.tree && m.totals == chain.totals;
    let tree = chain.tree;
    if let Some(root) = tree {
        let summary = choose|s:crate::checkpoint_summary::ValidatedNode|
            #[trigger] crate::checkpoint_summary::validated_checkpoint(root,s,page,check_value) && m.totals == s.totals;
        bind_captured_measurement(owner,root,summary,page,check_value,version,source,value_check);
        assert(captured_measurement(owner,tree,m.totals,value_check,version,source));
    } else {
        assert(captured_measurement(owner,tree,m.totals,value_check,version,source));
    }
}

/// Refine the native guarded snapshot handoff for a view with a published
/// root map and arena generation sampled under the same writer guard.
pub(super) fn capture_recovered_root<G,Select,Materialize,T>(
    owner:&u64,acquired:Result<G,u8>,select:Select,materialize:Materialize,
) -> (out:Result<Option<(crate::RootState,u64,T)>,u8>)
    where Select:Fn(&G,&u64)->Option<(crate::RootState,u64)>,
        Materialize:FnOnce(G,crate::RootState,u64)->Result<T,u8>,
    requires acquired matches Ok(g) ==> select.requires((&g,owner)),
        forall|g:G,root:crate::RootState,generation:u64| acquired == Ok(g)
            && #[trigger] select.ensures((&g,owner),Some((root,generation))) ==> materialize.requires((g,root,generation)),
    ensures match acquired {
        Err(error) => out == Err(error),
        Ok(g) => match out {
            Ok(None) => select.ensures((&g,owner),None),
            Ok(Some((root,generation,records))) => select.ensures((&g,owner),Some((root,generation)))
                && materialize.ensures((g,root,generation),Ok(records)),
            Err(error) => exists|root:crate::RootState,generation:u64|
                #[trigger] select.ensures((&g,owner),Some((root,generation)))
                && materialize.ensures((g,root,generation),Err(error)),
        },
    },
{
    let read = |guard:G,at:&u64| -> (out:Result<Option<(crate::RootState,u64,T)>,u8>)
        requires at == owner, acquired == Ok(guard),
        ensures match out {
            Ok(None) => select.ensures((&guard,at),None),
            Ok(Some((root,generation,records))) => select.ensures((&guard,at),Some((root,generation)))
                && materialize.ensures((guard,root,generation),Ok(records)),
            Err(error) => exists|root:crate::RootState,generation:u64|
                #[trigger] select.ensures((&guard,at),Some((root,generation)))
                && materialize.ensures((guard,root,generation),Err(error)),
        },
    {
        let Some((root,generation)) = select(&guard,at) else { return Ok(None); };
        let records = materialize(guard,root,generation)?;
        Ok(Some((root,generation,records)))
    };
    crate::root_transition::snapshot_guarded(owner,acquired,read)
}

/// The preloaded records, owner roots and arena generation belong to one guarded view.
struct RecoveredAuditView<'a> {
    roots:&'a std::collections::BTreeMap<u64,crate::RootState>,
    generation:u64,
    records:&'a std::collections::BTreeMap<ObjectId,ObjectRecord>,
}

fn capture_preloaded_audit<'a>(
    owner:&u64,acquired:Result<RecoveredAuditView<'a>,u8>,invalid:u8,
) -> (out:Result<Option<(crate::RootState,u64,Vec<(ObjectId,&'a ObjectRecord)>)>,u8>)
    requires acquired matches Ok(view) ==> vstd::std_specs::btree::btree_map_inv(view.roots)
        && crate::closure_walk::Source::valid(&crate::closure_load::Preload(view.records)),
    ensures match acquired {
        Err(error) => out == Err(error),
        Ok(view) => match out {
            Ok(None) => !view.roots@.contains_key(*owner),
            Ok(Some((root,generation,rows))) => {
                let ids = crate::closure_load::row_ids(rows@).to_set();
                let graph = crate::closure_walk::Source::edges(&crate::closure_load::Preload(view.records));
                &&& view.roots@.contains_key(*owner) && root == view.roots@[*owner]
                &&& generation == view.generation
                &&& crate::closure_walk::closed(root.commit,Set::empty(),graph,ids)
                &&& (forall|nodes:Set<ObjectId>| #[trigger] crate::closure_walk::closed(root.commit,Set::empty(),graph,nodes) ==> ids.subset_of(nodes))
                &&& (forall|i:int| 0 <= i < rows.len() ==> view.records@.contains_key(rows@[i].0)
                    && (#[trigger] rows@[i]).1.contents() == view.records@[rows@[i].0].contents())
            },
            Err(error) => error == invalid,
        },
    },
{
    let select = |view:&RecoveredAuditView<'a>,at:&u64| -> (out:Option<(crate::RootState,u64)>)
        requires vstd::std_specs::btree::btree_map_inv(view.roots),
        ensures out == if view.roots@.contains_key(*at) {Some((view.roots@[*at],view.generation))} else {None},
    {
        let root = crate::root_transition::published(view.roots,at)?;
        Some((root,view.generation))
    };
    let materialize = |view:RecoveredAuditView<'a>,root:crate::RootState,_:u64|
        -> (out:Result<Vec<(ObjectId,&'a ObjectRecord)>,u8>)
        requires crate::closure_walk::Source::valid(&crate::closure_load::Preload(view.records)),
        ensures match out {
            Ok(rows) => {
                let ids = crate::closure_load::row_ids(rows@).to_set();
                let graph = crate::closure_walk::Source::edges(&crate::closure_load::Preload(view.records));
                &&& crate::closure_walk::closed(root.commit,Set::empty(),graph,ids)
                &&& (forall|nodes:Set<ObjectId>| #[trigger] crate::closure_walk::closed(root.commit,Set::empty(),graph,nodes) ==> ids.subset_of(nodes))
                &&& (forall|i:int| 0 <= i < rows.len() ==> view.records@.contains_key(rows@[i].0)
                    && (#[trigger] rows@[i]).1.contents() == view.records@[rows@[i].0].contents())
            },
            Err(error) => error == invalid,
        },
    {
        match crate::closure_load::materialize(view.records,root.commit) {
            Ok(rows) => Ok(rows),
            Err(_) => Err(invalid),
        }
    };
    capture_recovered_root(owner,acquired,select,materialize)
}

/// Drive closure collection directly through the addressed record reader.
fn collect_captured_objects<L>(
    root:ObjectId,owner:&u64,load:L,source:Ghost<spec_fn(u64,ObjectId,ObjectRecord)->bool>,
    candidates:Ghost<Set<ObjectId>>,reject:u8,
) -> (out:Result<std::collections::BTreeMap<ObjectId,ObjectRecord>,crate::closure_walk::Failure<ObjectId,u8>>)
    where L:Fn(ObjectId)->Result<Option<ObjectRecord>,u8>+Copy,
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|id:ObjectId| #[trigger] load.requires((id,)),
        forall|id:ObjectId,record:ObjectRecord| #[trigger] load.ensures((id,),Ok(Some(record))) ==>
            (source@)(*owner,id,record) && candidates@.contains(id),
        forall|id:ObjectId,l:ObjectRecord,r:ObjectRecord|
            #![trigger (source@)(*owner,id,l), (source@)(*owner,id,r)]
            (source@)(*owner,id,l) && (source@)(*owner,id,r) ==> l.same_contents(&r),
    ensures out matches Ok(records) ==> vstd::std_specs::btree::btree_map_inv(&records)
        && forall|id:ObjectId| #[trigger] records@.contains_key(id) ==>
        exists|record:ObjectRecord| #[trigger] (source@)(*owner,id,record) && records@[id].same_contents(&record),
{
    let ghost domain = candidates@.filter(|id:ObjectId| exists|r:ObjectRecord| #[trigger] (source@)(*owner,id,r));
    let expected = Ghost(Map::new(domain,|id:ObjectId| choose|r:ObjectRecord| #[trigger] (source@)(*owner,id,r)));
    let addressed = |id:ObjectId| -> (out:Result<ObjectRecord,u8>)
        ensures out matches Ok(record) ==> load.ensures((id,),Ok(Some(record))),
    { load(id)?.ok_or(reject) };
    proof {
        assert forall|id:ObjectId,record:ObjectRecord| #[trigger] addressed.ensures((id,),Ok(record)) implies
            expected@.contains_key(id) && record.same_contents(&expected@[id]) by {
            assert(load.ensures((id,),Ok(Some(record))));
            assert((source@)(*owner,id,record));
            assert(domain.contains(id));
            assert((source@)(*owner,id,expected@[id]));
        }
    }
    let out = crate::closure_load::collect_captured(root,addressed,expected);
    proof {
        if let Ok(records) = &out {
            assert forall|id:ObjectId| #[trigger] records@.contains_key(id) implies
                exists|r:ObjectRecord| #[trigger] (source@)(*owner,id,r) && records@[id].same_contents(&r) by {
                assert(expected@.contains_key(id));
                assert((source@)(*owner,id,expected@[id]));
            }
        }
    }
    out
}

/// Close the owning graph using authenticated reads from one captured durable view.
fn collect_durable_audit_records<D,M,H,I>(root:ObjectId,owner:&u64,generation:u64,current:u64,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,
    lifecycle:u8,recovery:Result<(),u8>,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,digest:Ghost<spec_fn(ObjectRecord)->Seq<u8>>,
    reject:u8)
    -> (out:Result<std::collections::BTreeMap<ObjectId,ObjectRecord>,crate::closure_walk::Failure<ObjectId,u8>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
    requires vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(current_pending),
        vstd::std_specs::btree::btree_map_inv(current_index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> d@ == (digest@)(*r),
    ensures out matches Ok(records) ==> vstd::std_specs::btree::btree_map_inv(&records)
        && forall|id:ObjectId| #[trigger] records@.contains_key(id) ==>
            staged_or_durable(id,records@[id],Map::empty(),warm,*owner,
                pending_records(pending@),current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@),
{
    let members = Ghost(current_pending@.dom().union(current_index@.dom()));
    let source = Ghost(captured_source(warm,pending@,members@,generation,current,index@,
        reader.file.image(),format.scheme,digest@));
    let extra = Ghost(match warm { Some((_,id,_)) => Set::empty().insert(*id), None => Set::empty() });
    let candidates = Ghost(pending@.dom().union(index@.dom()).union(extra@));
    let load = |id:ObjectId| -> (out:Result<Option<ObjectRecord>,u8>)
        ensures out matches Ok(Some(record)) ==> (source@)(*owner,id,record) && candidates@.contains(id),
    {
        let staged = std::collections::BTreeMap::<ObjectId,ObjectRecord>::new();
        assert(staged@ =~= Map::empty());
        match captured_object(id,owner,generation,current,&staged,warm,lifecycle,recovery,pending,index,
            current_pending,current_index,reader,format,hash,identify,digest) {
            Ok(record) => {
                proof {
                    if let Some(r) = &record {
                        assert((source@)(*owner,id,*r));
                        assert(candidates@.contains(id));
                    }
                }
                Ok(record)
            },
            Err(_) => Err(reject),
        }
    };
    proof {
        assert forall|id:ObjectId,l:ObjectRecord,r:ObjectRecord|
            #![trigger (source@)(*owner,id,l), (source@)(*owner,id,r)]
            (source@)(*owner,id,l) && (source@)(*owner,id,r) implies l.same_contents(&r) by {
            same_captured_record(id,l,r,Map::empty(),warm,*owner,pending_records(pending@),members@,
                (generation,current),index@,reader.file.image(),format.scheme,digest@);
        }
    }
    let out = collect_captured_objects(root,owner,load,source,candidates,reject);
    proof {
        if let Ok(records) = &out {
            assert forall|id:ObjectId| #[trigger] records@.contains_key(id) implies
                staged_or_durable(id,records@[id],Map::empty(),warm,*owner,pending_records(pending@),
                    members@,generation,current,index@,reader.file.image(),format.scheme,digest@) by {
                let original = choose|r:ObjectRecord| #[trigger] (source@)(*owner,id,r)
                    && records@[id].same_contents(&r);
                assert((source@)(*owner,id,original));
                copy_captured_record(id,records@[id],original,Map::empty(),warm,*owner,pending_records(pending@),
                    members@,(generation,current),index@,reader.file.image(),format.scheme,digest@);
            }
        }
    }
    out
}

/// Copy the admitted record at the requested address in the owning closure.
fn load_collected_record(id:ObjectId,records:&std::collections::BTreeMap<ObjectId,ObjectRecord>)
    -> (out:Option<ObjectRecord>)
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(records),
    ensures out.is_some() == records@.contains_key(id),
        out matches Some(record) ==> record.same_contents(&records@[id]),
{
    match crate::closure_load::preloaded(id,records) {
        Ok(record) => Some(record.owned_record()),
        Err(_) => None,
    }
}

/// Require the same generation for the locations, reader and current engine state.
fn admit_audit_generation<M:crate::positional_read::Media>(
    captured:u64,current:u64,reader:&crate::read_admission::Reader<M>,
) -> (out:bool)
    ensures out == (captured == reader.generation && captured == current),
{
    let Some(read) = crate::batch_slots::BatchRead::begin(captured,reader.generation()) else {
        return false;
    };
    read.confirm(current).is_some()
}

/// Read the exact audit point, then pass its returned bytes to the production decoder.
fn decode_captured_audit<D,M,H,I,F,A,Decode,R>(
    namespace:&str,key:&str,owner:&u64,requested:crate::RootState,
    recovered_roots:&std::collections::BTreeMap<u64,crate::RootState>,
    generation:u64,current:u64,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,
    lifecycle:u8,recovery:Result<(),u8>,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,digest:Ghost<spec_fn(ObjectRecord)->Seq<u8>>,
    version:ObjectFormatVersion,check:F,translate:A,
    versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),
    maximum:u32,decode:Decode,errors:(u8,u8,u8),
) -> (out:Result<Option<R>,u8>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy, F:Fn(&[u8])->Option<u8>+Copy,
        A:Fn(ObjectId,crate::delta_totals::ApplyError<u8>)->u8,
        Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
    requires vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(recovered_roots),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(current_pending),
        vstd::std_specs::btree::btree_map_inv(current_index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> d@ == (digest@)(*r),
        forall|key:&[u8]| #[trigger] check.requires((key,)),
        forall|id:ObjectId,e:crate::delta_totals::ApplyError<u8>| #[trigger] translate.requires((id,e)),
        forall|bytes:&Vec<u8>| #[trigger] decode.requires((bytes,)),
    ensures (!recovered_roots@.contains_key(*owner) || recovered_roots@[*owner] != requested) ==> out == Err(errors.0),
        (generation != current || generation != reader.generation) ==> out == Err(errors.0),
        out matches Ok(Some(_)) ==> recovered_roots@.contains_key(*owner) && recovered_roots@[*owner] == requested
            && generation == current && generation == reader.generation,
        out matches Ok(Some(intent)) ==> exists|g:crate::header_graph::Graph,projection:crate::memo_projection::Projection<()>,bytes:Vec<u8>|
            #[trigger] captured_audit_selection(owner,requested,g,projection,version,check,
                captured_source(warm,pending@,current_pending@.dom().union(current_index@.dom()),
                    generation,current,index@,reader.file.image(),format.scheme,digest@),versions,maximum)
            && captured_point_bytes(owner,&projection,
                vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                    + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@),version,versions,maximum,
                captured_source(warm,pending@,current_pending@.dom().union(current_index@.dom()),
                    generation,current,index@,reader.file.image(),format.scheme,digest@),bytes)
            && #[trigger] decode.ensures((&bytes,),Ok(intent)),
{
    hide(checkpoint_wire_body);
    hide(crate::projection_recovery::chain_batches);
    hide(crate::overlay::OverlayMap::recovered_batch);
    hide(accounted_replay);
    hide(captured_slot_contents);
    hide(captured_point_bytes);
    let recovered = crate::root_transition::published(recovered_roots,owner);
    if !crate::hot_lookup::same_root(recovered,Some(requested)) || !admit_audit_generation(generation,current,reader) {
        return Err(errors.0);
    }
    use crate::hosted_audit_replay::recovery_row::{audit_graph_selected,admitted_chain,decode_audit_root_graph};
    let source = Ghost(captured_source(warm,pending@,current_pending@.dom().union(current_index@.dom()),
        generation,current,index@,reader.file.image(),format.scheme,digest@));
    let collected = match collect_durable_audit_records(requested.commit,owner,generation,current,
        warm,lifecycle,recovery,pending,index,current_pending,current_index,reader,format,hash,identify,
        digest,errors.1) {
        Ok(records) => records,
        Err(_) => return Err(errors.1),
    };
    let records = &collected;
    let load = |id:ObjectId| -> (out:Result<Option<ObjectRecord>,u8>)
        ensures out matches Ok(Some(record)) ==> (source@)(*owner,id,record),
    {
        let out = load_collected_record(id,records);
        proof {
            if let Some(record) = &out {
                assert(records@.contains_key(id));
                copy_captured_record(id,*record,records@[id],Map::empty(),warm,*owner,pending_records(pending@),
                    current_pending@.dom().union(current_index@.dom()),(generation,current),index@,
                    reader.file.image(),format.scheme,digest@);
                assert((source@)(*owner,id,*record));
            }
        }
        Ok(out)
    };
    let graph = |p:&u64,id:ObjectId| -> (out:Result<std::sync::Arc<ObjectRecord>,u8>)
        ensures out matches Ok(r) ==> (source@)(*p,id,*r),
    {
        if *p != *owner {
            return Err(errors.1);
        }
        match load(id)? {
            Some(record) => Ok(std::sync::Arc::new(record)),
            None => Err(errors.1),
        }
    };
    let spill_source = Ghost(|id:ObjectId| choose|record:ObjectRecord| #[trigger] (source@)(*owner,id,record));
    proof {
        assert forall|id:ObjectId,r:ObjectRecord| #[trigger] load.ensures((id,),Ok(Some(r))) implies
            r.same_contents(&(spill_source@)(id)) by {
            assert((source@)(*owner,id,r));
            assert((source@)(*owner,id,(spill_source@)(id)));
            same_captured_record(id,r,(spill_source@)(id),Map::empty(),warm,*owner,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),(generation,current),index@,
                reader.file.image(),format.scheme,digest@);
        }
    }
    let read = |ids:Vec<ObjectId>| -> (out:Result<Vec<Option<ObjectRecord>>,u8>)
        ensures out matches Ok(rows) ==> rows.len() == ids.len() &&
            forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some() ==>
                rows@[i].unwrap().same_contents(&(spill_source@)(ids@[i])),
    {
        let out = child_range::read_in_order(&ids,load);
        proof {
            if let Ok(rows) = &out {
                assert forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some() implies
                    rows@[i].unwrap().same_contents(&(spill_source@)(ids@[i])) by {
                    assert(load.ensures((ids@[i],),Ok(rows@[i])));
                }
            }
        }
        out
    };
    let validate = |key:&[u8]| -> (out:Result<(),u8>)
        ensures match out {Ok(()) => check.ensures((key,),None), Err(e) => check.ensures((key,),Some(e))},
    {
        match check(key) {Some(e) => Err(e),None => Ok(())}
    };
    let page = |_:(),id:ObjectId| -> (out:Result<((),crate::checkpoint_descent::Loaded),u8>)
        ensures out matches Ok((_,handle)) ==> handle.object == id
            && crate::checkpoint_record::ordered(handle.node) && crate::checkpoint_record::descending(handle.node)
            && exists|record:std::sync::Arc<ObjectRecord>|
            #[trigger] graph.ensures((owner,id),Ok(record))
            && (source@)(*owner,id,*record)
            && record.contents().1 == version.number() && record.contents().4 == 0
            && record.contents().5 == crate::ObjectClass::Metadata
            && crate::checkpoint_record::parsed(&*record,handle.node,validate) && checkpoint_wire_body(*record,handle),
    {
        let record = graph(owner,id)?;
        assert(graph.ensures((owner,id),Ok(record)));
        match crate::checkpoint_record::read(id,&record,version,validate) {
            Ok(handle) => {
                proof { bind_checkpoint_wire(&record,&handle,validate); }
                Ok(((),handle))
            },
            Err(_) => Err(errors.1),
        }
    };
    proof {
        assert forall|before:(),next:(),id:ObjectId,h:crate::checkpoint_descent::Loaded|
            #[trigger] page.ensures((before,id),Ok((next,h))) implies h.object == id
            && crate::checkpoint_record::ordered(h.node) && crate::checkpoint_record::descending(h.node)
            && (exists|record:ObjectRecord| #[trigger] (source@)(*owner,id,record)
                && record.contents().1 == version.number()
                && record.contents().4 == 0
                && record.contents().5 == crate::ObjectClass::Metadata && checkpoint_wire_body(record,h)) by {}
    }
    let captured_values = Ghost(|id:ObjectId,record:ObjectRecord| (source@)(*owner,id,record));
    let value_check = Ghost(|slot:crate::checkpoint_value::ValueSlot|
        valid_captured_value(slot,versions,maximum,captured_values@,spill_source@));
    let check_value = |slot:&crate::checkpoint_value::ValueSlot| -> (out:Result<(),u8>)
        ensures out.is_ok() ==> (value_check@)(*slot),
    {
        check_captured_value(slot,versions,maximum,load,read,errors.2,spill_source,captured_values)
    };
    let measure = |_:&u64,tree:Option<ObjectId>| -> (out:Result<crate::projection_recovery::Measured<(),()>,u8>)
        ensures out matches Ok(m) ==> m.root == tree && (match tree {
            None => crate::delta_chain::zero(m.totals),
            Some(root) => exists|summary:crate::checkpoint_summary::ValidatedNode|
                #[trigger] crate::checkpoint_summary::validated_checkpoint(root,summary,page,check_value)
                && m.totals == summary.totals,
        }),
    {
        measure_checkpoint(tree,page,check_value,errors.1)
    };
    proof {
        assert forall|t:Option<ObjectId>,m:crate::projection_recovery::Measured<(),()>|
            #[trigger] measure.ensures((owner,t),Ok(m)) implies match t {
                None => crate::delta_chain::zero(m.totals),
                Some(root) => exists|summary:crate::checkpoint_summary::ValidatedNode|
                    #[trigger] crate::checkpoint_summary::validated_checkpoint(root,summary,page,check_value)
                        && m.totals == summary.totals,
            } by {}
    }
    let start = |_:&u64| ();
    let read_value = |_:(),slot:&crate::checkpoint_value::ValueSlot| -> (out:Result<((),Vec<u8>),u8>)
        ensures out matches Ok(((),bytes)) ==> replay_value_bytes(slot,bytes,versions,maximum,load,spill_source@),
    {
        let bytes = resolve_replay_value(slot,versions,maximum,load,read,errors.2,spill_source)?;
        Ok(((),bytes))
    };
    let lookup_value = |_:(),tree:Option<ObjectId>,key:&Vec<u8>| -> (out:Result<((),Option<Vec<u8>>),u8>)
        ensures out matches Ok(((),bytes)) ==> match tree {
            None => bytes.is_none(),
            Some(root) => match bytes {
                None => crate::checkpoint_descent::finished((),root,key@,page,Ok(None)),
                Some(raw) => exists|slot:crate::checkpoint_value::ValueSlot|
                    #[trigger] crate::checkpoint_descent::finished((),root,key@,page,Ok(Some(slot)))
                    && replay_value_bytes(&slot,raw,versions,maximum,load,spill_source@),
            },
        },
    {
        let slot = match crate::checkpoint_descent::lookup((),tree,key.as_slice(),page) {
            Ok(slot) => Ok(slot),
            Err(_) => Err(errors.1),
        };
        let resolve_slot = |value:&crate::checkpoint_value::ValueSlot| -> (out:Result<Vec<u8>,u8>)
            ensures out matches Ok(bytes) ==> replay_value_bytes(value,bytes,versions,maximum,load,spill_source@),
        {
            resolve_replay_value(value,versions,maximum,load,read,errors.2,spill_source)
        };
        let ghost selected_slot = slot;
        let bytes = crate::related_selection::resolve_lookup(slot,resolve_slot)?;
        proof {
            if let Some(raw) = &bytes {
                let selected = selected_slot.unwrap().unwrap();
                let value = choose|value:&crate::checkpoint_value::ValueSlot|
                    *value == selected && #[trigger] resolve_slot.ensures((value,),Ok(*raw));
                assert(replay_value_bytes(value,*raw,versions,maximum,load,spill_source@));
            }
        }
        Ok(((),bytes))
    };
    let prior_bytes = Ghost(|tree:Option<ObjectId>,key:Seq<u8>,bytes:Option<Vec<u8>>|
        captured_checkpoint_bytes(owner,tree,key,bytes,version,versions,maximum,source@));
    let new_bytes = Ghost(|slot:crate::checkpoint_value::ValueSlot,bytes:Vec<u8>|
        captured_slots(owner,slot,bytes,versions,maximum,source@));
    proof {
        assert forall|tree:Option<ObjectId>,key:&Vec<u8>,bytes:Option<Vec<u8>>|
            #[trigger] lookup_value.ensures(((),tree,key),Ok(((),bytes))) implies (prior_bytes@)(tree,key@,bytes) by {
            if let Some(root) = tree {
                if let Some(raw) = bytes {
                    let slot = choose|slot:crate::checkpoint_value::ValueSlot|
                        #[trigger] crate::checkpoint_descent::finished((),root,key@,page,Ok(Some(slot)))
                        && replay_value_bytes(&slot,raw,versions,maximum,load,spill_source@);
                    bind_captured_checkpoint_slot(owner,root,key@,Some(slot),version,source@,page);
                    bind_captured_slot(owner,&slot,raw,versions,maximum,load,source@);
                } else {
                    bind_captured_checkpoint_slot(owner,root,key@,None,version,source@,page);
                }
            }
        }
        assert forall|slot:&crate::checkpoint_value::ValueSlot,bytes:Vec<u8>|
            #[trigger] read_value.ensures(((),slot),Ok(((),bytes))) implies (new_bytes@)(*slot,bytes) by {
            bind_captured_slot(owner,slot,bytes,versions,maximum,load,source@);
        }
    }
    let resolve = |p:&u64,head:ObjectId| -> (out:Result<crate::memo_projection::Projection<()>,u8>)
        requires p == owner,
        ensures out matches Ok(projection) ==> exists|chain:crate::delta_chain::Chain,end:Option<ObjectId>|
            #[trigger] admitted_chain(owner,head,version,check,chain,end,projection,source@)
            && captured_measurement(owner,chain.tree,chain.totals,value_check@,version,source@)
            && captured_replay_bytes(owner,chain,projection,versions,maximum,source@,version),
    {
        let result = replay_captured_projection(head,owner,version,check,graph,source,
            measure,start,(lookup_value,read_value),translate);
        proof {
            if let Ok(projection) = &result {
                let (chain,end) = choose|chain:crate::delta_chain::Chain,end:Option<ObjectId>|
                    #[trigger] admitted_chain(owner,head,version,check,chain,end,*projection,source@)
                    && (exists|m:crate::projection_recovery::Measured<(),()>,history:Seq<crate::delta_replay::Cursor<((),crate::overlay::OverlayMap)>>|
                        #[trigger] measure.ensures((owner,chain.tree),Ok(m)) && m.root == chain.tree && m.totals == chain.totals
                        && #[trigger] crate::projection_recovery::chain_batches(owner,head,chain,m,start,
                            lookup_value,read_value,history,(*projection,())));
                bind_measured_checkpoint(owner,chain,measure,page,check_value,version,source@,value_check@);
                let (m,history) = choose|m:crate::projection_recovery::Measured<(),()>,history:Seq<crate::delta_replay::Cursor<((),crate::overlay::OverlayMap)>>|
                    #[trigger] measure.ensures((owner,chain.tree),Ok(m)) && m.root == chain.tree && m.totals == chain.totals
                    && #[trigger] crate::projection_recovery::chain_batches(owner,head,chain,m,start,
                        lookup_value,read_value,history,(*projection,()));
                account_captured_replay(owner,head,chain,m,start,lookup_value,read_value,history,
                    *projection,prior_bytes@,new_bytes@);
                assert(captured_replay_bytes(owner,chain,*projection,versions,maximum,source@,version));
                assert(admitted_chain(owner,head,version,check,chain,end,*projection,source@));
            }
        }
        result
    };
    let empty = || -> (out:crate::memo_projection::Projection<()>)
        ensures out.overlay.is_empty_snapshot(), out.tree.is_none(),
    {
        crate::memo_projection::Projection {
            head:None,tree:None,overlay:crate::overlay::OverlayMap::empty(),depth:0,delta_bytes:0,
            totals:crate::checkpoint_totals::NodeTotals {entries:0,logical_bytes:0,quota_bytes:0},boundary:None,
        }
    };
    let retain_bytes = |bytes:&Vec<u8>| -> (out:Result<Vec<u8>,u8>)
        ensures out matches Ok(copy) && copy@ == bytes@,
    { Ok(bytes.clone()) };
    let observed = decode_audit_root_graph(namespace,key,owner,requested,recovered,version,graph,resolve,empty,
        (),page,versions,maximum,load,read,retain_bytes,errors,spill_source);
    proof {
        if let Ok(Some(bytes)) = &observed {
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            let (g,p) = choose|g:crate::header_graph::Graph,p:crate::memo_projection::Projection<()>|
                #[trigger] audit_graph_selected(owner,requested,graph,resolve,empty,g,p)
                && crate::hosted_audit_replay::recovery_row::selected_overlay_decode(&p.overlay,address,retain_bytes,*bytes)
                && crate::hosted_audit_replay::recovery_row::selected_checkpoint_decode(
                    &p,address,(),page,versions,maximum,load,spill_source@,retain_bytes,*bytes);
            bind_captured_point_bytes(owner,&p,address,version,versions,maximum,source@,page,load,retain_bytes,*bytes);
            assert(graph.ensures((owner,requested.commit),Ok(g.commit)));
            assert(graph.ensures((owner,g.state_id),Ok(g.state)));
            assert((source@)(*owner,requested.commit,*g.commit));
            assert((source@)(*owner,g.state_id,*g.state));
            assert(crate::header_graph::state_edge(*g.commit) matches Some(edge)
                && edge.fields() == (b"state"@,g.state_id,crate::ReferenceKind::Owns));
            let ghost selected = crate::hosted_audit_replay::recovery_row::selected_component(g);
            if selected.is_none() {
                assert(empty.ensures((),p));
                assert(p.overlay.is_empty_snapshot() && p.tree.is_none());
            } else {
                let head = choose|head:ObjectId| #[trigger] resolve.ensures((owner,head),Ok(p))
                    && (crate::header_graph::kv_edge(*g.state) matches Some(edge)
                        && edge.fields() == (b"kv"@,head,crate::ReferenceKind::Owns));
                assert(crate::header_graph::kv_edge(*g.state).unwrap().fields().1 == head);
                assert(exists|chain:crate::delta_chain::Chain,end:Option<ObjectId>|
                    #[trigger] admitted_chain(owner,head,version,check,chain,end,p,source@)
                    && captured_measurement(owner,chain.tree,chain.totals,value_check@,version,source@)
                    && captured_replay_bytes(owner,chain,p,versions,maximum,source@,version));
            }
            assert(captured_audit_selection(owner,requested,g,p,version,check,source@,versions,maximum));
            assert(exists|graph:crate::header_graph::Graph,projection:crate::memo_projection::Projection<()>|
                #[trigger] captured_audit_selection(owner,requested,graph,projection,version,check,source@,versions,maximum)
                && captured_point_bytes(owner,&projection,address,version,versions,maximum,source@,*bytes));
        }
    }
    let ghost selected = observed;
    let out = crate::audit_binding::decode_intent_read(observed,
        |error:u8| -> (mapped:u8) ensures mapped == error, {error},decode);
    proof {
        if let Ok(Some(intent)) = &out {
            let bytes = selected.unwrap().unwrap();
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            let (g,p) = choose|g:crate::header_graph::Graph,p:crate::memo_projection::Projection<()>|
                #[trigger] captured_audit_selection(owner,requested,g,p,version,check,source@,versions,maximum)
                && captured_point_bytes(owner,&p,address,version,versions,maximum,source@,bytes);
            assert(decode.ensures((&bytes,),Ok(*intent)));
            assert(captured_audit_selection(owner,requested,g,p,version,check,source@,versions,maximum));
        }
    }
    out
}

    }
}

verus! {
/// Compose the native ordered batch with its staged-or-owner-scoped source.
/// Duplicate visits remain distinct positions, each with its selected record.
fn load_owner_visits<E,L>(
    plan: &[child_range::Visit], owner: u64,
    staged: &std::collections::BTreeMap<ObjectId,ObjectRecord>, engine: L,
    expected: Ghost<spec_fn(ObjectId)->Option<ObjectRecord>>,
) -> (out: Result<Vec<(child_range::Visit,std::sync::Arc<ObjectRecord>)>,
    child_range::LoadError<crate::record_source::Error<E>>>)
    where L: Fn(&u64,ObjectId)->Result<Option<std::sync::Arc<ObjectRecord>>,E> + Copy,
    requires vstd::std_specs::btree::btree_map_inv(staged),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|p:&u64,id:ObjectId| #[trigger] engine.requires((p,id)),
        forall|p:&u64,id:ObjectId,r:std::sync::Arc<ObjectRecord>|
            #[trigger] engine.ensures((p,id),Ok(Some(r))) ==> *p == owner && (expected@)(id) == Some(*r),
    ensures out matches Ok(rows) ==> rows.len() == plan.len() &&
        forall|i:int| 0 <= i < rows.len() ==> #[trigger] rows@[i].0 == plan@[i] &&
            if staged@.contains_key(plan@[i].object) {
                rows@[i].1.same_contents(&staged@[plan@[i].object])
            } else { (expected@)(plan@[i].object) == Some(*rows@[i].1) },
{
    let read = |id: ObjectId| -> (out: Result<Option<std::sync::Arc<ObjectRecord>>,crate::record_source::Error<E>>)
        ensures out matches Ok(Some(r)) ==> if staged@.contains_key(id) {
            r.same_contents(&staged@[id])
        } else { (expected@)(id) == Some(*r) },
    { Ok(Some(crate::record_source::load(staged,&owner,id,crate::record_source::shared,engine)?)) };
    load_bound_visits(plan,read,Ghost(|id:ObjectId,r:std::sync::Arc<ObjectRecord>|
        if staged@.contains_key(id) { r.same_contents(&staged@[id]) }
        else { (expected@)(id) == Some(*r) }))
}

/// The KV ordered batch uses staging first and otherwise reads for the captured owner.
fn staged_inner_visits<E,L>(tree:&ObjectRecord,version:ObjectFormatVersion,node:child_range::Visit,
    fanout:usize,capacity:u64,bounds:(u32,u32),ends_file:bool,range:(u64,u64),
    captured_owner:u64,staged:&std::collections::BTreeMap<ObjectId,ObjectRecord>,engine:L,
    expected:Ghost<spec_fn(ObjectId)->Option<ObjectRecord>>)
    -> (out:Option<Vec<(child_range::Visit,std::sync::Arc<ObjectRecord>)>>)
    where L:Fn(&u64,ObjectId)->Result<Option<std::sync::Arc<ObjectRecord>>,E> + Copy,
    requires vstd::std_specs::btree::btree_map_inv(staged),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|p:&u64,id:ObjectId| #[trigger] engine.requires((p,id)),
        forall|p:&u64,id:ObjectId,r:std::sync::Arc<ObjectRecord>|
            #[trigger] engine.ensures((p,id),Ok(Some(r))) ==> *p == captured_owner && (expected@)(id) == Some(*r),
    ensures out matches Some(rows) ==> {
        let plan = rows@.map_values(|pair:(child_range::Visit,std::sync::Arc<ObjectRecord>)| pair.0);
        &&& child_range::tree_record(*tree,version)
        &&& (range.0 <= range.1 ==> child_range::covered(plan,range.0,range.1)
            == contribution(node,range.0,range.1))
        &&& forall|i:int| 0 <= i < rows.len() ==> {
            let pair = #[trigger] rows@[i];
            &&& super::selected_child(*tree,pair.0,capacity,bounds,ends_file,range)
            &&& owner_record(pair.0.object,pair.1,staged@,expected@)
        }
    },
{
    let batch = |ids:Vec<ObjectId>| -> (out:Result<Vec<Option<std::sync::Arc<ObjectRecord>>>,crate::record_source::Error<E>>)
        ensures out matches Ok(rows) ==> rows.len() == ids.len() &&
            forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some() ==>
                owner_record(ids@[i],rows@[i].unwrap(),staged@,expected@),
    {
        let out = crate::record_source::load_shared_in_order(staged,&captured_owner,&ids,engine);
        proof {
            if let Ok(rows) = &out {
                assert forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some() implies
                    owner_record(ids@[i],rows@[i].unwrap(),staged@,expected@) by {
                    if !staged@.contains_key(ids@[i]) {
                        assert(engine.ensures((&captured_owner,ids@[i]),Ok(rows@[i])));
                    }
                }
            }
        }
        out
    };
    super::load_admitted_tree(tree,version,node,fanout,capacity,bounds,ends_file,range,batch,
        Ghost(|id:ObjectId,r:std::sync::Arc<ObjectRecord>| owner_record(id,r,staged@,expected@)))
}

spec fn owner_record(id:ObjectId,record:std::sync::Arc<ObjectRecord>,staged:Map<ObjectId,ObjectRecord>,
    expected:spec_fn(ObjectId)->Option<ObjectRecord>) -> bool
{
    if staged.contains_key(id) { record.same_contents(&staged[id]) }
    else { expected(id) == Some(*record) }
}

/// Use the native KV source ordering for every recursive record request.
fn staged_recursive_range<E,L>(node:super::ProofRangeNode,initial:Vec<u8>,version:ObjectFormatVersion,
    limits:(usize,u64,(u32,u32)),range:(u64,u64),owner:u64,
    staged:&std::collections::BTreeMap<ObjectId,ObjectRecord>,engine:L,
    engine_record:Ghost<spec_fn(ObjectId)->ObjectRecord>)
    -> (out:Result<Vec<u8>,chunk_range::Error>)
    where L:Fn(&u64,ObjectId)->Result<Option<std::sync::Arc<ObjectRecord>>,E>+Copy,
    requires node.shape.logical_bytes == node.path.length, node.base_offset == node.path.base,
        child_range::intersects(node.path,range.0,range.1), range.0 <= range.1,
        vstd::std_specs::btree::btree_map_inv(staged),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|p:&u64,id:ObjectId| #[trigger] engine.requires((p,id)),
        forall|p:&u64,id:ObjectId,r:std::sync::Arc<ObjectRecord>|
            #[trigger] engine.ensures((p,id),Ok(Some(r))) ==>
                *p == owner && r.same_contents(&(engine_record@)(id)),
    ensures out matches Ok(bytes) ==> bytes@ == initial@ + super::sourced_range(
        node.shape.tree_depth as nat,node.path,node.record,range,
        |id:ObjectId| if staged@.contains_key(id) { staged@[id] } else { (engine_record@)(id) }),
{
    let source = Ghost(|id:ObjectId| if staged@.contains_key(id) { staged@[id] } else { (engine_record@)(id) });
    let batch = |ids:Vec<ObjectId>| -> (out:Result<Vec<Option<ObjectRecord>>,crate::record_source::Error<E>>)
        ensures out matches Ok(rows) ==> rows.len() == ids.len() &&
            forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some()
                ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
    {
        let read = |id:ObjectId| -> (out:Result<Option<ObjectRecord>,crate::record_source::Error<E>>)
            ensures out matches Ok(Some(r)) ==> r.same_contents(&(source@)(id)),
        {
            let shared = crate::record_source::load(staged,&owner,id,
                crate::record_source::shared,engine)?;
            let record = shared.owned_record();
            proof {
                assert forall|i:int| 0 <= i < record.contents().3.len() implies
                    (#[trigger] record.contents().3[i]).fields() == (source@)(id).contents().3[i].fields() by {
                    assert(record.contents().3[i].fields() == shared.contents().3[i].fields());
                }
            }
            Ok(Some(record))
        };
        let out = child_range::read_in_order(&ids,read);
        proof {
            if let Ok(rows) = &out {
                assert forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some() implies
                    rows@[i].unwrap().same_contents(&(source@)(ids@[i])) by {
                    assert(read.ensures((ids@[i],),Ok(rows@[i])));
                }
            }
        }
        out
    };
    super::append_sourced_range(node,initial,version,limits,range,batch,source)
}

/// Each position carries its own captured frame and digest witness.
spec fn authentic_child(id:ObjectId,owned:ObjectRecord,place:Map<ObjectId,crate::ArenaLocation>,
    image:Seq<u8>,scheme:crate::root_wire::Scheme,identify:spec_fn(ObjectRecord)->Seq<u8>) -> bool
{
    place.contains_key(id) && (exists|body:Seq<u8>,record:ObjectRecord|
        #[trigger] crate::verified_record::record_at(body,40,scheme,record)
        && body == image.subrange(place[id].offset as int+52,
            place[id].offset as int+52+place[id].payload_len)
        && owned.same_contents(&record) && identify(record) == id.digest())
}

/// The production ordered batch preserves physical provenance independently at
/// each visit, including repeated object IDs.
fn authenticated_visits<E,L>(plan:&[child_range::Visit],read:L,
    place:Ghost<Map<ObjectId,crate::ArenaLocation>>,image:Ghost<Seq<u8>>,
    scheme:crate::root_wire::Scheme,identify:Ghost<spec_fn(ObjectRecord)->Seq<u8>>)
    -> (out:Result<Vec<(child_range::Visit,ObjectRecord)>,child_range::LoadError<E>>)
    where L:Fn(ObjectId)->Result<Option<ObjectRecord>,E>,
    requires forall|id:ObjectId| #[trigger] read.requires((id,)),
        forall|id:ObjectId,r:ObjectRecord| #[trigger] read.ensures((id,),Ok(Some(r))) ==>
            authentic_child(id,r,place@,image@,scheme,identify@),
    ensures out matches Ok(rows) ==> rows.len() == plan.len() &&
        forall|i:int| 0 <= i < plan.len() ==> #[trigger] rows@[i].0 == plan@[i] &&
            authentic_child(plan@[i].object,rows@[i].1,place@,image@,scheme,identify@),
{
    load_bound_visits(plan,read,Ghost(|id:ObjectId,r:ObjectRecord|
        authentic_child(id,r,place@,image@,scheme,identify@)))
}

spec fn staged_or_durable(id:ObjectId,record:ObjectRecord,staged:Map<ObjectId,ObjectRecord>,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,owner:u64,
    pending:Map<ObjectId,ObjectRecord>,current_members:Set<ObjectId>,sample:u64,current:u64,
    index:Map<ObjectId,crate::ArenaLocation>,image:Seq<u8>,scheme:crate::root_wire::Scheme,
    digest:spec_fn(ObjectRecord)->Seq<u8>) -> bool
{
    if staged.contains_key(id) { record.same_contents(&staged[id]) }
    else if warm.is_some() && warm.unwrap().0 == owner && warm.unwrap().1 == id {
        record.same_contents(&*warm.unwrap().2)
    }
    else if pending.contains_key(id) {
        sample == current && current_members.contains(id) && record.same_contents(&pending[id])
    } else { authentic_child(id,record,index,image,scheme,digest) }
}

proof fn same_content_witness(left:&ObjectRecord,right:&ObjectRecord,common:&ObjectRecord)
    requires left.same_contents(common), right.same_contents(common),
    ensures left.same_contents(right),
{
    assert forall|i:int| 0 <= i < left.contents().3.len() implies
        (#[trigger] left.contents().3[i]).fields() == (#[trigger] right.contents().3[i]).fields() by {
        assert(left.contents().3[i].fields() == common.contents().3[i].fields());
        assert(right.contents().3[i].fields() == common.contents().3[i].fields());
    }
}

/// Copying logical contents preserves membership in the same captured source.
proof fn copy_captured_record(id:ObjectId,copy:ObjectRecord,original:ObjectRecord,staged:Map<ObjectId,ObjectRecord>,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,owner:u64,
    pending:Map<ObjectId,ObjectRecord>,members:Set<ObjectId>,generations:(u64,u64),
    index:Map<ObjectId,crate::ArenaLocation>,image:Seq<u8>,scheme:crate::root_wire::Scheme,
    digest:spec_fn(ObjectRecord)->Seq<u8>)
    requires copy.same_contents(&original),
        staged_or_durable(id,original,staged,warm,owner,pending,members,generations.0,generations.1,index,image,scheme,digest),
    ensures staged_or_durable(id,copy,staged,warm,owner,pending,members,generations.0,generations.1,index,image,scheme,digest),
{
    if staged.contains_key(id) {
        same_content_witness(&copy,&staged[id],&original);
    } else if warm.is_some() && warm.unwrap().0 == owner && warm.unwrap().1 == id {
        same_content_witness(&copy,&*warm.unwrap().2,&original);
    } else if pending.contains_key(id) {
        same_content_witness(&copy,&pending[id],&original);
    } else {
        let body = image.subrange(index[id].offset as int+52,
            index[id].offset as int+52+index[id].payload_len);
        let wire = choose|r:ObjectRecord| #[trigger] crate::verified_record::record_at(body,40,scheme,r)
            && original.same_contents(&r) && digest(r) == id.digest();
        same_content_witness(&copy,&wire,&original);
        assert(authentic_child(id,copy,index,image,scheme,digest));
    }
}

/// Two successful observations from one captured source agree on logical contents.
proof fn same_captured_record(id:ObjectId,left:ObjectRecord,right:ObjectRecord,staged:Map<ObjectId,ObjectRecord>,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,owner:u64,
    pending:Map<ObjectId,ObjectRecord>,members:Set<ObjectId>,generations:(u64,u64),
    index:Map<ObjectId,crate::ArenaLocation>,image:Seq<u8>,scheme:crate::root_wire::Scheme,
    digest:spec_fn(ObjectRecord)->Seq<u8>)
    requires staged_or_durable(id,left,staged,warm,owner,pending,members,generations.0,generations.1,index,image,scheme,digest),
        staged_or_durable(id,right,staged,warm,owner,pending,members,generations.0,generations.1,index,image,scheme,digest),
    ensures left.same_contents(&right),
{
    if staged.contains_key(id) {
        same_content_witness(&left,&right,&staged[id]);
    } else if warm.is_some() && warm.unwrap().0 == owner && warm.unwrap().1 == id {
        same_content_witness(&left,&right,&*warm.unwrap().2);
    } else if pending.contains_key(id) {
        same_content_witness(&left,&right,&pending[id]);
    } else {
        let a = choose|r:ObjectRecord| #[trigger] left.same_contents(&r)
            && crate::verified_record::record_at(image.subrange(index[id].offset as int+52,
                index[id].offset as int+52+index[id].payload_len),40,scheme,r)
            && digest(r) == id.digest();
        let b = choose|r:ObjectRecord| #[trigger] right.same_contents(&r)
            && crate::verified_record::record_at(image.subrange(index[id].offset as int+52,
                index[id].offset as int+52+index[id].payload_len),40,scheme,r)
            && digest(r) == id.digest();
        let body = image.subrange(index[id].offset as int+52,index[id].offset as int+52+index[id].payload_len);
        crate::verified_record::same_decoded_record(body,40,scheme,a,b);
        assert(right.same_contents(&a)) by {
            assert forall|i:int| 0 <= i < right.contents().3.len() implies
                (#[trigger] right.contents().3[i]).fields() == a.contents().3[i].fields() by {
                assert(right.contents().3[i].fields() == b.contents().3[i].fields());
                assert(a.contents().3[i].fields() == b.contents().3[i].fields());
            }
        };
        same_content_witness(&left,&right,&a);
    }
}

/// Supply the recursive worker with one logical record per captured object ID.
fn captured_recursive_range<E,L>(node:super::ProofRangeNode,initial:Vec<u8>,version:ObjectFormatVersion,
    limits:(usize,u64,(u32,u32)),range:(u64,u64),read:L,owner:u64,
    Ghost(staged):Ghost<Map<ObjectId,ObjectRecord>>,
    Ghost(warm):Ghost<Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>>,
    Ghost(pending):Ghost<Map<ObjectId,ObjectRecord>>,Ghost(members):Ghost<Set<ObjectId>>,
    generations:(u64,u64),Ghost(index):Ghost<Map<ObjectId,crate::ArenaLocation>>,
    Ghost(image):Ghost<Seq<u8>>,scheme:crate::root_wire::Scheme,
    Ghost(digest):Ghost<spec_fn(ObjectRecord)->Seq<u8>>)
    -> (out:Result<Vec<u8>,chunk_range::Error>)
    where L:Fn(ObjectId)->Result<Option<ObjectRecord>,E>+Copy,
    requires node.shape.logical_bytes == node.path.length, node.base_offset == node.path.base,
        child_range::intersects(node.path,range.0,range.1), range.0 <= range.1,
        forall|id:ObjectId| #[trigger] read.requires((id,)),
        forall|id:ObjectId,r:ObjectRecord| #[trigger] read.ensures((id,),Ok(Some(r))) ==>
            staged_or_durable(id,r,staged,&warm,owner,pending,members,generations.0,generations.1,index,image,scheme,digest),
    ensures out matches Ok(bytes) ==> exists|source:spec_fn(ObjectId)->ObjectRecord|
        bytes@ == initial@ + #[trigger] super::sourced_range(node.shape.tree_depth as nat,node.path,node.record,range,source)
        && (forall|id:ObjectId,r:ObjectRecord| #[trigger] read.ensures((id,),Ok(Some(r))) ==>
            r.same_contents(&source(id))),
{
    let ghost admits = |id:ObjectId,r:ObjectRecord|
        staged_or_durable(id,r,staged,&warm,owner,pending,members,generations.0,generations.1,index,image,scheme,digest);
    let source = Ghost(|id:ObjectId| choose|r:ObjectRecord| #[trigger] admits(id,r));
    proof {
        assert forall|id:ObjectId,r:ObjectRecord| #[trigger] read.ensures((id,),Ok(Some(r))) implies
            r.same_contents(&(source@)(id)) by {
            assert(admits(id,r));
            assert(admits(id,(source@)(id)));
            same_captured_record(id,r,(source@)(id),staged,&warm,owner,pending,members,generations,index,image,scheme,digest);
        }
    }
    let batch = |ids:Vec<ObjectId>| -> (out:Result<Vec<Option<ObjectRecord>>,E>)
        ensures out matches Ok(rows) ==> rows.len() == ids.len() &&
            forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some() ==>
                rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
    {
        let out = child_range::read_in_order(&ids,read);
        proof {
            if let Ok(rows) = &out {
                assert forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some() implies
                    rows@[i].unwrap().same_contents(&(source@)(ids@[i])) by {
                    assert(read.ensures((ids@[i],),Ok(rows@[i])));
                }
            }
        }
        out
    };
    super::append_sourced_range(node,initial,version,limits,range,batch,source)
}

spec fn staged_durable_batch(rows:Seq<(child_range::Visit,ObjectRecord)>,
    plan:Seq<child_range::Visit>,staged:Map<ObjectId,ObjectRecord>,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,owner:u64,
    pending:Map<ObjectId,ObjectRecord>,current_members:Set<ObjectId>,sample:u64,current:u64,
    index:Map<ObjectId,crate::ArenaLocation>,image:Seq<u8>,scheme:crate::root_wire::Scheme,
    digest:spec_fn(ObjectRecord)->Seq<u8>) -> bool
{
    rows.len() == plan.len() && forall|i:int| 0 <= i < plan.len() ==>
        #[trigger] rows[i].0 == plan[i] &&
        staged_or_durable(plan[i].object,rows[i].1,staged,warm,owner,pending,current_members,sample,current,index,image,scheme,digest)
}

spec fn pending_records<D>(pending:Map<ObjectId,
    crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>) -> Map<ObjectId,ObjectRecord>
{
    Map::new(pending.dom(),|id:ObjectId| *pending[id].record)
}

/// Resolve one record using the checked staged and captured engine read paths.
fn captured_object<D,M,H,I>(id:ObjectId,owner:&u64,generation:u64,current:u64,
    staged:&std::collections::BTreeMap<ObjectId,ObjectRecord>,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,
    lifecycle:u8,recovery:Result<(),u8>,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,digest:Ghost<spec_fn(ObjectRecord)->Seq<u8>>)
    -> (out:Result<Option<ObjectRecord>,crate::record_source::Error<chunk_range::Error>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
    requires vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(staged),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(current_pending),
        vstd::std_specs::btree::btree_map_inv(current_index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> d@ == (digest@)(*r),
    ensures out matches Ok(Some(record)) ==> staged_or_durable(id,record,staged@,warm,*owner,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,index@,reader.file.image(),format.scheme,digest@),
        out matches Ok(Some(_)) && !staged@.contains_key(id)
            && !(warm.is_some() && warm.unwrap().0 == *owner && warm.unwrap().1 == id)
            ==> generation == current && (current_pending@.contains_key(id) || current_index@.contains_key(id)),
{
    let probe = |_:(),captured_owner:&u64,key:ObjectId|
        -> (out:Result<((),Option<ObjectRecord>),chunk_range::Error>)
        ensures out matches Ok(((),Some(record))) ==> warm.is_some()
            && warm.unwrap().0 == *captured_owner && warm.unwrap().1 == key
            && record.same_contents(&*warm.unwrap().2),
            out == Ok(((),None)) ==> !(warm.is_some() && warm.unwrap().0 == *captured_owner && warm.unwrap().1 == key),
    {
        if let Some((cache_owner,cache_key,cached)) = warm {
            let resident = crate::hosted_batch_slots::attached_cache_read_preserves_record(
                *cache_owner,*captured_owner,*cache_key,key,std::sync::Arc::clone(cached),lifecycle,recovery,0,0,
            ).map_err(|_| chunk_range::Error::Outside)?;
            return Ok(((),resident));
        }
        Ok(((),None))
    };
    use crate::read_admission::Attempt;
    let read = |_:(),captured_owner:&u64,key:ObjectId|
        -> (out:Result<((),Attempt<ObjectRecord>),chunk_range::Error>)
        ensures out matches Ok(((),Attempt::Found(record))) ==> if pending@.contains_key(key) {
            generation == current && (current_pending@.contains_key(key) || current_index@.contains_key(key))
                && record.same_contents(&*pending@[key].record)
        } else { reader.generation == generation && generation == current
            && (current_pending@.contains_key(key) || current_index@.contains_key(key)) &&
            authentic_child(key,record,index@,reader.file.image(),format.scheme,digest@) },
    {
        if pending.contains_key(&key) {
            let Ok(attempt) = crate::hosted_batch_slots::pending_attempt_preserves_owned_record(
                captured_owner,key,generation,current,pending,index,
                current_pending,current_index,
            ) else { return Err(chunk_range::Error::Outside); };
            return match attempt {
                Attempt::Found((_owner,_key,record)) => Ok(((),Attempt::Found(record))),
                Attempt::Missing => Ok(((),Attempt::Missing)),
                Attempt::Retry => Err(chunk_range::Error::Outside),
            };
        }
        assert(!pending@.contains_key(key));
        let Ok(attempt) = crate::hosted_batch_slots::captured_index_selects_the_authenticated_record(
            captured_owner,key,generation,pending,index,reader,format,hash,identify,
        ) else { return Err(chunk_range::Error::Outside); };
        match attempt {
            Attempt::Found(owned) => {
                proof {
                    assert(attempt == crate::read_admission::Attempt::Found(owned));
                    assert(index@.contains_key(key));
                    let (record,body) = choose|record:ObjectRecord,body:Vec<u8>|
                        #[trigger] owned.same_contents(&record)
                        && #[trigger] crate::verified_record::record_at(body@,40,format.scheme,record)
                        && body@ == reader.file.image().subrange(index@[key].offset as int+52,
                            index@[key].offset as int+52+index@[key].payload_len)
                        && (exists|d:[u8;32]| #[trigger] identify.ensures((&record,),d) && d@ == key.digest());
                    let d = choose|d:[u8;32]| #[trigger] identify.ensures((&record,),d) && d@ == key.digest();
                    assert(d@ == (digest@)(record));
                    assert(crate::verified_record::record_at(body@,40,format.scheme,record));
                }
                let Some(retained) = crate::read_admission::retain_indexed(
                    captured_owner,key,(generation,current),owned,current_index,current_pending,
                    |_:&u64,_:ObjectId,record:ObjectRecord| -> (retained:ObjectRecord)
                        ensures retained == record,
                    { record },
                ) else { return Err(chunk_range::Error::Outside); };
                Ok(((),Attempt::Found(retained)))
            },
            Attempt::Missing => Ok(((),Attempt::Missing)),
            Attempt::Retry => Err(chunk_range::Error::Outside),
        }
    };
    let engine = |captured_owner:&u64,key:ObjectId| -> (out:Result<Option<ObjectRecord>,chunk_range::Error>)
        requires captured_owner == owner,
        ensures out matches Ok(Some(record)) ==> if warm.is_some() && warm.unwrap().0 == *owner && warm.unwrap().1 == key {
            record.same_contents(&*warm.unwrap().2)
        } else if pending@.contains_key(key) {
            generation == current && (current_pending@.contains_key(key) || current_index@.contains_key(key))
                && record.same_contents(&*pending@[key].record)
        } else { reader.generation == generation && generation == current
            && (current_pending@.contains_key(key) || current_index@.contains_key(key)) &&
            authentic_child(key,record,index@,reader.file.image(),format.scheme,digest@) },
    {
        crate::read_admission::read_until_current(captured_owner,key,(),probe,read)
    };
    let copy = |record:&ObjectRecord| -> (out:ObjectRecord)
        ensures out.same_contents(record),
    { record.owned_record() };
    let result = crate::record_source::load(staged,owner,id,copy,engine)?;
    proof {
        if staged@.contains_key(id) { assert(copy.ensures((&staged@[id],),result)); }
        else { assert(engine.ensures((owner,id),Ok(Some(result)))); }
    }
    Ok(Some(result))
}

/// Reconstruct through repeated reads of the concrete captured source.
fn indexed_recursive_range<D,M,H,I>(node:super::ProofRangeNode,initial:Vec<u8>,version:ObjectFormatVersion,
    limits:(usize,u64,(u32,u32)),range:(u64,u64),owner:&u64,generation:u64,current:u64,
    staged:&std::collections::BTreeMap<ObjectId,ObjectRecord>,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,
    lifecycle:u8,recovery:Result<(),u8>,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,digest:Ghost<spec_fn(ObjectRecord)->Seq<u8>>)
    -> (out:Result<Vec<u8>,chunk_range::Error>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
    requires vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(staged),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(current_pending),
        vstd::std_specs::btree::btree_map_inv(current_index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> d@ == (digest@)(*r),
        node.shape.logical_bytes == node.path.length, node.base_offset == node.path.base,
        child_range::intersects(node.path,range.0,range.1), range.0 <= range.1,
    ensures out matches Ok(bytes) ==> exists|source:spec_fn(ObjectId)->ObjectRecord|
        bytes@ == initial@ + #[trigger] super::sourced_range(node.shape.tree_depth as nat,node.path,node.record,range,source),
{
    let read = |id:ObjectId| -> (out:Result<Option<ObjectRecord>,crate::record_source::Error<chunk_range::Error>>)
        ensures out matches Ok(Some(record)) ==>
            staged_or_durable(id,record,staged@,warm,*owner,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,index@,reader.file.image(),format.scheme,digest@),
    {
        captured_object(id,owner,generation,current,staged,warm,lifecycle,recovery,
            pending,index,current_pending,current_index,reader,format,hash,identify,digest)
    };
    captured_recursive_range(node,initial,version,limits,range,read,*owner,Ghost(staged@),Ghost(*warm),
        Ghost(pending_records(pending@)),Ghost(current_pending@.dom().union(current_index@.dom())),
        (generation,current),Ghost(index@),Ghost(reader.file.image()),format.scheme,digest)
}

/// Resolve every selected child from staging, pending WAL, or its indexed frame.
fn indexed_visits<D,M,H,I>(plan:&[child_range::Visit],owner:&u64,generation:u64,current:u64,
    staged:&std::collections::BTreeMap<ObjectId,ObjectRecord>,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,
    lifecycle:u8,recovery:Result<(),u8>,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,digest:Ghost<spec_fn(ObjectRecord)->Seq<u8>>)
    -> (out:Result<Vec<(child_range::Visit,ObjectRecord)>,child_range::LoadError<crate::record_source::Error<chunk_range::Error>>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
    requires vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(staged),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(current_pending),
        vstd::std_specs::btree::btree_map_inv(current_index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> d@ == (digest@)(*r),
    ensures out matches Ok(rows) ==>
        staged_durable_batch(rows@,plan@,staged@,warm,*owner,pending_records(pending@),
            current_pending@.dom().union(current_index@.dom()),generation,current,index@,reader.file.image(),format.scheme,digest@),
{
    let read = |id:ObjectId| -> (out:Result<Option<ObjectRecord>,crate::record_source::Error<chunk_range::Error>>)
        ensures out matches Ok(Some(record)) ==>
            staged_or_durable(id,record,staged@,warm,*owner,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,index@,reader.file.image(),format.scheme,digest@),
    { captured_object(id,owner,generation,current,staged,warm,lifecycle,recovery,pending,index,current_pending,current_index,reader,format,hash,identify,digest) };
    let out = load_bound_visits(plan,read,Ghost(|id:ObjectId,r:ObjectRecord|
        staged_or_durable(id,r,staged@,warm,*owner,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,index@,reader.file.image(),format.scheme,digest@)));
    if let Ok(rows) = out {
        assert(rows.len() == plan.len());
        assert forall|i:int| 0 <= i < plan.len() implies #[trigger] rows@[i].0 == plan@[i] &&
            staged_or_durable(plan@[i].object,rows@[i].1,staged@,warm,*owner,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,index@,reader.file.image(),format.scheme,digest@) by {
            assert(rows@[i].0 == plan@[i]);
        }
        assert(staged_durable_batch(rows@,plan@,staged@,warm,*owner,pending_records(pending@),
            current_pending@.dom().union(current_index@.dom()),generation,current,index@,reader.file.image(),format.scheme,digest@));
        return Ok(rows);
    }
    out
}

spec fn admitted_leaf_bytes(rows:Seq<(child_range::Visit,ObjectRecord)>,start:u64,end:u64) -> Seq<u8> {
    sibling_bytes(rows,|v:child_range::Visit,r:ObjectRecord| r.contents().2.subrange(
            chunk_range::begin(v.base,start),chunk_range::limit(v.base,end,r.contents().2.len())))
}

/// Release exactly the ordered leaf slices from the admitted mixed-source records.
/// Resolve every selected child from staging, pending WAL, or its indexed frame.
fn mixed_leaf_range<D,M,H,I>(plan:&[child_range::Visit],owner:&u64,generation:u64,current:u64,
    staged:&std::collections::BTreeMap<ObjectId,ObjectRecord>,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,
    lifecycle:u8,recovery:Result<(),u8>,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,digest:Ghost<spec_fn(ObjectRecord)->Seq<u8>>,
    version:ObjectFormatVersion,start:u64,end:u64,extent:usize)
    -> (out:Result<Vec<u8>,chunk_range::Error>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
    requires vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(staged),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(current_pending),
        vstd::std_specs::btree::btree_map_inv(current_index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> d@ == (digest@)(*r),
    ensures out matches Ok(bytes) ==> bytes.len() == extent &&
        (exists|rows:Seq<(child_range::Visit,ObjectRecord)>|
            #[trigger] admitted_leaf_bytes(rows,start,end) == bytes@ &&
            staged_durable_batch(rows,plan@,staged@,warm,*owner,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,index@,
                reader.file.image(),format.scheme,digest@)),
{
    let Ok(rows) = indexed_visits(plan,owner,generation,current,staged,warm,lifecycle,recovery,
        pending,index,current_pending,current_index,reader,format,hash,identify,digest)
        else { return Err(chunk_range::Error::Outside); };
    let mut bytes = append_chunk_siblings(rows,Vec::new(),version,start,end)?;
    let ghost assembled = bytes@;
    assert(assembled =~= admitted_leaf_bytes(rows@,start,end));
    let output = chunk_range::RangeOutput::Buffer(&mut bytes);
    assert(output.snapshot() == chunk_range::Output::Bytes(assembled));
    chunk_range::RangeOutput::complete(&output,extent,(),
        || -> (error:chunk_range::Error) ensures error is Outside, { chunk_range::Error::Outside })?;
    let chunk_range::RangeOutput::Buffer(bytes) = output else {
        assert(false);
        return Err(chunk_range::Error::Outside);
    };
    let released = bytes.clone();
    assert(released@ == admitted_leaf_bytes(rows@,start,end));
    Ok(released)
}

/// Compose native inner-node decoding and source-bound loads with the child append contract.
fn mixed_inner_range<D,M,H,I,P,F>(node:child_range::Visit,tree:&ObjectRecord,capacity:u64,owner:&u64,generation:u64,current:u64,
    staged:&std::collections::BTreeMap<ObjectId,ObjectRecord>,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,
    lifecycle:u8,recovery:Result<(),u8>,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,digest:Ghost<spec_fn(ObjectRecord)->Seq<u8>>,
    profile:P,append:F,child_bytes:Ghost<spec_fn(child_range::Visit,ObjectRecord)->Seq<u8>>,
    start:u64,end:u64)

    -> (out:Result<Vec<u8>,chunk_range::Error>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
        P:Fn(usize,u64,u64)->Result<(),chunk_range::Error>,
        F:Fn(Vec<u8>,child_range::Visit,ObjectRecord)->Result<Vec<u8>,chunk_range::Error>,
    requires start <= end,
        forall|i:usize,l:u64,c:u64| #[trigger] profile.requires((i,l,c)),
        forall|bytes:Vec<u8>,v:child_range::Visit,r:ObjectRecord| #[trigger] append.requires((bytes,v,r)),
        forall|bytes:Vec<u8>,v:child_range::Visit,r:ObjectRecord,next:Vec<u8>|
            #[trigger] append.ensures((bytes,v,r),Ok(next)) ==> next@ == bytes@ + (child_bytes@)(v,r),
        forall|v:child_range::Visit,r:ObjectRecord| child_range::intersects(v,start,end) ==> (#[trigger] (child_bytes@)(v,r)).len() == contribution(v,start,end),
        vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(staged),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(current_pending),
        vstd::std_specs::btree::btree_map_inv(current_index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> d@ == (digest@)(*r),
    ensures out matches Ok(bytes) ==> bytes.len() == contribution(node,start,end) &&
        (exists|decoded:Seq<(ObjectId,u64,u64)>,rows:Seq<(child_range::Visit,ObjectRecord)>|
            #![trigger child_range::length(decoded), sibling_bytes(rows,child_bytes@)]
            child_range::length(decoded) == node.length && child_range::count_chunks(decoded) == node.chunks &&
            decoded.len() == tree.contents().3.len() &&
            (forall|i:int| 0 <= i < decoded.len() ==>
                child_range::admitted_child(tree.contents().2,tree.contents().3,capacity,profile,i,#[trigger] decoded[i])) &&
            staged_durable_batch(rows,child_range::visits(decoded,node.base,start,end),staged@,warm,*owner,
                pending_records(pending@),current_pending@.dom().union(current_index@.dom()),
                generation,current,index@,reader.file.image(),format.scheme,digest@) &&
            bytes@ == sibling_bytes(rows,child_bytes@)),
{
    let Ok(decoded) = child_range::tree_children(
        tree.canonical_bytes(),tree.references(),capacity,node.length,node.chunks,profile,
    ) else { return Err(chunk_range::Error::Outside); };
    let plan = child_range::select(&decoded,node.base,start,end).ok_or(chunk_range::Error::Overflow)?;
    let Ok(rows) = indexed_visits(&plan,owner,generation,current,staged,warm,lifecycle,recovery,
        pending,index,current_pending,current_index,reader,format,hash,identify,digest)
        else { return Err(chunk_range::Error::Outside); };
    proof {
        assert forall|i:int| 0 <= i < plan.len() implies {
            let row = #[trigger] rows@[i];
            row.0 == plan@[i] && (child_bytes@)(row.0,row.1).len() == contribution(plan@[i],start,end)
        } by {
            assert(rows@[i].0 == plan@[i]);
            assert(child_range::intersects(plan@[i],start,end));
        }
        sibling_extent(rows@,plan@,child_bytes@,start,end);
    }
    let bytes = append_siblings(rows,Vec::new(),append,child_bytes)?;
    assert(bytes@ =~= sibling_bytes(rows@,child_bytes@));
    assert(child_range::length(decoded@) == node.length);
    Ok(bytes)
}

/// The staged record wins at its exact key. A cache miss uses the record
/// supplied by the engine for the captured owner and requested object.
spec fn owner_payload(staged:Map<ObjectId,ObjectRecord>,
    expected:spec_fn(ObjectId)->Option<ObjectRecord>,id:ObjectId) -> Seq<u8>
{
    if staged.contains_key(id) { staged[id].contents().2 }
    else if let Some(record) = expected(id) { record.contents().2 }
    else { Seq::empty() }
}

spec fn payload_slice(visit:child_range::Visit,payload:Seq<u8>,start:u64,end:u64) -> Seq<u8> {
    payload.subrange(chunk_range::begin(visit.base,start),
        chunk_range::limit(visit.base,end,payload.len()))
}

proof fn same_sibling_bytes<R>(pairs:Seq<(child_range::Visit,R)>,
    left:spec_fn(child_range::Visit,R)->Seq<u8>,right:spec_fn(child_range::Visit,R)->Seq<u8>)
    requires forall|i:int| 0 <= i < pairs.len() ==> {
        let pair = #[trigger] pairs[i];
        left(pair.0,pair.1) == right(pair.0,pair.1)
    },
    ensures sibling_bytes(pairs,left) == sibling_bytes(pairs,right),
    decreases pairs.len(),
{
    if pairs.len() > 0 {
        let prior = pairs.drop_last();
        assert forall|i:int| 0 <= i < prior.len() implies {
            let pair = #[trigger] prior[i];
            left(pair.0,pair.1) == right(pair.0,pair.1)
        } by {
            assert(prior[i] == pairs[i]);
            assert(left(pairs[i].0,pairs[i].1) == right(pairs[i].0,pairs[i].1));
        }
        same_sibling_bytes(prior,left,right);
        let i = pairs.len() as int-1;
        assert(pairs.last() == pairs[i]);
        assert(left(pairs[i].0,pairs[i].1) == right(pairs[i].0,pairs[i].1));
    }
}

spec fn owner_sibling_bytes(pairs:Seq<(child_range::Visit,std::sync::Arc<ObjectRecord>)>,
    staged:Map<ObjectId,ObjectRecord>,expected:spec_fn(ObjectId)->Option<ObjectRecord>,
    start:u64,end:u64) -> Seq<u8>
{
    sibling_bytes(pairs,|v:child_range::Visit,_r:std::sync::Arc<ObjectRecord>|
        payload_slice(v,owner_payload(staged,expected,v.object),start,end))
}

/// Join the production owner-scoped batch to its exact bytes before release.
fn owner_leaf_range<E,L>(plan:&[child_range::Visit],owner:u64,
    staged:&std::collections::BTreeMap<ObjectId,ObjectRecord>,engine:L,
    expected:Ghost<spec_fn(ObjectId)->Option<ObjectRecord>>,version:ObjectFormatVersion,
    start:u64,end:u64,length:usize) -> (out:Result<Vec<u8>,chunk_range::Error>)
    where L:Fn(&u64,ObjectId)->Result<Option<std::sync::Arc<ObjectRecord>>,E> + Copy,
    requires vstd::std_specs::btree::btree_map_inv(staged),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|p:&u64,id:ObjectId| #[trigger] engine.requires((p,id)),
        forall|p:&u64,id:ObjectId,r:std::sync::Arc<ObjectRecord>|
            #[trigger] engine.ensures((p,id),Ok(Some(r))) ==> *p == owner && (expected@)(id) == Some(*r),
    ensures out matches Ok(bytes) ==> bytes.len() == length &&
        (exists|pairs:Seq<(child_range::Visit,std::sync::Arc<ObjectRecord>)>|
            #[trigger] owner_sibling_bytes(pairs,staged@,expected@,start,end) == bytes@ &&
            pairs.map_values(|pair:(child_range::Visit,std::sync::Arc<ObjectRecord>)| pair.0) == plan@),
{
    let Ok(pairs) = load_owner_visits(plan,owner,staged,engine,expected) else {
        return Err(chunk_range::Error::Outside);
    };
    let ghost actual = |v:child_range::Visit,r:std::sync::Arc<ObjectRecord>|
        payload_slice(v,r.contents().2,start,end);
    let ghost selected = |v:child_range::Visit,_r:std::sync::Arc<ObjectRecord>|
        payload_slice(v,owner_payload(staged@,expected@,v.object),start,end);
    proof {
        assert forall|i:int| 0 <= i < pairs.len() implies {
            let pair = #[trigger] pairs@[i];
            actual(pair.0,pair.1) == selected(pair.0,pair.1)
        } by {
            let pair = pairs@[i];
            assert(pair.0 == plan@[i]);
            if staged@.contains_key(pair.0.object) {
                assert(pair.1.same_contents(&staged@[pair.0.object]));
            } else {
                assert((expected@)(pair.0.object) == Some(*pair.1));
            }
        }
        same_sibling_bytes(pairs@,actual,selected);
        assert(pairs@.map_values(|pair:(child_range::Visit,std::sync::Arc<ObjectRecord>)| pair.0) =~= plan@);
    }
    let visit = |mut bytes:Vec<u8>,v:child_range::Visit,r:std::sync::Arc<ObjectRecord>|
        -> (out:Result<Vec<u8>,chunk_range::Error>)
        ensures out matches Ok(next) ==> next@ == bytes@ + actual(v,r),
    {
        let chunk = chunk_range::Chunk::from_record(&*r,version,v.length,v.chunks,0)
            .ok_or(chunk_range::Error::Outside)?;
        let ghost prefix = bytes@;
        let mut output = chunk_range::RangeOutput::Buffer(&mut bytes);
        assert(output.snapshot() == chunk_range::Output::Bytes(prefix));
        chunk_range::emit(&chunk,v.base,start,end,&mut output)?;
        let chunk_range::RangeOutput::Buffer(bytes) = output else {
            assert(false);
            return Err(chunk_range::Error::Outside);
        };
        Ok(bytes.clone())
    };
    let mut bytes = append_siblings(pairs,Vec::new(),visit,Ghost(actual))?;
    let ghost assembled = bytes@;
    assert(assembled =~= owner_sibling_bytes(pairs@,staged@,expected@,start,end));
    let output = chunk_range::RangeOutput::Buffer(&mut bytes);
    assert(output.snapshot() == chunk_range::Output::Bytes(assembled));
    chunk_range::RangeOutput::complete(&output,length,(),
        || -> (error:chunk_range::Error) ensures error is Outside, { chunk_range::Error::Outside })?;
    let chunk_range::RangeOutput::Buffer(bytes) = output else {
        assert(false);
        return Err(chunk_range::Error::Outside);
    };
    Ok(bytes.clone())
}

/// Use the staged record or the captured authenticated index for leaf readback.
fn indexed_leaf_range<D,M,H,I>(visit:child_range::Visit,owner:&u64,generation:u64,current:u64,
    staged:&std::collections::BTreeMap<ObjectId,ObjectRecord>,
    cache_owner:u64,cache_key:ObjectId,cached:std::sync::Arc<ObjectRecord>,
    lifecycle:u8,recovery:Result<(),u8>,tick:u64,projection:u64,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,version:ObjectFormatVersion,start:u64,end:u64,length:usize)
    -> (out:Result<Vec<u8>,chunk_range::Error>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32], I:FnOnce(&ObjectRecord)->[u8;32],
    requires vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(staged),
        vstd::std_specs::btree::btree_map_inv(current_pending),
        vstd::std_specs::btree::btree_map_inv(current_index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(bytes) ==> {
        let id = visit.object;
        &&& bytes.len() == length
        &&& if staged@.contains_key(id) {
            bytes@ == payload_slice(visit,staged@[id].contents().2,start,end)
        } else if cache_owner == *owner && cache_key == id {
            bytes@ == payload_slice(visit,cached.contents().2,start,end)
        } else if pending@.contains_key(id) {
            &&& generation == current && (current_pending@.contains_key(id) || current_index@.contains_key(id))
            &&& bytes@ == payload_slice(visit,pending@[id].record.contents().2,start,end)
        } else {
            &&& index@.contains_key(id) && reader.generation == generation
            &&& exists|record:ObjectRecord,body:Vec<u8>|
            #[trigger] crate::verified_record::record_at(body@,40,format.scheme,record)
            && body@ == reader.file.image().subrange(index@[id].offset as int+52,
                index@[id].offset as int+52+index@[id].payload_len)
            && bytes@ == payload_slice(visit,record.contents().2,start,end)
            && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@ == id.digest())
        }
    },
{
    let id = visit.object;
    let engine = |captured_owner:&u64,key:ObjectId|
        -> (out:Result<Option<ObjectRecord>,chunk_range::Error>)
        requires captured_owner == owner, key == id, !staged@.contains_key(key),
        ensures out matches Ok(Some(owned)) ==> if cache_owner == *captured_owner && cache_key == key {
            owned.same_contents(&*cached)
        } else if pending@.contains_key(key) {
            &&& generation == current && (current_pending@.contains_key(key) || current_index@.contains_key(key))
            &&& owned.same_contents(&*pending@[key].record)
        } else {
            &&& index@.contains_key(key) && reader.generation == generation
            &&& exists|record:ObjectRecord,body:Vec<u8>|
                #[trigger] owned.same_contents(&record)
                && #[trigger] crate::verified_record::record_at(body@,40,format.scheme,record)
                && body@ == reader.file.image().subrange(index@[key].offset as int+52,
                    index@[key].offset as int+52+index@[key].payload_len)
                && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@ == key.digest())
        },
    {
        let warm = crate::hosted_batch_slots::attached_cache_read_preserves_record(
            cache_owner,*captured_owner,cache_key,key,cached,lifecycle,recovery,tick,projection,
        ).map_err(|_| chunk_range::Error::Outside)?;
        if let Some(record) = warm { return Ok(Some(record)); }
        assert(cache_owner != *captured_owner || cache_key != key);
        if pending.contains_key(&key) {
            let Ok(attempt) = crate::hosted_batch_slots::pending_attempt_preserves_owned_record(
                captured_owner,key,generation,current,pending,index,current_pending,current_index,
            ) else { return Err(chunk_range::Error::Outside); };
            return match crate::read_admission::finish_attempt(attempt) {
                core::ops::ControlFlow::Break(Some((_owner,_key,record))) => Ok(Some(record)),
                _ => Err(chunk_range::Error::Outside),
            };
        }
        let Ok(attempt) = crate::hosted_batch_slots::captured_index_selects_the_authenticated_record(
            captured_owner,key,generation,pending,index,reader,format,hash,identify,
        ) else { return Err(chunk_range::Error::Outside); };
        match crate::read_admission::finish_attempt(attempt) {
            core::ops::ControlFlow::Break(record) => Ok(record),
            core::ops::ControlFlow::Continue(()) => Err(chunk_range::Error::Outside),
        }
    };
    let copy = |record:&ObjectRecord| -> (out:ObjectRecord)
        ensures out.same_contents(record),
    { record.owned_record() };
    let read = |captured_owner:&u64,key:ObjectId|
        -> (out:Result<Option<ObjectRecord>,chunk_range::Error>)
        requires captured_owner == owner, key == id,
        ensures !staged@.contains_key(key) ==> engine.ensures((captured_owner,key),out),
    {
        if staged.contains_key(&key) { Ok(None) } else { engine(captured_owner,key) }
    };
    let Ok(owned) = crate::record_source::load(staged,owner,id,copy,read)
        else { return Err(chunk_range::Error::Outside); };
    proof {
        if staged@.contains_key(id) {
            assert(copy.ensures((&staged@[id],),owned));
            assert(owned.same_contents(&staged@[id]));
        } else {
            assert(read.ensures((owner,id),Ok(Some(owned))));
            assert(engine.ensures((owner,id),Ok(Some(owned))));
        }
    }
    let chunk = chunk_range::Chunk::from_record(&owned,version,visit.length,visit.chunks,0)
        .ok_or(chunk_range::Error::Outside)?;
    let mut bytes = Vec::new();
    let mut output = chunk_range::RangeOutput::Buffer(&mut bytes);
    assert(output.snapshot() == chunk_range::Output::Bytes(Seq::empty()));
    chunk_range::emit(&chunk,visit.base,start,end,&mut output)?;
    chunk_range::RangeOutput::complete(&output,length,(),
        || -> (error:chunk_range::Error) ensures error is Outside, { chunk_range::Error::Outside })?;
    let chunk_range::RangeOutput::Buffer(bytes) = output else {
        assert(false);
        return Err(chunk_range::Error::Outside);
    };
    let out = bytes.clone();
    assert(out@ == payload_slice(visit,owned.contents().2,start,end));
    proof {
        if !staged@.contains_key(id) && (cache_owner != *owner || cache_key != id)
            && !pending@.contains_key(id) {
            let (record,body) = choose|record:ObjectRecord,body:Vec<u8>|
                #[trigger] owned.same_contents(&record)
                && #[trigger] crate::verified_record::record_at(body@,40,format.scheme,record)
                && body@ == reader.file.image().subrange(index@[id].offset as int+52,
                    index@[id].offset as int+52+index@[id].payload_len)
                && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@ == id.digest());
            assert(out@ == payload_slice(visit,record.contents().2,start,end));
            assert(crate::verified_record::record_at(body@,40,format.scheme,record));
        }
    }
    Ok(out)
}

/// Read a leaf after authenticating and retaining it under its owner and key.
fn retained_leaf_range<D,M,H,I>(visit:child_range::Visit,owner:u64,requester:u64,request:ObjectId,
    generation:u64,current:u64,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,version:ObjectFormatVersion,start:u64,end:u64,
    lifecycle:u8,recovery:Result<(),u8>,expected_extent:usize) -> (out:Result<Vec<u8>,chunk_range::Error>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32], I:FnOnce(&ObjectRecord)->[u8;32],
    requires vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(current_pending),vstd::std_specs::btree::btree_map_inv(current_index),
        !pending@.contains_key(visit.object),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(bytes) ==> {
        let id = visit.object;
        &&& bytes.len() == expected_extent
        &&& requester == owner && request == id
        &&& generation == current && generation == reader.generation
        &&& index@.contains_key(id)
        &&& (current_pending@.contains_key(id) || current_index@.contains_key(id))
        &&& exists|record:ObjectRecord,body:Vec<u8>|
            #[trigger] crate::verified_record::record_at(body@,40,format.scheme,record)
            && body@ == reader.file.image().subrange(index@[id].offset as int+52,
                index@[id].offset as int+52+index@[id].payload_len)
            && bytes@ == payload_slice(visit,record.contents().2,start,end)
            && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@ == id.digest())
    },
{
    let id = visit.object;
    let Ok(crate::read_admission::Attempt::Found(owned)) =
        crate::hosted_batch_slots::captured_index_selects_the_authenticated_record(
            &owner,id,generation,pending,index,reader,format,hash,identify,
        ) else { return Err(chunk_range::Error::Outside); };
    let Some((resident_owner,resident_key,resident)) = crate::read_admission::retain_indexed(
        &owner,id,(generation,current),owned,current_index,current_pending,
        |p:&u64,key:ObjectId,record:ObjectRecord| -> (out:(u64,ObjectId,std::sync::Arc<ObjectRecord>))
            ensures out.0 == *p && out.1 == key && *out.2 == record,
        { (*p,key,std::sync::Arc::new(record)) },
    ) else { return Err(chunk_range::Error::Outside); };
    let Ok(Some(cached)) = crate::hosted_batch_slots::attached_cache_read_preserves_record(
        resident_owner,requester,resident_key,request,resident,lifecycle,recovery,0,0,
    ) else { return Err(chunk_range::Error::Outside); };
    let ghost (record,body) = choose|record:ObjectRecord,body:Vec<u8>|
        #[trigger] owned.same_contents(&record)
        && #[trigger] crate::verified_record::record_at(body@,40,format.scheme,record)
        && body@ == reader.file.image().subrange(index@[id].offset as int+52,
            index@[id].offset as int+52+index@[id].payload_len)
        && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@ == id.digest());
    let chunk = chunk_range::Chunk::from_record(&cached,version,visit.length,visit.chunks,0)
        .ok_or(chunk_range::Error::Outside)?;
    let mut bytes = Vec::new();
    let mut output = chunk_range::RangeOutput::Buffer(&mut bytes);
    assert(output.snapshot() == chunk_range::Output::Bytes(Seq::empty()));
    chunk_range::emit(&chunk,visit.base,start,end,&mut output)?;
    chunk_range::RangeOutput::complete(&output,expected_extent,(),
        || -> (error:chunk_range::Error) ensures error is Outside, { chunk_range::Error::Outside })?;
    let chunk_range::RangeOutput::Buffer(bytes) = output else {
        assert(false);
        return Err(chunk_range::Error::Outside);
    };
    let result = bytes.clone();
    assert(result@ == payload_slice(visit,record.contents().2,start,end));
    assert(crate::verified_record::record_at(body@,40,format.scheme,record));
    Ok(result)
}

}
