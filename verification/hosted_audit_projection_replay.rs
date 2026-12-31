// Replay projections and validate their checkpoint records.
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
}
