//! Compose the owner-bound native page reader with the checkpoint walk.
use std::collections::BTreeMap;
use std::sync::Arc;
use vstd::prelude::*;
use crate::{
    ObjectFormatVersion,ObjectId,ObjectRecord,
    checkpoint_range::Page,checkpoint_totals::NodeTotals,
    checkpoint_value::ValueSlot,checkpoint_walk::Contents,
    checkpoint_record::ScheduledError,
    read_admission::Attempt,
};

verus! {

type CheckpointPage = Page<ObjectId,NodeTotals>;
type CheckpointContents = Contents<ObjectId,NodeTotals,ValueSlot>;
type SharedRecord = Arc<ObjectRecord>;

fn scan_captured_checkpoint<S:Copy,Probe,Read,F>(
    root:Option<ObjectId>,start:&[u8],end:&[u8],
    staged:&BTreeMap<ObjectId,ObjectRecord>,owner:&u64,
    state:S,probe:Probe,read:Read,version:ObjectFormatVersion,validate:F,
    source:Ghost<Map<(u64,ObjectId),ObjectRecord>>,
    Ghost(target):Ghost<Seq<u8>>,
    Ghost(present):Ghost<spec_fn(CheckpointPage)->bool>,
) -> (out:Result<BTreeMap<Vec<u8>,bool>,u8>)
    where Probe:Copy+Fn(S,&u64,ObjectId)->Result<(S,Option<SharedRecord>),u8>,
        Read:Copy+Fn(S,&u64,ObjectId)->Result<(S,Attempt<SharedRecord>),u8>,
        F:Fn(&[u8])->Result<(),u8>+Copy,
    requires
        start.len()>0,crate::encoding::exact_interval(start@,end@),
        vstd::std_specs::btree::btree_map_inv(staged),staged@.dom().is_empty(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),
        vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        vstd::laws_eq::obeys_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<NodeTotals>(),
        forall|key:&[u8]| #[trigger] validate.requires((key,)),
        forall|s:S,id:ObjectId| #[trigger] probe.requires((s,owner,id)),
        forall|s:S,id:ObjectId| #[trigger] read.requires((s,owner,id)),
        forall|before:S,after:S,id:ObjectId,row:SharedRecord|
            #[trigger] probe.ensures((before,owner,id),Ok((after,Some(row))))
            ==> source@.get((*owner,id)) == Some(*row),
        forall|before:S,after:S,id:ObjectId,row:SharedRecord|
            #[trigger] read.ensures((before,owner,id),Ok((after,Attempt::Found(row))))
            ==> source@.get((*owner,id)) == Some(*row),
        forall|before:S,after:S,id:ObjectId|
            #[trigger] read.ensures((before,owner,id),Ok((after,Attempt::Missing)))
            ==> !source@.contains_key((*owner,id)),
        forall|page:CheckpointPage,owned:ObjectRecord,body:CheckpointContents|
            #[trigger] crate::checkpoint_record::scheduled_result(&page,&owned,version,validate,Ok(body))
            && source@.contains_key((*owner,crate::checkpoint_page::object(page)))
            && owned.same_contents(&source@[(*owner,crate::checkpoint_page::object(page))])
            ==> match body {
                Contents::Leaf(rows) => present(page) == crate::hosted_checkpoint_walk::contains(
                    rows@,rows.len() as nat,target,start@,end@),
                Contents::Branch(_,children) => present(page) == crate::hosted_checkpoint_walk::pending(
                    crate::checkpoint_range::scheduled(children@,0,start@,end@),present),
            },
    ensures out matches Ok(table) ==>
        (table.deep_view().get(target) == Some(true)) == (root matches Some(id) && present(Page::Root(id))),
{
    let fetch = |page:CheckpointPage| -> (result:Result<CheckpointContents,u8>)
        ensures result matches Ok(body) ==> exists|owned:ObjectRecord|
            #[trigger] crate::checkpoint_record::scheduled_result(&page,&owned,version,validate,Ok(body))
            && source@.contains_key((*owner,crate::checkpoint_page::object(page)))
            && owned.same_contents(&source@[(*owner,crate::checkpoint_page::object(page))]),
    {
        let id = page.object();
        match super::decode_durable_audit_checkpoint(
            staged,owner,&page,id,state,probe,read,version,validate,source,
        ) {
            Ok(body) => Ok(body),
            Err(ScheduledError::Source(error)) => Err(error),
            Err(_) => Err(2u8),
        }
    };
    proof {
        assert(crate::hosted_checkpoint_walk::readable(fetch));
        assert(crate::hosted_checkpoint_walk::image(fetch,present,target,start@,end@));
    }
    crate::hosted_checkpoint_walk::scan_interval(root,start,end,fetch)
}

}
