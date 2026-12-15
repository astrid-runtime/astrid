//! Compose the owner-bound native page reader with the checkpoint walk.
use std::collections::BTreeMap;
use std::sync::Arc;
use vstd::prelude::*;
use vstd::string::StringSliceAdditionalSpecFns;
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
        vstd::std_specs::btree::btree_map_inv(&table)
        && (table.deep_view().get(target) == Some(true)) == (root matches Some(id) && present(Page::Root(id))),
{
    let fetch = |page:CheckpointPage| -> (result:Result<CheckpointContents,u8>)
        ensures result matches Ok(body) ==> exists|owned:ObjectRecord|
            #[trigger] crate::checkpoint_record::scheduled_result(&page,&owned,version,validate,Ok(body))
            && source@.contains_key((*owner,crate::checkpoint_page::object(page)))
            && owned.same_contents(&source@[(*owner,crate::checkpoint_page::object(page))]),
    {
        let id = page.object();
        match super::range::decode_durable_audit_checkpoint(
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


/// Project a retained key after resolving checkpoint pages through the
/// captured owner's durable reader and applying the captured overlay.
fn project_captured_audit_range<Decode>(
    map:Result<BTreeMap<Vec<u8>,bool>,u8>,
    overlay:Option<&Arc<crate::traversal::Node>>,
    scope:&[u8],namespace:&str,prefix:&str,full_prefix:&str,
    start:&[u8],end:&[u8],
    Ghost(logical):Ghost<Seq<u8>>,decode:Decode,
) -> (out:Result<Vec<String>,u8>)
    where Decode:Copy+Fn(&[u8])->Result<String,u8>,
    requires
        crate::traversal::ordered(crate::traversal::deref_option(overlay)),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),
        vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        scope.len()<usize::MAX,
        forall|tail:&[u8]| #[trigger] decode.requires((tail,)),
        full_prefix.spec_bytes() == namespace.spec_bytes()+prefix.spec_bytes(),
        prefix.spec_bytes().len() <= logical.len(),
        logical.take(prefix.spec_bytes().len() as int) == prefix.spec_bytes(),
        vstd::utf8::is_char_boundary(namespace.spec_bytes()+logical,namespace.spec_bytes().len() as int),
        ({
            let address = scope@+seq![0u8]+(namespace.spec_bytes()+logical);
            &&& crate::encoding::range_contains(start@,end@,address)
            &&& map matches Ok(keys) ==> vstd::std_specs::btree::btree_map_inv(&keys)
                && match crate::traversal::lookup_spec(crate::traversal::deref_option(overlay),address) {
                    Some(value) => value.is_some(),
                    None => keys.deep_view().get(address) == Some(true),
                }
        }),
    ensures match out {
        Ok(rows) => rows@.map_values(|k:String| vstd::utf8::encode_utf8(k@)).contains(logical),
        Err(error) => map.is_err() ==> map == Err(error),
    },
{
    let mut keys = map?;
    let ghost address = scope@+seq![0u8]+(namespace.spec_bytes()+logical);
    crate::hosted_overlay_range::apply_snapshot(overlay,start,end,&mut keys);
    assert(keys.deep_view().get(address) == Some(true));
    super::range::collect_visible_audit_index_key(&keys,scope,namespace,prefix,full_prefix,Ghost(logical),decode)
}

/// Carry one retained key from the selected checkpoint and overlay through
/// the durable owner reader, physical range selection, and audit projection.
fn scan_and_project_captured_audit_range<S:Copy,Probe,Read,F,Decode>(
    root:Option<ObjectId>,overlay:Option<&Arc<crate::traversal::Node>>,
    staged:&BTreeMap<ObjectId,ObjectRecord>,owner:&u64,
    state:S,probe:Probe,read:Read,version:ObjectFormatVersion,validate:F,
    source:Ghost<Map<(u64,ObjectId),ObjectRecord>>,
    scope:&[u8],namespace:&str,prefix:&str,full_prefix:&str,
    Ghost(logical):Ghost<Seq<u8>>,present:Ghost<spec_fn(CheckpointPage)->bool>,decode:Decode,
) -> (out:Result<Vec<String>,u8>)
    where Probe:Copy+Fn(S,&u64,ObjectId)->Result<(S,Option<SharedRecord>),u8>,
        Read:Copy+Fn(S,&u64,ObjectId)->Result<(S,Attempt<SharedRecord>),u8>,
        F:Fn(&[u8])->Result<(),u8>+Copy,Decode:Copy+Fn(&[u8])->Result<String,u8>,
    requires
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
        crate::traversal::ordered(crate::traversal::deref_option(overlay)),
        scope.len()<usize::MAX,
        forall|tail:&[u8]| #[trigger] decode.requires((tail,)),
        full_prefix.spec_bytes() == namespace.spec_bytes()+prefix.spec_bytes(),
        prefix.spec_bytes().len() <= logical.len(),
        logical.take(prefix.spec_bytes().len() as int) == prefix.spec_bytes(),
        vstd::utf8::is_char_boundary(namespace.spec_bytes()+logical,namespace.spec_bytes().len() as int),
        ({
            let target = scope@+seq![0u8]+(namespace.spec_bytes()+logical);
            match crate::traversal::lookup_spec(crate::traversal::deref_option(overlay),target) {
                Some(value) => value.is_some(),
                None => root matches Some(id) && (present@)(Page::Root(id)),
            }
        }),
        forall|page:CheckpointPage,owned:ObjectRecord,body:CheckpointContents,end:Seq<u8>|
            #[trigger] crate::checkpoint_record::scheduled_result(&page,&owned,version,validate,Ok(body))
            && #[trigger] crate::encoding::exact_interval(scope@+seq![0u8]+full_prefix.spec_bytes(),end)
            && source@.contains_key((*owner,crate::checkpoint_page::object(page)))
            && owned.same_contents(&source@[(*owner,crate::checkpoint_page::object(page))])
            ==> match body {
                Contents::Leaf(rows) => (present@)(page) == crate::hosted_checkpoint_walk::contains(
                    rows@,rows.len() as nat,scope@+seq![0u8]+(namespace.spec_bytes()+logical),
                    scope@+seq![0u8]+full_prefix.spec_bytes(),end),
                Contents::Branch(_,children) => (present@)(page) == crate::hosted_checkpoint_walk::pending(
                    crate::checkpoint_range::scheduled(children@,0,scope@+seq![0u8]+full_prefix.spec_bytes(),end),present@),
            },
    ensures out matches Ok(rows) ==> rows@.map_values(|k:String| vstd::utf8::encode_utf8(k@)).contains(logical),
{
    let (start,end,_) = crate::encoding::projection_range(scope,full_prefix.as_bytes());
    let ghost target = scope@+seq![0u8]+(namespace.spec_bytes()+logical);
    proof {
        assert(crate::encoding::matches_prefix(target,start@)) by {
            assert forall|i:int| 0 <= i < start.len() implies target[i] == #[trigger] start@[i] by {
                let base = scope.len()+1+namespace.spec_bytes().len();
                if i >= base {
                    assert(logical[i-base] == prefix.spec_bytes()[i-base]);
                }
            }
        }
        assert(crate::encoding::range_contains(start@,end@,target));
    }
    let map = scan_captured_checkpoint(
        root,&start,&end,staged,owner,state,probe,read,version,validate,source,Ghost(target),present,
    );
    project_captured_audit_range(map,overlay,scope,namespace,prefix,full_prefix,&start,&end,Ghost(logical),decode)
}

}
