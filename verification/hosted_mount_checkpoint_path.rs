//! Connect checkpoint point descent to the retained page table.
use crate::hosted_mount_cold_header::retained_page_decode;
use vstd::prelude::*;

verus! {

/// The retained page table supports every selected hop from this root to the slot.
#[verifier::opaque]
pub(super) open spec fn retained_slot_path<F>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, root: crate::ObjectId,
    key: Seq<u8>, slot: Option<crate::checkpoint_value::ValueSlot>, validate: F,
) -> bool where F: Fn(&[u8]) -> Result<(), ()> + Copy {
    use crate::checkpoint_descent as descent;
    exists|hops: Seq<descent::Hop<()>>, at: ((),descent::Address),
        leaf: descent::Loaded, rows: Vec<crate::checkpoint_entries::Row>|
        #[trigger] retained_slot_witness(recovered,root,key,slot,validate,hops,at,leaf,rows)
}

pub(super) open spec fn retained_slot_witness<F>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, root: crate::ObjectId,
    key: Seq<u8>, slot: Option<crate::checkpoint_value::ValueSlot>, validate: F,
    hops: Seq<crate::checkpoint_descent::Hop<()>>, at: ((),crate::checkpoint_descent::Address),
    leaf: crate::checkpoint_descent::Loaded, rows: Vec<crate::checkpoint_entries::Row>,
) -> bool where F: Fn(&[u8]) -> Result<(), ()> + Copy {
    use crate::checkpoint_descent as descent;
    use crate::checkpoint_walk::Contents;
        (if hops.len() == 0 { at.1 } else { hops[0].0.1 }) == crate::checkpoint_range::Page::Root(root)
        && recovered.records@.contains_key(descent::id(at.1))
        && crate::checkpoint_page::agrees(at.1,leaf)
        && retained_page_decode(recovered,descent::id(at.1),leaf.node,validate)
        && leaf.node.contents() == Contents::Leaf(rows)
        && descent::slot(rows@,key,slot)
        && (forall|j:int| 0 <= j < hops.len() ==> retained_route_hop(
            recovered,validate,key,#[trigger] hops[j],
            if j+1 < hops.len() { hops[j+1].0.1 } else { at.1 },
        ))
}

#[verifier::opaque]
pub(super) open spec fn retained_route_hop<F>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, validate: F, key: Seq<u8>,
    hop: crate::checkpoint_descent::Hop<()>, next: crate::checkpoint_descent::Address,
) -> bool where F: Fn(&[u8]) -> Result<(), ()> + Copy {
        use crate::checkpoint_descent as descent;
        let address = hop.0.1;
        &&& descent::edge(address,next,key,hop.1,hop.2,hop.3)
        &&& recovered.records@.contains_key(descent::id(address))
        &&& exists|branch: descent::Loaded|
            #[trigger] retained_page_decode(recovered,descent::id(address),branch.node,validate)
            && crate::checkpoint_page::agrees(address,branch)
            && branch.node.contents() == crate::checkpoint_walk::Contents::Branch(hop.1,hop.2)
    }

proof fn retained_branch_hop<F,Read>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, validate: F, read: Read,
    hop: crate::checkpoint_descent::Hop<()>, next: ((),crate::checkpoint_descent::Address), key: Seq<u8>,
)
    where F: Fn(&[u8]) -> Result<(), ()> + Copy,
        Read: Fn((),crate::ObjectId) -> Result<((),crate::checkpoint_descent::Loaded), ()>,
    requires crate::checkpoint_descent::step(hop,next,key,read),
        forall|id: crate::ObjectId, selected: crate::checkpoint_descent::Loaded|
            #[trigger] read.ensures(((),id),Ok(((),selected))) ==> recovered.records@.contains_key(id)
                && retained_page_decode(recovered,id,selected.node,validate),
    ensures retained_route_hop(recovered,validate,key,hop,next.1),
{
    use crate::checkpoint_descent as descent;
    use crate::checkpoint_walk::Contents;
    let address = hop.0.1;
    let branch = choose|branch: descent::Loaded|
        #[trigger] read.ensures(((),descent::id(address)),Ok(((),branch)))
        && crate::checkpoint_page::agrees(address,branch)
        && branch.node.contents() == Contents::Branch(hop.1,hop.2);
    assert(retained_page_decode(recovered,descent::id(address),branch.node,validate));
    reveal(retained_route_hop);
}

pub(super) proof fn prove_retained_slot_path<F,Read>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, root: crate::ObjectId,
    key: Seq<u8>, slot: Option<crate::checkpoint_value::ValueSlot>, validate: F, read: Read,
    path: Seq<crate::checkpoint_descent::Hop<()>>, at: ((),crate::checkpoint_descent::Address),
    page: crate::checkpoint_descent::Loaded, rows: Vec<crate::checkpoint_entries::Row>,
)
    where F: Fn(&[u8]) -> Result<(), ()> + Copy,
        Read: Fn((),crate::ObjectId) -> Result<((),crate::checkpoint_descent::Loaded), ()>,
    requires crate::checkpoint_descent::reached(path,(),root,at,key,read),
        crate::checkpoint_descent::slot(rows@,key,slot),
        crate::checkpoint_page::agrees(at.1,page),
        page.node.contents() == crate::checkpoint_walk::Contents::Leaf(rows),
        read.ensures(((),crate::checkpoint_descent::id(at.1)),Ok(((),page))),
        forall|id: crate::ObjectId, selected: crate::checkpoint_descent::Loaded|
            #[trigger] read.ensures(((),id),Ok(((),selected))) ==> recovered.records@.contains_key(id)
                && retained_page_decode(recovered,id,selected.node,validate),
    ensures retained_slot_path(recovered,root,key,slot,validate),
{
    use crate::checkpoint_descent as descent;
    reveal(descent::reached);
    assert forall|j:int| 0 <= j < path.len() implies
        retained_route_hop(recovered,validate,key,#[trigger] path[j], if j+1 < path.len() { path[j+1].0.1 } else { at.1 }) by {
        let hop = path[j];
        let next = if j+1 < path.len() { path[j+1].0 } else { at };
        retained_branch_hop(recovered,validate,read,hop,next,key);
    }
    assert(retained_page_decode(recovered,descent::id(at.1),page.node,validate));
    assert(retained_slot_witness(recovered,root,key,slot,validate,path,at,page,rows));
    reveal(retained_slot_path);
    assert(exists|hops: Seq<descent::Hop<()>>, reached: ((),descent::Address),
        leaf: descent::Loaded, selected: Vec<crate::checkpoint_entries::Row>|
        #[trigger] retained_slot_witness(recovered,root,key,slot,validate,hops,reached,leaf,selected)) by {
        assert(retained_slot_witness(recovered,root,key,slot,validate,path,at,page,rows));
    }
}

}
