//! Derive checkpoint membership from finite paths through successful page reads.
use crate::{
    checkpoint_leaf::Entry,
    checkpoint_range::{Child,Page,scheduled},
    checkpoint_walk::Contents,
    hosted_checkpoint_walk::{contains,image,pending},
};
use vstd::prelude::*;

#[path = "../crates/astrid-storage/src/kv/tree/validation/membership.rs"]
mod membership;

verus! {

/// Exercise the native token mint and reader's descriptor gate together.
fn read_certified_checkpoint_file(
    tree: Option<crate::ObjectId>, retrieved: crate::ObjectId, opened: crate::ObjectId,
) -> (out: Result<crate::ObjectId,u8>)
    ensures out == if tree.is_some() && opened == retrieved { Ok(retrieved) }
        else if tree.is_none() { Err(1u8) } else { Err(2u8) },
{
    let certificate = match tree {
        Some(root) => membership::ValidatedCheckpoint::certified(root),
        None => membership::ValidatedCheckpoint::empty(),
    };
    let token = certificate.membership_for_retrieved_file(retrieved).ok_or(1u8)?;
    crate::file_wire::read_member(opened,token.file(),
        |file: &crate::ObjectId| -> (out: crate::ObjectId) ensures out == *file, { *file },
        |file: crate::ObjectId| -> (out: Result<crate::ObjectId,u8>) ensures out == Ok(file), { Ok(file) },
        || -> (out: u8) ensures out == 2u8, { 2u8 },
    )
}

/// Bind the certified read to the owning file and extent of the selected spill.
fn read_certified_spill<Open,Read>(
    tree: Option<crate::ObjectId>, record: &crate::ObjectRecord, length: u64, maximum: u32,
    open: Open, read: Read,
) -> (out: Result<Vec<u8>,u8>)
    where Open: FnOnce(crate::ObjectId) -> Result<(crate::ObjectId,u64,bool),u8>,
        Read: FnOnce((crate::ObjectId,u64,bool),u64,u64) -> Result<Vec<u8>,u8>,
    requires forall|file: crate::ObjectId| #[trigger] open.requires((file,)),
        forall|file: crate::ObjectId, opened: (crate::ObjectId,u64,bool)|
            #[trigger] open.ensures((file,),Ok(opened)) && opened == (file,length,true)
                ==> read.requires((opened,0u64,length)),
    ensures out matches Ok(bytes) ==> tree.is_some() && exists|file: crate::ObjectId|
        #[trigger] open.ensures((file,),Ok((file,length,true)))
        && crate::spill_record::file_target(record,length,maximum) == Ok(file)
        && #[trigger] read.ensures(((file,length,true),0u64,length),Ok(bytes)),
{
    let describe = |opened: &(crate::ObjectId,u64,bool)| -> (out: (crate::ObjectId,u64,bool))
        ensures out == *opened,
    { *opened };
    let opened = crate::spill_record::open_value_file(record,length,maximum,open,describe,
        || 3u8, |_: crate::spill_record::Error| 3u8)?;
    let ghost file = choose|file: crate::ObjectId| #[trigger] open.ensures((file,),Ok(opened))
        && crate::spill_record::file_target(record,length,maximum) == Ok(file)
        && describe.ensures((&opened,),(file,length,true));
    assert(opened == (file,length,true));
    let certificate = match tree {
        Some(root) => membership::ValidatedCheckpoint::certified(root),
        None => membership::ValidatedCheckpoint::empty(),
    };
    let token = certificate.membership_for_retrieved_file(opened.0).ok_or(1u8)?;
    let reconstruct = |admitted: (crate::ObjectId,u64,bool)| -> (out: Result<Vec<u8>,u8>)
        requires admitted == opened,
        ensures read.ensures((opened,0u64,length),out),
    {
        crate::file_wire::read_full(admitted,
            |descriptor: &(crate::ObjectId,u64,bool)| -> (size: u64) ensures size == descriptor.1,
            { descriptor.1 },
            read,
        )
    };
    let member = token.file();
    assert(tree.is_some());
    assert(member == file);
    let identify = |descriptor: &(crate::ObjectId,u64,bool)| -> (identity: crate::ObjectId)
        ensures identity == descriptor.0,
    { descriptor.0 };
    let out = crate::file_wire::read_member(opened,member,identify,reconstruct,|| 2u8);
    proof {
        let identity = choose|identity: crate::ObjectId| #[trigger] identify.ensures((&opened,),identity)
            && if identity == member { reconstruct.ensures((opened,),out) } else { out.is_err() };
        assert(identity == member);
        assert(read.ensures((opened,0u64,length),out));
        if let Ok(bytes) = &out {
            assert(exists|witness: crate::ObjectId| #[trigger] open.ensures((witness,),Ok((witness,length,true)))
                && crate::spill_record::file_target(record,length,maximum) == Ok(witness)
                && #[trigger] read.ensures(((witness,length,true),0u64,length),Ok(*bytes))) by {
                assert(open.ensures((file,),Ok(opened)));
            }
        }
    }
    out
}

pub(super) open spec fn stable<I,T,V,E,R:Fn(Page<I,T>)->Result<Contents<I,T,V>,E>>(read:R) -> bool {
    forall|p:Page<I,T>,a:Contents<I,T,V>,b:Contents<I,T,V>|
        #[trigger] read.ensures((p,),Ok(a)) && #[trigger] read.ensures((p,),Ok(b)) ==> a == b
}

proof fn same_page<I,T,V,E,R:Fn(Page<I,T>)->Result<Contents<I,T,V>,E>>(
    read:R,p:Page<I,T>,a:Contents<I,T,V>,b:Contents<I,T,V>)
    requires stable(read),read.ensures((p,),Ok(a)),read.ensures((p,),Ok(b)),
    ensures a == b,
{}

// The last element is the current page. Dropping it consumes one branch edge.
pub(super) open spec fn path<I,T,V,E,R:Fn(Page<I,T>)->Result<Contents<I,T,V>,E>>(read:R,pages:Seq<Page<I,T>>,
    key:Seq<u8>,start:Seq<u8>,end:Seq<u8>) -> bool
    decreases pages.len(),
{
    if pages.len() == 0 { false }
    else if pages.len() == 1 {
        exists|rows:Vec<Entry<V>>| #[trigger] read.ensures((pages.last(),),Ok(Contents::Leaf(rows))) &&
            contains(rows@,rows@.len(),key,start,end)
    } else {
        &&& exists|h:u16,c:Vec<Child<I,T>>| #[trigger] read.ensures((pages.last(),),Ok(Contents::Branch(h,c))) &&
            scheduled(c@,0,start,end).contains(pages.drop_last().last())
        &&& path(read,pages.drop_last(),key,start,end)
    }
}

pub(super) open spec fn reachable<I,T,V,E,R:Fn(Page<I,T>)->Result<Contents<I,T,V>,E>>(read:R,p:Page<I,T>,
    key:Seq<u8>,start:Seq<u8>,end:Seq<u8>) -> bool {
    exists|pages:Seq<Page<I,T>>| pages.len()>0 && pages.last()==p && #[trigger] path(read,pages,key,start,end)
}

pub(super) proof fn derive<I,T,V,E,R:Fn(Page<I,T>)->Result<Contents<I,T,V>,E>>(read:R,key:Seq<u8>,start:Seq<u8>,end:Seq<u8>)
    requires stable(read),
    ensures image(read,|p:Page<I,T>| reachable(read,p,key,start,end),key,start,end),
{
    let has = |p:Page<I,T>| reachable(read,p,key,start,end);
    assert forall|p:Page<I,T>,rows:Vec<Entry<V>>| #[trigger] read.ensures((p,),Ok(Contents::Leaf(rows))) implies
        has(p) == contains(rows@,rows@.len(),key,start,end) by {
        if has(p) {
            let pages = choose|pages:Seq<Page<I,T>>| pages.len()>0 && pages.last()==p && #[trigger] path(read,pages,key,start,end);
            reveal_with_fuel(path,2);
            if pages.len()==1 {
                let seen = choose|x:Vec<Entry<V>>| #[trigger] read.ensures((p,),Ok(Contents::Leaf(x))) &&
                    contains(x@,x@.len(),key,start,end);
                same_page(read,p,Contents::Leaf(rows),Contents::Leaf(seen));
            } else {
                let (h,c) = choose|h:u16,c:Vec<Child<I,T>>| #[trigger] read.ensures((p,),Ok(Contents::Branch(h,c))) &&
                    scheduled(c@,0,start,end).contains(pages.drop_last().last());
                same_page(read,p,Contents::Leaf(rows),Contents::Branch(h,c));
                assert(false);
            }
        } else if contains(rows@,rows@.len(),key,start,end) {
            let pages = seq![p];
            assert(pages.last()==p);
            assert(path(read,pages,key,start,end));
        }
    }
    assert forall|p:Page<I,T>,h:u16,c:Vec<Child<I,T>>| #[trigger] read.ensures((p,),Ok(Contents::Branch(h,c))) implies
        has(p) == pending(scheduled(c@,0,start,end),has) by {
        let children = scheduled(c@,0,start,end);
        if has(p) {
            let pages = choose|pages:Seq<Page<I,T>>| pages.len()>0 && pages.last()==p && #[trigger] path(read,pages,key,start,end);
            let rest = pages.drop_last();
            reveal_with_fuel(path,2);
            if pages.len()==1 {
                let seen = choose|x:Vec<Entry<V>>| #[trigger] read.ensures((p,),Ok(Contents::Leaf(x))) &&
                    contains(x@,x@.len(),key,start,end);
                same_page(read,p,Contents::Branch(h,c),Contents::Leaf(seen));
                assert(false);
            }
            let (level,rows) = choose|level:u16,rows:Vec<Child<I,T>>| #[trigger] read.ensures((p,),Ok(Contents::Branch(level,rows))) &&
                scheduled(rows@,0,start,end).contains(rest.last());
            same_page(read,p,Contents::Branch(h,c),Contents::Branch(level,rows));
            assert(pages.len()>1);
            assert(rest.len() == pages.len()-1);
            assert(path(read,rest,key,start,end));
            assert(children.contains(rest.last()));
            let i = choose|i:int| 0<=i<children.len() && children[i]==rest.last();
            assert(rest.last() == children[i]);
            assert(reachable(read,children[i],key,start,end));
            assert(has(children[i]));
        } else if pending(children,has) {
            let i = choose|i:int| 0<=i<children.len() && has(#[trigger] children[i]);
            let rest = choose|r:Seq<Page<I,T>>| r.len()>0 && r.last()==children[i] && #[trigger] path(read,r,key,start,end);
            let pages = rest.push(p);
            assert(pages.drop_last() =~= rest);
            assert(pages.last()==p);
            assert(children.contains(rest.last()));
            assert(path(read,pages,key,start,end));
        }
    }
}
}
