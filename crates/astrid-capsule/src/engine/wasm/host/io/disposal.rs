//! Destruction consumes the exact owned, childless handle inspected on this table.
use vstd::prelude::*;

verus! {
pub(super) enum Refusal<E> { Borrowed, Table(E), HasChildren }

pub(super) fn dispose<T,H,R,E,O,C,D>(table:T,handle:H,owned:O,children:C,remove:D)
    -> (out: Result<R,Refusal<E>>)
    where O:FnOnce(&H)->bool, C:FnOnce(&T,&H)->Result<bool,E>, D:FnOnce(T,H)->R,
    requires owned.requires((&handle,)), children.requires((&table,&handle)),
        // The caller only grants permission to remove an admitted table entry.
        (owned.ensures((&handle,), true) && children.ensures((&table,&handle), Ok(false)))
            ==> remove.requires((table,handle)),
    ensures match out {
        Err(Refusal::Borrowed) => owned.ensures((&handle,),false),
        Err(Refusal::Table(e)) => owned.ensures((&handle,),true) && children.ensures((&table,&handle),Err(e)),
        Err(Refusal::HasChildren) => owned.ensures((&handle,),true) && children.ensures((&table,&handle),Ok(true)),
        Ok(r) => owned.ensures((&handle,),true) && children.ensures((&table,&handle),Ok(false))
            && remove.ensures((table,handle),r),
    },
{
    if !owned(&handle) { return Err(Refusal::Borrowed); }
    match children(&table,&handle) {
        Err(e) => Err(Refusal::Table(e)),
        Ok(true) => Err(Refusal::HasChildren),
        Ok(false) => Ok(remove(table,handle)),
    }
}

/// Release one charge only after a checked removal reports success.
pub(crate) fn remaining_count(count:usize, removed:bool) -> (out:usize)
    ensures out == if removed && count > 0 { (count - 1) as usize } else { count },
{
    if removed && count > 0 {
        count - 1
    } else {
        count
    }
}

/// Preserve the selected slot only for its creator.
pub(crate) fn owned_target(slot:u32, owner_matches:bool) -> (out:Option<u32>)
    ensures out == if owner_matches { Some(slot) } else { None },
{
    if owner_matches { Some(slot) } else { None }
}

}
