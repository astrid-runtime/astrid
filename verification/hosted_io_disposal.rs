//! Pin both inspected inputs and the exact removal output of checked destruction.
use crate::io_disposal::{dispose,Refusal};
use vstd::prelude::*;

verus! {
fn retire(table:u64,rep:u32, owned:bool, entry:Result<bool,u8>) -> (out:Result<(u64,u32),Refusal<u8>>)
    ensures out == if !owned { Err(Refusal::Borrowed) } else { match entry {
        Err(e) => Err(Refusal::Table(e)), Ok(true) => Err(Refusal::HasChildren),
        Ok(false) => Ok((table,rep)),
    }},
{
    dispose(table,rep,
        |h:&u32| -> (yes:bool) ensures yes == (owned && *h == rep), { owned && *h == rep },
        |t:&u64,h:&u32| -> (v:Result<bool,u8>) ensures v == if *t == table && *h == rep { entry } else { Err(255u8) },
            { if *t == table && *h == rep { entry } else { Err(255u8) } },
        |t:u64,h:u32| -> (r:(u64,u32)) ensures r == (t,h), { (t,h) })
}

fn subscription_charge(count:usize, table:u64, rep:u32, owned:bool, entry:Result<bool,u8>, removed:bool)
    -> (out:usize)
    ensures out == if owned && entry == Ok(false) && removed && count > 0 {
        (count - 1) as usize
    } else { count },
{
    let result = dispose(table,rep,
        |_:&u32| -> (yes:bool) ensures yes == owned, { owned },
        |_:&u64,_:&u32| -> (v:Result<bool,u8>) ensures v == entry, { entry },
        |t:u64,h:u32| -> (r:bool) ensures r == (t == table && h == rep && removed),
            { t == table && h == rep && removed });
    let released = match result { Ok(done) => done, Err(_) => false };
    assert(released == (owned && entry == Ok(false) && removed)) by {
        match result {
            Ok(done) => { assert(done == removed); },
            Err(Refusal::Borrowed) => { assert(!owned); },
            Err(Refusal::Table(e)) => { assert(entry == Err(e)); },
            Err(Refusal::HasChildren) => { assert(entry == Ok(true)); },
        }
    }
    crate::io_disposal::remaining_count(count,released)
}


fn process_owner_then_dispose(table:u64, rep:u32, matches_owner:bool, children:Result<bool,u8>)
    -> (out:Option<Result<(u64,u32),Refusal<u8>>>)
    ensures out == if matches_owner { Some(match children {
        Err(e) => Err(Refusal::Table(e)), Ok(true) => Err(Refusal::HasChildren),
        Ok(false) => Ok((table,rep)),
    }) } else { None },
{
    match crate::io_disposal::owned_target(rep,matches_owner) {
        Some(selected) => Some(retire(table,selected,true,children)),
        None => None,
    }
}


fn tcp_stream_cleanup_target(table:u64, rep:u32, owned:bool, entry:Result<bool,u8>, removed:bool)
    -> (out:Option<u32>)
    ensures out == if owned && entry == Ok(false) && removed { Some(rep) } else { None },
{
    let Some(slot) = crate::io_disposal::owned_target(rep,owned) else { return None; };
    let result = dispose(table,slot,
        |_:&u32| -> (yes:bool) ensures yes, { true },
        |_:&u64,_:&u32| -> (v:Result<bool,u8>) ensures v == entry, { entry },
        |t:u64,h:u32| -> (r:bool) ensures r == (t == table && h == slot && removed),
            { t == table && h == slot && removed });
    let released = match result { Ok(done) => done, Err(_) => false };
    assert(released == (entry == Ok(false) && removed)) by {
        match result {
            Ok(done) => { assert(done == removed); },
            Err(Refusal::Borrowed) => { assert(false); },
            Err(Refusal::Table(e)) => { assert(entry == Err(e)); },
            Err(Refusal::HasChildren) => { assert(entry == Ok(true)); },
        }
    }
    crate::io_disposal::owned_target(slot,released)
}


fn legacy_process_drop(table:u64, rep:u32, owned:bool, creator:bool, entry:Result<bool,u8>)
    -> (out:Option<Result<(u64,u32),Refusal<u8>>>)
    ensures out == if owned && creator { Some(match entry {
        Err(e) => Err(Refusal::Table(e)), Ok(true) => Err(Refusal::HasChildren),
        Ok(false) => Ok((table,rep)),
    }) } else { None },
{
    match crate::io_disposal::owned_target(rep,owned) {
        Some(slot) => process_owner_then_dispose(table,slot,creator,entry),
        None => None,
    }
}

/// The destructor updates accounting only when deletion returns the chosen row.
fn process_drop_accounting(
    table: u64, rep: u32, owned: bool, creator: bool, entry: Result<bool, u8>,
    deleted: bool, total: usize, creator_count: usize,
) -> (out: (usize, usize))
    ensures ({
        let removed = owned && creator && entry == Ok(false) && deleted;
        out.0 == (if removed && total > 0 { (total - 1) as usize } else { total })
        && out.1 == (if removed && creator_count > 0 { (creator_count - 1) as usize } else { creator_count })
    }),
{
    if let Some(Ok((_, _))) = legacy_process_drop(table, rep, owned, creator, entry) {
        if deleted {
            return (
                crate::io_disposal::remaining_count(total, true),
                crate::io_disposal::remaining_count(creator_count, true),
            );
        }
    }
    (total, creator_count)
}

}
