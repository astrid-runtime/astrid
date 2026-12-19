//! Account for seeks and sequential reads on a fixed volume region.
use vstd::prelude::*;

verus! {

/// Change the logical cursor only when the requested position is representable.
pub(super) fn seek<E,Invalid:FnOnce()->E>(cursor:&mut u64,base:u64,delta:i64,invalid:Invalid) -> (out:Result<u64,E>)
    requires invalid.requires(()),
    ensures
        out matches Ok(at) ==> at as int==base as int+delta && *final(cursor)==at,
        out matches Err(error) ==> invalid.ensures((),error) && *final(cursor)==*old(cursor)
            && !(0<=base as int+delta<=u64::MAX),
        out.is_ok() == (0<=base as int+delta<=u64::MAX),
{
    let next=base as i128+delta as i128;
    if next<0 || next>u64::MAX as i128 { return Err(invalid()); }
    let at=next as u64;
    *cursor=at;
    Ok(at)
}

/// Read at the original cursor and advance by the returned count only on success.
pub(super) fn read<R,E,Overflow>(
    cursor:&mut u64,read_at:R,overflow:Overflow,
) -> (out:Result<usize,E>)
    where R:FnOnce(u64)->Result<usize,E>, Overflow:FnOnce()->E,
    requires read_at.requires((*old(cursor),)), overflow.requires(()),
    ensures
        out matches Ok(count) ==> read_at.ensures((*old(cursor),),Ok(count))
            && *final(cursor) as int==*old(cursor) as int+count as int,
        out.is_err() ==> *final(cursor)==*old(cursor),
{
    let count=read_at(*cursor)?;
    let Some(end)=cursor.checked_add(count as u64) else {return Err(overflow());};
    *cursor=end;
    Ok(count)
}

}
