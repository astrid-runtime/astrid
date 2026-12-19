//! Account for sequential reads on a fixed volume region.
use vstd::prelude::*;

verus! {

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
