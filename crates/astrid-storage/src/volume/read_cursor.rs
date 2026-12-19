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

/// Read from the selected region without changing its bytes.
pub(super) trait RegionInput {
    type Error;
    spec fn image(&self) -> Seq<u8>;
    fn read_at(&self,offset:u64,buffer:&mut [u8]) -> (out:Result<usize,Self::Error>)
        ensures final(buffer).len()==old(buffer).len(),
            out matches Ok(count) ==> count<=old(buffer).len()
            && (count>0 ==> offset as int+count<=self.image().len())
            && (count>0 ==> final(buffer)@.take(count as int)==self.image().subrange(offset as int,offset as int+count));
}

/// Use the initial cursor and advance by exactly the copied byte count.
pub(super) fn read<R:RegionInput,Overflow>(
    region:&R,cursor:&mut u64,buffer:&mut [u8],overflow:Overflow,
) -> (out:Result<usize,R::Error>)
    where Overflow:FnOnce()->R::Error,
    requires overflow.requires(()),
    ensures
        final(buffer).len()==old(buffer).len(),
        out matches Ok(count) ==> count<=old(buffer).len()
            && (count>0 ==> *final(cursor) as int<=region.image().len())
            && *final(cursor) as int==*old(cursor) as int+count as int
            && (count>0 ==> final(buffer)@.take(count as int)==region.image().subrange(*old(cursor) as int,*final(cursor) as int)),
        out.is_err() ==> *final(cursor)==*old(cursor),
{
    let count=region.read_at(*cursor,buffer)?;
    let Some(end)=cursor.checked_add(count as u64) else {return Err(overflow());};
    *cursor=end;
    Ok(count)
}

}
