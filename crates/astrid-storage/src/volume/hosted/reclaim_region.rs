//! Bind a reclaimed region's destination extent to its streamed copy.
use vstd::prelude::*;

verus! {

pub(super) trait StreamOutput {
    type Error;
    spec fn hashed(&self) -> Seq<u8>;
    spec fn written(&self) -> Seq<u8>;

    fn hash(&mut self,bytes:&[u8])
        ensures final(self).hashed()==old(self).hashed()+bytes@,
            final(self).written()==old(self).written();

    fn write(&mut self,bytes:&[u8]) -> (out:Result<(),Self::Error>)
        ensures final(self).hashed()==old(self).hashed(),
            out.is_ok() ==> final(self).written()==old(self).written()+bytes@;
}

/// Hash and submit the same initialized slice, propagating the write outcome.
pub(super) fn hash_and_write<S:StreamOutput>(sink:&mut S,bytes:&[u8])
    -> (out:Result<(),S::Error>)
    ensures final(sink).hashed()==old(sink).hashed()+bytes@,
        out.is_ok() ==> final(sink).written()==old(sink).written()+bytes@,
{
    sink.hash(bytes);
    sink.write(bytes)
}

/// Read exactly the next bounded logical interval and advance only on success.
pub(super) fn read_next<E,F>(offset:&mut u64,end:u64,capacity:usize,read:F)
    -> (out:Result<usize,E>)
    where F:FnOnce(u64,usize)->Result<(),E>,
    requires capacity<=u64::MAX,
        forall|count:usize| 0<count<=capacity ==> #[trigger] read.requires((*old(offset),count)),
    ensures match out {
        Ok(count)=>count as int==(if *old(offset)>=end {0int}
            else if end as int-*old(offset)<capacity {end as int-*old(offset)}
            else {capacity as int})
            && (count>0 ==> read.ensures((*old(offset),count),Ok(()))),
        Err(_)=>*final(offset)==*old(offset),
    }, out matches Ok(count) ==> *final(offset)==*old(offset) as int+count,
{
    let remaining=end.saturating_sub(*offset);
    let length=usize::try_from(remaining.min(capacity as u64)).unwrap_or(capacity);
    if length==0 {
        return Ok(0);
    }
    let start=*offset;
    let result=read(start,length);
    assert(read.ensures((start,length),result));
    match result {
        Err(error)=>return Err(error),
        Ok(_value)=>{
            assert(result==Ok(_value));
            assert(_value==());
            assert(read.ensures((start,length),Ok(())));
        },
    }
    *offset=start.saturating_add(length as u64);
    Ok(length)
}

/// Leave an empty region empty. Install nonempty bytes using the exact
/// destination offset returned by copying the selected source.
pub(super) fn copy_region<K,S,E,C>(key:&K,source:&S,length:u64,copy:C)
    -> (out:Result<Option<(u64,u64)>,E>)
    where C:FnOnce(&K,&S,u64)->Result<u64,E>,
    requires length!=0 ==> copy.requires((key,source,length)),
    ensures match out {
        Ok(None)=>length==0,
        Ok(Some((width,at)))=>length>0 && width==length && copy.ensures((key,source,length),Ok(at)),
        Err(error)=>length>0 && copy.ensures((key,source,length),Err(error)),
    },
{
    if length==0 {
        return Ok(None);
    }
    let at=copy(key,source,length)?;
    Ok(Some((length,at)))
}

}
