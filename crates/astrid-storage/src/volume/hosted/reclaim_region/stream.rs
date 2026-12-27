//! Copy bounded chunks and hash the same bytes that reach the writer.
use vstd::prelude::*;

verus! {

pub(in super::super) trait StreamOutput {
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

pub(in super::super) trait StreamInput {
    type Error;
    spec fn remaining(&self) -> Seq<u8>;

    fn fill(&mut self,buffer:&mut [u8]) -> (out:Result<(),Self::Error>)
        ensures final(buffer).len()==old(buffer).len(),
            out.is_ok() ==> old(buffer).len()<=old(self).remaining().len()
                && final(buffer)@==old(self).remaining().take(old(buffer).len() as int)
                && final(self).remaining()==old(self).remaining().skip(old(buffer).len() as int);
}

/// Copy the specified prefix in order, using the same stream for the checksum.
pub(in super::super) fn copy_stream<I:StreamInput,S:StreamOutput<Error=I::Error>>(
    source:&mut I,sink:&mut S,length:u64,buffer:&mut [u8],
) -> (out:Result<(),I::Error>)
    requires length==0 || 0<old(buffer).len()<=u64::MAX,
    ensures out.is_ok() ==> length<=old(source).remaining().len()
        && final(source).remaining()==old(source).remaining().skip(length as int)
        && final(sink).hashed()==old(sink).hashed()+old(source).remaining().take(length as int)
        && final(sink).written()==old(sink).written()+old(source).remaining().take(length as int),
{
    let ghost input=old(source).remaining();
    let ghost hashed=old(sink).hashed();
    let ghost written=old(sink).written();
    let mut remaining=length;
    while remaining!=0
        invariant remaining<=length,buffer.len()==old(buffer).len(),
            length==0 || 0<buffer.len()<=u64::MAX,
            length as int-remaining<=input.len(),
            source.remaining()==input.skip(length as int-remaining),
            sink.hashed()==hashed+input.take(length as int-remaining),
            sink.written()==written+input.take(length as int-remaining),
        decreases remaining,
    {
        let amount=remaining.min(buffer.len() as u64);
        let count=usize::try_from(amount).unwrap_or(buffer.len());
        let ghost prior=source.remaining();
        let part=&mut buffer[..count];
        source.fill(part)?;
        hash_and_write(sink,part)?;
        let ghost start=length as int-remaining;
        remaining=remaining.saturating_sub(amount);
        assert(prior.skip(count as int) =~= input.skip(length as int-remaining));
        assert(input.take(start)+part@ =~= input.take(length as int-remaining));
    }
    Ok(())
}

/// Hash and submit the same initialized slice, propagating the write outcome.
fn hash_and_write<S:StreamOutput>(sink:&mut S,bytes:&[u8])
    -> (out:Result<(),S::Error>)
    ensures final(sink).hashed()==old(sink).hashed()+bytes@,
        out.is_ok() ==> final(sink).written()==old(sink).written()+bytes@,
{
    sink.hash(bytes);
    sink.write(bytes)
}

/// Read exactly the next bounded logical interval and advance only on success.
#[allow(clippy::question_mark, reason = "Verus uses the explicit Result branch facts")]
pub(in super::super) fn read_next<E,F>(offset:&mut u64,end:u64,capacity:usize,read:F)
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

}
