//! Fill a positional buffer across short reads from a stable media image.
use vstd::prelude::*;

verus! {

pub(super) trait Media {
    type Error;
    spec fn target(&self) -> (int,Seq<u8>);
    spec fn image(&self) -> Seq<u8>;
    spec fn io_error(&self, offset:u64, error:Self::Error) -> bool;

    fn read_at(&self, offset:u64, buffer:&mut [u8]) -> (out: Result<usize,Self::Error>)
        ensures final(buffer).len() == old(buffer).len(),
            out matches Err(e) ==> self.io_error(offset,e),
            out matches Ok(n) ==> {
                &&& n <= old(buffer).len()
                &&& n == 0 || offset as int + n <= self.image().len()
                &&& (n == 0) == (old(buffer).len() == 0 || offset >= self.image().len())
                &&& n > 0 ==> final(buffer)@.take(n as int) == self.image().subrange(offset as int,offset as int+n)
            };
}

pub(super) enum Error<E> { Offset, Length, Short, Io(E) }

pub(super) open spec fn failed_within<M:Media>(media:&M, offset:u64, len:nat, error:M::Error) -> bool {
    exists|at:u64| offset <= at < offset as int + len && #[trigger] media.io_error(at,error)
}

/// The buffer from a successful read is exactly the requested interval.
/// The next provider call begins after the bytes actually supplied.
pub(super) fn exact<M:Media>(media:&M, offset:u64, buffer:&mut [u8]) -> (out:Result<(),Error<M::Error>>)
    ensures final(buffer).len() == old(buffer).len(),
        out.is_ok() && final(buffer).len() > 0 ==> offset as int + final(buffer).len() <= media.image().len() &&
            final(buffer)@ == media.image().subrange(offset as int,offset as int + final(buffer).len()),
        out matches Err(Error::Short) ==> offset as int + final(buffer).len() > media.image().len(),
        out matches Err(Error::Offset) ==> offset as int + final(buffer).len() > u64::MAX,
        !(out matches Err(Error::Length)),
        out matches Err(Error::Io(e)) ==> failed_within(media,offset,old(buffer)@.len(),e),
{
    let mut filled = 0usize;
    while filled != buffer.len()
        invariant buffer.len() == old(buffer).len(), filled <= buffer.len(),
            filled > 0 ==> offset as int + filled <= media.image().len() &&
                buffer@.take(filled as int) == media.image().subrange(offset as int,offset as int+filled),
        decreases buffer.len()-filled,
    {
        let Some(position) = offset.checked_add(filled as u64) else {return Err(Error::Offset);};
        let ghost before = buffer@;
        let part = &mut buffer[filled..];
        let n = match media.read_at(position,part) {
            Ok(n) => n,
            Err(error) => {
                assert(media.io_error(position,error));
                assert(offset <= position < offset as int + old(buffer).len());
                assert(failed_within(media,offset,old(buffer)@.len(),error));
                return Err(Error::Io(error));
            },

        };
        if n == 0 {return Err(Error::Short);}
        let ghost received = part@;
        proof {
            assert(buffer@.skip(filled as int) =~= received);
            assert(buffer@.take(filled as int) =~= before.take(filled as int));
            assert(buffer@.subrange(filled as int,filled as int+n) =~= received.take(n as int));
            assert(buffer@.take(filled as int+n) =~= media.image().subrange(offset as int,offset as int+filled+n));
        }
        let Some(next) = filled.checked_add(n) else {return Err(Error::Length);};
        filled = next;
    }
    assert(buffer@ =~= buffer@.take(filled as int));
    Ok(())
}

pub(super) enum SpanError<I,E> { Capacity, Read(Error<I>), Consumer(E) }

pub(super) open spec fn interval<M:Media>(media:&M,offset:u64,size:u64,data:&[u8]) -> bool {
    data.len() == size && (size > 0 ==> offset as int + size <= media.image().len() &&
        data@ == media.image().subrange(offset as int,offset as int + size))
}

pub(super) open spec fn span_result<M:Media,T,E,F:FnOnce(&[u8],u64)->Result<T,E>>(
    media:&M,offset:u64,size:u64,consume:F,result:Result<T,E>) -> bool {
    exists|data:&[u8],base:u64| interval(media,offset,size,data) && base == offset &&
        #[trigger] consume.ensures((data,base),result)
}

/// Call the consumer with the completed buffer and its absolute starting offset.
pub(super) fn with_span<M:Media,T,E,F:FnOnce(&[u8],u64)->Result<T,E>>(media:&M,offset:u64,size:u64,
    consume:F) -> (out:Result<T,SpanError<M::Error,E>>)
    requires forall|data:&[u8]| interval(media,offset,size,data) ==> #[trigger] consume.requires((data,offset)),
    ensures match out {
        Ok(value) => span_result(media,offset,size,consume,Ok(value)),
        Err(SpanError::Consumer(error)) => span_result(media,offset,size,consume,Err(error)),
        Err(SpanError::Read(Error::Short)) => offset as int + size > media.image().len(),
        Err(SpanError::Read(Error::Offset)) => offset as int + size > u64::MAX,
        Err(SpanError::Read(Error::Length)) => false,
        Err(SpanError::Read(Error::Io(e))) => failed_within(media,offset,size as nat,e),
        Err(SpanError::Capacity) => true,
    },
{
    let Ok(len) = usize::try_from(size) else {return Err(SpanError::Capacity);};
    let mut data = Vec::new();
    if data.try_reserve_exact(len).is_err() {return Err(SpanError::Capacity);}
    data.resize(len,0);
    let buffer = data.as_mut_slice();
    if let Err(error) = exact(media,offset,buffer) {return Err(SpanError::Read(error));}
    let bytes = data.as_slice();
    assert(interval(media,offset,size,bytes));
    let result = consume(bytes,offset);
    assert(consume.ensures((bytes,offset),result));
    assert(span_result(media,offset,size,consume,result));
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(SpanError::Consumer(error)),
    }
}

pub(super) enum ExtentError { Overflow, Truncated }

/// Refuse a bounded read before issuing I/O outside the captured prefix.
pub(super) fn extent(start:u64,len:u64,end:u64) -> (out:Result<u64,ExtentError>)
    ensures match out {
        Ok(next)=>next==start as int+len && next<=end,
        Err(ExtentError::Overflow)=>start as int+len>u64::MAX,
        Err(ExtentError::Truncated)=>end<start as int+len<=u64::MAX,
    },
{
    let Some(next)=start.checked_add(len) else {return Err(ExtentError::Overflow);};
    if next>end {return Err(ExtentError::Truncated);}
    Ok(next)
}

/// The caller may save a sequential cursor between checking the fixed header
/// extent and issuing positional I/O. The read retains the same captured end.
pub(super) struct BoundedFrame { offset:u64, payload:u64, end:u64 }

impl BoundedFrame {
    #[verifier::type_invariant]
    spec fn valid(&self) -> bool { self.payload == self.offset as int+52 && self.payload<=self.end }

    pub(super) closed spec fn placement(&self) -> (u64,u64) { (self.offset,self.end) }

    pub(super) fn new(offset:u64,end:u64) -> (out:Result<Self,ExtentError>)
        ensures match out {
            Ok(f) => f.placement()==(offset,end) && offset as int+52<=end,
            Err(ExtentError::Overflow) => offset as int+52>u64::MAX,
            Err(ExtentError::Truncated) => end<offset as int+52<=u64::MAX,
        },
    {
        let payload=extent(offset,super::arena_frame::WIDTH as u64,end)?;
        Ok(Self{offset,payload,end})
    }

    pub(super) fn read<M:Media,E,D,V,A>(&self,media:&M,decode:D,validate:V,extent_error:A)
        -> (out:FrameResult<M::Error,E>)
        where D:FnOnce(&[u8;52])->Result<super::arena_frame::DecodedFrameHeader,E>,
            V:FnOnce(super::arena_frame::DecodedFrameHeader,&[u8])->Result<[u8;32],E>,
            A:FnOnce(ExtentError)->E,
        requires forall|h:&[u8;52]| #[trigger] decode.requires((h,)),
            forall|d:super::arena_frame::DecodedFrameHeader,p:&[u8]| #[trigger] validate.requires((d,p)),
            forall|error:ExtentError| #[trigger] extent_error.requires((error,)),
        ensures out matches Ok((p,sum)) ==> located(media,self.placement().0,decode,validate,p,sum)
            && self.placement().0 as int+52+p.len()<=self.placement().1,
    {
        proof { use_type_invariant(self); }
        let bounded=|h:&[u8;52]| -> (r:Result<super::arena_frame::DecodedFrameHeader,E>)
            ensures r matches Ok(d) ==> decode.ensures((h,),Ok(d)) &&
                self.offset as int+52+d.payload_len<=self.end,
        {
            let d=decode(h)?;
            extent(self.payload,d.payload_len,self.end).map_err(extent_error)?;
            Ok(d)
        };
        frame(media,self.offset,bounded,validate)
    }
}

pub(super) enum FrameError<I,E> { Header(Error<I>), Invalid(E), Capacity, Payload(Error<I>) }

pub(super) enum AuthenticationError {
    Header(super::arena_frame::PositionedHeaderError),
    Payload(super::arena_frame::PayloadError),
}

pub(super) open spec fn authenticated<M:Media,H:FnOnce([u8;8],u64,&[u8])->[u8;32]>(
    media:&M, offset:u64, magic:[u8;8], version:u16, limit:u64, hash:H, p:Vec<u8>, sum:[u8;32],
) -> bool {
        let start = offset as int;
        let h = media.image().subrange(start,start+52);
        &&& start+52+p.len() <= media.image().len()
        &&& p@ == media.image().subrange(start+52,start+52+p.len())
        &&& h.take(8) == magic@
        &&& h.subrange(8,10) == seq![version as u8,(version>>8) as u8]
        &&& h[10] == 0 && h[11] == 0
        &&& p.len() <= limit && p.len() == vstd::bytes::spec_u64_from_le_bytes(h.subrange(12,20))
        &&& sum@ == h.subrange(20,52)
        &&& super::arena_frame::hashed(hash,magic,p@,sum)
    }

/// Authenticate one frame from its exact physical interval before returning its payload.
#[expect(clippy::redundant_closure, reason = "Verus requires an explicit closure for enum constructors")]
pub(super) fn authenticated_frame<M:Media,H>(
    media:&M, offset:u64, magic:[u8;8], version:u16, limit:u64, hash:H,
) -> (out:FrameResult<M::Error,AuthenticationError>)
    where H:FnOnce([u8;8],u64,&[u8])->[u8;32],
    requires forall|n:u64,b:&[u8]| #[trigger] hash.requires((magic,n,b)),
    ensures out matches Ok((p,sum)) ==> authenticated(media,offset,magic,version,limit,hash,p,sum),
{
    use super::arena_frame::{DecodedFrameHeader, positioned_header, check_payload};
    let decode = |raw:&[u8;52]| -> (out:Result<DecodedFrameHeader,AuthenticationError>)
        ensures out matches Ok(h) ==> raw@.take(8) == magic@
            && raw@.subrange(8,10) == seq![version as u8,(version>>8) as u8]
            && raw@[10] == 0 && raw@[11] == 0 && h.payload_len <= limit
            && h.payload_len == vstd::bytes::spec_u64_from_le_bytes(raw@.subrange(12,20))
            && h.checksum@ == raw@.subrange(20,52),
    {
        positioned_header(raw,magic,version,limit).map_err(|e| AuthenticationError::Header(e))
    };
    let validate = |h:DecodedFrameHeader,p:&[u8]| -> (out:Result<[u8;32],AuthenticationError>)
        ensures out matches Ok(sum) ==> sum == h.checksum && p.len() == h.payload_len
            && hash.ensures((magic,h.payload_len,p),sum),
    {
        check_payload(h,magic,p,hash).map_err(|e| AuthenticationError::Payload(e))
    };
    let out = frame(media,offset,decode,validate);
    proof {
        if let Ok((p,sum)) = &out {
            let (header,d,payload) = choose|h:&[u8;52],d:DecodedFrameHeader,b:&[u8]| b@ == p@
                && h@ == media.image().subrange(offset as int,offset as int+52)
                && #[trigger] decode.ensures((h,),Ok(d)) && d.payload_len == p.len()
                && #[trigger] validate.ensures((d,b),Ok(*sum));
            assert(hash.ensures((magic,payload.len() as u64,payload),*sum));
            assert(super::arena_frame::hashed(hash,magic,p@,*sum));
        }
    }
    out
}

pub(super) open spec fn located<M:Media,E,D,V>(media:&M,offset:u64,decode:D,validate:V,p:Vec<u8>,sum:[u8;32]) -> bool
    where D:FnOnce(&[u8;52])->Result<super::arena_frame::DecodedFrameHeader,E>,
        V:FnOnce(super::arena_frame::DecodedFrameHeader,&[u8])->Result<[u8;32],E>
{
        &&& offset as int+52+p.len() <= media.image().len()
        &&& p@ == media.image().subrange(offset as int+52,offset as int+52+p.len())
        &&& exists|h:&[u8;52],d:super::arena_frame::DecodedFrameHeader,b:&[u8]| b@==p@ &&
            h@ == media.image().subrange(offset as int,offset as int+52) &&
            #[trigger] decode.ensures((h,),Ok(d)) && d.payload_len==p.len() &&
            #[trigger] validate.ensures((d,b),Ok(sum))
}

type FrameResult<I,E> = Result<(Vec<u8>,[u8;32]),FrameError<I,E>>;

/// Read the header and its declared payload from the same positional handle.
/// The validators receive exactly the bytes at the requested physical placement.
pub(super) fn frame<M:Media,E,D,V>(media:&M,offset:u64,decode:D,validate:V)
    -> (out:FrameResult<M::Error,E>)
    where D:FnOnce(&[u8;52])->Result<super::arena_frame::DecodedFrameHeader,E>,
        V:FnOnce(super::arena_frame::DecodedFrameHeader,&[u8])->Result<[u8;32],E>,
    requires forall|h:&[u8;52]| #[trigger] decode.requires((h,)),
        forall|d:super::arena_frame::DecodedFrameHeader,p:&[u8]| #[trigger] validate.requires((d,p)),
    ensures out matches Ok((p,sum)) ==> located(media,offset,decode,validate,p,sum),
{
    let mut header=[0u8;52];
    let header_buf=&mut header[..];
    if let Err(e)=exact(media,offset,header_buf) {return Err(FrameError::Header(e));}
    assert(header@ == media.image().subrange(offset as int,offset as int+52));
    let decoded=match decode(&header) {Ok(h)=>h,Err(e)=>return Err(FrameError::Invalid(e))};
    let Ok(len)=usize::try_from(decoded.payload_len) else {return Err(FrameError::Capacity);};
    let mut data=Vec::new();
    if data.try_reserve_exact(len).is_err() {return Err(FrameError::Capacity);}
    data.resize(len,0);
    let Some(start)=offset.checked_add(52) else {return Err(FrameError::Capacity);};
    let payload_buf=data.as_mut_slice();
    if let Err(e)=exact(media,start,payload_buf) {return Err(FrameError::Payload(e));}
    if len==0 {assert(data@ =~= media.image().subrange(start as int,start as int));}
    let bytes=data.as_slice();
    let sum=match validate(decoded,bytes) {Ok(s)=>s,Err(e)=>return Err(FrameError::Invalid(e))};
    assert(decode.ensures((&header,),Ok(decoded)));
    assert(validate.ensures((decoded,bytes),Ok(sum)));
    assert(bytes@==data@ && bytes.len()==decoded.payload_len);
    assert(data@==media.image().subrange(start as int,start as int+data.len()));
    assert(exists|h:&[u8;52],d:super::arena_frame::DecodedFrameHeader,b:&[u8]| b@==data@ &&
        h@ == media.image().subrange(offset as int,offset as int+52) &&
        #[trigger] decode.ensures((h,),Ok(d)) && d.payload_len==data.len() &&
        #[trigger] validate.ensures((d,b),Ok(sum)));
    assert(offset as int+52+data.len()<=media.image().len());
    assert(located(media,offset,decode,validate,data,sum));
    Ok((data,sum))
}

}
