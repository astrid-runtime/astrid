//! Authenticate indexed objects read individually or in a coalesced span.
use super::{
    ArenaLocation, ObjectId, ObjectRecord, arena_span as span, root_wire::Scheme,
    verified_record as record,
};
#[path = "indexed_delivery.rs"]
mod stateful_delivery;
pub(super) use stateful_delivery::deliver_state;
#[cfg(verus_keep_ghost)]
pub(super) use stateful_delivery::{delivered_state, sent_state};
use std::collections::BTreeMap;
use vstd::prelude::*;

verus! {
/// Store the decoded record under the exact name supplied by indexed delivery.
pub(super) fn collect_record(records:&mut BTreeMap<ObjectId,ObjectRecord>,id:ObjectId,record:ObjectRecord)
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        final(records)@ == old(records)@.insert(id,record),
{
    records.insert(id,record);
}

pub(super) enum Error { Bounds, Envelope(span::Error), Record(record::Error<record::BodyError>) }

type FrameReadError<E> =
    super::positional_read::FrameError<E,super::positional_read::AuthenticationError>;

pub(super) enum SingleError<E> {
    Read(FrameReadError<E>),
    Placement,
    Record(record::Error<record::BodyError>),
}

/// Decode the exact media payload authenticated against the selected index entry.
pub(super) fn read_single<M,H,I>(
    media:&M, loc:ArenaLocation, id:ObjectId, format:Format, hash:H, identify:I,
) -> (out:Result<(ObjectRecord,Vec<u8>),SingleError<M::Error>>)
    where M:super::positional_read::Media, H:FnOnce([u8;8],u64,&[u8])->[u8;32],
        I:FnOnce(&ObjectRecord)->[u8;32],
    requires forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok((r,bytes)) ==> bytes.len() == loc.payload_len &&
        super::positional_read::authenticated(media,loc.offset,format.magic,format.version,
            format.limit,hash,bytes,loc.checksum) &&
        record::tag(bytes@,0,format.scheme) && id.digest() == bytes@.subrange(8,40) &&
        record::record_at(bytes@,40,format.scheme,r) &&
        (exists|digest:[u8;32]| #[trigger] identify.ensures((&r,),digest) && digest@ == id.digest()),
{
    let mut resources=PreparedReads::open(Vec::new());
    read_single_pooled(media,(id,loc),format,hash,identify,&mut resources)
}

/// Prepared payload and reference storage belong to one point read. The
/// returned record owns its slots; the returned payload owns its byte buffer.
pub(super) struct PreparedRead {
    pub(super) payload:Vec<u8>,
    pub(super) references:Vec<super::ObjectReference>,
}

/// Each point read consumes one resource pair. Reference storage cannot be
/// reused after a returned record takes ownership of it.
pub(super) struct PreparedReads {
    pub(super) entries:Vec<PreparedRead>,
}

impl PreparedReads {
    pub(super) closed spec fn sizes(&self) -> Seq<(nat,nat)> {
        self.entries@.map(|i:int,r:PreparedRead| (r.payload@.len(),r.references@.len()))
    }

    pub(super) fn open(entries:Vec<PreparedRead>) -> (out:Self)
        ensures out.sizes()==entries@.map(|i:int,r:PreparedRead| (r.payload@.len(),r.references@.len())),
    {Self{entries}}

    pub(super) fn take(&mut self) -> (out:PreparedRead)
        ensures old(self).sizes().len()==0 ==> out.payload.len()==0 && out.references.len()==0
            && final(self).sizes()==old(self).sizes(),
            old(self).sizes().len()>0 ==> final(self).sizes()==old(self).sizes().drop_last()
                && (out.payload@.len(),out.references@.len())==old(self).sizes().last(),
    {
        match self.entries.pop() {
            Some(resource)=>resource,
            None=>PreparedRead{payload:Vec::new(),references:Vec::new()},
        }
    }
}

/// Take distinct owned storage for this read, falling back to ordinary
/// fallible allocation only when the caller's resource pool is exhausted.
pub(super) fn read_single_pooled<M,H,I>(
    media:&M,row:(ObjectId,ArenaLocation),format:Format,hash:H,identify:I,resources:&mut PreparedReads,
) -> (out:Result<(ObjectRecord,Vec<u8>),SingleError<M::Error>>)
    where M:super::positional_read::Media,H:FnOnce([u8;8],u64,&[u8])->[u8;32],
        I:FnOnce(&ObjectRecord)->[u8;32],
    requires forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures final(resources).sizes()==if old(resources).sizes().len()==0 {old(resources).sizes()} else {old(resources).sizes().drop_last()},
        out matches Ok((r,bytes)) ==> bytes.len()==row.1.payload_len &&
            super::positional_read::authenticated(media,row.1.offset,format.magic,format.version,format.limit,hash,bytes,row.1.checksum)
            && record::tag(bytes@,0,format.scheme) && row.0.digest()==bytes@.subrange(8,40)
            && record::record_at(bytes@,40,format.scheme,r)
            && (exists|digest:[u8;32]| #[trigger] identify.ensures((&r,),digest) && digest@==row.0.digest()),
{
    let prepared=resources.take();
    read_single_into(media,row,format,hash,identify,prepared)
}

/// Refusal is justified by media, placement, codec identity, or actual buffer size.
pub(super) open spec fn single_refused<M,H,I>(media:&M,row:(ObjectId,ArenaLocation),format:Format,
    hash:H,identify:I,payload_len:nat,reference_len:nat,out:Result<(ObjectRecord,Vec<u8>),SingleError<M::Error>>) -> bool
    where M:super::positional_read::Media,H:FnOnce([u8;8],u64,&[u8])->[u8;32],I:FnOnce(&ObjectRecord)->[u8;32],
{
    &&& (out matches Err(SingleError::Read(error)) ==> match error {
            super::positional_read::FrameError::Capacity=>{
                let h=media.image().subrange(row.1.offset as int,row.1.offset as int+52);
                let n=vstd::bytes::spec_u64_from_le_bytes(h.subrange(12,20));
                n>usize::MAX || payload_len<n || row.1.offset as int+52>u64::MAX
            },
            super::positional_read::FrameError::Invalid(e)=>super::positional_read::authentication_refused(
                media,row.1.offset,format.magic,format.version,format.limit,hash,e),
            super::positional_read::FrameError::Header(e)=>match e {
                super::positional_read::Error::Short=>row.1.offset as int+52>media.image().len(),
                super::positional_read::Error::Offset=>row.1.offset as int+52>u64::MAX,
                super::positional_read::Error::Length=>false,
                super::positional_read::Error::Io(e)=>super::positional_read::failed_within(media,row.1.offset,52,e),
            },
            super::positional_read::FrameError::Payload(e)=>{
                let h=media.image().subrange(row.1.offset as int,row.1.offset as int+52);
                let n=vstd::bytes::spec_u64_from_le_bytes(h.subrange(12,20));
                match e {
                    super::positional_read::Error::Short=>row.1.offset as int+52+n>media.image().len(),
                    super::positional_read::Error::Offset=>row.1.offset as int+52+n>u64::MAX,
                    super::positional_read::Error::Length=>false,
                    super::positional_read::Error::Io(e)=>super::positional_read::failed_within(media,(row.1.offset+52) as u64,n as nat,e),
                }
            },
        })
        &&& (out matches Err(SingleError::Placement) ==> exists|bytes:Vec<u8>,sum:[u8;32]|
            #[trigger] super::positional_read::authenticated(media,row.1.offset,format.magic,format.version,format.limit,hash,bytes,sum)
            && (bytes.len()!=row.1.payload_len || sum!=row.1.checksum))
        &&& (out matches Err(SingleError::Record(error)) ==> exists|bytes:Vec<u8>|
            #[trigger] super::positional_read::authenticated(media,row.1.offset,format.magic,format.version,format.limit,hash,bytes,row.1.checksum)
            && bytes.len()==row.1.payload_len && match error {
                record::Error::Decode(record::DecodeError::Tag(_))=>!record::tag(bytes@,0,format.scheme),
                record::Error::Decode(record::DecodeError::Record(e))=>!record::leaf_body(bytes@,40)
                    && (record::complete_body(bytes@,40,format.scheme) ==> e is Allocation)
                    && (e is Allocation ==> reference_len<record::u64_field(bytes@,61)),
                record::Error::Identifier=>row.0.digest()!=bytes@.subrange(8,40),
                record::Error::Identity=>exists|r:ObjectRecord,digest:[u8;32]| digest@!=row.0.digest()
                    && record::record_at(bytes@,40,format.scheme,r) && #[trigger] identify.ensures((&r,),digest),
            })
}

/// Run the native point-read validation with storage prepared before entry.
pub(super) fn read_single_into<M,H,I>(
    media:&M,row:(ObjectId,ArenaLocation),format:Format,hash:H,identify:I,prepared:PreparedRead,
) -> (out:Result<(ObjectRecord,Vec<u8>),SingleError<M::Error>>)
    where M:super::positional_read::Media,H:FnOnce([u8;8],u64,&[u8])->[u8;32],
        I:FnOnce(&ObjectRecord)->[u8;32],
    requires forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok((r,bytes)) ==> bytes.len()==row.1.payload_len &&
        super::positional_read::authenticated(media,row.1.offset,format.magic,format.version,
            format.limit,hash,bytes,row.1.checksum)
        && record::tag(bytes@,0,format.scheme) && row.0.digest()==bytes@.subrange(8,40)
        && record::record_at(bytes@,40,format.scheme,r)
        && (exists|digest:[u8;32]| #[trigger] identify.ensures((&r,),digest) && digest@==row.0.digest()),
        single_refused(media,row,format,hash,identify,prepared.payload.len() as nat,prepared.references.len() as nat,out),

{
    let (id,loc)=row;
    let (bytes,sum)=match super::positional_read::authenticated_frame_into(
        media,loc.offset,format.magic,format.version,format.limit,hash,prepared.payload,
    ) {
        Ok(pair)=>pair,Err(error)=>return Err(SingleError::Read(error)),
    };
    if bytes.len() as u64!=loc.payload_len || sum!=loc.checksum {return Err(SingleError::Placement);}
    assert(sum =~= loc.checksum);
    assert(bytes.len()==loc.payload_len);
    let record=match record::confirmed_into(&bytes,format.scheme,id,identify,prepared.references) {
        Ok(record)=>record,Err(error)=>return Err(SingleError::Record(error)),
    };
    Ok((record,bytes))
}

/// A stale reader must retry before it can decode or return a record.
pub(super) fn read_current<M,H,I>(
    reader:&super::read_admission::Reader<M>, generation:u64, loc:ArenaLocation, id:ObjectId,
    format:Format, hash:H, identify:I,
) -> (out:Result<Option<ObjectRecord>,SingleError<M::Error>>)
    where M:super::positional_read::Media, H:FnOnce([u8;8],u64,&[u8])->[u8;32],
        I:FnOnce(&ObjectRecord)->[u8;32],
    requires forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures reader.generation != generation ==> out == Ok(None),
        out matches Ok(Some(r)) ==> reader.generation == generation &&
            (exists|bytes:Vec<u8>| bytes.len() == loc.payload_len &&
                #[trigger] super::positional_read::authenticated(&reader.file,loc.offset,format.magic,
                    format.version,format.limit,hash,bytes,loc.checksum) &&
                record::tag(bytes@,0,format.scheme) &&
                id.digest() == bytes@.subrange(8,40) && record::record_at(bytes@,40,format.scheme,r)) &&
            (exists|digest:[u8;32]| #[trigger] identify.ensures((&r,),digest) && digest@ == id.digest()),
{
    let mut resources=PreparedReads::open(Vec::new());
    read_current_pooled(reader,generation,(id,loc),format,hash,identify,&mut resources)
}

/// Preserve generation admission before consuming any prepared read storage.
pub(super) fn read_current_pooled<M,H,I>(
    reader:&super::read_admission::Reader<M>, generation:u64, row:(ObjectId,ArenaLocation),
    format:Format, hash:H, identify:I, resources:&mut PreparedReads,
) -> (out:Result<Option<ObjectRecord>,SingleError<M::Error>>)
    where M:super::positional_read::Media, H:FnOnce([u8;8],u64,&[u8])->[u8;32],
        I:FnOnce(&ObjectRecord)->[u8;32],
    requires forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(None) ==> reader.generation != generation,
        reader.generation != generation ==> out == Ok(None)
            && final(resources).sizes()==old(resources).sizes(),
        reader.generation==generation ==> final(resources).sizes()==
            if old(resources).sizes().len()==0 {old(resources).sizes()} else {old(resources).sizes().drop_last()},
        out matches Ok(Some(r)) ==> reader.generation == generation &&
            (exists|bytes:Vec<u8>| bytes.len() == row.1.payload_len &&
                #[trigger] super::positional_read::authenticated(&reader.file,row.1.offset,format.magic,
                    format.version,format.limit,hash,bytes,row.1.checksum) &&
                record::tag(bytes@,0,format.scheme) &&
                row.0.digest() == bytes@.subrange(8,40) && record::record_at(bytes@,40,format.scheme,r)) &&
            (exists|digest:[u8;32]| #[trigger] identify.ensures((&r,),digest) && digest@ == row.0.digest()),
        out matches Err(error) ==> single_refused(&reader.file,row,format,hash,identify,
            if old(resources).sizes().len()==0 {0nat} else {old(resources).sizes().last().0},
            if old(resources).sizes().len()==0 {0nat} else {old(resources).sizes().last().1},Err(error)),

{
    if reader.generation()!=generation {return Ok(None);}
    let (id,loc)=row;
    let prepared=resources.take();
    let decode=|file:&M,key:ObjectId,at:ArenaLocation| -> (out:Result<ObjectRecord,SingleError<M::Error>>)
        ensures out matches Ok(r) ==> exists|bytes:Vec<u8>| bytes.len()==at.payload_len
            && #[trigger] super::positional_read::authenticated(file,at.offset,format.magic,
                format.version,format.limit,hash,bytes,at.checksum)
            && record::tag(bytes@,0,format.scheme) && key.digest()==bytes@.subrange(8,40)
            && record::record_at(bytes@,40,format.scheme,r)
            && (exists|digest:[u8;32]| #[trigger] identify.ensures((&r,),digest) && digest@==key.digest()),
        out matches Err(error) ==> single_refused(file,(key,at),format,hash,identify,
            prepared.payload.len() as nat,prepared.references.len() as nat,Err(error)),

    {
        let (record,bytes)=read_single_into(file,(key,at),format,hash,identify,prepared)?;
        proof {
            assert(exists|p:Vec<u8>| p.len()==at.payload_len
                && #[trigger] super::positional_read::authenticated(file,at.offset,format.magic,
                    format.version,format.limit,hash,p,at.checksum)
                && record::tag(p@,0,format.scheme) && key.digest()==p@.subrange(8,40)
                && record::record_at(p@,40,format.scheme,record)
                && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@==key.digest()));
        }
        let _=bytes;
        Ok(record)
    };
    reader.read(generation,id,loc,decode)
}


pub(super) open spec fn fits(data:Seq<u8>,base:u64,loc:ArenaLocation) -> bool {
    base <= loc.offset && loc.payload_len as int + 52 <= u64::MAX &&
        loc.offset as int - base + 52 + loc.payload_len <= data.len()
}

pub(super) open spec fn envelope<H:FnOnce([u8;8],u64,&[u8])->[u8;32]>(
    bytes:Seq<u8>,magic:[u8;8],version:u16,loc:ArenaLocation,limit:u64,hash:H,e:span::Error) -> bool {
    match e {
        span::Error::Truncated=>bytes.len()<52,
        span::Error::Magic=>bytes.take(8)!=magic@,
        span::Error::Version=>bytes.subrange(8,10)!=seq![version as u8,(version >> 8) as u8],
        span::Error::Reserved=>bytes[10]!=0 || bytes[11]!=0,
        span::Error::Limit(n)=>n==span::declared(bytes) && n>limit,
        span::Error::Length=>loc.payload_len!=span::declared(bytes),
        span::Error::Payload=>bytes.len()!=52+loc.payload_len as int,
        span::Error::Checksum=>bytes.subrange(20,52)!=loc.checksum@ ||
            exists|p:&[u8],s:[u8;32]| p@==bytes.skip(52) && s!=loc.checksum && #[trigger] hash.ensures((magic,loc.payload_len,p),s),
    }
}

#[derive(Clone,Copy)]
pub(super) struct Format {
    pub(super) magic:[u8;8], pub(super) version:u16, pub(super) limit:u64, pub(super) scheme:Scheme,
}

pub(super) open spec fn frame_end(loc:ArenaLocation) -> int {
    loc.offset as int + super::arena_frame::WIDTH + loc.payload_len
}

/// Pick the maximal contiguous prefix starting at first. A single frame may
/// exceed the coalescing target. Overflow on an adjacent candidate is fatal.
pub(super) fn coalesced(rows:&[(ObjectId,ArenaLocation)],first:usize,target:u64)
    -> (out:Option<(usize,u64)>)
    requires first < rows.len(),
    ensures ({
        let base = rows@[first as int].1.offset;
        let cap = if target as int > frame_end(rows@[first as int].1)-base {
            target as int
        } else {frame_end(rows@[first as int].1)-base};
        match out {
            Some((end,len)) => {
                &&& first < end <= rows.len()
                &&& len as int == frame_end(rows@[end as int-1].1)-base && len <= cap
                &&& forall|i:int| first <= i < end ==> base <= #[trigger] rows@[i].1.offset &&
                    frame_end(rows@[i].1) <= base as int + len <= u64::MAX
                &&& forall|i:int| first < i < end ==> #[trigger] rows@[i].1.offset == frame_end(rows@[i-1].1)
                &&& end < rows.len() ==> rows@[end as int].1.offset != base as int + len ||
                    frame_end(rows@[end as int].1)-base > cap
            },
            None => exists|i:int| first <= i < rows.len() && #[trigger] frame_end(rows@[i].1) > u64::MAX &&
                (i == first || rows@[i].1.offset == frame_end(rows@[i-1].1)),
        }
    }),
{
    let initial = rows[first].1;
    let start = initial.offset;
    let Some(mut stop) = initial.end() else {
        assert(frame_end(rows@[first as int].1) > u64::MAX);
        return None;
    };
    let cap = target.max(stop.saturating_sub(start));
    let mut end = first.saturating_add(1);
    loop
        invariant first < end <= rows.len(), start == rows@[first as int].1.offset,
            stop == frame_end(rows@[end as int-1].1), start <= stop, stop-start <= cap,
            cap == if target as int > frame_end(rows@[first as int].1)-start {target as int} else {frame_end(rows@[first as int].1)-start},
            forall|i:int| first <= i < end ==> start <= #[trigger] rows@[i].1.offset && frame_end(rows@[i].1) <= stop,
            forall|i:int| first < i < end ==> #[trigger] rows@[i].1.offset == frame_end(rows@[i-1].1),
        decreases rows.len()-end,
    {
        if end == rows.len() {return Some((end,stop.saturating_sub(start)));}
        let loc = rows[end].1;
        if loc.offset != stop {return Some((end,stop.saturating_sub(start)));}
        let Some(candidate) = loc.end() else {
            assert(frame_end(rows@[end as int].1) > u64::MAX);
            return None;
        };
        if candidate.saturating_sub(start) > cap {return Some((end,stop.saturating_sub(start)));}
        stop = candidate;
        end = end.saturating_add(1);
    }
}

type Row = (ObjectId,ArenaLocation);

/// Order whole index entries by physical offset, retaining duplicate requests.
#[verifier::loop_isolation(false)]
pub(super) fn ordered(rows:&[Row]) -> (sorted:Vec<Row>)
    ensures sorted@.to_multiset() == rows@.to_multiset(), sorted.len() == rows.len(),
        forall|i:int,j:int| #![trigger sorted@[i],sorted@[j]]
            0 <= i < j < sorted.len() ==> sorted@[i].1.offset <= sorted@[j].1.offset,
{
    let offset = |row:&Row| -> (key:u64) ensures key == row.1.offset { row.1.offset };
    let mut entries = Vec::with_capacity(rows.len());
    while entries.len() < rows.len()
        invariant entries.len() <= rows.len(), entries@ == rows@.take(entries.len() as int),
            forall|i:int| 0 <= i < entries.len() ==> offset.ensures((#[trigger] &rows@[i],),rows@[i].1.offset),
        decreases rows.len()-entries.len(),
    {
        let row = &rows[entries.len()];
        let key = offset(row);
        assert(offset.ensures((&rows@[entries.len() as int],),rows@[entries.len() as int].1.offset));
        entries.push((row.0,ArenaLocation {offset:key,..row.1}));
        assert(entries@ =~= rows@.take(entries.len() as int));
    }
    assert(entries@ =~= rows@);
    entries.sort_unstable_by_key(offset);
    proof {
        assert(entries@.to_multiset() == rows@.to_multiset());
        rows@.to_multiset_ensures();
        entries@.to_multiset_ensures();
        assert forall|i:int| 0 <= i < entries.len() implies offset.ensures((#[trigger] &entries@[i],),entries@[i].1.offset) by {
            let row = entries@[i];
            assert(entries@.contains(row));
            assert(entries@.to_multiset().count(row) > 0);
            assert(rows@.to_multiset().count(row) > 0);
            assert(rows@.contains(row));
            let k = choose|k:int| 0 <= k < rows.len() && rows@[k] == row;
            assert(offset.ensures((&rows@[k],),rows@[k].1.offset));
        }
        assert forall|i:int,j:int| #![trigger entries@[i],entries@[j]]
            0 <= i < j < entries.len() implies entries@[i].1.offset <= entries@[j].1.offset by {
            assert(vstd::std_specs::slice::key_le(offset,entries@[i],entries@[j]));
        }
    }
    entries
}

pub(super) enum DispatchError<E> { Limit(ArenaLocation), Overflow, Visit(E) }

pub(super) open spec fn batch(rows:Seq<Row>,lo:int,hi:int,limit:u64) -> bool {
    &&& 0 <= lo < hi <= rows.len()
    &&& rows[lo].1.payload_len <= limit
    &&& frame_end(rows[hi-1].1) <= u64::MAX
    &&& forall|i:int| lo < i < hi ==> #[trigger] rows[i].1.offset == frame_end(rows[i-1].1)
}

pub(super) open spec fn dispatched<S,E,V:Fn(S,&[Row],u64,u64)->Result<S,E>>(
    rows:Seq<Row>,end:int,initial:S,state:S,limit:u64,visit:V) -> bool
    decreases end,
{
    if end <= 0 {end == 0 && state == initial} else {
        exists|lo:int,prior:S,part:&[Row],size:u64| batch(rows,lo,end,limit) &&
            part@ == rows.subrange(lo,end) && size as int == frame_end(rows[end-1].1)-rows[lo].1.offset &&
            #[trigger] visit.ensures((prior,part,rows[lo].1.offset,size),Ok(state)) &&
            dispatched(rows,lo,initial,prior,limit,visit)
    }
}

pub(super) open spec fn visit_failed<S,E,V:Fn(S,&[Row],u64,u64)->Result<S,E>>(
    rows:Seq<Row>,lo:int,state:S,limit:u64,visit:V,error:E) -> bool {
    exists|hi:int,part:&[Row],addr:u64,size:u64| #[trigger] batch(rows,lo,hi,limit) && addr == rows[lo].1.offset &&
        part@ == rows.subrange(lo,hi) && size as int == frame_end(rows[hi-1].1)-rows[lo].1.offset &&
        #[trigger] visit.ensures((state,part,addr,size),Err(error))
}

/// Select each range before invoking the positional reader for that range.
pub(super) fn dispatch<S,E,V:Fn(S,&[Row],u64,u64)->Result<S,E>>(rows:&[Row],target:u64,limit:u64,
    initial:S,visit:V) -> (out:Result<S,DispatchError<E>>)
    requires forall|lo:int,hi:int,s:S,p:&[Row],n:u64| #[trigger] batch(rows@,lo,hi,limit) &&
            #[trigger] dispatched(rows@,lo,initial,s,limit,visit) && p@ == rows@.subrange(lo,hi) &&
            n as int == frame_end(rows@[hi-1].1)-rows@[lo].1.offset ==>
            #[trigger] visit.requires((s,p,rows@[lo].1.offset,n)),
    ensures match out {
        Ok(s) => dispatched(rows@,rows.len() as int,initial,s,limit,visit),
        Err(e) => exists|lo:int,state:S| 0 <= lo < rows.len() &&
            #[trigger] dispatched(rows@,lo,initial,state,limit,visit) && match e {
                DispatchError::Limit(loc) => loc == rows@[lo].1 && loc.payload_len > limit,
                DispatchError::Overflow => exists|i:int| lo <= i < rows.len() && #[trigger] frame_end(rows@[i].1) > u64::MAX,
                DispatchError::Visit(error) => visit_failed(rows@,lo,state,limit,visit,error),
            },
    },
{
    let mut first = 0;
    let mut state = initial;
    while first < rows.len()
        invariant first <= rows.len(), dispatched(rows@,first as int,initial,state,limit,visit),
            forall|lo:int,hi:int,s:S,p:&[Row],n:u64| #[trigger] batch(rows@,lo,hi,limit) &&
            #[trigger] dispatched(rows@,lo,initial,s,limit,visit) && p@ == rows@.subrange(lo,hi) &&
            n as int == frame_end(rows@[hi-1].1)-rows@[lo].1.offset ==>
            #[trigger] visit.requires((s,p,rows@[lo].1.offset,n)),
        decreases rows.len()-first,
    {
        let loc = rows[first].1;
        if loc.payload_len > limit { return Err(DispatchError::Limit(loc)); }
        let Some((end,size)) = coalesced(rows,first,target) else {return Err(DispatchError::Overflow);};
        let part = &rows[first..end];
        let ghost prior = state;
        assert(batch(rows@,first as int,end as int,limit));
        assert(visit.requires((state,part,loc.offset,size)));
        state = match visit(state,part,loc.offset,size) {
            Ok(next) => next,
            Err(error) => {
                assert(part@ == rows@.subrange(first as int,end as int));
                assert(visit.ensures((prior,part,rows@[first as int].1.offset,size),Err(error)));
                assert(visit_failed(rows@,first as int,prior,limit,visit,error));
                return Err(DispatchError::Visit(error));
            },
        };
        assert(dispatched(rows@,end as int,initial,state,limit,visit));
        first = end;
    }
    Ok(state)
}

pub(super) open spec fn sent<'a,S,E,D:Fn(ObjectId,ArenaLocation)->Result<(ObjectRecord,&'a [u8]),E>,
    A:Fn(S,ObjectId,ArenaLocation,ObjectRecord,&'a [u8])->Result<S,E>>(
    row:Row,before:S,after:S,decode:D,accept:A) -> bool {
    exists|r:ObjectRecord,p:&'a [u8]| #[trigger] decode.ensures((row.0,row.1),Ok((r,p))) &&
        accept.ensures((before,row.0,row.1,r,p),Ok(after))
}

pub(super) open spec fn delivered<'a,S,E,D:Fn(ObjectId,ArenaLocation)->Result<(ObjectRecord,&'a [u8]),E>,
    A:Fn(S,ObjectId,ArenaLocation,ObjectRecord,&'a [u8])->Result<S,E>>(
    rows:Seq<Row>,states:Seq<S>,decode:D,accept:A) -> bool {
    &&& states.len() == rows.len()+1
    &&& forall|i:int| #![trigger rows[i]] 0 <= i < rows.len() ==> sent(rows[i],states[i],states[i+1],decode,accept)
}

/// Thread the visitor through the decoded rows in order. Failure stops
/// delivery at the first unsuccessful decode or visitor invocation.
pub(super) fn deliver<'a,S,E,D:Fn(ObjectId,ArenaLocation)->Result<(ObjectRecord,&'a [u8]),E>,
    A:Fn(S,ObjectId,ArenaLocation,ObjectRecord,&'a [u8])->Result<S,E>>(
    rows:&[Row],initial:S,decode:D,accept:A) -> (out:Result<S,E>)
    requires forall|id:ObjectId,loc:ArenaLocation| #[trigger] decode.requires((id,loc)),
        forall|i:int,states:Seq<S>,r:ObjectRecord,p:&'a [u8]| 0 <= i < rows.len() &&
            states.first()==initial && #[trigger] delivered(rows@.take(i),states,decode,accept) &&
            #[trigger] decode.ensures((rows@[i].0,rows@[i].1),Ok((r,p))) ==>
            accept.requires((states.last(),rows@[i].0,rows@[i].1,r,p)),
    ensures match out {
        Ok(s) => exists|states:Seq<S>| #[trigger] delivered(rows@,states,decode,accept) &&
            states.first()==initial && states.last()==s,
        Err(e) => exists|i:int,states:Seq<S>| 0 <= i < rows.len() &&
            #[trigger] delivered(rows@.take(i),states,decode,accept) && states.first()==initial &&
            (decode.ensures((rows@[i].0,rows@[i].1),Err(e)) ||
                exists|r:ObjectRecord,p:&'a [u8]| #[trigger] decode.ensures((rows@[i].0,rows@[i].1),Ok((r,p))) &&
                    accept.ensures((states.last(),rows@[i].0,rows@[i].1,r,p),Err(e))),
    },
{
    let callback=&decode;
    let read=|state:S,id:ObjectId,location:ArenaLocation| -> (out:Result<(S,ObjectRecord,&'a [u8]),E>)
        ensures match out {
            Ok((middle,record,payload))=>middle==state && callback.ensures((id,location),Ok((record,payload))),
            Err(error)=>callback.ensures((id,location),Err(error)),
        },
    {
        let (record,payload)=callback(id,location)?;
        Ok((state,record,payload))
    };
    assert forall|i:int,states:Seq<S>,decoded:Seq<S>,middle:S,record:ObjectRecord,payload:&'a [u8]|
        0<=i<rows.len() && states.first()==initial
        && #[trigger] delivered_state(rows@.take(i),states,decoded,read,accept)
        && #[trigger] read.ensures((states.last(),rows@[i].0,rows@[i].1),Ok((middle,record,payload))) implies
        accept.requires((middle,rows@[i].0,rows@[i].1,record,payload)) by {
        stateful_delivery::project(rows@.take(i),states,decoded,decode,read,accept);
        assert(middle==states.last());
        assert(callback.ensures((rows@[i].0,rows@[i].1),Ok((record,payload))));
    }
    match deliver_state(rows,initial,read,accept) {
        Ok((state,_evidence))=>{
            proof {stateful_delivery::project(rows@,_evidence@.0,_evidence@.1,decode,read,accept);}
            Ok(state)
        },
        Err(error)=>{
            proof {
                let (i,states,decoded)=choose|i:int,states:Seq<S>,decoded:Seq<S>|
                    0<=i<rows.len() && states.first()==initial
                    && #[trigger] delivered_state(rows@.take(i),states,decoded,read,accept)
                    && (read.ensures((states.last(),rows@[i].0,rows@[i].1),Err(error))
                        || exists|middle:S,record:ObjectRecord,payload:&'a [u8]|
                            #[trigger] read.ensures((states.last(),rows@[i].0,rows@[i].1),Ok((middle,record,payload)))
                            && accept.ensures((middle,rows@[i].0,rows@[i].1,record,payload),Err(error)));
                stateful_delivery::project(rows@.take(i),states,decoded,decode,read,accept);
                if !read.ensures((states.last(),rows@[i].0,rows@[i].1),Err(error)) {
                    let (middle,record,payload)=choose|middle:S,record:ObjectRecord,payload:&'a [u8]|
                        #[trigger] read.ensures((states.last(),rows@[i].0,rows@[i].1),Ok((middle,record,payload)))
                        && accept.ensures((middle,rows@[i].0,rows@[i].1,record,payload),Err(error));
                    assert(middle==states.last());
                }
            }
            Err(error)
        },
    }
}

pub(super) fn read<H:FnOnce([u8;8],u64,&[u8])->[u8;32],I:FnOnce(&ObjectRecord)->[u8;32]>(
    data:&[u8],base:u64,loc:ArenaLocation,id:ObjectId,format:Format,hash:H,identify:I) -> (out:Result<(ObjectRecord,&[u8]),Error>)
    requires forall|n:u64,p:&[u8]| #[trigger] hash.requires((format.magic,n,p)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures ({
        let Format {magic,version,limit,scheme} = format;
        let at = loc.offset as int - base;
        let bytes = data@.subrange(at,at+52+loc.payload_len);
        let body = bytes.skip(52);
        &&& (out matches Err(Error::Bounds)) == !fits(data@,base,loc)
        &&& match out {
            Ok((r,p)) => p@ == body && loc.payload_len <= limit && bytes.take(8)==magic@ &&
                bytes.subrange(8,10)==seq![version as u8,(version >> 8) as u8] && bytes[10]==0 && bytes[11]==0 &&
                loc.payload_len==span::declared(bytes) && bytes.subrange(20,52)==loc.checksum@ &&
                hash.ensures((magic,loc.payload_len,p),loc.checksum) && record::tag(body,0,scheme) &&
                id.digest()==body.subrange(8,40) && record::record_at(body,40,scheme,r) &&
                exists|d:[u8;32]| d@==id.digest() && #[trigger] identify.ensures((&r,),d),
            Err(Error::Envelope(e)) => envelope(bytes,magic,version,loc,limit,hash,e),
            Err(Error::Record(record::Error::Decode(record::DecodeError::Tag(_)))) => !record::tag(body,0,scheme),
            Err(Error::Record(record::Error::Decode(record::DecodeError::Record(e)))) => !record::leaf_body(body,40) &&
                (record::complete_body(body,40,scheme) ==> e is Allocation),
            Err(Error::Record(record::Error::Identifier)) => id.digest()!=body.subrange(8,40),
            Err(Error::Record(record::Error::Identity)) => exists|r:ObjectRecord,d:[u8;32]| d@!=id.digest() &&
                record::record_at(body,40,scheme,r) && #[trigger] identify.ensures((&r,),d),
            Err(Error::Bounds)=>true,
        }
    }),
{
    read_into(data,base,(id,loc),format,hash,identify,Vec::new())
}

/// Validate an indexed span using owned prepared reference slots.
pub(super) fn read_into<H:FnOnce([u8;8],u64,&[u8])->[u8;32],I:FnOnce(&ObjectRecord)->[u8;32]>(
    data:&[u8],base:u64,row:(ObjectId,ArenaLocation),format:Format,hash:H,identify:I,prepared:Vec<super::ObjectReference>) -> (out:Result<(ObjectRecord,&[u8]),Error>)
    requires forall|n:u64,p:&[u8]| #[trigger] hash.requires((format.magic,n,p)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures ({
        let (id,loc)=row;
        let Format {magic,version,limit,scheme} = format;
        let at = loc.offset as int - base;
        let bytes = data@.subrange(at,at+52+loc.payload_len);
        let body = bytes.skip(52);
        &&& (out matches Err(Error::Bounds)) == !fits(data@,base,loc)
        &&& match out {
            Ok((r,p)) => p@ == body && loc.payload_len <= limit && bytes.take(8)==magic@ &&
                bytes.subrange(8,10)==seq![version as u8,(version >> 8) as u8] && bytes[10]==0 && bytes[11]==0 &&
                loc.payload_len==span::declared(bytes) && bytes.subrange(20,52)==loc.checksum@ &&
                hash.ensures((magic,loc.payload_len,p),loc.checksum) && record::tag(body,0,scheme) &&
                id.digest()==body.subrange(8,40) && record::record_at(body,40,scheme,r) &&
                exists|d:[u8;32]| d@==id.digest() && #[trigger] identify.ensures((&r,),d),
            Err(Error::Envelope(e)) => envelope(bytes,magic,version,loc,limit,hash,e),
            Err(Error::Record(record::Error::Decode(record::DecodeError::Tag(_)))) => !record::tag(body,0,scheme),
            Err(Error::Record(record::Error::Decode(record::DecodeError::Record(e)))) => !record::leaf_body(body,40) &&
                (record::complete_body(body,40,scheme) ==> e is Allocation)
                && (e is Allocation ==> prepared.len()<record::u64_field(body,61)),
            Err(Error::Record(record::Error::Identifier)) => id.digest()!=body.subrange(8,40),
            Err(Error::Record(record::Error::Identity)) => exists|r:ObjectRecord,d:[u8;32]| d@!=id.digest() &&
                record::record_at(body,40,scheme,r) && #[trigger] identify.ensures((&r,),d),
            Err(Error::Bounds)=>true,
        }
    }),
{
    let (id,loc)=row;
    let bytes = span::frame(data,base,loc.offset,loc.payload_len).ok_or(Error::Bounds)?;
    let p = match span::payload(bytes,format.magic,format.version,loc.payload_len,loc.checksum,format.limit,hash) {
        Ok(p)=>p,Err(e)=>return Err(Error::Envelope(e)),
    };
    match record::confirmed_into(p,format.scheme,id,identify,prepared) {
        Ok(r)=>Ok((r,p)),Err(e)=>Err(Error::Record(e)),
    }
}
}
