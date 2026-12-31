//! Decode actual indexed arena spans using prepared owned reference storage.
use super::preload_success::*;
use vstd::prelude::*;
verus! {
/// Canonical physical bytes cannot trigger a header or checksum refusal under
/// the exact deterministic checksum boundary used when they were written.
#[verifier::spinoff_prover]
#[verifier::rlimit(30)]
pub(crate) proof fn canonical_not_refused<M,H>(
    media:&M,id:crate::ObjectId,loc:crate::ArenaLocation,format:crate::indexed_frame::Format,
    hash:H,source:crate::ObjectRecord,error:crate::positional_read::AuthenticationError,
)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires framed_record(media.image(),id,loc,format.magic,format.version,format.scheme,source),
        loc.payload_len<=format.limit,
        stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,source),loc.payload_len,loc.checksum),
        crate::positional_read::authentication_refused(media,loc.offset,format.magic,format.version,format.limit,hash,error),
    ensures false,
{
    let raw=crate::recovered_record::encoding(format.scheme,id,source);
    let encoded=media.image().subrange(loc.offset as int,loc.offset as int+52+loc.payload_len);
    frame_opened(encoded,id,loc,format.magic,format.version,format.scheme,source);
    let header=media.image().subrange(loc.offset as int,loc.offset as int+52);
    assert(header =~= encoded.take(52));
    assert(header.subrange(12,20) =~= encoded.subrange(12,20));
    assert(vstd::bytes::spec_u64_from_le_bytes(header.subrange(12,20))==loc.payload_len);
    assert(header.subrange(20,52) =~= loc.checksum@);
    match error {
        crate::positional_read::AuthenticationError::Header(error)=>{
            match error {
                crate::arena_frame::PositionedHeaderError::Magic=>{
                    assert(header.take(8) =~= format.magic@);
                },
                crate::arena_frame::PositionedHeaderError::Header(crate::arena_frame::HeaderError::Version)=>{
                    assert(header[8]==format.version as u8 && header[9]==(format.version>>8) as u8);
                },
                crate::arena_frame::PositionedHeaderError::Header(crate::arena_frame::HeaderError::Reserved)=>{
                    assert(header[10]==0 && header[11]==0);
                },
                crate::arena_frame::PositionedHeaderError::Limit(n)=>{
                    assert(vstd::bytes::spec_u64_from_le_bytes(header.subrange(12,20))==loc.payload_len);
                },
            }
        },
        crate::positional_read::AuthenticationError::Payload(crate::arena_frame::PayloadError::Length)=>{},
        crate::positional_read::AuthenticationError::Payload(crate::arena_frame::PayloadError::Checksum)=>{
            let (bytes,sum)=choose|bytes:&[u8],sum:[u8;32]|
                loc.offset as int+52+loc.payload_len<=media.image().len()
                && bytes@==media.image().subrange(loc.offset as int+52,loc.offset as int+52+loc.payload_len)
                && sum@!=header.subrange(20,52) && #[trigger] hash.ensures((format.magic,loc.payload_len,bytes),sum);
            assert(bytes@ =~= raw);
            let witness=choose|b:&[u8]| b@==raw && #[trigger] hash.ensures((format.magic,loc.payload_len,b),loc.checksum);
            assert(sum==loc.checksum);
        },
    }
}

#[verifier::spinoff_prover]
#[verifier::rlimit(80)]
pub(crate) fn decode_prepared_span<M,H,I>(
    media:&M,data:&[u8],base:u64,id:crate::ObjectId,loc:crate::ArenaLocation,
    magic:[u8;8],version:u16,limit:u64,scheme:crate::root_wire::Scheme,hash:H,identify:I,
    prepared:Vec<crate::ObjectReference>,Ghost(source):Ghost<crate::ObjectRecord>,
) -> (result:Result<crate::ObjectRecord,crate::indexed_frame::Error>)
    where M:crate::positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires framed_record(media.image(),id,loc,magic,version,scheme,source),loc.payload_len<=limit,
        stable_checksum(hash,magic,crate::recovered_record::encoding(scheme,id,source),loc.payload_len,loc.checksum),
        pins_record(identify,id,source),base<=loc.offset,
        loc.offset as int+52+loc.payload_len<=base as int+data.len(),
        crate::positional_read::interval(media,base,data.len() as u64,data),
    ensures match result {
        Ok(record)=>crate::hosted_record_roundtrip::same_fields(record,source)
            && crate::hosted_journal_history::identified(identify,id,record)
            && crate::hosted_journal_history::media_record(media.image(),(id,loc),scheme,record),
        Err(error)=>source.contents().3.len()>prepared.len() && error matches crate::indexed_frame::Error::Record(
            crate::verified_record::Error::Decode(crate::verified_record::DecodeError::Record(
                crate::verified_record::BodyError::Allocation))),
    },
{
    let format=crate::indexed_frame::Format {magic,version,limit,scheme};
    let read=crate::indexed_frame::read_into(data,base,(id,loc),format,hash,identify,prepared);
    proof {
        super::prepared_span::canonical_result(media,data,base,id,loc,format,hash,identify,prepared,source,read);
    }
    match read {
        Ok((record,_))=>{
            proof {
                let raw=crate::recovered_record::encoding(scheme,id,source);
                let interval=media.image().subrange(loc.offset as int+52,loc.offset as int+52+loc.payload_len);
                assert(interval =~= raw);
                crate::hosted_record_roundtrip::canonical_shape(raw,source,scheme,id);
                crate::hosted_journal_history::certify_media_record(media.image(),(id,loc),scheme,record);
            }
            Ok(record)
        },
        Err(error)=>Err(error),
    }
}

/// An actual native span read followed by indexed decoding, with both resources
/// owned before entry. Failure remains possible for short resources or I/O.
#[verifier::spinoff_prover]
pub(crate) fn read_prepared_record<M,H,I>(
    media:&M,scratch:&mut Vec<u8>,prepared:Vec<crate::ObjectReference>,
    id:crate::ObjectId,loc:crate::ArenaLocation,format:crate::indexed_frame::Format,hash:H,identify:I,
    Ghost(source):Ghost<crate::ObjectRecord>,
) -> (out:Result<crate::ObjectRecord,crate::positional_read::SpanError<M::Error,crate::indexed_frame::Error>>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires framed_record(media.image(),id,loc,format.magic,format.version,format.scheme,source),
        loc.payload_len<=format.limit,
        stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,source),loc.payload_len,loc.checksum),
        pins_record(identify,id,source),
    ensures final(scratch).len()>=old(scratch).len(),
        out matches Ok(record) ==> crate::hosted_record_roundtrip::same_fields(record,source)
            && crate::hosted_journal_history::identified(identify,id,record)
            && crate::hosted_journal_history::media_record(media.image(),(id,loc),format.scheme,record),
        out matches Err(crate::positional_read::SpanError::Capacity) ==> old(scratch).len()<52+loc.payload_len,
        out matches Err(crate::positional_read::SpanError::Consumer(_)) ==> prepared.len()<source.contents().3.len(),
        out matches Err(crate::positional_read::SpanError::Read(error)) ==> error matches crate::positional_read::Error::Io(e)
            && crate::positional_read::failed_within(media,loc.offset,(52+loc.payload_len) as nat,e),
{
    let size=52+loc.payload_len;
    let consume=|data:&[u8],base:u64| -> (out:Result<crate::ObjectRecord,crate::indexed_frame::Error>)
        requires base==loc.offset,crate::positional_read::interval(media,loc.offset,size,data),
        ensures out matches Ok(record) ==> crate::hosted_record_roundtrip::same_fields(record,source)
            && crate::hosted_journal_history::identified(identify,id,record)
            && crate::hosted_journal_history::media_record(media.image(),(id,loc),format.scheme,record),
            out.is_err() ==> prepared.len()<source.contents().3.len(),
    {
        decode_prepared_span(media,data,base,id,loc,format.magic,format.version,format.limit,format.scheme,
            hash,identify,prepared,Ghost(source))
    };
    let out=crate::positional_read::with_span_using(media,loc.offset,size,scratch,consume);
    proof {
        match &out {
            Ok(record)=>{
                let (data,base)=choose|data:&[u8],base:u64|
                    crate::positional_read::interval(media,loc.offset,size,data) && base==loc.offset
                    && #[trigger] consume.ensures((data,base),Ok(*record));
            },
            Err(crate::positional_read::SpanError::Consumer(error))=>{
                let (data,base)=choose|data:&[u8],base:u64|
                    crate::positional_read::interval(media,loc.offset,size,data) && base==loc.offset
                    && #[trigger] consume.ensures((data,base),Err(*error));
            },
            _=>{},
        }
    }
    out
}

/// A concrete record read owns enough byte and reference storage before it
/// enters the actual shared reader. All slot values are overwritten by decode.
#[verifier::spinoff_prover]
pub(crate) fn read_stable_prepared_record<H,I>(
    bytes:&[u8],identity:u64,id:crate::ObjectId,loc:crate::ArenaLocation,
    format:crate::indexed_frame::Format,hash:H,identify:I,source:&crate::ObjectRecord,
) -> (record:crate::ObjectRecord)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires framed_record(bytes@,id,loc,format.magic,format.version,format.scheme,*source),
        loc.payload_len<=format.limit,
        stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,*source),loc.payload_len,loc.checksum),
        pins_record(identify,id,*source),
    ensures crate::hosted_record_roundtrip::same_fields(record,*source),
        crate::hosted_journal_history::identified(identify,id,record),
        crate::hosted_journal_history::media_record(bytes@,(id,loc),format.scheme,record),
{
    use crate::positional_read::Media;
    let media=super::media::StableBytes::persist(bytes,identity);
    let mut scratch=Vec::new();scratch.resize(bytes.len(),0u8);
    let mut prepared=Vec::<crate::ObjectReference>::new();
    let refs=source.references();
    let mut i=0usize;
    while i<refs.len()
        invariant i<=refs.len(),prepared.len()==i,refs@==source.contents().3,
        decreases refs.len()-i,
    {
        prepared.push(refs[i].duplicate());
        i=i.saturating_add(1);
    }
    let out=read_prepared_record(&media,&mut scratch,prepared,id,loc,format,hash,identify,Ghost(*source));
    match out {
        Ok(record)=>record,
        Err(error)=>{
            proof {
                match error {
                    crate::positional_read::SpanError::Read(crate::positional_read::Error::Io(e))=>{
                        let at=choose|at:u64| loc.offset<=at<loc.offset as int+52+loc.payload_len
                            && #[trigger] media.io_error(at,e);
                        assert(!media.io_error(at,e));
                    },
                    _=>{},
                }
                assert(false);
            }
            vstd::pervasive::unreached()
        },
    }
}

/// Prepare separate owned resources before any repeated point reads. The pool
/// tracks populated lengths rather than assuming unmodeled Vec capacity.
pub(crate) fn prepare_point_reads(source:&crate::ObjectRecord,payload_size:usize,count:usize)
    -> (out:crate::indexed_frame::PreparedReads)
    ensures out.sizes().len()==count,
        forall|i:int| 0<=i<count ==> (#[trigger] out.sizes()[i])==(payload_size as nat,source.contents().3.len()),
{
    let mut entries=Vec::<crate::indexed_frame::PreparedRead>::new();
    let refs=source.references();
    let mut i=0usize;
    while i<count
        invariant i<=count,entries.len()==i,refs@==source.contents().3,
            forall|j:int| 0<=j<i ==> (#[trigger] entries@[j]).payload.len()==payload_size
                && entries@[j].references.len()==source.contents().3.len(),
        decreases count-i,
    {
        let mut payload=Vec::new();payload.resize(payload_size,0u8);
        let mut references=Vec::<crate::ObjectReference>::new();
        let mut j=0usize;
        while j<refs.len()
            invariant j<=refs.len(),references.len()==j,refs@==source.contents().3,
            decreases refs.len()-j,
        {
            references.push(refs[j].duplicate());
            j=j.saturating_add(1);
        }
        entries.push(crate::indexed_frame::PreparedRead{payload,references});
        i=i.saturating_add(1);
    }
    crate::indexed_frame::PreparedReads::open(entries)
}

/// Actual point-frame authentication succeeds on a canonical stable interval
/// with sufficient owned bytes. Media success is explicit and in-range only.
#[verifier::spinoff_prover]
pub(crate) fn authenticate_prepared<M,H>(
    media:&M,id:crate::ObjectId,loc:crate::ArenaLocation,format:crate::indexed_frame::Format,
    hash:H,payload:Vec<u8>,Ghost(source):Ghost<crate::ObjectRecord>,
) -> (out:(Vec<u8>,[u8;32]))
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires framed_record(media.image(),id,loc,format.magic,format.version,format.scheme,source),
        loc.payload_len<=format.limit,payload.len()>=loc.payload_len,
        stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,source),loc.payload_len,loc.checksum),
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
    ensures out.0.len()==loc.payload_len,out.1==loc.checksum,
        out.0@==crate::recovered_record::encoding(format.scheme,id,source),
        crate::positional_read::authenticated(media,loc.offset,format.magic,format.version,format.limit,hash,out.0,out.1),
{
    let ghost raw=crate::recovered_record::encoding(format.scheme,id,source);
    let ghost image=media.image().subrange(loc.offset as int,loc.offset as int+52+loc.payload_len);
    proof {frame_opened(image,id,loc,format.magic,format.version,format.scheme,source);}
    let result=crate::positional_read::authenticated_frame_into(media,loc.offset,format.magic,
        format.version,format.limit,hash,payload);
    proof {
        let header=media.image().subrange(loc.offset as int,loc.offset as int+52);
        assert(header =~= image.take(52));
        assert(header.subrange(12,20) =~= image.subrange(12,20));
        assert(vstd::bytes::spec_u64_from_le_bytes(header.subrange(12,20))==loc.payload_len);
        match &result {
            Ok((bytes,sum))=>{
                assert(bytes.len()==loc.payload_len);
                assert(bytes@ =~= raw);
                assert(sum@==loc.checksum@);
                assert(*sum =~= loc.checksum);
            },
            Err(crate::positional_read::FrameError::Invalid(error))=>{
                canonical_not_refused(media,id,loc,format,hash,source,*error);
            },
            Err(crate::positional_read::FrameError::Header(crate::positional_read::Error::Io(e)))=>{
                let at=choose|at:u64| loc.offset<=at<loc.offset as int+52 && #[trigger] media.io_error(at,*e);
                assert(!media.io_error(at,*e));
            },
            Err(crate::positional_read::FrameError::Payload(crate::positional_read::Error::Io(e)))=>{
                let at=choose|at:u64| loc.offset as int+52<=at<loc.offset as int+52+loc.payload_len
                    && #[trigger] media.io_error(at,*e);
                assert(!media.io_error(at,*e));
            },
            _=>{},
        }
    }
    match result {
        Ok(frame)=>frame,
        Err(_)=>{assert(false);vstd::pervasive::unreached()},
    }
}

/// The actual indexed point reader succeeds from canonical physical bytes and
/// sufficient owned resources, rather than a callback promising its outcome.
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) fn point_read_prepared<M,H,I>(
    media:&M,id:crate::ObjectId,loc:crate::ArenaLocation,format:crate::indexed_frame::Format,
    hash:H,identify:I,prepared:crate::indexed_frame::PreparedRead,Ghost(source):Ghost<crate::ObjectRecord>,
) -> (record:crate::ObjectRecord)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires framed_record(media.image(),id,loc,format.magic,format.version,format.scheme,source),
        loc.payload_len<=format.limit,prepared.payload.len()>=loc.payload_len,
        prepared.references.len()>=source.contents().3.len(),
        stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,source),loc.payload_len,loc.checksum),
        pins_record(identify,id,source),
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
    ensures crate::hosted_record_roundtrip::same_fields(record,source),
        crate::hosted_journal_history::identified(identify,id,record),
        crate::hosted_journal_history::media_record(media.image(),(id,loc),format.scheme,record),
{
    let ghost raw=crate::recovered_record::encoding(format.scheme,id,source);
    let ghost image=media.image().subrange(loc.offset as int,loc.offset as int+52+loc.payload_len);
    proof {frame_opened(image,id,loc,format.magic,format.version,format.scheme,source);}
    let out=crate::indexed_frame::read_single_into(media,(id,loc),format,hash,identify,prepared);
    proof {
        let header=media.image().subrange(loc.offset as int,loc.offset as int+52);
        assert(header =~= image.take(52));
        assert(header.subrange(12,20) =~= image.subrange(12,20));
        assert(vstd::bytes::spec_u64_from_le_bytes(header.subrange(12,20))==loc.payload_len);
        assert(header.subrange(20,52) =~= loc.checksum@);
        match &out {
            Ok((record,bytes))=>{
                assert(bytes@ =~= raw);
                crate::hosted_record_roundtrip::unique_record(raw,format.scheme,*record,source);
                crate::hosted_journal_history::certify_media_record(media.image(),(id,loc),format.scheme,*record);
            },
            Err(crate::indexed_frame::SingleError::Read(error))=>{
                match error {
                    crate::positional_read::FrameError::Invalid(error)=>canonical_not_refused(media,id,loc,format,hash,source,*error),
                    crate::positional_read::FrameError::Header(crate::positional_read::Error::Io(e))=>{
                        let at=choose|at:u64| loc.offset<=at<loc.offset as int+52 && #[trigger] media.io_error(at,*e);
                        assert(!media.io_error(at,*e));
                    },
                    crate::positional_read::FrameError::Payload(crate::positional_read::Error::Io(e))=>{
                        let at=choose|at:u64| loc.offset as int+52<=at<loc.offset as int+52+loc.payload_len
                            && #[trigger] media.io_error(at,*e);
                        assert(!media.io_error(at,*e));
                    },
                    _=>{},
                }
                assert(false);
            },
            Err(crate::indexed_frame::SingleError::Placement)=>{
                let (bytes,sum)=choose|bytes:Vec<u8>,sum:[u8;32]|
                    #[trigger] crate::positional_read::authenticated(media,loc.offset,format.magic,format.version,format.limit,hash,bytes,sum)
                    && (bytes.len()!=loc.payload_len || sum!=loc.checksum);
                assert(bytes.len()==loc.payload_len);
                assert(sum@==loc.checksum@);
                assert(sum =~= loc.checksum);
            },
            Err(crate::indexed_frame::SingleError::Record(error))=>{
                let bytes=choose|bytes:Vec<u8>|
                    #[trigger] crate::positional_read::authenticated(media,loc.offset,format.magic,format.version,format.limit,hash,bytes,loc.checksum)
                    && bytes.len()==loc.payload_len && match *error {
                        crate::verified_record::Error::Decode(crate::verified_record::DecodeError::Tag(_))=>!crate::verified_record::tag(bytes@,0,format.scheme),
                        crate::verified_record::Error::Decode(crate::verified_record::DecodeError::Record(e))=>!crate::verified_record::leaf_body(bytes@,40)
                            && (crate::verified_record::complete_body(bytes@,40,format.scheme) ==> e is Allocation)
                            && (e is Allocation ==> prepared.references.len()<crate::verified_record::u64_field(bytes@,61)),
                        crate::verified_record::Error::Identifier=>id.digest()!=bytes@.subrange(8,40),
                        crate::verified_record::Error::Identity=>exists|r:crate::ObjectRecord,digest:[u8;32]| digest@!=id.digest()
                            && crate::verified_record::record_at(bytes@,40,format.scheme,r) && #[trigger] identify.ensures((&r,),digest),
                    };
                assert(bytes@ =~= raw);
                match error {
                    crate::verified_record::Error::Identity=>{
                        let (r,digest)=choose|r:crate::ObjectRecord,digest:[u8;32]| digest@!=id.digest()
                            && crate::verified_record::record_at(bytes@,40,format.scheme,r) && #[trigger] identify.ensures((&r,),digest);
                        crate::hosted_record_roundtrip::unique_record(raw,format.scheme,r,source);
                    },
                    _=>{},
                }
                assert(false);
            },
        }
    }
    match out {Ok((record,_))=>record,Err(_)=>{assert(false);vstd::pervasive::unreached()}}
}

/// Canonical media and owned storage rule out every real indexed refusal.
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) proof fn no_single_refusal<M,H,I>(
    media:&M,id:crate::ObjectId,loc:crate::ArenaLocation,format:crate::indexed_frame::Format,
    hash:H,identify:I,payload_len:nat,reference_len:nat,source:crate::ObjectRecord,error:crate::indexed_frame::SingleError<M::Error>,
)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires framed_record(media.image(),id,loc,format.magic,format.version,format.scheme,source),
        loc.payload_len<=format.limit,payload_len>=loc.payload_len,reference_len>=source.contents().3.len(),
        stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,source),loc.payload_len,loc.checksum),
        pins_record(identify,id,source),
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
        crate::indexed_frame::single_refused(media,(id,loc),format,hash,identify,payload_len,reference_len,Err(error)),
    ensures false,
{
    let raw=crate::recovered_record::encoding(format.scheme,id,source);
    let image=media.image().subrange(loc.offset as int,loc.offset as int+52+loc.payload_len);
    frame_opened(image,id,loc,format.magic,format.version,format.scheme,source);
    let out:Result<(crate::ObjectRecord,Vec<u8>),crate::indexed_frame::SingleError<M::Error>>=Err(error);
    {
        let header=media.image().subrange(loc.offset as int,loc.offset as int+52);
        assert(header =~= image.take(52));
        assert(header.subrange(12,20) =~= image.subrange(12,20));
        assert(vstd::bytes::spec_u64_from_le_bytes(header.subrange(12,20))==loc.payload_len);
        assert(header.subrange(20,52) =~= loc.checksum@);
        match &out {
            Ok(_)=>{},
            Err(crate::indexed_frame::SingleError::Read(error))=>{
                match error {
                    crate::positional_read::FrameError::Invalid(error)=>canonical_not_refused(media,id,loc,format,hash,source,*error),
                    crate::positional_read::FrameError::Header(crate::positional_read::Error::Io(e))=>{
                        let at=choose|at:u64| loc.offset<=at<loc.offset as int+52 && #[trigger] media.io_error(at,*e);
                        assert(!media.io_error(at,*e));
                    },
                    crate::positional_read::FrameError::Payload(crate::positional_read::Error::Io(e))=>{
                        let at=choose|at:u64| loc.offset as int+52<=at<loc.offset as int+52+loc.payload_len
                            && #[trigger] media.io_error(at,*e);
                        assert(!media.io_error(at,*e));
                    },
                    _=>{},
                }
                assert(false);
            },
            Err(crate::indexed_frame::SingleError::Placement)=>{
                let (bytes,sum)=choose|bytes:Vec<u8>,sum:[u8;32]|
                    #[trigger] crate::positional_read::authenticated(media,loc.offset,format.magic,format.version,format.limit,hash,bytes,sum)
                    && (bytes.len()!=loc.payload_len || sum!=loc.checksum);
                assert(bytes.len()==loc.payload_len);
                assert(sum@==loc.checksum@);
                assert(sum =~= loc.checksum);
            },
            Err(crate::indexed_frame::SingleError::Record(error))=>{
                let bytes=choose|bytes:Vec<u8>|
                    #[trigger] crate::positional_read::authenticated(media,loc.offset,format.magic,format.version,format.limit,hash,bytes,loc.checksum)
                    && bytes.len()==loc.payload_len && match *error {
                        crate::verified_record::Error::Decode(crate::verified_record::DecodeError::Tag(_))=>!crate::verified_record::tag(bytes@,0,format.scheme),
                        crate::verified_record::Error::Decode(crate::verified_record::DecodeError::Record(e))=>!crate::verified_record::leaf_body(bytes@,40)
                            && (crate::verified_record::complete_body(bytes@,40,format.scheme) ==> e is Allocation)
                            && (e is Allocation ==> reference_len<crate::verified_record::u64_field(bytes@,61)),
                        crate::verified_record::Error::Identifier=>id.digest()!=bytes@.subrange(8,40),
                        crate::verified_record::Error::Identity=>exists|r:crate::ObjectRecord,digest:[u8;32]| digest@!=id.digest()
                            && crate::verified_record::record_at(bytes@,40,format.scheme,r) && #[trigger] identify.ensures((&r,),digest),
                    };
                assert(bytes@ =~= raw);
                match error {
                    crate::verified_record::Error::Identity=>{
                        let (r,digest)=choose|r:crate::ObjectRecord,digest:[u8;32]| digest@!=id.digest()
                            && crate::verified_record::record_at(bytes@,40,format.scheme,r) && #[trigger] identify.ensures((&r,),digest);
                        crate::hosted_record_roundtrip::unique_record(raw,format.scheme,r,source);
                    },
                    _=>{},
                }
                assert(false);
            },
        }
    }
}

/// Thread the prepared resources through the production generation admission.
/// The closure's successful decode is derived from the physical staged frame;
/// it is not supplied as an independent success or equality premise.
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) fn current_point_prepared<M,H,I>(
    reader:&crate::read_admission::Reader<M>,generation:u64,
    id:crate::ObjectId,loc:crate::ArenaLocation,format:crate::indexed_frame::Format,
    hash:H,identify:I,resources:&mut crate::indexed_frame::PreparedReads,
    Ghost(source):Ghost<crate::ObjectRecord>,
) -> (out:Option<crate::ObjectRecord>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires reader.generation==generation ==> (
        framed_record(reader.file.image(),id,loc,format.magic,format.version,format.scheme,source)
        && loc.payload_len<=format.limit && old(resources).sizes().len()>0
        && old(resources).sizes().last().0>=loc.payload_len
        && old(resources).sizes().last().1>=source.contents().3.len()
        && stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,source),loc.payload_len,loc.checksum)
        && pins_record(identify,id,source)
        && forall|at:u64,e:M::Error| at<reader.file.image().len() ==> !#[trigger] reader.file.io_error(at,e)),
    ensures reader.generation!=generation ==> out is None && final(resources).sizes()==old(resources).sizes(),
        reader.generation==generation ==> out is Some
            && final(resources).sizes()==old(resources).sizes().drop_last(),
        out matches Some(record) ==> reader.generation==generation
            && crate::hosted_record_roundtrip::same_fields(record,source)
            && crate::hosted_journal_history::identified(identify,id,record)
            && crate::hosted_journal_history::media_record(reader.file.image(),(id,loc),format.scheme,record),
{
    if reader.generation()!=generation {return None;}
    let prepared=resources.take();
    let decode=|file:&M,key:crate::ObjectId,at:crate::ArenaLocation|
        -> (result:Result<crate::ObjectRecord,()>)
        requires file==&reader.file,key==id,at==loc,
        ensures result matches Ok(record)
            && crate::hosted_record_roundtrip::same_fields(record,source)
            && crate::hosted_journal_history::identified(identify,id,record)
            && crate::hosted_journal_history::media_record(file.image(),(id,loc),format.scheme,record),
    {
        Ok(point_read_prepared(file,key,at,format,hash,identify,prepared,Ghost(source)))
    };
    let result=reader.read(generation,id,loc,decode);
    match result {
        Ok(value)=>value,
        Err(())=>{assert(false);vstd::pervasive::unreached()},
    }
}


/// Read a selected recovered-table member with actual prepared media decoding.
/// The retained table supplies authority/provenance, never the returned record.
#[verifier::spinoff_prover]
pub(crate) fn read_retained_prepared<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<crate::ObjectId,crate::ArenaLocation>,
    id:crate::ObjectId,format:crate::indexed_frame::Format,hash:H,identify:I,
    resources:&mut crate::indexed_frame::PreparedReads,Ghost(source):Ghost<crate::ObjectRecord>,
) -> (record:crate::ObjectRecord)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        recovered.records@.contains_key(id),index@.contains_key(id),
        framed_record(reader.file.image(),id,index@[id],format.magic,format.version,format.scheme,source),
        index@[id].payload_len<=format.limit,old(resources).sizes().len()>0,
        old(resources).sizes().last().0>=index@[id].payload_len,
        old(resources).sizes().last().1>=source.contents().3.len(),
        stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,source),index@[id].payload_len,index@[id].checksum),
        pins_record(identify,id,source),
        forall|at:u64,e:M::Error| at<reader.file.image().len() ==> !#[trigger] reader.file.io_error(at,e),
    ensures record.same_contents(&recovered.records@[id]),
        crate::hosted_record_roundtrip::same_fields(record,source),
        final(resources).sizes()==old(resources).sizes().drop_last(),
{
    let loc=*index.get(&id).unwrap();
    let prepared=resources.take();
    let ghost payload_size=prepared.payload.len() as nat;
    let ghost reference_size=prepared.references.len() as nat;
    let pool=crate::indexed_frame::PreparedReads::open(vec![prepared]);
    let result=crate::hosted_recovered_roots::pooled::cold_read_retained(recovered,reader,index,&0u64,id,format,hash,identify,pool);
    let record=match result {
        Ok((_,Some(shared)))=>{
            let owned=shared.owned_record();
            proof {
                assert forall|i:int| 0<=i<owned.contents().3.len() implies #[trigger] owned.contents().3[i].fields()==recovered.records@[id].contents().3[i].fields() by {
                    assert(owned.contents().3[i].fields()==shared.contents().3[i].fields());
                    assert(shared.contents().3[i].fields()==recovered.records@[id].contents().3[i].fields());
                }
                assert(owned.same_contents(&recovered.records@[id]));
            }
            owned
        },
        Ok((_,None))=>{assert(false);vstd::pervasive::unreached()},
        Err(error)=>{
            proof { no_single_refusal(&reader.file,id,loc,format,hash,identify,payload_size,reference_size,source,error); }
            vstd::pervasive::unreached()
        },
    };
    proof {
        readable_media_record(&reader.file,id,loc,format,hash,identify,source);
        assert(crate::hosted_journal_history::media_record(reader.file.image(),(id,loc),format.scheme,recovered.records@[id]));
        crate::hosted_journal_history::same_media_record(reader.file.image(),(id,loc),format.scheme,recovered.records@[id],source);
        assert forall|i:int| 0<=i<record.contents().3.len() implies #[trigger] record.contents().3[i].fields()==source.contents().3[i].fields() by {
            assert(record.contents().3[i].fields()==recovered.records@[id].contents().3[i].fields());
            assert(recovered.records@[id].contents().3[i].fields()==source.contents().3[i].fields());
        }
        assert(crate::hosted_record_roundtrip::same_fields(record,source));
    }
    record
}

/// A constructed supported descriptor is accepted by the actual native parser.
/// Profile policy is explicit and checked by the supplied native callback.
#[verifier::spinoff_prover]
pub(crate) fn parse_supported_file<P,E,F>(record:&crate::ObjectRecord,version:crate::ObjectFormatVersion,
    profile:F,Ghost(header):Ghost<crate::file_wire::Header>)
    -> (out:(P,u64,u64,Option<crate::ObjectId>))
    where F:FnOnce(u32,u32,u32,u64)->Result<P,E>,
    requires crate::file_wire::supported_descriptor(*record,version,header),
        forall|a:u32,b:u32,c:u32,d:u64| #[trigger] profile.requires((a,b,c,d)),
        forall|e:E| !#[trigger] profile.ensures((header.minimum,header.average,header.maximum,header.seed),Err(e)),
    ensures out.1==header.logical,out.2==header.chunks,
        header.logical>0 ==> out.3==Some(record.contents().3[0].fields().1),
        header.logical==0 ==> out.3 is None,
{
    let result=crate::file_wire::parse(record,version,profile);
    match result {
        Ok((p,n,k,id))=>{
            proof {
                let got=choose|got:crate::file_wire::Header| #[trigger] got.wire()==record.contents().2
                    && got.logical==n && got.chunks==k
                    && profile.ensures((got.minimum,got.average,got.maximum,got.seed),Ok(p))
                    && (n>0 ==> (k==1)==(n<=got.maximum));
                crate::file_wire::same_header(header,got);
            }
            (p,n,k,id)
        },
        Err(crate::file_wire::Error::Invalid(_))=>{assert(false);vstd::pervasive::unreached()},
        Err(crate::file_wire::Error::Profile(e))=>{
            proof {
                let got=choose|got:crate::file_wire::Header| got.wire()==record.contents().2
                    && #[trigger] profile.ensures((got.minimum,got.average,got.maximum,got.seed),Err(e));
                crate::file_wire::same_header(header,got);
            }
            assert(false);vstd::pervasive::unreached()
        },
    }
}

/// Emit the complete recovered single chunk through the native range emitter.
/// This is the supported small-file witness, not a general tree shortcut.
pub(crate) fn emit_supported_chunk(record:&crate::ObjectRecord,version:crate::ObjectFormatVersion)
    -> (bytes:Vec<u8>)
    requires record.contents().2.len()<=u64::MAX,
        crate::chunk_range::valid(*record,version,record.contents().2.len() as u64,1,0),
    ensures bytes@==record.contents().2,
{
    let length=record.canonical_bytes().len() as u64;
    let chunk=match crate::chunk_range::Chunk::from_record(record,version,length,1,0) {
        Some(chunk)=>chunk,None=>{assert(false);vstd::pervasive::unreached()},
    };
    let mut bytes=Vec::new();
    let mut output=crate::chunk_range::RangeOutput::Buffer(&mut bytes);
    assert(output.snapshot()==crate::chunk_range::Output::Bytes(Seq::empty()));
    let result=crate::chunk_range::emit(&chunk,0,0,length,&mut output);
    proof {
        assert(result.is_ok());
        assert(chunk.payload().subrange(0,length as int) =~= record.contents().2);
        assert(output.snapshot()==crate::chunk_range::Output::Bytes(record.contents().2));
    }
    match output {
        crate::chunk_range::RangeOutput::Buffer(buffer)=>{
            assert(buffer@==record.contents().2);
            let mut emitted=Vec::new();emitted.extend_from_slice(buffer);emitted
        },
        crate::chunk_range::RangeOutput::Count(_)=>{assert(false);vstd::pervasive::unreached()},
    }
}

pub(crate) open spec fn readable_source<M,H,I>(media:&M,id:crate::ObjectId,loc:crate::ArenaLocation,
    format:crate::indexed_frame::Format,hash:H,identify:I,source:crate::ObjectRecord) -> bool
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32],I:Fn(&crate::ObjectRecord)->[u8;32],
{
    &&& framed_record(media.image(),id,loc,format.magic,format.version,format.scheme,source)
    &&& loc.payload_len<=format.limit
    &&& stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,source),loc.payload_len,loc.checksum)
    &&& pins_record(identify,id,source)
}

/// Export the physical canonical record certificate at a readable source.
#[verifier::spinoff_prover]
pub(crate) proof fn readable_media_record<M,H,I>(media:&M,id:crate::ObjectId,loc:crate::ArenaLocation,
    format:crate::indexed_frame::Format,hash:H,identify:I,source:crate::ObjectRecord)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32],I:Fn(&crate::ObjectRecord)->[u8;32],
    requires readable_source(media,id,loc,format,hash,identify,source),
    ensures crate::hosted_journal_history::media_record(media.image(),(id,loc),format.scheme,source),
{
    let raw=crate::recovered_record::encoding(format.scheme,id,source);
    frame_opened(media.image().subrange(loc.offset as int,loc.offset as int+52+loc.payload_len),
        id,loc,format.magic,format.version,format.scheme,source);
    assert(raw==media.image().subrange(loc.offset as int+52,loc.offset as int+52+loc.payload_len));
    crate::hosted_journal_history::certify_media_record(media.image(),(id,loc),format.scheme,source);
}

/// Decode a physically backed single-chunk descriptor, follow its actual content
/// edge, and emit the bytes read at that edge. The expected contents are never
/// an input to this read.
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) fn read_supported_file<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<crate::ObjectId,crate::ArenaLocation>,file:crate::ObjectId,
    version:crate::ObjectFormatVersion,format:crate::indexed_frame::Format,hash:H,identify:I,
    resources:&mut crate::indexed_frame::PreparedReads,
    Ghost(descriptor):Ghost<crate::ObjectRecord>,Ghost(chunk):Ghost<crate::ObjectRecord>,
    Ghost(header):Ghost<crate::file_wire::Header>,
) -> (bytes:Vec<u8>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        recovered.records@.contains_key(file),index@.contains_key(file),
        crate::file_wire::supported_descriptor(descriptor,version,header),
        header.logical>0,header.chunks==1,
        crate::file_wire::kv_profile_fields(header.minimum,header.average,header.maximum,header.seed),
        crate::chunk_range::valid(chunk,version,header.logical,1,0),
        ({let id=descriptor.contents().3[0].fields().1;
            recovered.records@.contains_key(id) && index@.contains_key(id)}),
        old(resources).sizes().len()>=2,
        forall|j:int| 0<=j<old(resources).sizes().len() ==> (#[trigger] old(resources).sizes()[j]).0>=format.limit
            && old(resources).sizes()[j].1>=descriptor.contents().3.len()
            && old(resources).sizes()[j].1>=chunk.contents().3.len(),
        readable_source(&reader.file,file,index@[file],format,hash,identify,descriptor),
        readable_source(&reader.file,descriptor.contents().3[0].fields().1,
            index@[descriptor.contents().3[0].fields().1],format,hash,identify,chunk),
        forall|at:u64,e:M::Error| at<reader.file.image().len() ==> !#[trigger] reader.file.io_error(at,e),
    ensures bytes@==chunk.contents().2,
        final(resources).sizes()==old(resources).sizes().drop_last().drop_last(),
{
    let row=read_retained_prepared(recovered,reader,index,file,format,hash,identify,resources,Ghost(descriptor));
    proof {
        let a=row.contents();let b=descriptor.contents();
        assert(a.3.len()==b.3.len());assert(a.3[0].fields()==b.3[0].fields());
        assert(crate::file_wire::supported_descriptor(row,version,header));
    }
    let profile=|minimum:u32,average:u32,maximum:u32,seed:u64| -> (out:Result<(),()>)
        ensures out.is_ok()==crate::file_wire::kv_profile_fields(minimum,average,maximum,seed),
    {if crate::file_wire::is_kv_profile(minimum,average,maximum,seed) {Ok(())} else {Err(())}};
    let (_,length,count,target)=parse_supported_file(&row,version,profile,Ghost(header));
    let id=match target {Some(id)=>id,None=>{assert(false);vstd::pervasive::unreached()}};
    assert(id==descriptor.contents().3[0].fields().1);
    let data=read_retained_prepared(recovered,reader,index,id,format,hash,identify,resources,Ghost(chunk));
    proof {assert(crate::chunk_range::valid(data,version,length,count,0));}
    emit_supported_chunk(&data,version)
}

/// Resolve the exact file target from a native-decoded supported catalog leaf.
#[verifier::spinoff_prover]
pub(crate) fn select_supported_leaf<D>(record:&crate::ObjectRecord,name:&crate::ContentName,decode:D)
    -> (file:crate::ObjectId)
    where D:FnOnce(&[u8])->Option<crate::ContentName>,
    requires crate::catalog_leaf_reference::supported_leaf(*record),
        record.contents().2.subrange(17,record.contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],value:Option<crate::ContentName>| b@==vstd::utf8::encode_utf8(name.spelling())
            && #[trigger] decode.ensures((b,),value) ==> (value matches Some(key) && key.spelling()==name.spelling()),
    ensures crate::hosted_catalog_charge::catalog_leaf_file(*record,name,file),
        file==record.contents().3[0].fields().1,
{
    let (spelling,target,_)=match crate::catalog_leaf_reference::decode_leaf_fields(record) {
        Ok(fields)=>fields,Err(_)=>{assert(false);vstd::pervasive::unreached()},
    };
    let stored=match decode(spelling) {Some(name)=>name,None=>{assert(false);vstd::pervasive::unreached()}};
    match stored.select_value(name,target) {
        Some(file)=>file,None=>{assert(false);vstd::pervasive::unreached()},
    }
}

/// Verify the selected catalog record through a fresh physical read before
/// interpreting its exact persisted filename and file target.
#[verifier::spinoff_prover]
pub(crate) fn read_supported_leaf<M,H,I,D>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<crate::ObjectId,crate::ArenaLocation>,leaf:crate::ObjectId,
    name:&crate::ContentName,format:crate::indexed_frame::Format,hash:H,identify:I,decode:D,
    resources:&mut crate::indexed_frame::PreparedReads,Ghost(source):Ghost<crate::ObjectRecord>,
) -> (file:crate::ObjectId)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,D:FnOnce(&[u8])->Option<crate::ContentName>,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        recovered.records@.contains_key(leaf),index@.contains_key(leaf),
        readable_source(&reader.file,leaf,index@[leaf],format,hash,identify,source),
        old(resources).sizes().len()>0,old(resources).sizes().last().0>=index@[leaf].payload_len,
        old(resources).sizes().last().1>=source.contents().3.len(),
        crate::catalog_leaf_reference::supported_leaf(source),
        source.contents().2.subrange(17,source.contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],value:Option<crate::ContentName>| b@==vstd::utf8::encode_utf8(name.spelling())
            && #[trigger] decode.ensures((b,),value) ==> (value matches Some(key) && key.spelling()==name.spelling()),
        forall|at:u64,e:M::Error| at<reader.file.image().len() ==> !#[trigger] reader.file.io_error(at,e),
    ensures final(resources).sizes()==old(resources).sizes().drop_last(),
        crate::hosted_catalog_charge::catalog_leaf_file(recovered.records@[leaf],name,file),
        file==source.contents().3[0].fields().1,
{
    let row=read_retained_prepared(recovered,reader,index,leaf,format,hash,identify,resources,Ghost(source));
    proof {
        assert(row.contents().3.len()==source.contents().3.len());
        assert(row.contents().3[0].fields()==source.contents().3[0].fields());
        assert(crate::catalog_leaf_reference::supported_leaf(row));
    }
    let file=select_supported_leaf(&row,name,decode);
    proof {
        assert(row.same_contents(&recovered.records@[leaf]));
        assert(row.contents().3[0].fields()==recovered.records@[leaf].contents().3[0].fields());
    }
    file
}

/// Select one owning metadata edge with the same canonical reference lookup
/// used by the native owner-header reader.
pub(crate) fn selected_owning_target(record:&crate::ObjectRecord,label:&[u8]) -> (id:crate::ObjectId)
    requires crate::reference_lookup::selected(record.contents().3,label@,0,record.contents().3.len() as int)
        matches Some(edge) && edge.fields().2 is Owns,
    ensures crate::reference_lookup::selected(record.contents().3,label@,0,record.contents().3.len() as int)
        matches Some(edge) && edge.fields().1==id && edge.fields().2 is Owns,
{
    let edge=match crate::reference_lookup::find(record.references(),label) {
        Some(edge)=>edge,None=>{assert(false);vstd::pervasive::unreached()},
    };
    match edge.owning_target() {Some(id)=>id,None=>{assert(false);vstd::pervasive::unreached()}}
}

/// Specialize selection to a record with exactly one owning reference.
pub(crate) proof fn selected_member(refs:Seq<crate::ObjectReference>,label:Seq<u8>,lo:int,hi:int)
    ensures crate::reference_lookup::selected(refs,label,lo,hi) matches Some(edge) ==> refs.contains(edge),
    decreases hi-lo,
{
    reveal_with_fuel(crate::reference_lookup::selected,1);
    if 0<=lo<hi<=refs.len() {
        let mid=lo+(hi-lo)/2;
        if refs[mid].fields().0==label {assert(refs.contains(refs[mid]));}
        else if crate::ObjectRecord::label_before(refs[mid].fields().0,label) {selected_member(refs,label,mid+1,hi);}
        else {selected_member(refs,label,lo,mid);}
    }
}

pub(crate) fn single_owning_target(record:&crate::ObjectRecord,label:&[u8]) -> (id:crate::ObjectId)
    requires record.contents().3.len()==1,
        record.contents().3[0].fields().0==label@,
        record.contents().3[0].fields().2 is Owns,
    ensures id==record.contents().3[0].fields().1,
{
    let refs=record.references();
    proof {crate::reference_lookup::canonical_row(refs@,0,0,1);}
    selected_owning_target(record,label)
}

/// Read the recovered owner's actual commit and state before selecting the
/// catalog. Native label selection permits non-owning lineage references.
#[verifier::spinoff_prover]
#[verifier::rlimit(50)]
pub(crate) fn read_selected_catalog<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<crate::ObjectId,crate::ArenaLocation>,owner:&u64,
    format:crate::indexed_frame::Format,hash:H,identify:I,
    resources:&mut crate::indexed_frame::PreparedReads,
    Ghost(commit):Ghost<crate::ObjectRecord>,Ghost(state):Ghost<crate::ObjectRecord>,
    Ghost(selected_state):Ghost<crate::ObjectId>,
) -> (catalog:crate::ObjectId)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        recovered.history@.contains_key(*owner),
        crate::header_graph::state_edge(commit) matches Some(edge)
            && edge.fields()==(b"state"@,selected_state,crate::ReferenceKind::Owns),
        state.contents().3.len()==1,state.contents().3[0].fields().0==b"content"@,
        state.contents().3[0].fields().2 is Owns,
        ({let id=recovered.history@[*owner].0.commit;
            recovered.records@.contains_key(id) && index@.contains_key(id)
            && readable_source(&reader.file,id,index@[id],format,hash,identify,commit)}),
        ({let id=selected_state;
            recovered.records@.contains_key(id) && index@.contains_key(id)
            && readable_source(&reader.file,id,index@[id],format,hash,identify,state)}),
        old(resources).sizes().len()>=2,
        forall|j:int| 0<=j<old(resources).sizes().len() ==> (#[trigger] old(resources).sizes()[j]).0>=format.limit
            && old(resources).sizes()[j].1>=1
            && old(resources).sizes()[j].1>=commit.contents().3.len(),
        forall|at:u64,e:M::Error| at<reader.file.image().len() ==> !#[trigger] reader.file.io_error(at,e),
    ensures final(resources).sizes()==old(resources).sizes().drop_last().drop_last(),
        super::owner_catalog(recovered.records@,recovered.history@[*owner].0,catalog),
        catalog==state.contents().3[0].fields().1,
{
    let root=*recovered.roots.get(owner).unwrap();
    let row=read_retained_prepared(recovered,reader,index,root.commit,format,hash,identify,resources,Ghost(commit));
    proof {super::same_selected_fields(commit.contents().3,row.contents().3,b"state"@,0,commit.contents().3.len() as int);}
    let state_id=selected_owning_target(&row,b"state");
    assert(state_id==selected_state);
    let state_row=read_retained_prepared(recovered,reader,index,state_id,format,hash,identify,resources,Ghost(state));
    let catalog=single_owning_target(&state_row,b"content");
    proof {
        let retained_commit=recovered.records@[root.commit];
        let retained_state=recovered.records@[state_id];
        super::same_selected_fields(row.contents().3,retained_commit.contents().3,b"state"@,0,row.contents().3.len() as int);
        assert(crate::header_graph::state_edge(retained_commit) matches Some(edge)
            && edge.fields()==(b"state"@,state_id,crate::ReferenceKind::Owns));
        assert(retained_state.contents().3[0].fields()==(b"content"@,catalog,crate::ReferenceKind::Owns));
    }
    catalog
}
}
