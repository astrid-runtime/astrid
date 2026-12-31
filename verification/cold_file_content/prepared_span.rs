//! Interpret the actual indexed decoder result within a canonical coalesced span.
use super::preload_success::*;
use vstd::prelude::*;
verus! {
#[verifier::spinoff_prover]
#[verifier::rlimit(30)]
pub(crate) proof fn canonical_result<'a,M,H,I>(
    media:&M,data:&'a [u8],base:u64,id:crate::ObjectId,loc:crate::ArenaLocation,
    format:crate::indexed_frame::Format,hash:H,identify:I,prepared:Vec<crate::ObjectReference>,
    source:crate::ObjectRecord,result:Result<(crate::ObjectRecord,&'a [u8]),crate::indexed_frame::Error>,
)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires framed_record(media.image(),id,loc,format.magic,format.version,format.scheme,source),
        loc.payload_len<=format.limit,pins_record(identify,id,source),
        stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,source),loc.payload_len,loc.checksum),
        base<=loc.offset,loc.offset as int+52+loc.payload_len<=base as int+data.len(),
        crate::positional_read::interval(media,base,data.len() as u64,data),
        crate::indexed_frame::read_into::<H,I>.ensures((data,base,(id,loc),format,hash,identify,prepared),result),
    ensures match result {
        Ok((record,payload))=>crate::hosted_record_roundtrip::same_fields(record,source)
            && payload@==crate::recovered_record::encoding(format.scheme,id,source),
        Err(error)=>source.contents().3.len()>prepared.len() && error matches crate::indexed_frame::Error::Record(
            crate::verified_record::Error::Decode(crate::verified_record::DecodeError::Record(crate::verified_record::BodyError::Allocation))),
    },
{
    let raw=crate::recovered_record::encoding(format.scheme,id,source);
    let at=loc.offset as int-base as int;
    let frame=data@.subrange(at,at+52+loc.payload_len);
    assert(frame =~= media.image().subrange(loc.offset as int,loc.offset as int+52+loc.payload_len));
    assert(frame==crate::arena_frame::header_bytes(format.magic,format.version,loc.payload_len,loc.checksum)+raw);
    frame_opened(frame,id,loc,format.magic,format.version,format.scheme,source);
    assert(crate::indexed_frame::fits(data@,base,loc));
    let body=frame.skip(52);
    assert(body =~= raw);
    let witness=choose|bytes:&[u8]| bytes@==raw && #[trigger] hash.ensures((format.magic,loc.payload_len,bytes),loc.checksum);
    assert forall|bytes:&[u8],sum:[u8;32]| bytes@==raw && #[trigger] hash.ensures((format.magic,loc.payload_len,bytes),sum)
        implies sum==loc.checksum by {assert(witness@==bytes@);}
    match result {
        Ok((record,payload))=>{
            assert(payload@ =~= raw);
            crate::hosted_record_roundtrip::unique_record(raw,format.scheme,record,source);
        },
        Err(crate::indexed_frame::Error::Bounds)=>{assert(false);},
        Err(crate::indexed_frame::Error::Envelope(error))=>{
            assert(crate::indexed_frame::envelope(frame,format.magic,format.version,loc,format.limit,hash,error));
            match error {
                crate::arena_span::Error::Checksum=>{
                    let (bytes,sum)=choose|bytes:&[u8],sum:[u8;32]| bytes@==raw && sum!=loc.checksum
                        && #[trigger] hash.ensures((format.magic,loc.payload_len,bytes),sum);
                    assert(sum==loc.checksum);
                },
                _=>{},
            }
            assert(false);
        },
        Err(crate::indexed_frame::Error::Record(crate::verified_record::Error::Decode(crate::verified_record::DecodeError::Tag(_))))=>{assert(false);},
        Err(crate::indexed_frame::Error::Record(crate::verified_record::Error::Identifier))=>{assert(false);},
        Err(crate::indexed_frame::Error::Record(crate::verified_record::Error::Identity))=>{
            let (record,digest)=choose|record:crate::ObjectRecord,digest:[u8;32]|
                digest@!=id.digest() && crate::verified_record::record_at(body,40,format.scheme,record)
                && #[trigger] identify.ensures((&record,),digest);
            crate::hosted_record_roundtrip::unique_record(raw,format.scheme,record,source);
            assert(false);
        },
        Err(crate::indexed_frame::Error::Record(crate::verified_record::Error::Decode(crate::verified_record::DecodeError::Record(_))))=>{
            assert(source.contents().3.len()==crate::verified_record::u64_field(raw,61));
        },
    }
}
}
