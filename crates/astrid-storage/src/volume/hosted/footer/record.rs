//! Exact record framing and checksum input for hosted recovery.
#[cfg(not(verus_keep_ghost))]
use super::super::Operation;
use super::{
    positional,
    volume_region_key_alias::{VolumeRegion, decode_region_text},
};
#[cfg(verus_keep_ghost)]
use crate::hosted_volume_operation::Operation;
use vstd::prelude::*;

verus! {

pub(in super::super) struct RecordSpan {
    pub(in super::super) start: u64,
    pub(in super::super) total: u64,
    pub(in super::super) name_len: u16,
    pub(in super::super) payload_len: u64,
    pub(in super::super) name_offset: u64,
    pub(in super::super) payload_offset: u64,
}

/// Physical interval of a selected record payload, kept together through I/O.
#[derive(Clone, Copy, Debug)]
pub(in super::super) struct PayloadSpan {
    pub(in super::super) offset:u64,
    pub(in super::super) length:u64,
}

impl RecordSpan {
    pub(in super::super) fn payload(&self) -> (out:PayloadSpan)
        ensures out.offset==self.payload_offset && out.length==self.payload_len,
    {
        PayloadSpan {offset:self.payload_offset,length:self.payload_len}
    }
}

pub(in super::super) open spec fn record_word(bytes:Seq<u8>,offset:int) -> u64 {
    vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(offset,offset+8))
}

/// Bind both data spans to the physical address and encoded lengths of the record.
pub(in super::super) fn record_span(
    fixed:&[u8;75],offset:u64,limit:u64,name_limit:usize,
) -> (out:Option<RecordSpan>)
    ensures ({
        let total=record_word(fixed@,8);
        let name=vstd::bytes::spec_u16_from_le_bytes(fixed@.subrange(25,27));
        let payload=record_word(fixed@,35);
        &&& out.is_some()==(0<name && name<=name_limit
            && 75+name as int+payload==total && offset as int+total<=limit)
        &&& out matches Some(span) ==> span.start==offset && span.total==total && span.name_len==name
            && span.payload_len==payload && span.name_offset as int==offset as int+75
            && span.payload_offset as int==span.name_offset as int+name
            && span.payload_offset as int+span.payload_len==offset as int+span.total
    }),
{
    let mut total_bytes=[0;8];
    total_bytes.copy_from_slice(&fixed[8..16]);
    let total=u64::from_le_bytes(total_bytes);
    let mut name_bytes=[0;2];
    name_bytes.copy_from_slice(&fixed[25..27]);
    let name_len=u16::from_le_bytes(name_bytes);
    let mut payload_bytes=[0;8];
    payload_bytes.copy_from_slice(&fixed[35..43]);
    let payload_len=u64::from_le_bytes(payload_bytes);
    if name_len==0 || usize::from(name_len)>name_limit {
        return None;
    }
    let header_len=75u64.checked_add(u64::from(name_len))?;
    if header_len.checked_add(payload_len)?!=total || offset.checked_add(total)?>limit {
        return None;
    }
    Some(RecordSpan {
        start:offset,
        total,name_len,payload_len,
        name_offset:offset.checked_add(75)?,
        payload_offset:offset.checked_add(header_len)?,
    })
}

/// Read the entire fixed record header from the selected retained handle.
pub(in super::super) fn read_fixed_record<M:positional::Media>(
    media:&M,offset:u64,
) -> (out:Result<[u8;75],positional::Error<M::Error>>)
    ensures out matches Ok(fixed) ==> offset as int+75<=media.image().len()
        && fixed@==media.image().subrange(offset as int,offset as int+75),
{
    let mut fixed=[0u8;75];
    positional::exact(media,offset,&mut fixed[..])?;
    Ok(fixed)
}

pub(in super::super) type RecordFields = (u64,u8,u64,[u8;32]);

/// Decode the fixed header fields used by both normal open and the
/// fallback scan from the same bytes used to derive the record span.
pub(in super::super) fn record_fields(fixed:&[u8;75]) -> (out:RecordFields)
    ensures out.0==record_word(fixed@,16), out.1==fixed@[24],
        out.2==record_word(fixed@,27), out.3@==fixed@.subrange(43,75),
{
    let mut sequence=[0;8];
    sequence.copy_from_slice(&fixed[16..24]);
    let mut logical=[0;8];
    logical.copy_from_slice(&fixed[27..35]);
    let mut checksum=[0;32];
    checksum.copy_from_slice(&fixed[43..75]);
    (u64::from_le_bytes(sequence),fixed[24],u64::from_le_bytes(logical),checksum)
}

/// Bind framing and decoded fields to one fixed header before name I/O.
pub(in super::super) fn decode_fixed_record(
    fixed:&[u8;75],offset:u64,limit:u64,name_limit:usize,
) -> (out:Option<(RecordSpan,RecordFields)>)
    ensures
        out matches Some((span,fields)) ==> record_span.ensures((fixed,offset,limit,name_limit),Some(span))
            && record_fields.ensures((fixed,),fields),
        out.is_none() ==> record_span.ensures((fixed,offset,limit,name_limit),None),
{
    let span=record_span(fixed,offset,limit,name_limit)?;
    Some((span,record_fields(fixed)))
}

pub(in super::super) enum FixedHeader {
    Short,
    Magic,
    Malformed([u8;75]),
    Framed(RecordSpan,RecordFields),
}

/// Frame one positioned header within the supplied durable interval.
pub(in super::super) fn read_framed_header<M:positional::Media>(
    media:&M,offset:u64,limit:u64,name_limit:usize,magic:[u8;8],
) -> (out:Result<FixedHeader,positional::Error<M::Error>>)
    ensures limit as int-offset<75 ==> out==Ok(FixedHeader::Short),
        out matches Ok(FixedHeader::Framed(span,fields)) ==> {
            &&& span.start==offset
            &&& span.payload_offset as int+span.payload_len==offset as int+span.total
            &&& offset as int+span.total<=limit
            &&& exists|fixed:[u8;75]| #[trigger] read_fixed_record.ensures((media,offset),Ok(fixed))
                && fixed@.take(8)==magic@
                && decode_fixed_record.ensures((&fixed,offset,limit,name_limit),Some((span,fields)))
        },
        out matches Ok(FixedHeader::Malformed(fixed)) ==> read_fixed_record.ensures(
            (media,offset),Ok(fixed)) && fixed@.take(8)==magic@
            && decode_fixed_record.ensures((&fixed,offset,limit,name_limit),None),
{
    if limit.saturating_sub(offset)<75 { return Ok(FixedHeader::Short); }
    let fixed=read_fixed_record(media,offset)?;
    if fixed[..8]!=magic { return Ok(FixedHeader::Magic); }
    assert(fixed@.take(8) =~= magic@);
    let Some((span,fields))=decode_fixed_record(&fixed,offset,limit,name_limit) else {
        return Ok(FixedHeader::Malformed(fixed));
    };
    Ok(FixedHeader::Framed(span,fields))
}

/// The decoded record retains the physical positions from its framing.
#[derive(Clone, Debug)]
pub(in super::super) struct RecoveryHeader<N> {
    pub(in super::super) start:u64,
    pub(in super::super) total_len:u64,
    pub(in super::super) sequence:u64,
    pub(in super::super) operation:Operation,
    pub(in super::super) logical_offset:u64,
    pub(in super::super) checksum:[u8;32],
    pub(in super::super) name:N,
    pub(in super::super) payload:PayloadSpan,
}

pub(in super::super) fn materialize_header<N>(
    span:&RecordSpan,fields:RecordFields,operation:Operation,name:N,
) -> (header:RecoveryHeader<N>)
    requires operation as u8==fields.1,
    ensures header.start==span.start && header.total_len==span.total,
        header.sequence==fields.0 && header.logical_offset==fields.2 && header.checksum==fields.3,
        header.operation==operation && header.operation as u8==fields.1 && header.name==name,
        header.payload.offset==span.payload_offset && header.payload.length==span.payload_len,
{
    RecoveryHeader {
        start:span.start,total_len:span.total,sequence:fields.0,operation,
        logical_offset:fields.2,checksum:fields.3,name,payload:span.payload(),
    }
}

/// Read the name interval from the same positioned media view as the header.
pub(in super::super) fn read_record_name<M:positional::Media>(media:&M,span:&RecordSpan)
    -> (out:Result<Vec<u8>,positional::Error<M::Error>>)
    ensures out matches Ok(name) ==> name.len()==span.name_len
        && (span.name_len>0 ==> span.name_offset as int+span.name_len<=media.image().len()
            && name@==media.image().subrange(span.name_offset as int,span.name_offset as int+span.name_len)),
{
    let mut name=vec![0u8;usize::from(span.name_len)];
    positional::exact(media,span.name_offset,name.as_mut_slice())?;
    Ok(name)
}

/// Decode the region key directly from the framed name on the same backing.
pub(in super::super) fn read_decoded_record_name<M,E,I,U,N>(
    media:&M,span:&RecordSpan,io_error:I,invalid_utf8:U,invalid_name:N,
) -> (out:Result<VolumeRegion,E>)
    where M:positional::Media, I:FnOnce(positional::Error<M::Error>)->E,
        U:FnOnce()->E, N:FnOnce(&str)->E,
    requires forall|error:positional::Error<M::Error>| #[trigger] io_error.requires((error,)),
        invalid_utf8.requires(()),
        forall|text:&str| #[trigger] invalid_name.requires((text,)),
    ensures out matches Ok(key) ==> key.portable()
        && exists|bytes:Vec<u8>| #[trigger] read_record_name.ensures((media,span),Ok(bytes))
            && vstd::utf8::encode_utf8(key.name())==bytes@
            && bytes.len()==span.name_len
            && (span.name_len>0 ==> span.name_offset as int+span.name_len<=media.image().len()
                && bytes@==media.image().subrange(span.name_offset as int,span.name_offset as int+span.name_len)),
{
    let bytes=match read_record_name(media,span) {
        Ok(bytes)=>bytes,
        Err(error)=>return Err(io_error(error)),
    };
    decode_region_text(&bytes,invalid_utf8,invalid_name)
}

/// Finish the framed header using the operation tag and name on the same record.
pub(in super::super) fn decode_recovery_header<M,E,I,U,N,O>(
    media:&M,span:&RecordSpan,fields:RecordFields,
    io_error:I,invalid_utf8:U,invalid_name:N,invalid_operation:O,
) -> (out:Result<RecoveryHeader<VolumeRegion>,E>)
    where M:positional::Media, I:FnOnce(positional::Error<M::Error>)->E,
        U:FnOnce()->E, N:FnOnce(&str)->E, O:FnOnce()->E,
    requires forall|error:positional::Error<M::Error>| #[trigger] io_error.requires((error,)),
        invalid_utf8.requires(()),
        forall|text:&str| #[trigger] invalid_name.requires((text,)),
        invalid_operation.requires(()),
    ensures out matches Ok(header) ==> {
        &&& header.start==span.start && header.total_len==span.total
        &&& header.sequence==fields.0 && header.logical_offset==fields.2 && header.checksum==fields.3
        &&& header.operation as u8==fields.1
        &&& header.payload.offset==span.payload_offset && header.payload.length==span.payload_len
        &&& header.name.portable()
        &&& span.name_len>0 ==> span.name_offset as int+span.name_len<=media.image().len()
            && vstd::utf8::encode_utf8(header.name.name())==media.image().subrange(
                span.name_offset as int,span.name_offset as int+span.name_len)
    },
{
    let Some(operation)=Operation::decode(fields.1) else { return Err(invalid_operation()); };
    let name=read_decoded_record_name(media,span,io_error,invalid_utf8,invalid_name)?;
    Ok(materialize_header(span,fields,operation,name))
}

/// Equal retained record bytes give equal fixed header and name reads.
pub(in super::super) proof fn record_observations_agree<L:positional::Media,R:positional::Media>(
    left:&L,right:&R,offset:u64,span:&RecordSpan,end:u64,
    left_fixed:[u8;75],right_fixed:[u8;75],left_name:Vec<u8>,right_name:Vec<u8>,
)
    requires
        end<=left.image().len(), end<=right.image().len(),
        left.image().take(end as int)==right.image().take(end as int),
        offset as int+75<=end,
        span.name_len>0, span.name_offset as int+span.name_len<=end,
        read_fixed_record.ensures((left,offset),Ok(left_fixed)),
        read_fixed_record.ensures((right,offset),Ok(right_fixed)),
        read_record_name.ensures((left,span),Ok(left_name)),
        read_record_name.ensures((right,span),Ok(right_name)),
    ensures left_fixed@==right_fixed@ && left_name@==right_name@,
{
    assert forall|i:int| 0<=i<end implies #[trigger] left.image()[i]==right.image()[i] by {
        assert(left.image().take(end as int)[i]==left.image()[i]);
        assert(right.image().take(end as int)[i]==right.image()[i]);
    }
    assert(left_fixed@ =~= right_fixed@);
    assert(left_name@ =~= right_name@);
}

/// Compare independently framed headers and names from one retained prefix.
proof fn retained_record_headers_agree<L:positional::Media,R:positional::Media>(
    left:&L,right:&R,offset:u64,end:u64,name_limit:usize,
    left_fixed:[u8;75],right_fixed:[u8;75],left_span:RecordSpan,right_span:RecordSpan,
    left_name:Vec<u8>,right_name:Vec<u8>,
    left_fields:(u64,u8,u64,[u8;32]),right_fields:(u64,u8,u64,[u8;32]),
)
    requires
        end<=left.image().len(), end<=right.image().len(),
        left.image().take(end as int)==right.image().take(end as int),
        offset as int+75<=end,
        read_fixed_record.ensures((left,offset),Ok(left_fixed)),
        read_fixed_record.ensures((right,offset),Ok(right_fixed)),
        record_span.ensures((&left_fixed,offset,end,name_limit),Some(left_span)),
        record_span.ensures((&right_fixed,offset,end,name_limit),Some(right_span)),
        read_record_name.ensures((left,&left_span),Ok(left_name)),
        read_record_name.ensures((right,&right_span),Ok(right_name)),
        record_fields.ensures((&left_fixed,),left_fields),
        record_fields.ensures((&right_fixed,),right_fields),
    ensures
        left_span.start==right_span.start && left_span.total==right_span.total && left_span.name_len==right_span.name_len
            && left_span.payload_len==right_span.payload_len
            && left_span.name_offset==right_span.name_offset
            && left_span.payload_offset==right_span.payload_offset,
        left_name@==right_name@,
        left_fields.0==right_fields.0 && left_fields.1==right_fields.1
            && left_fields.2==right_fields.2 && left_fields.3@==right_fields.3@,
{
    assert forall|i:int| 0<=i<end implies #[trigger] left.image()[i]==right.image()[i] by {
        assert(left.image().take(end as int)[i]==left.image()[i]);
        assert(right.image().take(end as int)[i]==right.image()[i]);
    }
    assert(left_fixed@ =~= right_fixed@);
    assert(left_span.name_offset as int+left_span.name_len<=end);
    assert(left_span.name_len>0);
    assert(left_name@ =~= right_name@);
}

/// Successful buffered authentication on either retained view supplies
/// identical payload bytes from the same framed physical interval.
proof fn retained_authenticated_payloads_agree<L:positional::Media,R:positional::Media,E,V,W>(
    left:&L,right:&R,span:PayloadSpan,end:u64,verify_left:V,verify_right:W,
    left_payload:Vec<u8>,right_payload:Vec<u8>,
)
    where V:FnOnce(&Vec<u8>)->Result<(),E>, W:FnOnce(&Vec<u8>)->Result<(),E>,
    requires
        end<=left.image().len(), end<=right.image().len(),
        left.image().take(end as int)==right.image().take(end as int),
        span.offset as int+span.length<=end,
        read_selected_payload.ensures((left,span,verify_left),Ok(left_payload)),
        read_selected_payload.ensures((right,span,verify_right),Ok(right_payload)),
    ensures left_payload@==right_payload@
        && verify_left.ensures((&left_payload,),Ok(())) && verify_right.ensures((&right_payload,),Ok(())),
{
    if span.length>0 {
        assert forall|i:int| 0<=i<span.length implies #[trigger] left_payload@[i]==right_payload@[i] by {
            let at=span.offset as int+i;
            assert(left.image().take(end as int)[at]==left.image()[at]);
            assert(right.image().take(end as int)[at]==right.image()[at]);
        }
    }
    assert(left_payload@ =~= right_payload@);
}

/// The decoded fields and authenticated bytes that determine journal replay.
#[cfg(verus_keep_ghost)]
pub(in super::super) struct ReplayObservation {
    pub(in super::super) start:u64,
    pub(in super::super) length:u64,
    pub(in super::super) sequence:u64,
    pub(in super::super) operation:u8,
    pub(in super::super) logical_offset:u64,
    pub(in super::super) checksum:Seq<u8>,
    pub(in super::super) name:Seq<u8>,
    pub(in super::super) payload_span:PayloadSpan,
    pub(in super::super) payload:Seq<u8>,
}

#[cfg(verus_keep_ghost)]
pub(in super::super) open spec fn replay_observation(
    span:RecordSpan,fields:RecordFields,name:Seq<u8>,body:PayloadSpan,payload:Seq<u8>,
) -> ReplayObservation {
    ReplayObservation {
        start:span.start,length:span.total,sequence:fields.0,operation:fields.1,
        logical_offset:fields.2,checksum:fields.3@,name,payload_span:body,payload,
    }
}

/// Equality of a retained prefix gives an identical buffered replay record
/// after both headers and their own authenticated payloads have been read.
proof fn retained_buffered_records_agree<L:positional::Media,R:positional::Media,E,V,W>(
    left:&L,right:&R,offset:u64,end:u64,name_limit:usize,
    left_fixed:[u8;75],right_fixed:[u8;75],left_span:RecordSpan,right_span:RecordSpan,
    left_name:Vec<u8>,right_name:Vec<u8>,
    left_fields:(u64,u8,u64,[u8;32]),right_fields:(u64,u8,u64,[u8;32]),
    left_payload:Vec<u8>,right_payload:Vec<u8>,left_body:PayloadSpan,right_body:PayloadSpan,
    verify_left:V,verify_right:W,
)
    where V:FnOnce(&Vec<u8>)->Result<(),E>, W:FnOnce(&Vec<u8>)->Result<(),E>,
    requires
        end<=left.image().len(), end<=right.image().len(),
        left.image().take(end as int)==right.image().take(end as int),
        offset as int+75<=end,
        read_fixed_record.ensures((left,offset),Ok(left_fixed)),
        read_fixed_record.ensures((right,offset),Ok(right_fixed)),
        record_span.ensures((&left_fixed,offset,end,name_limit),Some(left_span)),
        record_span.ensures((&right_fixed,offset,end,name_limit),Some(right_span)),
        read_record_name.ensures((left,&left_span),Ok(left_name)),
        read_record_name.ensures((right,&right_span),Ok(right_name)),
        record_fields.ensures((&left_fixed,),left_fields),
        record_fields.ensures((&right_fixed,),right_fields),
        RecordSpan::payload.ensures((&left_span,),left_body),
        RecordSpan::payload.ensures((&right_span,),right_body),
        read_selected_payload.ensures((left,left_body,verify_left),Ok(left_payload)),
        read_selected_payload.ensures((right,right_body,verify_right),Ok(right_payload)),
    ensures left_span.start==right_span.start && left_span.total==right_span.total
        && left_fields==right_fields && left_name@==right_name@ && left_payload@==right_payload@
        && verify_left.ensures((&left_payload,),Ok(())) && verify_right.ensures((&right_payload,),Ok(())),
        replay_observation(left_span,left_fields,left_name@,left_body,left_payload@)
            ==replay_observation(right_span,right_fields,right_name@,right_body,right_payload@),
{
    retained_record_headers_agree(left,right,offset,end,name_limit,left_fixed,right_fixed,
        left_span,right_span,left_name,right_name,left_fields,right_fields);
    assert(left_body.offset==right_body.offset && left_body.length==right_body.length);
    assert(left_body==right_body);
    retained_authenticated_payloads_agree(left,right,left_body,end,verify_left,verify_right,
        left_payload,right_payload);
}

pub(in super::super) enum PayloadReadError<I,E> { Read(positional::Error<I>), Verify(E) }

pub(in super::super) enum SelectedPayloadError<I,E> {
    Length,
    Read(PayloadReadError<I,E>),
}

/// Keep length validation and the positioned read on the same selected span.
pub(in super::super) fn read_selected_payload<M:positional::Media,E,V>(
    media:&M,span:PayloadSpan,verify:V,
) -> (out:Result<Vec<u8>,SelectedPayloadError<M::Error,E>>)
    where V:FnOnce(&Vec<u8>)->Result<(),E>,
    requires forall|buf:Vec<u8>| buf.len()==span.length ==> #[trigger] verify.requires((&buf,)),
    ensures out matches Ok(payload) ==> payload.len()==span.length
        && (span.length>0 ==> span.offset as int+span.length<=media.image().len()
            && payload@==media.image().subrange(span.offset as int,span.offset as int+span.length))
        && verify.ensures((&payload,),Ok(())),
{
    let Ok(length)=usize::try_from(span.length) else { return Err(SelectedPayloadError::Length); };
    match read_checked_payload(media,span.offset,length,verify) {
        Ok(payload)=>Ok(payload), Err(error)=>Err(SelectedPayloadError::Read(error)),
    }
}

/// Select the bounded buffered payload for a scanned record. Streaming
/// writes are checked separately by their application path.
pub(in super::super) enum ScanPayloadError<I,E> { Bound, Read(SelectedPayloadError<I,E>) }

pub(in super::super) fn read_scan_payload<M:positional::Media,E,V>(
    media:&M,span:PayloadSpan,streamed:bool,fits:bool,verify:V,
) -> (out:Result<Option<Vec<u8>>,ScanPayloadError<M::Error,E>>)
    where V:FnOnce(&Vec<u8>)->Result<(),E>,
    requires forall|buf:Vec<u8>| !streamed && fits && buf.len()==span.length
        ==> #[trigger] verify.requires((&buf,)),
    ensures
        streamed ==> out==Ok(None),
        !streamed && !fits ==> out==Err(ScanPayloadError::Bound),
        out matches Ok(Some(bytes)) ==> !streamed && fits
            && read_selected_payload.ensures((media,span,verify),Ok(bytes))
            && bytes.len()==span.length
            && (span.length>0 ==> span.offset as int+span.length<=media.image().len()
                && bytes@==media.image().subrange(span.offset as int,span.offset as int+span.length))
            && verify.ensures((&bytes,),Ok(())),
        !streamed && fits ==> !(out matches Ok(None)),
{
    if streamed { return Ok(None); }
    if !fits { return Err(ScanPayloadError::Bound); }
    let payload=read_selected_payload(media,span,verify);
    assert(read_selected_payload.ensures((media,span,verify),payload));
    match payload {
        Ok(bytes)=>Ok(Some(bytes)),
        Err(error)=>Err(ScanPayloadError::Read(error)),
    }
}

/// Read the exact declared payload from the retained media and release it only
/// after the checksum callback sees those same bytes.
pub(in super::super) fn read_checked_payload<M:positional::Media,E,V>(
    media:&M,offset:u64,length:usize,verify:V,
) -> (out:Result<Vec<u8>,PayloadReadError<M::Error,E>>)
    where V:FnOnce(&Vec<u8>)->Result<(),E>,
    requires forall|buf:Vec<u8>| buf.len()==length ==> #[trigger] verify.requires((&buf,)),
    ensures out matches Ok(payload) ==> payload.len()==length
        && (length>0 ==> offset as int+length<=media.image().len()
            && payload@==media.image().subrange(offset as int,offset as int+length))
        && verify.ensures((&payload,),Ok(())),
{
    let mut payload=vec![0u8;length];
    if let Err(error)=positional::exact(media,offset,payload.as_mut_slice()) {
        return Err(PayloadReadError::Read(error));
    }
    let verified=verify(&payload);
    assert(verify.ensures((&payload,),verified));
    match verified {
        Ok(_value)=>{
            proof {
                assert(verified==Ok(_value));
                assert(_value==());
                assert(verified==Ok(()));
                assert(verify.ensures((&payload,),Ok(())));
            }
            Ok(payload)
        },
        Err(error)=>Err(PayloadReadError::Verify(error)),
    }
}

/// An unchanged retained prefix supplies the same payload in both replays.
pub(in super::super) proof fn retained_payloads_agree<L:positional::Media,R:positional::Media,E,V,W>(
    left:&L,right:&R,offset:u64,length:usize,end:u64,verify_left:V,verify_right:W,
    left_payload:Vec<u8>,right_payload:Vec<u8>,
)
    where V:FnOnce(&Vec<u8>)->Result<(),E>, W:FnOnce(&Vec<u8>)->Result<(),E>,
    requires
        end<=left.image().len(), end<=right.image().len(),
        left.image().take(end as int)==right.image().take(end as int),
        offset as int+length<=end,
        read_checked_payload.ensures((left,offset,length,verify_left),Ok(left_payload)),
        read_checked_payload.ensures((right,offset,length,verify_right),Ok(right_payload)),
    ensures left_payload@==right_payload@,
{
    assert forall|i:int| 0<=i<end implies #[trigger] left.image()[i]==right.image()[i] by {
        assert(left.image().take(end as int)[i]==left.image()[i]);
        assert(right.image().take(end as int)[i]==right.image()[i]);
    }
    assert(left_payload@ =~= right_payload@);
}


/// The payload bytes added to a checksum context after its initial state.
pub(in super::super) trait PayloadHash {
    spec fn added(&self) -> Seq<u8>;
    fn add(&mut self,bytes:&[u8])
        ensures final(self).added()==old(self).added()+bytes@;
}

pub(in super::super) open spec fn record_checksum_prefix(
    sequence:u64,operation:u8,name_len:u16,logical:u64,payload_len:u64,name:Seq<u8>,
) -> Seq<u8> {
    vstd::bytes::spec_u64_to_le_bytes(sequence)+seq![operation]
        +vstd::bytes::spec_u16_to_le_bytes(name_len)+vstd::bytes::spec_u64_to_le_bytes(logical)
        +vstd::bytes::spec_u64_to_le_bytes(payload_len)+name
}

/// Feed the existing on-disk checksum grammar before adding payload bytes.
pub(in super::super) fn add_record_checksum_prefix<H:PayloadHash>(
    hash:&mut H,sequence:u64,operation:u8,name_len:u16,logical:u64,payload_len:u64,name:&[u8],
)
    ensures final(hash).added()==old(hash).added()
        +record_checksum_prefix(sequence,operation,name_len,logical,payload_len,name@),
{
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        vstd::bytes::lemma_auto_spec_u16_to_from_le_bytes();
    }
    hash.add(&crate::storage_words::little_endian(sequence));
    hash.add(&[operation]);
    hash.add(&vstd::bytes::u16_to_le_bytes(name_len));
    hash.add(&crate::storage_words::little_endian(logical));
    hash.add(&crate::storage_words::little_endian(payload_len));
    hash.add(name);
}

/// Verify the digest of the header fields followed by the exact buffered payload.
pub(in super::super) fn verify_buffered_payload<H:PayloadHash,E,F,D>(
    hash:&mut H,fields:(u64,u8,u16,u64,u64),name:&[u8],payload:&[u8],
    expected:&[u8;32],finish:F,mismatch:D,
) -> (out:Result<(),E>)
    where F:FnOnce(&H)->[u8;32], D:FnOnce()->E,
    requires mismatch.requires(()),
        forall|state:&H| state.added()==old(hash).added()
            +record_checksum_prefix(fields.0,fields.1,fields.2,fields.3,fields.4,name@)+payload@
            ==> #[trigger] finish.requires((state,)),
    ensures final(hash).added()==old(hash).added()
            +record_checksum_prefix(fields.0,fields.1,fields.2,fields.3,fields.4,name@)+payload@,
        exists|digest:[u8;32]| #[trigger] finish.ensures((&*final(hash),),digest)
            && (out.is_ok()==(digest@==expected@))
            && (out matches Err(error) ==> mismatch.ensures((),error)),
{
    add_record_checksum_prefix(hash,fields.0,fields.1,fields.2,fields.3,fields.4,name);
    hash.add(payload);
    let digest=finish(&*hash);
    assert(finish.ensures((&*hash,),digest));
    #[cfg(verus_keep_ghost)]
    let equal=crate::hosted_volume_region_key::identical_journal_bytes(&digest,expected);
    #[cfg(not(verus_keep_ghost))]
    let equal=crate::volume::identical_journal_bytes(&digest,expected);
    if equal { Ok(()) } else { Err(mismatch()) }
}

/// Stream the exact media interval to the checksum in order, filling any
/// short read before consuming that chunk.
pub(in super::super) fn stream_payload_hash<M:positional::Media,H:PayloadHash>(
    media:&M,start:u64,length:u64,buffer:&mut [u8],hash:&mut H,
) -> (out:Result<(),positional::Error<M::Error>>)
    requires old(buffer).len()>0, start as int+length<=u64::MAX,
    ensures out.is_ok() ==> final_hash_prefix(media,start,length,final(hash).added(),old(hash).added()),
{
    let mut consumed=0u64;
    while consumed<length
        invariant consumed<=length, buffer.len()==old(buffer).len(), buffer.len()>0,
            start as int+length<=u64::MAX,
            final_hash_prefix(media,start,consumed,hash.added(),old(hash).added()),
        decreases length-consumed,
    {
        let length_to_read=length.saturating_sub(consumed).min(buffer.len() as u64);
        let Ok(size)=usize::try_from(length_to_read) else { return Err(positional::Error::Length); };
        let offset=start.saturating_add(consumed);
        let chunk=&mut buffer[..size];
        positional::exact(media,offset,chunk)?;
        let ghost before=hash.added();
        hash.add(chunk);
        proof {
            if consumed==0 {
                assert(chunk@==media.image().subrange(start as int,start as int+size));
            } else {
                assert(media.image().subrange(start as int,start as int+consumed)
                    +chunk@ =~= media.image().subrange(start as int,start as int+consumed+size));
            }
            assert(hash.added() =~= old(hash).added()
                +media.image().subrange(start as int,start as int+consumed+size));
        }
        consumed=consumed.saturating_add(size as u64);
    }
    Ok(())
}

/// A physical payload interval whose streamed checksum passed.
#[derive(Clone, Copy)]
pub(in super::super) struct AuthenticatedWrite(PayloadSpan);

impl AuthenticatedWrite {
    pub(in super::super) closed spec fn span_spec(self) -> PayloadSpan { self.0 }

    pub(in super::super) fn span(self) -> (out:PayloadSpan)
        ensures out==self.span_spec(),
    { self.0 }
}

pub(in super::super) enum TailWriteSpanError { Missing, Unexpected, Mismatch }

/// Require successful authentication of the header's exact physical span.
pub(in super::super) fn select_tail_write_span(
    is_write:bool,expected:PayloadSpan,authenticated:Option<AuthenticatedWrite>,
) -> (out:Result<Option<AuthenticatedWrite>,TailWriteSpanError>)
    ensures match out {
        Ok(span)=>span==authenticated && span.is_some()==is_write
            && (span matches Some(selected) ==> selected.span_spec()==expected),
        Err(TailWriteSpanError::Missing)=>is_write && authenticated.is_none(),
        Err(TailWriteSpanError::Unexpected)=>!is_write && authenticated.is_some(),
        Err(TailWriteSpanError::Mismatch)=>is_write && authenticated.is_some() && (authenticated matches Some(selected) && selected.span_spec()!=expected),
    },
{
    match (is_write,authenticated) {
        (true,None)=>Err(TailWriteSpanError::Missing),
        (false,Some(_))=>Err(TailWriteSpanError::Unexpected),
        (true,Some(span)) if span.0.offset!=expected.offset || span.0.length!=expected.length
            =>Err(TailWriteSpanError::Mismatch),
        (_,span)=>Ok(span),
    }
}

/// Reveal the authenticated interval only if the selected record names it
/// exactly and the Write carries a nonempty streamed payload.
pub(in super::super) fn admitted_write_span(
    expected:PayloadSpan,authenticated:AuthenticatedWrite,has_buffered:bool,
) -> (out:Result<PayloadSpan,TailWriteSpanError>)
    ensures match out {
        Ok(span)=>span==expected && span==authenticated.span_spec() && span.length>0 && !has_buffered,
        Err(TailWriteSpanError::Mismatch)=>expected!=authenticated.span_spec(),
        Err(TailWriteSpanError::Unexpected)=>expected==authenticated.span_spec()
            && (has_buffered || expected.length==0),
        Err(TailWriteSpanError::Missing)=>false,
    },
{
    select_tail_write_span(true,expected,Some(authenticated))?;
    let span=authenticated.span();
    if has_buffered || span.length==0 {
        return Err(TailWriteSpanError::Unexpected);
    }
    Ok(span)
}

/// Invoke the Write installer only with the exact admitted physical span.
pub(in super::super) fn install_authenticated_write<E,F,M>(
    expected:PayloadSpan,authenticated:AuthenticatedWrite,has_buffered:bool,
    install:F,map_error:M,
) -> (out:Result<(),E>)
    where F:FnOnce(PayloadSpan)->Result<(),E>, M:FnOnce(TailWriteSpanError)->E,
    requires forall|span:PayloadSpan|
        #[trigger] admitted_write_span.ensures((expected,authenticated,has_buffered),Ok(span))
        ==> install.requires((span,)),
        forall|error:TailWriteSpanError|
            #[trigger] admitted_write_span.ensures((expected,authenticated,has_buffered),Err(error))
            ==> map_error.requires((error,)),
    ensures out.is_ok() ==> expected==authenticated.span_spec() && expected.length>0
        && !has_buffered && install.ensures((expected,),Ok(())),
{
    let span=match admitted_write_span(expected,authenticated,has_buffered) {
        Ok(span)=>span,
        Err(error)=>return Err(map_error(error)),
    };
    assert(span==expected && span==authenticated.span_spec() && span.length>0 && !has_buffered);
    let result=install(span);
    assert(install.ensures((span,),result));
    match result {
        Ok(_value)=>{
            proof {
                assert(_value==());
                assert(result==Ok(()));
            }
            Ok(())
        },
        Err(error)=>Err(error),
    }
}

/// Validate the completed checksum for exactly the write interval from
/// the header before the caller can use its physical location.
pub(in super::super) fn verify_streamed_payload<M:positional::Media,H:PayloadHash,E,V>(
    media:&M,span:PayloadSpan,buffer:&mut [u8],hash:&mut H,verify:V,
) -> (out:Result<AuthenticatedWrite,PayloadReadError<M::Error,E>>)
    where V:FnOnce(&H)->Result<(),E>,
    requires old(buffer).len()>0, span.offset as int+span.length<=u64::MAX,
        forall|context:&H| final_hash_prefix(media,span.offset,span.length,context.added(),old(hash).added())
            ==> #[trigger] verify.requires((context,)),
    ensures out matches Ok(authenticated) ==> authenticated.span_spec()==span
        && final_hash_prefix(media,span.offset,span.length,final(hash).added(),old(hash).added())
        && verify.ensures((&*final(hash),),Ok(())),
{
    let streamed=stream_payload_hash(media,span.offset,span.length,buffer,hash);
    if let Err(error)=streamed {
        return Err(PayloadReadError::Read(error));
    }
    assert(streamed.is_ok());
    assert(final_hash_prefix(media,span.offset,span.length,hash.added(),old(hash).added()));
    let checked=verify(&*hash);
    assert(verify.ensures((&*hash,),checked));
    match checked {
        Ok(_value)=>{
            proof {
                assert(_value==());
                assert(checked==Ok(()));
                assert(verify.ensures((&*hash,),Ok(())));
            }
            Ok(AuthenticatedWrite(span))
        },
        Err(mismatch)=>Err(PayloadReadError::Verify(mismatch)),
    }
}

pub(in super::super) open spec fn final_hash_prefix<M:positional::Media>(
    media:&M,start:u64,consumed:u64,observed:Seq<u8>,initial:Seq<u8>,
) -> bool {
    if consumed==0 { observed==initial } else {
        &&& start as int+consumed<=media.image().len()
        &&& observed==initial+media.image().subrange(start as int,start as int+consumed)
    }
}
/// Successful streamed reads of the same retained interval supply the same
/// byte sequence to the checksum, regardless of chunking and short reads.
proof fn retained_streams_agree<L:positional::Media,R:positional::Media>(
    left:&L,right:&R,start:u64,length:u64,end:u64,
    left_bytes:Seq<u8>,right_bytes:Seq<u8>,
)
    requires
        end<=left.image().len(), end<=right.image().len(),
        left.image().take(end as int)==right.image().take(end as int),
        start as int+length<=end,
        final_hash_prefix(left,start,length,left_bytes,Seq::empty()),
        final_hash_prefix(right,start,length,right_bytes,Seq::empty()),
    ensures left_bytes==right_bytes,
{
    if length>0 {
        assert forall|i:int| 0<=i<length implies #[trigger] left_bytes[i]==right_bytes[i] by {
            let offset=start as int+i;
            assert(left.image()[offset]==left.image().take(end as int)[offset]);
            assert(right.image()[offset]==right.image().take(end as int)[offset]);
        }
        assert(left_bytes =~= right_bytes);
    }
}
/// Replay of a streamed Write derives matching record identity and checksum
/// input from the independently framed spans on the two retained views.
proof fn retained_streamed_records_agree<L:positional::Media,R:positional::Media>(
    left:&L,right:&R,offset:u64,end:u64,name_limit:usize,
    left_fixed:[u8;75],right_fixed:[u8;75],left_span:RecordSpan,right_span:RecordSpan,
    left_name:Vec<u8>,right_name:Vec<u8>,
    left_fields:(u64,u8,u64,[u8;32]),right_fields:(u64,u8,u64,[u8;32]),
    left_body:PayloadSpan,right_body:PayloadSpan,left_bytes:Seq<u8>,right_bytes:Seq<u8>,
)
    requires
        end<=left.image().len(), end<=right.image().len(),
        left.image().take(end as int)==right.image().take(end as int),
        offset as int+75<=end,
        read_fixed_record.ensures((left,offset),Ok(left_fixed)),
        read_fixed_record.ensures((right,offset),Ok(right_fixed)),
        record_span.ensures((&left_fixed,offset,end,name_limit),Some(left_span)),
        record_span.ensures((&right_fixed,offset,end,name_limit),Some(right_span)),
        read_record_name.ensures((left,&left_span),Ok(left_name)),
        read_record_name.ensures((right,&right_span),Ok(right_name)),
        record_fields.ensures((&left_fixed,),left_fields),
        record_fields.ensures((&right_fixed,),right_fields),
        RecordSpan::payload.ensures((&left_span,),left_body),
        RecordSpan::payload.ensures((&right_span,),right_body),
        final_hash_prefix(left,left_body.offset,left_body.length,left_bytes,Seq::empty()),
        final_hash_prefix(right,right_body.offset,right_body.length,right_bytes,Seq::empty()),
    ensures left_span.start==right_span.start && left_span.total==right_span.total
        && left_fields==right_fields && left_name@==right_name@ && left_body==right_body
        && left_bytes==right_bytes,
        replay_observation(left_span,left_fields,left_name@,left_body,left_bytes)
            ==replay_observation(right_span,right_fields,right_name@,right_body,right_bytes),
{
    retained_record_headers_agree(left,right,offset,end,name_limit,left_fixed,right_fixed,
        left_span,right_span,left_name,right_name,left_fields,right_fields);
    assert(left_body==right_body);
    retained_streams_agree(left,right,left_body.offset,left_body.length,end,left_bytes,right_bytes);
}

}
