//! Shared ASTREG1 fixed-header encode for slice and stream append.
//!
//! Both producers emit the same 75-byte LE prefix; coalescing them into one
//! `write_append_bytes` call preserves grammar and checksum placement while
//! cutting the fixed-header syscall fan-out.

#[cfg(all(test, not(verus_keep_ghost)))]
mod tests;

#[path = "write.rs"]
mod write;

#[cfg(verus_keep_ghost)]
pub(crate) use write::overlay_record;

#[cfg(verus_keep_ghost)]
#[path = "readback.rs"]
mod readback;

pub(super) use write::{
    BufferedRecordError, RecordPrefixWriter, record_payload_start, write_buffered_record,
    write_record_prefix,
};

#[cfg(not(verus_keep_ghost))]
use super::Operation;
#[cfg(verus_keep_ghost)]
use super::{hosted_volume_footer, hosted_volume_operation::Operation};
use crate::storage_words::little_endian;
use vstd::prelude::*;

verus! {

pub(super) const RECORD_FIXED_BYTES:usize=75;
pub(super) const RECORD_MAGIC:[u8;8]=[b'A',b'S',b'T',b'R',b'E',b'G',b'1',0];

/// Absolute byte offset of the 32-byte checksum field inside the fixed header.
pub(super) const RECORD_CHECKSUM_OFFSET: u64 = 43;

const _: () = assert!(RECORD_CHECKSUM_OFFSET + 32 == RECORD_FIXED_BYTES as u64);

/// Encode the fixed ASTREG1 header exactly as both append paths historically
/// emitted field-by-field. `checksum` is the final digest for slice append, or
/// zeroes before the stream path patches the slot in place.
pub(super) fn encode_record_fixed_header(
    total_len: u64,
    sequence: u64,
    operation: Operation,
    name_len: u16,
    offset: u64,
    payload_len: u64,
    checksum: &[u8; 32],
) -> (header:[u8; RECORD_FIXED_BYTES])
    ensures header@.take(8)==RECORD_MAGIC@,
        header@.subrange(8,16)==vstd::bytes::spec_u64_to_le_bytes(total_len),
        header@.subrange(16,24)==vstd::bytes::spec_u64_to_le_bytes(sequence),
        header@[24]==operation as u8,
        header@.subrange(25,27)==vstd::bytes::spec_u16_to_le_bytes(name_len),
        header@.subrange(27,35)==vstd::bytes::spec_u64_to_le_bytes(offset),
        header@.subrange(35,43)==vstd::bytes::spec_u64_to_le_bytes(payload_len),
        header@.subrange(43,75)==checksum@,
{
    let mut header = [0_u8; RECORD_FIXED_BYTES];
    put(&mut header,0,&RECORD_MAGIC);
    put(&mut header,8,&little_endian(total_len));
    put(&mut header,16,&little_endian(sequence));
    put(&mut header,24,&[operation as u8]);
    let name_bytes=vstd::bytes::u16_to_le_bytes(name_len);
    put(&mut header,25,name_bytes.as_slice());
    put(&mut header,27,&little_endian(offset));
    put(&mut header,35,&little_endian(payload_len));
    put(&mut header,43,checksum);
    assert(header@.take(8) =~= RECORD_MAGIC@);
    header
}

/// The checksum prefix uses exactly the fixed-header semantic fields followed
/// by the stored name. The magic, physical record length and checksum slot
/// are governed separately by framing and checksum verification.
#[cfg(verus_keep_ghost)]
proof fn encoded_header_checksum_prefix(
    header:[u8;RECORD_FIXED_BYTES],total:u64,sequence:u64,operation:Operation,
    name_len:u16,logical:u64,payload_len:u64,checksum:&[u8;32],name:Seq<u8>,
)
    requires encode_record_fixed_header.ensures((total,sequence,operation,name_len,logical,payload_len,checksum),header),
    ensures hosted_volume_footer::record_checksum_prefix(
        sequence,operation as u8,name_len,logical,payload_len,name,
    )==header@.subrange(16,43)+name,
{
    assert(header@.subrange(24,25) =~= seq![operation as u8]);
    assert(header@.subrange(16,43) =~= header@.subrange(16,24)+header@.subrange(24,25)
        +header@.subrange(25,27)+header@.subrange(27,35)+header@.subrange(35,43));
}


fn put(header:&mut [u8;75],start:usize,field:&[u8])
    requires start+field.len()<=75,
    ensures final(header)@==old(header)@.take(start as int)+field@+old(header)@.skip(start as int+field.len()),
{
    let end=start.saturating_add(field.len());
    let ghost before=header@;
    header[start..end].copy_from_slice(field);
    assert(header@ =~= before.take(start as int)+field@+before.skip(end as int));
}

/// A complete emitted header describes the same physical span on recovery.
#[cfg(verus_keep_ghost)]
fn emitted_record_span(
    header:&[u8;75],start:u64,end:u64,total:u64,name:u16,payload:u64,limit:usize,
) -> (out:Option<hosted_volume_footer::RecordSpan>)
    requires 0<name<=limit, total as int==75+name+payload, start as int+total==end,
        header@.subrange(8,16)==vstd::bytes::spec_u64_to_le_bytes(total),
        header@.subrange(25,27)==vstd::bytes::spec_u16_to_le_bytes(name),
        header@.subrange(35,43)==vstd::bytes::spec_u64_to_le_bytes(payload),
    ensures out matches Some(span) && span.name_len==name && span.name_offset as int==start as int+75
        && span.payload_offset as int==start as int+75+name
        && span.payload_len==payload && span.payload_offset as int+span.payload_len==end,
{
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        vstd::bytes::lemma_auto_spec_u16_to_from_le_bytes();
        assert(vstd::bytes::spec_u16_to_le_bytes(name).len()==2);
        assert(vstd::bytes::spec_u64_from_le_bytes(header@.subrange(8,16))==total);
        assert(vstd::bytes::spec_u16_from_le_bytes(header@.subrange(25,27))==name);
        assert(vstd::bytes::spec_u64_from_le_bytes(header@.subrange(35,43))==payload);
    }
    hosted_volume_footer::record_span(header,start,end,limit)
}

/// Run the production header encoder and recovery framing on the same record.
#[cfg(verus_keep_ghost)]
fn emitted_record_round_trip(
    start:u64,end:u64,total:u64,sequence:u64,operation:Operation,name:u16,logical:u64,
    payload:u64,checksum:&[u8;32],limit:usize,
) -> (out:(Option<hosted_volume_footer::RecordSpan>,(u64,u8,u64,[u8;32])))
    requires 0<name<=limit, total as int==75+name+payload, start as int+total==end,
    ensures out.0 matches Some(span) && span.name_offset as int==start as int+75
        && span.payload_offset as int==start as int+75+name
        && span.payload_len==payload && span.payload_offset as int+span.payload_len==end,
        out.1.0==sequence && out.1.1==operation as u8 && out.1.2==logical && out.1.3@==checksum@,
{
    let header=encode_record_fixed_header(total,sequence,operation,name,logical,payload,checksum);
    proof { vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes(); }
    let span=emitted_record_span(&header,start,end,total,name,payload,limit);
    let fields=hosted_volume_footer::record_fields(&header);
    (span,fields)
}

}
