//! Exact wire fields for hosted volume metadata transactions.
use crate::storage_fields::{self, ReadError};
use vstd::prelude::*;

verus! {

pub(super) fn read_count(bytes:&[u8],cursor:&mut usize) -> (out:Result<u16,ReadError>)
    ensures out matches Ok(value) ==> *final(cursor) as int==*old(cursor) as int+2
        && value==vstd::bytes::spec_u16_from_le_bytes(bytes@.subrange(*old(cursor) as int,*final(cursor) as int)),
        out.is_err() ==> *final(cursor)==*old(cursor),
{
    Ok(u16::from_le_bytes(storage_fields::fixed::<2>(bytes,cursor)?))
}

pub(super) enum NameError { Length(ReadError), Bytes(ReadError) }

/// Read the declared name length and the exact following byte interval.
pub(super) fn read_name<'a>(bytes:&'a [u8],cursor:&mut usize) -> (out:Result<&'a [u8],NameError>)
    ensures out matches Ok(name) ==> {
        let at=*old(cursor) as int;
        let length=vstd::bytes::spec_u16_from_le_bytes(bytes@.subrange(at,at+2));
        &&& name.len()==length
        &&& *final(cursor) as int==at+2+length
        &&& storage_fields::at(bytes@,at+2,name@)
    },
{
    let length=match read_count(bytes,cursor) {
        Ok(length)=>length, Err(error)=>return Err(NameError::Length(error)),
    };
    match storage_fields::take(bytes,cursor,usize::from(length)) {
        Ok(name)=>Ok(name), Err(error)=>Err(NameError::Bytes(error)),
    }
}

/// Append one framed name, retaining every byte already emitted.
pub(super) fn append_name(output:&mut Vec<u8>,name:&[u8]) -> (out:Option<()>)
    ensures out.is_some()==(name.len()<=u16::MAX),
        out.is_none() ==> final(output)@==old(output)@,
        out.is_some() ==> final(output)@==old(output)@
            + vstd::bytes::spec_u64_to_le_bytes(name.len() as u64).take(2)+name@,
{
    let Ok(length)=u16::try_from(name.len()) else { return None; };
    let encoded=crate::storage_words::little_endian(u64::from(length));
    output.extend_from_slice(&encoded[..2]);
    output.extend_from_slice(name);
    assert(output@ =~= old(output)@+vstd::bytes::spec_u64_to_le_bytes(length as u64).take(2)+name@);
    Some(())
}

pub(super) struct MoveBytes<'a> {
    pub(super) kind:u8,
    pub(super) source:&'a [u8],
    pub(super) destination:&'a [u8],
}

/// Emit precisely a move tag followed by the source and destination names.
pub(super) fn append_move(output:&mut Vec<u8>,entry:&MoveBytes<'_>) -> (out:Option<()>)
    ensures out.is_some()==(entry.source.len()<=u16::MAX && entry.destination.len()<=u16::MAX),
        out.is_some() ==> final(output)@==old(output)@+seq![entry.kind]
            + vstd::bytes::spec_u64_to_le_bytes(entry.source.len() as u64).take(2)+entry.source@
            + vstd::bytes::spec_u64_to_le_bytes(entry.destination.len() as u64).take(2)+entry.destination@,
{
    output.push(entry.kind);
    append_name(output,entry.source)?;
    append_name(output,entry.destination)?;
    assert(output@ =~= old(output)@+seq![entry.kind]
        + vstd::bytes::spec_u64_to_le_bytes(entry.source.len() as u64).take(2)+entry.source@
        + vstd::bytes::spec_u64_to_le_bytes(entry.destination.len() as u64).take(2)+entry.destination@);
    Some(())
}

}
