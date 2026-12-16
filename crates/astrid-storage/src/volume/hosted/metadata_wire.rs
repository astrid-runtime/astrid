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

pub(super) struct DecodedMove<'a,K> {
    pub(super) kind:u8,
    pub(super) source:K,
    pub(super) destination:K,
    #[cfg_attr(not(verus_keep_ghost), expect(dead_code, reason = "Erased wire witness for the source key"))]
    pub(super) source_bytes:Ghost<&'a [u8]>,
    #[cfg_attr(not(verus_keep_ghost), expect(dead_code, reason = "Erased wire witness for the destination key"))]
    pub(super) destination_bytes:Ghost<&'a [u8]>,
}

pub(super) enum MoveReadError<E> { Tag(ReadError), Name(NameError), Decode(E) }

/// Read and decode both keys in wire order, keeping the operation tag exact.
pub(super) fn read_move<'a,K,E,D>(bytes:&'a [u8],cursor:&mut usize,decode:D)
    -> (out:Result<DecodedMove<'a,K>,MoveReadError<E>>)
    where D:Fn(&'a [u8])->Result<K,E>,
    requires forall|name:&'a [u8]| #[trigger] decode.requires((name,)),
    ensures out matches Ok(entry) ==> {
        let at=*old(cursor) as int;
        let first=entry.source_bytes@;
        let second=entry.destination_bytes@;
        &&& storage_fields::at(bytes@,at,seq![entry.kind])
        &&& decode.ensures((first,),Ok(entry.source))
        &&& decode.ensures((second,),Ok(entry.destination))
        &&& first.len()==vstd::bytes::spec_u16_from_le_bytes(bytes@.subrange(at+1,at+3))
        &&& storage_fields::at(bytes@,at+3,first@)
        &&& second.len()==vstd::bytes::spec_u16_from_le_bytes(
            bytes@.subrange(at+3+first.len(),at+5+first.len()))
        &&& storage_fields::at(bytes@,at+5+first.len(),second@)
        &&& *final(cursor) as int==at+5+first.len()+second.len()
    },
{
    let ghost start=*cursor as int;
    let tag=match storage_fields::fixed::<1>(bytes,cursor) {
        Ok(tag)=>tag, Err(error)=>return Err(MoveReadError::Tag(error)),
    };
    let kind=tag[0];
    assert(tag@ =~= seq![kind]);
    let first=match read_name(bytes,cursor) {
        Ok(name)=>name, Err(error)=>return Err(MoveReadError::Name(error)),
    };
    let source=match decode(first) {
        Ok(key)=>key, Err(error)=>return Err(MoveReadError::Decode(error)),
    };
    let ghost after_first=*cursor as int;
    let second=match read_name(bytes,cursor) {
        Ok(name)=>name, Err(error)=>return Err(MoveReadError::Name(error)),
    };
    let destination=match decode(second) {
        Ok(key)=>key, Err(error)=>return Err(MoveReadError::Decode(error)),
    };
    assert(storage_fields::at(bytes@,start,seq![kind]));
    assert(after_first==start+3+first.len());
    assert(first.len()==vstd::bytes::spec_u16_from_le_bytes(bytes@.subrange(start+1,start+3)));
    assert(storage_fields::at(bytes@,start+3,first@));
    assert(second.len()==vstd::bytes::spec_u16_from_le_bytes(bytes@.subrange(after_first,after_first+2)));
    assert(storage_fields::at(bytes@,after_first+2,second@));
    assert(*cursor as int==start+5+first.len()+second.len());
    assert(decode.ensures((first,),Ok(source)) && decode.ensures((second,),Ok(destination)));
    Ok(DecodedMove {kind,source,destination,source_bytes:Ghost(first),destination_bytes:Ghost(second)})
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
