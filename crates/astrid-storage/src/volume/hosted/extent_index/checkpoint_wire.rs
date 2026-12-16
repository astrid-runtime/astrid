//! Wire fields for a checkpoint backed by immutable extent pages.
use crate::storage_fields::{self, ReadError};
use vstd::prelude::*;

verus! {

pub(super) fn read_count(bytes:&[u8],cursor:&mut usize) -> (out:Result<u32,ReadError>)
    ensures
        out.is_ok()==(*old(cursor) as int+4<=bytes.len()),
        out matches Ok(count) ==> *final(cursor) as int==*old(cursor) as int+4
            && count==vstd::bytes::spec_u32_from_le_bytes(
                bytes@.subrange(*old(cursor) as int,*final(cursor) as int)),
{
    Ok(u32::from_le_bytes(storage_fields::fixed::<4>(bytes,cursor)?))
}

pub(super) fn read_name<'a>(bytes:&'a [u8],cursor:&mut usize)
    -> (out:Result<&'a [u8],ReadError>)
    ensures ({
        let at=*old(cursor) as int;
        let size=vstd::bytes::spec_u16_from_le_bytes(bytes@.subrange(at,at+2));
        &&& out.is_ok()==(at+2+size<=bytes.len())
        &&& out matches Ok(name) ==> *final(cursor) as int==at+2+size
            && storage_fields::at(bytes@,at+2,name@) && name@.len()==size
    }),
{
    let size=u16::from_le_bytes(storage_fields::fixed::<2>(bytes,cursor)?);
    storage_fields::take(bytes,cursor,usize::from(size))
}

pub(super) enum ShapeError {
    Read(ReadError),
    Flag,
}

/// Length and root bytes from the same record, leaving semantic validation to the page decoder.
pub(super) fn read_shape<'a,const WIDTH:usize>(bytes:&'a [u8],cursor:&mut usize)
    -> (out:Result<(u64,Option<&'a [u8]>),ShapeError>)
    ensures ({
        let at=*old(cursor) as int;
        let flag=bytes@[at+8];
        &&& out.is_ok()==(at+9<=bytes.len()
            && (flag==0 || flag==1 && at+9+WIDTH<=bytes.len()))
        &&& (out matches Err(ShapeError::Flag))==(at+9<=bytes.len() && flag!=0 && flag!=1)
        &&& out matches Ok((length,root)) ==> {
            &&& length==vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(at,at+8))
            &&& match root {
                None => flag==0 && *final(cursor) as int==at+9,
                Some(reference) => flag==1 && *final(cursor) as int==at+9+WIDTH
                    && reference@.len()==WIDTH && storage_fields::at(bytes@,at+9,reference@),
            }
        }
    }),
{
    let ghost at=*cursor as int;
    let length_bytes=match storage_fields::fixed::<8>(bytes,cursor) {
        Ok(field)=>field,
        Err(error)=>return Err(ShapeError::Read(error)),
    };
    let length=u64::from_le_bytes(length_bytes);
    let flag_bytes=match storage_fields::fixed::<1>(bytes,cursor) {
        Ok(field)=>field,
        Err(error)=>return Err(ShapeError::Read(error)),
    };
    assert(flag_bytes@[0]==bytes@[at+8]);
    let root=match flag_bytes[0] {
        0=>None,
        1=>match storage_fields::take(bytes,cursor,WIDTH) {
            Ok(reference)=>Some(reference),
            Err(error)=>return Err(ShapeError::Read(error)),
        },
        _=>return Err(ShapeError::Flag),
    };
    Ok((length,root))
}

}
