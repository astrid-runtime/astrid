//! Physical placement and byte preservation for hosted record writes.
use vstd::prelude::*;

verus! {

/// The payload starts immediately after the fixed header and region name.
/// Overflow cannot produce a physical extent.
pub(in super::super) fn record_payload_start(start:u64,fixed:u64,name:u16) -> (at:Option<u64>)
    ensures match at {
        Some(at)=>at as int==start as int+fixed+name,
        None=>start as int+fixed+name>u64::MAX,
    },
{
    match start.checked_add(fixed) {
        Some(after_header)=>after_header.checked_add(u64::from(name)),
        None=>None,
    }
}

pub(in super::super) trait RecordPrefixWriter {
    type Error;
    spec fn cursor(&self) -> int;
    spec fn image(&self) -> Seq<u8>;

    fn write_prefix_bytes(&mut self,bytes:&[u8]) -> (result:Result<(),Self::Error>)
        ensures result.is_ok() ==> final(self).cursor()==old(self).cursor()+bytes.len(),
            result.is_ok() && 0<=old(self).cursor()<=old(self).image().len() ==>
                final(self).image()==overlay_record(old(self).image(),old(self).cursor(),bytes@);
}

/// Cursor writes replace the covered interval and retain any suffix after it.
pub(in super::super) open spec fn overlay_record(image:Seq<u8>,start:int,record:Seq<u8>) -> Seq<u8> {
    image.take(start)+record+image.skip(vstd::math::min(start+record.len(),image.len() as int))
}

/// The two successful writes leave the handle at the recorded payload start.
pub(in super::super) fn write_record_prefix<W:RecordPrefixWriter>(file:&mut W,header:&[u8],name:&[u8])
    -> (result:Result<(),W::Error>)
    ensures result.is_ok() ==> final(file).cursor()==old(file).cursor()+header.len()+name.len(),
        result.is_ok() && 0<=old(file).cursor()<=old(file).image().len() ==>
            final(file).image()==overlay_record(old(file).image(),old(file).cursor(),header@+name@),
{
    broadcast use vstd::seq::group_seq_lemmas;
    let ghost before=file.image();
    let ghost start=file.cursor();
    file.write_prefix_bytes(header)?;
    let ghost header_image=file.image();
    let out=file.write_prefix_bytes(name);
    proof {
        if out.is_ok() && 0<=start<=before.len() {
            assert(header_image.take(start+header.len()) =~= before.take(start)+header@);
            assert(file.image() =~= overlay_record(before,start,header@+name@));
        }
    }
    out
}

pub(in super::super) enum BufferedRecordError<E> { Write(E), PayloadOffset, RecordEnd }

/// Write the header, name and payload on the same handle in that order.
pub(in super::super) fn write_buffered_record<W:RecordPrefixWriter>(
    file:&mut W,start:u64,header:&[u8;75],name:&[u8],name_len:u16,payload:&[u8],total:u64,
) -> (out:Result<(u64,u64),BufferedRecordError<W::Error>>)
    requires old(file).cursor()==start, start<=old(file).image().len(),
        name_len==name.len(), total as int==75+name.len()+payload.len(),
    ensures out matches Ok((at,end)) ==> {
        &&& at as int==start as int+75+name.len()
        &&& end as int==at as int+payload.len()
        &&& final(file).cursor()==end
        &&& final(file).image().len()>=end
        &&& final(file).image().take(start as int)==old(file).image().take(start as int)
        &&& final(file).image().subrange(start as int,end as int)==header@+name@+payload@
        &&& final(file).image().subrange(at as int,end as int)==payload@
        &&& final(file).image()==overlay_record(old(file).image(),start as int,header@+name@+payload@)
    },
{
    broadcast use vstd::seq::group_seq_lemmas;
    let ghost before=file.image();
    match write_record_prefix(file,header,name) {
        Ok(())=>(), Err(error)=>return Err(BufferedRecordError::Write(error)),
    }
    let Some(at)=record_payload_start(start,75,name_len) else {
        return Err(BufferedRecordError::PayloadOffset);
    };
    let ghost named_image=file.image();
    assert(named_image.take(at as int) =~= before.take(start as int)+header@+name@);
    match file.write_prefix_bytes(payload) {
        Ok(())=>(), Err(error)=>return Err(BufferedRecordError::Write(error)),
    }
    let Some(end)=start.checked_add(total) else { return Err(BufferedRecordError::RecordEnd); };
    assert(file.image().take(end as int) =~= before.take(start as int)+header@+name@+payload@);
    assert(file.image().take(start as int) =~= before.take(start as int));
    assert(file.image().subrange(start as int,end as int) =~= header@+name@+payload@);
    assert(file.image().subrange(at as int,end as int) =~= payload@);
    assert(file.image() =~= overlay_record(before,start as int,header@+name@+payload@));
    Ok((at,end))
}

}
