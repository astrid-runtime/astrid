//! Patch the checksum without changing the copied payload.
#[cfg(verus_keep_ghost)]
use super::{Extent, paint_extent, read_reclaimed_window};
use vstd::prelude::*;

verus! {

/// Locate the checksum slot and establish that its write stays in the header.
pub(in super::super) fn checksum_slot(
    start:u64,fixed:u64,offset:u64,width:u64,
) -> (slot:Option<u64>)
    ensures slot matches Some(at) ==> at as int==start as int+offset
        && at as int+width<=start as int+fixed,
{
    match offset.checked_add(width) {
        Some(end) if end<=fixed=>start.checked_add(offset),
        _=>None,
    }
}

pub(in super::super) trait ChecksumWriter {
    type Error;
    spec fn cursor(&self) -> int;
    spec fn image(&self) -> Seq<u8>;

    fn seek_checksum(&mut self,at:u64) -> (out:Result<(),Self::Error>)
        ensures out.is_ok() ==> final(self).cursor()==at
            && final(self).image()==old(self).image();

    fn write_checksum(&mut self,bytes:&[u8]) -> (out:Result<(),Self::Error>)
        ensures out.is_ok() && 0<=old(self).cursor()
            && old(self).cursor()+bytes.len()<=old(self).image().len()
            ==> final(self).image()==old(self).image().take(old(self).cursor())
                +bytes@+old(self).image().skip(old(self).cursor()+bytes.len());
}

/// Patching the checksum preserves the entire suffix after the header slot.
pub(in super::super) fn patch_checksum<W:ChecksumWriter>(file:&mut W,at:u64,bytes:&[u8])
    -> (out:Result<(),W::Error>)
    ensures out.is_ok() && at as int+bytes.len()<=old(file).image().len()
        ==> final(file).image().skip(at as int+bytes.len())
            ==old(file).image().skip(at as int+bytes.len()),
{
    file.seek_checksum(at)?;
    file.write_checksum(bytes)?;
    proof {
        if at as int+bytes.len()<=old(file).image().len() {
            let end=at as int+bytes.len();
            assert(file.image().skip(end) =~= old(file).image().skip(end));
        }
    }
    Ok(())
}

/// A header-only rewrite preserves every logical read of the copied payload.
pub(in super::super) proof fn read_reclaimed_after_checksum(
    original:Seq<u8>, patched:Seq<u8>, patch_end:int,
    rows:Map<u64,Extent>, copied:Seq<u8>, physical:u64,
    length:u64, offset:u64, end:u64, before:Seq<u8>,
)
    requires
        0<=patch_end<=physical,
        original.skip(patch_end)==patched.skip(patch_end),
        physical as int+length<=original.len(),
        physical as int+length<=patched.len(),
        copied==original.subrange(physical as int,physical as int+length),
        0<length,
        rows == Map::<u64,Extent>::empty().insert(0,Extent{
            logical_end:length,physical_offset:physical,
        }),
        offset<=end<=length,
        before.len()==end as int-offset,
    ensures
        paint_extent(patched,before,0,rows[0].logical_end,rows[0].physical_offset,offset,end)
            == copied.subrange(offset as int,end as int),
{
    let start=physical as int;
    let stop=start+length;
    assert(patched.subrange(start,stop) =~= original.subrange(start,stop)) by {
        assert(patched.subrange(start,stop).len()==length);
        assert(original.subrange(start,stop).len()==length);
        assert forall|i:int| 0<=i<length implies
            #[trigger] patched.subrange(start,stop)[i]
                == #[trigger] original.subrange(start,stop)[i] by {
            assert(patched.skip(patch_end)[start+i-patch_end]==patched[start+i]);
            assert(original.skip(patch_end)[start+i-patch_end]==original[start+i]);
            assert(patched.subrange(start,stop)[i]==patched[start+i]);
            assert(original.subrange(start,stop)[i]==original[start+i]);
        }
    }
    read_reclaimed_window(rows,patched,copied,physical,length,offset,end,before);
}

}
