//! Checked region updates during container replay.
#[cfg(not(verus_keep_ghost))]
use super::super::reclaim_region::{
    Extent, RegionState, install_reclaimed_extent, legacy_region_state,
};
#[cfg(verus_keep_ghost)]
use crate::hosted_volume_reclaim_region::{
    Extent, RegionState, install_reclaimed_extent, legacy_region_state,
};
use crate::storage_fields::{self, ReadError};
use std::collections::BTreeMap;
use vstd::prelude::*;

verus! {

/// Reject a duplicate Create without changing the recovered region map.
pub(super) fn create_recovered_region<K:Ord,V>(
    regions:&mut BTreeMap<K,V>,name:K,empty:V,
) -> (created:bool)
    requires vstd::std_specs::btree::btree_map_inv(old(regions)),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
    ensures created==!old(regions)@.contains_key(name),
        final(regions)@==if created { old(regions)@.insert(name,empty) } else {old(regions)@},
        vstd::std_specs::btree::btree_map_inv(final(regions)),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    if regions.contains_key(&name) { return false; }
    regions.insert(name,empty);
    true
}

/// A replayed Write extends a region to the checked end of its exact range.
pub(super) fn recovered_write_bounds(
    old_length:u64,offset:u64,width:u64,
) -> (bounds:Option<(u64,u64)>)
    ensures match bounds {
        Some((end,length))=>end as int==offset as int+width
            && length==if old_length>end {old_length} else {end},
        None=>offset as int+width>u64::MAX,
    },
{
    let end=offset.checked_add(width)?;
    Some((end,old_length.max(end)))
}

/// The update is given the decoded logical and physical offsets, checked
/// range end, and resulting logical length as a single operation.
pub(super) fn apply_recovered_write<E,F,O>(
    old_length:u64,start:u64,width:u64,physical:u64,overflow:O,install:F,
) -> (out:Result<(),E>)
    where F:FnOnce(u64,u64,u64,u64)->Result<(),E>, O:FnOnce()->E,
    requires overflow.requires(()), forall|end:u64,length:u64|
        end as int==start as int+width && length==if old_length>end {old_length} else {end}
        ==> #[trigger] install.requires((start,end,physical,length)),
    ensures if start as int+width>u64::MAX {out matches Err(error) && overflow.ensures((),error)} else {
        let end=(start as int+width) as u64;
        let length=if old_length>end {old_length} else {end};
        install.ensures((start,end,physical,length),out)
    },
{
    let (end,length)=recovered_write_bounds(old_length,start,width).ok_or_else(overflow)?;
    install(start,end,physical,length)
}

/// A first write from zero reconstructs the exact extent of a freshly
/// rebuilt region. All other writes use the general overlay path.
pub(super) fn install_first_recovered_extent<Page>(
    region:&mut RegionState<Page>,start:u64,end:u64,physical:u64,
) -> (installed:bool)
    requires vstd::std_specs::btree::btree_map_inv(&old(region).extents),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures installed==(
            start==0 && end>0 && old(region).length==0 && old(region).extents@.is_empty()
        ),
        installed ==> final(region).length==end
            && final(region).extents@==Map::<u64,Extent>::empty().insert(0,Extent{
                logical_end:end,physical_offset:physical,
            }),
        !installed ==> *final(region)==*old(region),
        final(region).root==old(region).root, final(region).base_limit==old(region).base_limit,
        vstd::std_specs::btree::btree_map_inv(&final(region).extents),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    if start!=0 || end==0 || region.length!=0 || !region.extents.is_empty() {
        return false;
    }
    install_reclaimed_extent(region,end,physical);
    true
}

/// Lend only the region named in the decoded record.
pub(super) fn select_recovered_region<'a,K:Ord,V>(
    regions:&'a mut BTreeMap<K,V>,name:&K,
) -> (selected:Option<&'a mut V>)
    requires vstd::std_specs::btree::btree_map_inv(old(regions)),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
    ensures
        match selected {
            None => !old(regions)@.contains_key(*name) && final(regions)@==old(regions)@,
            Some(region) => old(regions)@.contains_key(*name)
                && *region==old(regions)@[*name]
                && final(regions)@==old(regions)@.insert(*name,*final(region)),
        },
        vstd::std_specs::btree::btree_map_inv(final(regions)),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    regions.get_mut(name)
}

/// A replayed Remove deletes exactly the recorded region and preserves every other region.
pub(super) fn remove_recovered_region<K:Ord,V>(
    regions:&mut BTreeMap<K,V>,name:&K,
) -> (removed:bool)
    requires vstd::std_specs::btree::btree_map_inv(old(regions)),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
    ensures removed==old(regions)@.contains_key(*name),
        final(regions)@==old(regions)@.remove(*name),
        vstd::std_specs::btree::btree_map_inv(final(regions)),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    regions.remove(name).is_some()
}

/// Check that a decoded extent fits both its logical region and the backing
/// image before the snapshot decoder installs it.
pub(super) fn snapshot_extent_valid(
    start:u64,end:u64,previous_end:u64,length:u64,physical:u64,physical_limit:u64,
) -> (valid:bool)
    ensures valid == (previous_end<=start && start<end && end<=length
        && physical as int + (end as int - start) <= physical_limit),
{
    if start>=end || start<previous_end || end>length {
        return false;
    }
    match physical.checked_add(end.saturating_sub(start)) {
        Some(physical_end) => physical_end<=physical_limit,
        None => false,
    }
}

pub(super) enum SnapshotExtentError {
    Read(ReadError),
    Invalid,
}

/// Decode and validate one complete on-disk extent tuple.
#[expect(clippy::redundant_closure, reason = "Verus requires an explicit closure for enum constructors")]
pub(super) fn read_snapshot_extent(
    bytes:&[u8], cursor:&mut usize, previous_end:u64,length:u64,physical_limit:u64,
) -> (out:Result<(u64,u64,u64),SnapshotExtentError>)
    ensures ({
        let offset=*old(cursor) as int;
        let (start,end,physical)=extent_row(bytes@,offset);
        &&& out.is_ok() == (offset+24<=bytes.len()
            && previous_end<=start && start<end && end<=length
            && physical as int + (end as int-start)<=physical_limit)
        &&& out matches Ok(row) ==> row==(start,end,physical)
            && *final(cursor) as int==offset+24
    }),
{
    let start=u64::from_le_bytes(storage_fields::fixed::<8>(bytes,cursor)
        .map_err(|error| SnapshotExtentError::Read(error))?);
    let end=u64::from_le_bytes(storage_fields::fixed::<8>(bytes,cursor)
        .map_err(|error| SnapshotExtentError::Read(error))?);
    let physical=u64::from_le_bytes(storage_fields::fixed::<8>(bytes,cursor)
        .map_err(|error| SnapshotExtentError::Read(error))?);
    if !snapshot_extent_valid(start,end,previous_end,length,physical,physical_limit) {
        return Err(SnapshotExtentError::Invalid);
    }
    Ok((start,end,physical))
}

/// Encode one full legacy checkpoint extent, in the decoder's field order.
pub(super) fn encode_snapshot_extent(start:u64,end:u64,physical:u64) -> (row:[u8;24])
    ensures row@==vstd::bytes::spec_u64_to_le_bytes(start)
        +vstd::bytes::spec_u64_to_le_bytes(end)+vstd::bytes::spec_u64_to_le_bytes(physical),
        extent_row(row@,0)==(start,end,physical),
{
    proof { vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes(); }
    let mut row=[0;24];
    row[..8].copy_from_slice(&crate::storage_words::little_endian(start));
    row[8..16].copy_from_slice(&crate::storage_words::little_endian(end));
    row[16..].copy_from_slice(&crate::storage_words::little_endian(physical));
    assert(row@ =~= vstd::bytes::spec_u64_to_le_bytes(start)
        +vstd::bytes::spec_u64_to_le_bytes(end)+vstd::bytes::spec_u64_to_le_bytes(physical));
    assert(row@.subrange(0,8) =~= vstd::bytes::spec_u64_to_le_bytes(start));
    assert(row@.subrange(8,16) =~= vstd::bytes::spec_u64_to_le_bytes(end));
    assert(row@.subrange(16,24) =~= vstd::bytes::spec_u64_to_le_bytes(physical));
    row
}

/// Append each extent in the order supplied by the source map iterator.
fn append_snapshot_extents(output:&mut Vec<u8>,extents:&BTreeMap<u64,Extent>)
    requires vstd::std_specs::btree::btree_map_inv(extents),
    ensures
        final(output)@.take(old(output)@.len() as int)==old(output)@,
        exists|rows:Seq<(u64,Extent)>|
            #[trigger] rows.to_set()==extents@.kv_pairs()
            && rows.len()==extents@.len()
            && final(output)@.len()==old(output)@.len()+24*rows.len()
            && forall|i:int| 0<=i<rows.len() ==> {
                let row=rows[i];
                (#[trigger] extent_row(final(output)@,old(output)@.len()+24*i))
                    ==(row.0,row.1.logical_end,row.1.physical_offset)
            },
{
    #[cfg(verus_keep_ghost)]
    use vstd::std_specs::{btree::into_iter,iter::IteratorSpec};
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let mut iter=extents.iter();
    let ghost rows=into_iter(iter);
    let ghost refs=iter.remaining();
    let ghost prefix=output@;
    let ghost index=0int;
    loop
        invariant
            0<=index<=rows.len(),
            rows.to_set()==extents@.kv_pairs(), rows.len()==extents@.len(),
            refs.unref()==rows, refs.len()==rows.len(),
            iter.remaining()==refs.skip(index),
            prefix==old(output)@,
            output@.take(prefix.len() as int)==prefix,
            output@.len()==prefix.len()+24*index,
            forall|i:int| 0<=i<index ==> {
                let row=rows[i];
                (#[trigger] extent_row(output@,prefix.len()+24*i))
                    ==(row.0,row.1.logical_end,row.1.physical_offset)
            },
        decreases rows.len()-index,
    {
        let Some((start,extent))=iter.next() else {
            assert(refs.skip(index).len()==0);
            assert(index==rows.len());
            assert(rows.to_set()==extents@.kv_pairs());
            return;
        };
        let ghost before=output@;
        let encoded=encode_snapshot_extent(*start,extent.logical_end,extent.physical_offset);
        output.extend_from_slice(&encoded);
        proof {
            assert(index<refs.len());
            assert((start,extent)==refs[index]);
            assert(refs.unref()[index]==(*start,*extent));
            assert(rows[index]==(*start,*extent));
            assert(output@.take(prefix.len() as int) =~= prefix);
            assert forall|i:int| 0<=i<index+1 implies {
                let row=rows[i];
                (#[trigger] extent_row(output@,prefix.len()+24*i))
                    ==(row.0,row.1.logical_end,row.1.physical_offset)
            } by {
                let offset=prefix.len()+24*i;
                let source=if i<index { before } else { encoded@ };
                let start=if i<index { offset } else { 0 };
                assert(24<=source.len()-start);
                assert(output@.subrange(offset,offset+8)
                    =~= source.subrange(start,start+8));
                assert(output@.subrange(offset+8,offset+16)
                    =~= source.subrange(start+8,start+16));
                assert(output@.subrange(offset+16,offset+24)
                    =~= source.subrange(start+16,start+24));
                assert(extent_row(output@,offset)==extent_row(source,start));
            }
            index=index+1;
        };
    }
}

pub(super) open spec fn extent_row(bytes:Seq<u8>, offset:int) -> (u64,u64,u64) {
    (vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(offset,offset+8)),
     vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(offset+8,offset+16)),
     vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(offset+16,offset+24)))
}

/// Read the declared extent sequence directly into its recovered map.
pub(super) fn read_snapshot_extents(
    bytes:&[u8], cursor:&mut usize, count:usize,length:u64,physical_limit:u64,
) -> (out:Result<BTreeMap<u64,Extent>,SnapshotExtentError>)
    requires *old(cursor) <= bytes.len(),
    ensures out matches Ok(rows) ==> {
        let offset = *old(cursor) as int;
        &&& *final(cursor) as int == offset + 24 * count
        &&& *final(cursor) <= bytes.len()
        &&& forall|i:int| 0<=i<count ==> {
            let (start,end,physical) = #[trigger] extent_row(bytes@,offset+24*i);
            rows@.contains_key(start) && rows@[start]==(Extent {logical_end:end,physical_offset:physical})
        }
        &&& forall|start:u64| #[trigger] rows@.contains_key(start) ==> exists|i:int| 0<=i<count
            && (#[trigger] extent_row(bytes@,offset+24*i)).0 == start
    },
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let ghost offset = *cursor as int;
    let mut extents = BTreeMap::new();
    let mut previous_end = 0u64;
    let mut i = 0usize;
    while i < count
        invariant
            i <= count, *cursor as int == offset + 24*i, *cursor <= bytes.len(),
            vstd::std_specs::btree::btree_map_inv(&extents),
            forall|j:int| 0<=j<i ==> {
                let (start,end,physical) = #[trigger] extent_row(bytes@,offset+24*j);
                start < previous_end && extents@.contains_key(start)
                    && extents@[start]==(Extent {logical_end:end,physical_offset:physical})
            },
            forall|start:u64| #[trigger] extents@.contains_key(start) ==> exists|j:int| 0<=j<i
                && (#[trigger] extent_row(bytes@,offset+24*j)).0 == start,
        decreases count-i,
    {
        let (start,end,physical)=read_snapshot_extent(bytes,cursor,previous_end,length,physical_limit)?;
        assert(extent_row(bytes@,offset+24*i)==(start,end,physical));
        extents.insert(start,Extent {logical_end:end,physical_offset:physical});
        previous_end=end;
        i = i.saturating_add(1);
    }
    Ok(extents)
}

/// Read the exact length-prefixed name before validating its text.
pub(super) fn read_snapshot_name<'a>(
    bytes:&'a [u8],cursor:&mut usize,
) -> (out:Result<&'a [u8],ReadError>)
    ensures ({
        let at=*old(cursor) as int;
        let length=vstd::bytes::spec_u16_from_le_bytes(bytes@.subrange(at,at+2));
        &&& out.is_ok() == (at+2+length<=bytes.len())
        &&& out matches Ok(name) ==> name@==bytes@.subrange(at+2,at+2+length)
            && *final(cursor) as int==at+2+length
    }),
{
    let length=u16::from_le_bytes(storage_fields::fixed::<2>(bytes,cursor)?);
    let length=usize::from(length);
    storage_fields::take(bytes,cursor,length)
}

/// Read one little-endian count from the snapshot.
pub(super) fn read_snapshot_count(bytes:&[u8],cursor:&mut usize)
    -> (out:Result<u32,ReadError>)
    ensures out.is_ok()==(*old(cursor) as int+4<=bytes.len()),
        out matches Ok(count) ==> *final(cursor) as int==*old(cursor) as int+4
            && count==vstd::bytes::spec_u32_from_le_bytes(
                bytes@.subrange(*old(cursor) as int,*final(cursor) as int)),
{
    Ok(u32::from_le_bytes(storage_fields::fixed::<4>(bytes,cursor)?))
}

/// Recover the logical length followed by the extent count from the same header.
pub(super) fn read_snapshot_region_shape(bytes:&[u8],cursor:&mut usize)
    -> (out:Result<(u64,u32),ReadError>)
    ensures ({
        let at=*old(cursor) as int;
        &&& out.is_ok()==(at+12<=bytes.len())
        &&& out matches Ok((length,count)) ==> *final(cursor) as int==at+12
            && length==vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(at,at+8))
            && count==vstd::bytes::spec_u32_from_le_bytes(bytes@.subrange(at+8,at+12))
    }),
{
    let length=u64::from_le_bytes(storage_fields::fixed::<8>(bytes,cursor)?);
    let count=read_snapshot_count(bytes,cursor)?;
    Ok((length,count))
}

pub(super) enum SnapshotRegionError<E> {
    Read(ReadError),
    Name(E),
    ExtentCount,
    Extent(SnapshotExtentError),
}

pub(super) struct SnapshotRegion<'a,K> {
    // Retain the input slice only for the proof of the key conversion.
    pub(super) _name: Ghost<&'a [u8]>,
    pub(super) key: K,
    pub(super) length: u64,
    pub(super) extents: BTreeMap<u64,Extent>,
    pub(super) next: usize,
}

pub(super) open spec fn snapshot_region_matches(
    bytes:Seq<u8>,at:usize,next:usize,name:Seq<u8>,length:u64,rows:Map<u64,Extent>,
) -> bool {
        let start=at as int;
        let size=vstd::bytes::spec_u16_from_le_bytes(bytes.subrange(start,start+2));
        let shape=start+2+size;
        let count=vstd::bytes::spec_u32_from_le_bytes(bytes.subrange(shape+8,shape+12));
        &&& at<next && next<=bytes.len()
        &&& next as int==shape+12+24*count
        &&& length==vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(shape,shape+8))
        &&& name==bytes.subrange(start+2,shape)
        &&& (forall|i:int| 0<=i<count ==> {
            let (start,end,physical)=#[trigger] extent_row(bytes,shape+12+24*i);
            rows.contains_key(start)
                && rows[start]==(Extent {logical_end:end,physical_offset:physical})
        })
        &&& (forall|start:u64| #[trigger] rows.contains_key(start) ==> exists|i:int| 0<=i<count
            && (#[trigger] extent_row(bytes,shape+12+24*i)).0==start)
}

pub(super) enum SnapshotEncodeError {
    NameLength,
    ExtentCount,
}

/// Write one legacy region using the same byte contract as the decoder.
pub(super) fn append_snapshot_region(
    output:&mut Vec<u8>,name:&[u8],length:u64,extents:&BTreeMap<u64,Extent>,
) -> (result:Result<(),SnapshotEncodeError>)
    requires vstd::std_specs::btree::btree_map_inv(extents),
    ensures
        result.is_ok() ==> snapshot_region_matches(
            final(output)@,old(output).len(),final(output).len(),name@,length,extents@,
        ) && final(output)@.take(old(output).len() as int)==old(output)@,
        result.is_err() ==> final(output)@==old(output)@,
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let Ok(name_len)=u16::try_from(name.len()) else {
        return Err(SnapshotEncodeError::NameLength);
    };
    let Ok(count)=u32::try_from(extents.len()) else {
        return Err(SnapshotEncodeError::ExtentCount);
    };
    let ghost at=output.len();
    let name_size=vstd::bytes::u16_to_le_bytes(name_len);
    let count_bytes=vstd::bytes::u32_to_le_bytes(count);
    output.extend_from_slice(&name_size);
    output.extend_from_slice(name);
    output.extend_from_slice(&crate::storage_words::little_endian(length));
    output.extend_from_slice(&count_bytes);
    assert(output@ =~= old(output)@+name_size@+name@
        +vstd::bytes::spec_u64_to_le_bytes(length)+count_bytes@);
    let ghost header=output@;
    append_snapshot_extents(output,extents);
    proof {
        use vstd::bytes::*;
        lemma_auto_spec_u16_to_from_le_bytes();
        lemma_auto_spec_u32_to_from_le_bytes();
        lemma_auto_spec_u64_to_from_le_bytes();
        let shape=at as int+2+name_len;
        assert(name_len as int==name@.len());
        assert(count as int==extents@.len());
        assert(header.len()==shape+12);
        assert(header.subrange(at as int,at as int+2) =~= name_size@);
        assert(header.subrange(at as int+2,shape) =~= name@);
        assert(header.subrange(shape,shape+8) =~= spec_u64_to_le_bytes(length));
        assert(header.subrange(shape+8,shape+12) =~= count_bytes@);
        assert forall|i:int| 0<=i<header.len() implies #[trigger] output@[i]==header[i] by {
            assert(output@.take(header.len() as int)[i]==header[i]);
        }
        assert(output@.take(at as int) =~= old(output)@);
        assert(output@.subrange(at as int,at as int+2) =~= name_size@);
        assert(output@.subrange(at as int+2,shape) =~= name@);
        assert(output@.subrange(shape,shape+8) =~= spec_u64_to_le_bytes(length));
        assert(output@.subrange(shape+8,shape+12) =~= count_bytes@);
        let rows=choose|rows:Seq<(u64,Extent)>|
            #[trigger] rows.to_set()==extents@.kv_pairs() && rows.len()==extents@.len()
            && output@.len()==header.len()+24*rows.len()
            && forall|i:int| 0<=i<rows.len() ==> {
                let row=rows[i];
                (#[trigger] extent_row(output@,header.len()+24*i))
                    ==(row.0,row.1.logical_end,row.1.physical_offset)
            };
        rows.to_set_ensures();
        assert forall|i:int| 0<=i<count implies {
            let (start,end,physical)=#[trigger] extent_row(output@,shape+12+24*i);
            extents@.contains_key(start)
                && extents@[start]==(Extent {logical_end:end,physical_offset:physical})
        } by {
            assert(rows.to_set().contains(rows[i]));
            assert(extents@.kv_pairs().contains(rows[i]));
        }
        assert forall|start:u64| #[trigger] extents@.contains_key(start) implies
            exists|i:int| 0<=i<count && (#[trigger] extent_row(output@,shape+12+24*i)).0==start
        by {
            let pair=(start,extents@[start]);
            assert(extents@.kv_pairs().contains(pair));
            assert(rows.contains(pair));
            let i=choose|i:int| 0<=i<rows.len() && rows[i]==pair;
            assert(extent_row(output@,shape+12+24*i).0==start);
        }
        assert(snapshot_region_matches(output@,at,output.len(),name@,length,extents@));
    }
    Ok(())
}

pub(super) enum SnapshotCatalogueEncodeError {
    RegionCount,
    Region(SnapshotEncodeError),
    Bound,
}

pub(super) open spec fn encoded_catalogue_entry<'a,K,Page,N>(
    bytes:Seq<u8>,at:usize,next:usize,key:&'a K,state:RegionState<Page>,name:N,
) -> bool where N:Fn(&'a K)->&'a [u8] {
    exists|encoded:&'a [u8]| #[trigger] name.ensures((key,),encoded)
        && snapshot_region_matches(bytes,at,next,encoded@,state.length,state.extents@)
}

proof fn preserve_encoded_region(
    prefix:Seq<u8>,bytes:Seq<u8>,at:usize,next:usize,name:Seq<u8>,length:u64,extents:Map<u64,Extent>,
)
    requires snapshot_region_matches(prefix,at,next,name,length,extents),
        prefix.len()<=bytes.len(), bytes.take(prefix.len() as int)==prefix,
    ensures snapshot_region_matches(bytes,at,next,name,length,extents),
{
    assert forall|start:int,end:int| 0<=start<=end<=prefix.len() implies
        #[trigger] bytes.subrange(start,end)==prefix.subrange(start,end) by {
        assert forall|i:int| 0<=i<end-start implies
            #[trigger] bytes.subrange(start,end)[i]==prefix.subrange(start,end)[i] by {
            assert(bytes.take(prefix.len() as int)[start+i]==prefix[start+i]);
        }
        assert(bytes.subrange(start,end) =~= prefix.subrange(start,end));
    }
    let shape=at as int+2+vstd::bytes::spec_u16_from_le_bytes(prefix.subrange(at as int,at as int+2));
    let count=vstd::bytes::spec_u32_from_le_bytes(prefix.subrange(shape+8,shape+12));
    assert forall|i:int| 0<=i<count implies
        #[trigger] extent_row(bytes,shape+12+24*i)==extent_row(prefix,shape+12+24*i) by {
        let row=shape+12+24*i;
        assert(bytes.subrange(row,row+8)==prefix.subrange(row,row+8));
        assert(bytes.subrange(row+8,row+16)==prefix.subrange(row+8,row+16));
        assert(bytes.subrange(row+16,row+24)==prefix.subrange(row+16,row+24));
    }
    assert forall|i:int| 0<=i<count implies {
        let (start,end,physical)=#[trigger] extent_row(bytes,shape+12+24*i);
        extents.contains_key(start) && extents[start]==(Extent {logical_end:end,physical_offset:physical})
    } by {
        let row=extent_row(prefix,shape+12+24*i);
        assert(extents.contains_key(row.0));
    }
    assert forall|start:u64| #[trigger] extents.contains_key(start) implies exists|i:int|
        0<=i<count && (#[trigger] extent_row(bytes,shape+12+24*i)).0==start
    by {
        let i=choose|i:int| 0<=i<count && (#[trigger] extent_row(prefix,shape+12+24*i)).0==start;
        assert(extent_row(bytes,shape+12+24*i).0==start);
    }
}

/// Encode every source region with contiguous recovery intervals after the catalogue header.
#[expect(clippy::redundant_closure, reason = "Verus requires an explicit closure for enum constructors")]
pub(super) fn encode_snapshot_catalogue<'a,K:Ord,Page,N>(
    magic:[u8;8],regions:&'a BTreeMap<K,RegionState<Page>>,limit:u64,name:N,
) -> (out:Result<Vec<u8>,SnapshotCatalogueEncodeError>)
    where N:Fn(&'a K)->&'a [u8],
    requires vstd::std_specs::btree::btree_map_inv(regions), vstd::laws_cmp::obeys_cmp::<K>(),
        forall|key:&'a K| #[trigger] name.requires((key,)),
        forall|key:K| #[trigger] regions@.contains_key(key) ==>
            vstd::std_specs::btree::btree_map_inv(&regions@[key].extents),
    ensures out matches Ok(bytes) ==> {
        let count=regions@.len();
        &&& bytes.len()>=12
        &&& bytes@.take(8)==magic@
        &&& vstd::bytes::spec_u32_from_le_bytes(bytes@.subrange(8,12)) as int==count
        &&& exists|refs:Seq<(&'a K,&'a RegionState<Page>)>,positions:Seq<usize>|
            #![trigger refs.unref().to_set(), positions.len()]
            refs.unref().to_set()==regions@.kv_pairs()
            && refs.len()==count && positions.len()==count+1
            && positions[0]==12 && positions[count as int]==bytes.len()
            && forall|i:int| 0<=i<count ==> {
                #[trigger] encoded_catalogue_entry(bytes@,positions[i],positions[i+1],refs[i].0,*refs[i].1,name)
            }
    },
{
    #[cfg(verus_keep_ghost)]
    use vstd::std_specs::iter::IteratorSpec;
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let Ok(count)=u32::try_from(regions.len()) else {
        return Err(SnapshotCatalogueEncodeError::RegionCount);
    };
    let mut output=Vec::new();
    output.extend_from_slice(&magic);
    output.extend_from_slice(&vstd::bytes::u32_to_le_bytes(count));
    let ghost header=output@;
    proof {
        vstd::bytes::lemma_auto_spec_u32_to_from_le_bytes();
        assert(header.take(8) =~= magic@);
        assert(header.subrange(8,12) =~= vstd::bytes::spec_u32_to_le_bytes(count));
    }
    let mut iter=regions.iter();
    let ghost refs=iter.remaining();
    let ghost index=0int;
    let ghost positions=seq![12usize];
    loop
        invariant
            0<=index<=count, count as int==regions@.len(), refs.len()==count,
            refs.unref().to_set()==regions@.kv_pairs(), iter.remaining()==refs.skip(index),
            positions.len()==index+1, positions[0]==12, positions[index]==output.len(),
            header.len()==12, header.take(8)==magic@,
            vstd::bytes::spec_u32_from_le_bytes(header.subrange(8,12))==count,
            output.len()>=12, output@.take(12)==header,
            forall|key:&'a K| #[trigger] name.requires((key,)),
            forall|key:K| #[trigger] regions@.contains_key(key) ==>
                vstd::std_specs::btree::btree_map_inv(&regions@[key].extents),
            forall|i:int| 0<=i<count ==> regions@.contains_key(*refs[i].0)
                && regions@[*refs[i].0]==*refs[i].1,
            forall|i:int| 0<=i<index ==> {
                #[trigger] encoded_catalogue_entry(output@,positions[i],positions[i+1],refs[i].0,*refs[i].1,name)
            },
        decreases count-index,
    {
        let Some((key,state))=iter.next() else {
            assert(refs.skip(index).len()==0);
            assert(index==count);
            assert forall|i:int| 0<=i<12 implies #[trigger] output@[i]==header[i] by {
                assert(output@.take(12)[i]==header[i]);
            }
            assert(output@.take(8) =~= magic@);
            assert(output@.subrange(8,12) =~= header.subrange(8,12));
            return Ok(output);
        };
        assert((key,state)==refs[index]);
        assert(regions@.contains_key(*key) && regions@[*key]==*state);
        let encoded=name(key);
        let ghost prefix=output@;
        append_snapshot_region(&mut output,encoded,state.length,&state.extents)
            .map_err(|error| SnapshotCatalogueEncodeError::Region(error))?;
        if output.len() as u64>limit { return Err(SnapshotCatalogueEncodeError::Bound); }
        proof {
            let prior=positions;
            positions=positions.push(output.len());
            assert(output.len()>=prefix.len());
            assert forall|i:int| 0<=i<12 implies #[trigger] output@[i]==header[i] by {
                assert(output@.take(prefix.len() as int)[i]==prefix[i]);
                assert(prefix.take(12)[i]==header[i]);
            }
            assert(output@.take(12) =~= header);
            assert forall|i:int| 0<=i<index+1 implies {
                #[trigger] encoded_catalogue_entry(output@,positions[i],positions[i+1],refs[i].0,*refs[i].1,name)
            } by {
                if i<index {
                    let (key,state)=refs[i];
                    assert(encoded_catalogue_entry(prefix,prior[i],prior[i+1],key,*state,name));
                    let encoded=choose|encoded:&'a [u8]| #[trigger] name.ensures((key,),encoded)
                        && snapshot_region_matches(prefix,prior[i],prior[i+1],encoded@,state.length,state.extents@);
                    preserve_encoded_region(prefix,output@,prior[i],prior[i+1],encoded@,state.length,state.extents@);
                } else {
                    assert(name.ensures((key,),encoded));
                    assert(snapshot_region_matches(output@,positions[i],positions[i+1],encoded@,state.length,state.extents@));
                }
            }
            index=index+1;
        };
    }
}

/// Decode the region key, shape and extents from one contiguous wire interval.
pub(super) fn read_snapshot_region<'a,K,E,F>(
    bytes:&'a [u8], at:usize, physical_limit:u64, name_key:F,
) -> (out:Result<SnapshotRegion<'a,K>,SnapshotRegionError<E>>)
    where F:FnOnce(&'a [u8])->Result<K,E>,
    requires forall|name:&'a [u8]| #[trigger] name_key.requires((name,)),
    ensures out matches Ok(region) ==> {
        &&& snapshot_region_matches(bytes@,at,region.next,region._name@@,region.length,region.extents@)
        &&& name_key.ensures((region._name@,),Ok(region.key))
    },
{
    let mut cursor=at;
    let name=read_snapshot_name(bytes,&mut cursor).map_err(|error| SnapshotRegionError::Read(error))?;
    let ghost shape=cursor as int;
    let key=name_key(name).map_err(|error| SnapshotRegionError::Name(error))?;
    let (length,count)=read_snapshot_region_shape(bytes,&mut cursor)
        .map_err(|error| SnapshotRegionError::Read(error))?;
    let ghost wire_count=count;
    let count=usize::try_from(count).map_err(|_| SnapshotRegionError::ExtentCount)?;
    assert(count as int==wire_count as int);
    let extents=read_snapshot_extents(bytes,&mut cursor,count,length,physical_limit)
        .map_err(|error| SnapshotRegionError::Extent(error))?;
    assert(shape==at as int+2+vstd::bytes::spec_u16_from_le_bytes(bytes@.subrange(at as int,at as int+2)));
    assert(cursor as int==shape+12+24*count);
    assert(at<cursor && cursor<=bytes.len());
    assert(wire_count==vstd::bytes::spec_u32_from_le_bytes(bytes@.subrange(shape+8,shape+12)));
    assert(length==vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(shape,shape+8)));
    Ok(SnapshotRegion {_name:Ghost(name),key,length,extents,next:cursor})
}

pub(super) enum CatalogueError<E> {
    Region(E),
    Duplicate,
    TrailingBytes,
}

pub(super) open spec fn catalogue_matches<K,V,E,F>(
    regions:Map<K,V>,keys:Seq<K>,values:Seq<V>,positions:Seq<usize>,
    cursor:usize,limit:usize,count:usize,read_region:F,
) -> bool
    where F:Fn(usize)->Result<(K,V,usize),E>,
{
    keys.len()==count && values.len()==count && positions.len()==count+1
    && positions[0]==cursor && positions[count as int]==limit
    && (forall|i:int| 0<=i<count ==>
        read_region.ensures((positions[i],),Ok((#[trigger] keys[i],values[i],positions[i+1])))
        && regions.contains_key(keys[i]) && regions[keys[i]]==values[i])
    && (forall|key:K| #[trigger] regions.contains_key(key) ==> keys.contains(key))
    && keys.no_duplicates()
}

pub(super) open spec fn catalogue_complete<K,V,E,F>(
    regions:Map<K,V>,cursor:usize,limit:usize,count:usize,read_region:F,
) -> bool
    where F:Fn(usize)->Result<(K,V,usize),E>,
{
    exists|keys:Seq<K>,values:Seq<V>,positions:Seq<usize>|
        #[trigger] catalogue_matches(regions,keys,values,positions,cursor,limit,count,read_region)
}

/// Assemble one entry for every successfully decoded region, in wire order.
pub(super) fn read_snapshot_catalogue<K:Ord,V,E,F>(
    cursor:usize, count:usize, limit:usize, read_region:F,
) -> (out:Result<BTreeMap<K,V>,CatalogueError<E>>)
    where F:Fn(usize)->Result<(K,V,usize),E>,
    requires cursor<=limit,
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
        forall|at:usize| at<=limit ==> #[trigger] read_region.requires((at,)),
        forall|at:usize,key:K,value:V,next:usize| at<=limit &&
            #[trigger] read_region.ensures((at,),Ok((key,value,next))) ==> at<next && next<=limit,
    ensures out matches Ok(regions) ==> catalogue_complete(regions@,cursor,limit,count,read_region),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let mut regions = BTreeMap::new();
    let mut position = cursor;
    let mut i = 0usize;
    let ghost mut keys = Seq::<K>::empty();
    let ghost mut values = Seq::<V>::empty();
    let ghost mut positions = seq![cursor];
    while i < count
        invariant
            i<=count, position<=limit,
            vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
            forall|at:usize| at<=limit ==> #[trigger] read_region.requires((at,)),
            forall|at:usize,k:K,v:V,next:usize| at<=limit &&
                #[trigger] read_region.ensures((at,),Ok((k,v,next))) ==> at<next && next<=limit,
            keys.len()==i, values.len()==i, positions.len()==i+1,
            positions[0]==cursor, positions[i as int]==position,
            forall|j:int| 0<=j<i ==>
                read_region.ensures((positions[j],),Ok((#[trigger] keys[j],values[j],positions[j+1])))
                && regions@.contains_key(keys[j]) && regions@[keys[j]]==values[j],
            forall|k:K| #[trigger] regions@.contains_key(k) ==> keys.contains(k),
            keys.no_duplicates(),
            vstd::std_specs::btree::btree_map_inv(&regions),
        decreases count-i,
    {
        let (key,value,next) = match read_region(position) {
            Ok(entry) => entry,
            Err(error) => return Err(CatalogueError::Region(error)),
        };
        if regions.contains_key(&key) {
            return Err(CatalogueError::Duplicate);
        }
        assert(!keys.contains(key)) by {
            if keys.contains(key) {
                let j=choose|j:int| 0<=j<keys.len() && keys[j]==key;
                assert(regions@.contains_key(keys[j]));
                assert(regions@.contains_key(key));
            }
        }
        let ghost old_keys=keys;
        let ghost prior=regions@;
        proof {
            keys=keys.push(key);
            values=values.push(value);
            positions=positions.push(next);
            assert(keys.no_duplicates());
        }
        regions.insert(key,value);
        assert forall|k:K| #[trigger] regions@.contains_key(k) implies keys.contains(k) by {
            if k==key {
                assert(keys[old_keys.len() as int]==k);
            } else {
                assert(prior.contains_key(k));
                assert(old_keys.contains(k));
                let j=choose|j:int| 0<=j<old_keys.len() && old_keys[j]==k;
                assert(keys[j]==k);
            }
        }
        position=next;
        i=i.saturating_add(1);
    }
    if position!=limit {
        return Err(CatalogueError::TrailingBytes);
    }
    assert(catalogue_matches(regions@,keys,values,positions,cursor,limit,count,read_region));
    assert(catalogue_complete(regions@,cursor,limit,count,read_region));
    Ok(regions)
}

/// Decode the complete catalogue with the same region parser at every cursor.
pub(super) fn read_snapshot_regions<'a,K:Ord,V,E,N,B>(
    bytes:&'a [u8],cursor:usize,count:usize,physical_limit:u64,name_key:N,build_region:B,
) -> (out:Result<BTreeMap<K,V>,CatalogueError<SnapshotRegionError<E>>>)
    where N:Fn(&'a [u8])->Result<K,E>+Copy, B:Fn(u64,BTreeMap<u64,Extent>)->V+Copy,
    requires cursor<=bytes.len(),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
        forall|name:&'a [u8]| #[trigger] name_key.requires((name,)),
        forall|length:u64,extents:BTreeMap<u64,Extent>|
            #[trigger] build_region.requires((length,extents)),
    ensures out matches Ok(regions) ==> exists|keys:Seq<K>,positions:Seq<usize>|
        #[trigger] snapshot_catalogue_matches(bytes@,cursor,count,regions@,keys,positions,name_key,build_region),
{
    let limit=bytes.len();
    let decoder=|at:usize| -> (decoded:Result<(K,V,usize),SnapshotRegionError<E>>)
        ensures decoded matches Ok((key,value,next)) ==>
            at<next && next<=limit && decoded_region_matches(bytes@,at,key,value,next,name_key,build_region),
    {
        let region=read_snapshot_region(bytes,at,physical_limit,name_key)?;
        let value=build_region(region.length,region.extents);
        assert(decoded_region_matches(bytes@,at,region.key,value,region.next,name_key,build_region));
        Ok((region.key,value,region.next))
    };
    let regions=read_snapshot_catalogue(cursor,count,limit,decoder)?;
    proof {
        let (keys,values,positions)=choose|keys:Seq<K>,values:Seq<V>,positions:Seq<usize>|
            catalogue_matches(regions@,keys,values,positions,cursor,limit,count,decoder);
        reveal(snapshot_catalogue_matches);
        assert(snapshot_catalogue_matches(bytes@,cursor,count,regions@,keys,positions,name_key,build_region));
    }
    Ok(regions)
}

pub(super) open spec fn legacy_catalogue_matches<'a,K,Page,E,N>(
    bytes:Seq<u8>,cursor:usize,count:usize,regions:Map<K,RegionState<Page>>,keys:Seq<K>,
    positions:Seq<usize>,name_key:N,
) -> bool
    where N:Fn(&'a [u8])->Result<K,E>,
{
    keys.len()==count && positions.len()==count+1 && keys.no_duplicates()
    && positions[0]==cursor && positions[count as int]==bytes.len()
    && (forall|i:int| 0<=i<count ==> regions.contains_key(#[trigger] keys[i])
        && legacy_region_matches(bytes,positions[i],keys[i],regions[keys[i]],positions[i+1],name_key))
    && (forall|key:K| #[trigger] regions.contains_key(key) ==> keys.contains(key))
}

pub(super) open spec fn legacy_region_matches<'a,K,Page,E,N>(
    bytes:Seq<u8>,at:usize,key:K,region:RegionState<Page>,next:usize,name_key:N,
) -> bool
    where N:Fn(&'a [u8])->Result<K,E>,
{
    &&& region.root is None && region.base_limit==0
    &&& (exists|name:&'a [u8]|
        #[trigger] snapshot_region_matches(bytes,at,next,name@,region.length,region.extents@)
        && name_key.ensures((name,),Ok(key)))
}

/// Preserve the exact wire name through the native UTF-8 and key conversion.
pub(super) fn preserve_region_key<'a,K,E,N,P,M>(
    name:&'a [u8], parse:N, project:P, mismatch:M,
) -> (out:Result<K,E>)
    where N:FnOnce(&'a [u8])->Result<K,E>, P:for<'k> Fn(&'k K)->&'k [u8], M:FnOnce()->E,
    requires parse.requires((name,)), mismatch.requires(()),
        forall|key:&K| #[trigger] project.requires((key,)),
    ensures out matches Ok(key) ==> exists|encoded:&[u8]|
        #[trigger] project.ensures((&key,),encoded) && encoded@==name@,
{
    let key=parse(name)?;
    let encoded=project(&key);
    if encoded.len()!=name.len() {
        return Err(mismatch());
    }
    let mut i=0usize;
    while i<name.len()
        invariant i<=name.len(), encoded.len()==name.len(), mismatch.requires(()),
            forall|j:int| 0<=j<i ==> #[trigger] encoded@[j]==name@[j],
        decreases name.len()-i,
    {
        if encoded[i]!=name[i] {
            return Err(mismatch());
        }
        i=i.saturating_add(1);
    }
    assert(encoded@ =~= name@);
    assert(exists|wire:&[u8]| #[trigger] project.ensures((&key,),wire) && wire@==name@);
    Ok(key)
}

/// Recover legacy states with a checked, byte-preserving region-key conversion.
pub(super) fn read_legacy_snapshot_with_names<'a,K:Ord,Page,E,N,P,M>(
    bytes:&'a [u8],cursor:usize,count:usize,physical_limit:u64,parse:N,project:P,mismatch:M,
) -> (out:Result<BTreeMap<K,RegionState<Page>>,CatalogueError<SnapshotRegionError<E>>>)
    where N:Fn(&'a [u8])->Result<K,E>+Copy, P:for<'k> Fn(&'k K)->&'k [u8]+Copy,
        M:Fn()->E+Copy,
    requires cursor<=bytes.len(),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
        forall|name:&'a [u8]| #[trigger] parse.requires((name,)),
        forall|key:&K| #[trigger] project.requires((key,)),
        mismatch.requires(()),
    ensures out matches Ok(regions) ==> exists|keys:Seq<K>,positions:Seq<usize>|
        #[trigger] legacy_catalogue_preserves_names(bytes@,cursor,count,regions@,keys,positions,project),
{
    let convert=|name:&'a [u8]| -> (converted:Result<K,E>)
        ensures converted matches Ok(key) ==> exists|encoded:&[u8]|
            #[trigger] project.ensures((&key,),encoded) && encoded@==name@,
    { preserve_region_key(name,parse,project,mismatch) };
    let regions=read_legacy_snapshot_regions(bytes,cursor,count,physical_limit,convert)?;
    proof {
        let (keys,positions)=choose|keys:Seq<K>,positions:Seq<usize>|
            legacy_catalogue_matches(bytes@,cursor,count,regions@,keys,positions,convert);
        assert forall|i:int| 0<=i<count implies legacy_region_preserves_name(
            bytes@,positions[i],#[trigger] keys[i],regions@[keys[i]],positions[i+1],project)
        by {
            let key=keys[i];
            let region=regions@[key];
            let name=choose|name:&'a [u8]|
                snapshot_region_matches(bytes@,positions[i],positions[i+1],name@,region.length,region.extents@)
                && convert.ensures((name,),Ok(key));
            let encoded=choose|encoded:&[u8]| project.ensures((&key,),encoded) && encoded@==name@;
            assert(snapshot_region_matches(bytes@,positions[i],positions[i+1],encoded@,region.length,region.extents@));
        }
        assert(legacy_catalogue_preserves_names(bytes@,cursor,count,regions@,keys,positions,project));
    }
    Ok(regions)
}

pub(super) open spec fn legacy_region_preserves_name<K,Page,P>(
    bytes:Seq<u8>,at:usize,key:K,region:RegionState<Page>,next:usize,project:P,
) -> bool
    where P:for<'k> Fn(&'k K)->&'k [u8],
{
    &&& region.root is None && region.base_limit==0
    &&& (exists|encoded:&[u8]|
        #[trigger] snapshot_region_matches(bytes,at,next,encoded@,region.length,region.extents@)
        && project.ensures((&key,),encoded))
}

pub(super) open spec fn legacy_catalogue_preserves_names<K,Page,P>(
    bytes:Seq<u8>,cursor:usize,count:usize,regions:Map<K,RegionState<Page>>,keys:Seq<K>,
    positions:Seq<usize>,project:P,
) -> bool
    where P:for<'k> Fn(&'k K)->&'k [u8],
{
    keys.len()==count && positions.len()==count+1 && keys.no_duplicates()
    && positions[0]==cursor && positions[count as int]==bytes.len()
    && (forall|i:int| 0<=i<count ==> regions.contains_key(#[trigger] keys[i])
        && legacy_region_preserves_name(bytes,positions[i],keys[i],regions[keys[i]],positions[i+1],project))
    && (forall|key:K| #[trigger] regions.contains_key(key) ==> keys.contains(key))
}

/// Restore the concrete state used by production replay from the verified catalogue.
pub(super) fn read_legacy_snapshot_regions<'a,K:Ord,Page,E,N>(
    bytes:&'a [u8],cursor:usize,count:usize,physical_limit:u64,name_key:N,
) -> (out:Result<BTreeMap<K,RegionState<Page>>,CatalogueError<SnapshotRegionError<E>>>)
    where N:Fn(&'a [u8])->Result<K,E>+Copy,
    requires cursor<=bytes.len(),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
        forall|name:&'a [u8]| #[trigger] name_key.requires((name,)),
    ensures out matches Ok(regions) ==> exists|keys:Seq<K>,positions:Seq<usize>|
        #[trigger] legacy_catalogue_matches(bytes@,cursor,count,regions@,keys,positions,name_key),
{
    let build=|length:u64,extents:BTreeMap<u64,Extent>| -> (state:RegionState<Page>)
        ensures state.length==length, state.extents@==extents@, state.root is None, state.base_limit==0,
    { legacy_region_state(length,extents) };
    let regions=read_snapshot_regions(bytes,cursor,count,physical_limit,name_key,build)?;
    proof {
        let (keys,positions)=choose|keys:Seq<K>,positions:Seq<usize>|
            snapshot_catalogue_matches(bytes@,cursor,count,regions@,keys,positions,name_key,build);
        assert forall|i:int| 0<=i<count implies legacy_region_matches(
            bytes@,positions[i],#[trigger] keys[i],regions@[keys[i]],positions[i+1],name_key)
        by {
            let key=keys[i];
            let state=regions@[key];
            let (name,length,extents)=choose|name:&'a [u8],length:u64,extents:BTreeMap<u64,Extent>|
                snapshot_region_matches(bytes@,positions[i],positions[i+1],name@,length,extents@)
                && name_key.ensures((name,),Ok(key))
                && build.ensures((length,extents),state);
            assert(snapshot_region_matches(bytes@,positions[i],positions[i+1],name@,state.length,state.extents@));
        }
        assert(legacy_catalogue_matches(bytes@,cursor,count,regions@,keys,positions,name_key));
    }
    Ok(regions)
}

pub(super) open spec fn decoded_region_matches<'a,K,V,E,N,B>(
    bytes:Seq<u8>,at:usize,key:K,value:V,next:usize,name_key:N,build_region:B,
) -> bool
    where N:Fn(&'a [u8])->Result<K,E>+Copy, B:Fn(u64,BTreeMap<u64,Extent>)->V+Copy,
{
    exists|name:&'a [u8],length:u64,extents:BTreeMap<u64,Extent>|
        #[trigger] snapshot_region_matches(bytes,at,next,name@,length,extents@)
        && name_key.ensures((name,),Ok(key))
        && build_region.ensures((length,extents),value)
}

pub(super) open spec fn snapshot_catalogue_matches<'a,K,V,E,N,B>(
    bytes:Seq<u8>,cursor:usize,count:usize,regions:Map<K,V>,keys:Seq<K>,positions:Seq<usize>,
    name_key:N,build_region:B,
) -> bool
    where N:Fn(&'a [u8])->Result<K,E>+Copy, B:Fn(u64,BTreeMap<u64,Extent>)->V+Copy,
{
    keys.len()==count && positions.len()==count+1 && keys.no_duplicates()
    && positions[0]==cursor && positions[count as int]==bytes.len()
    && (forall|i:int| 0<=i<count ==> regions.contains_key(#[trigger] keys[i])
        && decoded_region_matches(bytes,positions[i],keys[i],regions[keys[i]],positions[i+1],name_key,build_region))
    && (forall|key:K| #[trigger] regions.contains_key(key) ==> keys.contains(key))
}

}
