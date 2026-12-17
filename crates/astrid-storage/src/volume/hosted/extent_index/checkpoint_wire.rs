//! Wire fields for a checkpoint backed by immutable extent pages.
#[cfg(not(verus_keep_ghost))]
use super::super::footer::has_checkpoint_magic;
#[cfg(verus_keep_ghost)]
use crate::hosted_volume_footer::has_checkpoint_magic;
use crate::storage_fields::{self, ReadError};
use vstd::prelude::*;

verus! {

pub(super) const CHECKPOINT_MAGIC:[u8;8]=*b"ASTMAP2\0";

/// Admit the bounded wire header and read the row count from that header.
pub(super) fn read_catalogue_header(bytes:&[u8],limit:u64) -> (out:Option<(u32,usize)>)
    ensures
        out.is_some()==(12<=bytes.len()<=limit && bytes@.take(8)==CHECKPOINT_MAGIC@),
        out matches Some((count,cursor)) ==> cursor==12
            && count==vstd::bytes::spec_u32_from_le_bytes(bytes@.subrange(8,12)),
{
    if bytes.len()<12 || (bytes.len() as u128)>u128::from(limit)
        || !has_checkpoint_magic(bytes,CHECKPOINT_MAGIC) {
        return None;
    }
    let mut cursor=8;
    let Ok(count)=read_count(bytes,&mut cursor) else {
        assert(false);
        return None;
    };
    Some((count,cursor))
}

/// Run the row decoder once per declared row before releasing the catalogue.
pub(super) fn decode_catalogue_rows<S,E,D>(
    count:u32,first:usize,end:usize,initial:S,decode:D,
) -> (out:Result<Option<S>,E>)
    where D:Fn(S,usize)->Result<(S,usize),E>,
    requires forall|state:S,cursor:usize| #[trigger] decode.requires((state,cursor)),
    ensures out matches Ok(Some(state)) ==> exists|trace:Seq<(S,usize)>|
        trace.len()==count as int+1 && trace[0]==(initial,first) && trace.last()==(state,end)
        && forall|i:int| 0<=i<count ==> #[trigger] decode.ensures((trace[i].0,trace[i].1),Ok(trace[i+1])),
{
    let mut remaining=count;
    let mut state=initial;
    let mut cursor=first;
    let ghost mut trace=seq![(initial,first)];
    while remaining>0
        invariant
            remaining<=count, trace.len()==count as int-remaining+1,
            trace[0]==(initial,first), trace.last()==(state,cursor),
            forall|s:S,at:usize| #[trigger] decode.requires((s,at)),
            forall|i:int| 0<=i<trace.len()-1 ==>
                #[trigger] decode.ensures((trace[i].0,trace[i].1),Ok(trace[i+1])),
        decreases remaining,
    {
        let decoded=decode(state,cursor)?;
        proof { trace=trace.push(decoded); }
        state=decoded.0;
        cursor=decoded.1;
        remaining=remaining.saturating_sub(1);
    }
    if cursor!=end { return Ok(None); }
    assert(exists|rows:Seq<(S,usize)>|
        rows.len()==count as int+1 && rows[0]==(initial,first) && rows.last()==(state,end)
        && forall|i:int| 0<=i<count ==> #[trigger] decode.ensures((rows[i].0,rows[i].1),Ok(rows[i+1])));
    Ok(Some(state))
}

fn read_count(bytes:&[u8],cursor:&mut usize) -> (out:Result<u32,ReadError>)
    ensures
        out.is_ok()==(*old(cursor) as int+4<=bytes.len()),
        out matches Ok(count) ==> *final(cursor) as int==*old(cursor) as int+4
            && count==vstd::bytes::spec_u32_from_le_bytes(
                bytes@.subrange(*old(cursor) as int,*final(cursor) as int)),
{
    Ok(u32::from_le_bytes(storage_fields::fixed::<4>(bytes,cursor)?))
}

pub(super) struct CatalogueRow<'a> {
    pub(super) name:&'a [u8],
    pub(super) length:u64,
    pub(super) root:Option<&'a [u8]>,
    pub(super) end:usize,
}

pub(super) enum CatalogueRowError {
    Name(ReadError),
    Shape(ShapeError),
}

/// Bind the name, logical length and optional root to one contiguous row.
pub(super) fn read_catalogue_row(bytes:&[u8],start:usize)
    -> (out:Result<CatalogueRow<'_>,CatalogueRowError>)
    ensures out matches Ok(row) ==> {
        let at=start as int;
        let size=vstd::bytes::spec_u16_from_le_bytes(bytes@.subrange(at,at+2));
        let shape=at+2+size;
        &&& row.name@.len()==size
        &&& storage_fields::at(bytes@,at+2,row.name@)
        &&& row.length==vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(shape,shape+8))
        &&& start<row.end<=bytes.len()
        &&& match row.root {
            None=>bytes@[shape+8]==0 && row.end==shape+9,
            Some(reference)=>bytes@[shape+8]==1 && row.end==shape+9+PAGE_REFERENCE_BYTES
                && reference@.len()==PAGE_REFERENCE_BYTES
                && storage_fields::at(bytes@,shape+9,reference@),
        }
    },
{
    let mut cursor=start;
    let name=match read_name(bytes,&mut cursor) {
        Ok(name)=>name,
        Err(error)=>return Err(CatalogueRowError::Name(error)),
    };
    let (length,root)=match read_shape::<PAGE_REFERENCE_BYTES>(bytes,&mut cursor) {
        Ok(shape)=>shape,
        Err(error)=>return Err(CatalogueRowError::Shape(error)),
    };
    Ok(CatalogueRow { name,length,root,end:cursor })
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

pub(crate) const PAGE_REFERENCE_BYTES: usize=80;

pub(super) struct ReferenceFields {
    pub(super) offset:u64,
    pub(super) sequence:u64,
    pub(super) checksum:[u8;32],
    pub(super) start:u64,
    pub(super) end:u64,
    pub(super) count:u64,
    pub(super) level:u8,
}

pub(super) fn read_reference(bytes:&[u8]) -> (out:Option<ReferenceFields>)
    ensures
        out.is_some()==(bytes.len()==PAGE_REFERENCE_BYTES
            && forall|i:int| 73<=i<PAGE_REFERENCE_BYTES ==> bytes@[i]==0),
        out matches Some(fields) ==> {
            let b=bytes@;
            &&& fields.offset==vstd::bytes::spec_u64_from_le_bytes(b.subrange(0,8))
            &&& fields.sequence==vstd::bytes::spec_u64_from_le_bytes(b.subrange(8,16))
            &&& fields.checksum@==b.subrange(16,48)
            &&& fields.start==vstd::bytes::spec_u64_from_le_bytes(b.subrange(48,56))
            &&& fields.end==vstd::bytes::spec_u64_from_le_bytes(b.subrange(56,64))
            &&& fields.count==vstd::bytes::spec_u64_from_le_bytes(b.subrange(64,72))
            &&& fields.level==b[72]
        },
{
    if bytes.len()!=PAGE_REFERENCE_BYTES { return None; }
    let mut i=73usize;
    while i<PAGE_REFERENCE_BYTES
        invariant bytes.len()==PAGE_REFERENCE_BYTES, 73<=i<=PAGE_REFERENCE_BYTES,
            forall|j:int| 73<=j<i ==> bytes@[j]==0,
        decreases PAGE_REFERENCE_BYTES-i,
    {
        if bytes[i]!=0 {
            assert(!(forall|j:int| 73<=j<PAGE_REFERENCE_BYTES ==> bytes@[j]==0));
            return None;
        }
        i=i.saturating_add(1);
    }

    let mut cursor=0usize;
    let Ok(offset)=storage_fields::fixed::<8>(bytes,&mut cursor) else { return None; };
    let Ok(sequence)=storage_fields::fixed::<8>(bytes,&mut cursor) else { return None; };
    let Ok(checksum)=storage_fields::fixed::<32>(bytes,&mut cursor) else { return None; };
    let Ok(start)=storage_fields::fixed::<8>(bytes,&mut cursor) else { return None; };
    let Ok(end)=storage_fields::fixed::<8>(bytes,&mut cursor) else { return None; };
    let Ok(count)=storage_fields::fixed::<8>(bytes,&mut cursor) else { return None; };
    Some(ReferenceFields{
        offset:u64::from_le_bytes(offset), sequence:u64::from_le_bytes(sequence), checksum,
        start:u64::from_le_bytes(start), end:u64::from_le_bytes(end),
        count:u64::from_le_bytes(count), level:bytes[72],
    })
}

/// Construct a page reference from the same fields admitted by the wire reader.
pub(super) fn decode_reference<T,E,D>(
    bytes:&[u8],construct:D,
) -> (out:Result<Option<T>,E>)
    where D:FnOnce(ReferenceFields)->Result<T,E>,
    requires forall|fields:ReferenceFields| #[trigger] construct.requires((fields,)),
    ensures match out {
        Ok(None)=>read_reference.ensures((bytes,),None),
        Ok(Some(reference))=>exists|fields:ReferenceFields|
            #[trigger] read_reference.ensures((bytes,),Some(fields))
            && construct.ensures((fields,),Ok(reference)),
        Err(error)=>exists|fields:ReferenceFields|
            #[trigger] read_reference.ensures((bytes,),Some(fields))
            && construct.ensures((fields,),Err(error)),
    },
{
    let Some(fields)=read_reference(bytes) else { return Ok(None); };
    match construct(fields) {
        Ok(reference)=>Ok(Some(reference)),
        Err(error)=>Err(error),
    }
}

pub(super) enum CatalogueRootError { Order, Range }

/// Admit the complete root record before the Commit and inside its region.
pub(super) fn admit_catalogue_root(
    location:(u64,u64),record_bytes:u64,commit:(u64,u64),root_end:u64,region_length:u64,
) -> (out:Result<(),CatalogueRootError>)
    ensures match out {
        Ok(())=>location.0 as int+record_bytes<=commit.0 && location.1<commit.1
            && root_end<=region_length,
        Err(CatalogueRootError::Order)=>location.0 as int+record_bytes>commit.0
            || location.1>=commit.1,
        Err(CatalogueRootError::Range)=>location.0 as int+record_bytes<=commit.0
            && location.1<commit.1 && root_end>region_length,
    },
{
    if !reference_precedes(location.0,location.1,record_bytes,commit.0,commit.1) {
        return Err(CatalogueRootError::Order);
    }
    if root_end>region_length { return Err(CatalogueRootError::Range); }
    Ok(())
}

/// Accept a page only when its full record and sequence precede the parent.
pub(super) fn reference_precedes(
    offset:u64,sequence:u64,record_bytes:u64,parent_offset:u64,parent_sequence:u64,
) -> (valid:bool)
    ensures valid==(sequence<parent_sequence && offset as int+record_bytes<=parent_offset),
{
    if sequence>=parent_sequence { return false; }
    match offset.checked_add(record_bytes) {
        Some(end)=>end<=parent_offset,
        None=>false,
    }
}

/// Bind the header and the decoded page to the exact checkpoint reference.
/// The callbacks retain the backing file and implement I/O and page validation.
pub(crate) fn read_referenced_page<H,P,E,R,D,M>(
    offset:u64,sequence:u64,checksum:&[u8;32],read:R,decode:D,mismatch:M,
) -> (out:Result<P,E>)
    where R:FnOnce(u64)->Result<(H,u64,[u8;32]),E>,
        D:FnOnce(H)->Result<P,E>, M:FnOnce()->E,
    requires read.requires((offset,)), mismatch.requires(()),
        forall|header:H,observed_sequence:u64,observed_checksum:[u8;32]|
            #[trigger] read.ensures((offset,),Ok((header,observed_sequence,observed_checksum)))
            && observed_sequence==sequence && observed_checksum@==checksum@
                ==> decode.requires((header,)),
    ensures out matches Ok(page) ==> exists|header:H,observed_checksum:[u8;32]|
        #[trigger] read.ensures((offset,),Ok((header,sequence,observed_checksum)))
        && observed_checksum@==checksum@ && decode.ensures((header,),Ok(page)),
{
    let loaded=read(offset);
    let (header,observed_sequence,observed_checksum)=loaded?;
    let mut index=0usize;
    if observed_sequence!=sequence { return Err(mismatch()); }
    while index<32
        invariant index<=32, observed_sequence==sequence, mismatch.requires(()),
            read.ensures((offset,),Ok((header,observed_sequence,observed_checksum))),
            forall|i:int| 0<=i<index ==> observed_checksum@[i]==checksum@[i],
        decreases 32-index,
    {
        if observed_checksum[index]!=checksum[index] { return Err(mismatch()); }
        index=index.saturating_add(1);
    }
    assert(observed_checksum@ =~= checksum@);
    decode(header)
}

pub(super) open spec fn ranges_intersect(start:u64,end:u64,wanted_start:u64,wanted_end:u64) -> bool {
    start<wanted_end && wanted_start<end
}

/// A disjoint page cannot contain any intersecting child extent.
pub(super) fn page_range_intersects(start:u64,end:u64,wanted_start:u64,wanted_end:u64)
    -> (out:bool)
    ensures
        out==ranges_intersect(start,end,wanted_start,wanted_end),
        !out ==> forall|child_start:u64,child_end:u64|
            start<=child_start<=child_end<=end ==>
                !#[trigger] ranges_intersect(child_start,child_end,wanted_start,wanted_end),
{
    start<wanted_end && wanted_start<end
}

/// Release only the page read and validated against the same reference.
pub(super) fn checked_traversal_page<T:Copy,P,E,R,V>(
    reference:T,read:R,validate:V,
) -> (out:Result<P,E>)
    where R:FnOnce(T)->Result<P,E>, V:FnOnce(&P,T)->Result<(),E>,
    requires read.requires((reference,)),
        forall|page:P| #[trigger] read.ensures((reference,),Ok(page))
            ==> validate.requires((&page,reference)),
    ensures
        out matches Ok(page) ==> read.ensures((reference,),Ok(page))
            && validate.ensures((&page,reference),Ok(())),
        out matches Err(error) ==> read.ensures((reference,),Err(error))
            || exists|page:P| #[trigger] read.ensures((reference,),Ok(page))
                && validate.ensures((&page,reference),Err(error)),
{
    let loaded=read(reference);
    let page=loaded?;
    assert(read.ensures((reference,),Ok(page)));
    let validated=validate(&page,reference);
    validated?;
    assert(validate.ensures((&page,reference),Ok(())));
    Ok(page)
}

/// Prune by the selected reference's range before opening its page.
pub(super) fn checked_visible_page<T:Copy,P,E,R,V>(
    reference:T,start:u64,end:u64,wanted_start:u64,wanted_end:u64,read:R,validate:V,
) -> (out:Result<Option<P>,E>)
    where R:FnOnce(T)->Result<P,E>, V:FnOnce(&P,T)->Result<(),E>,
    requires ranges_intersect(start,end,wanted_start,wanted_end) ==> read.requires((reference,)),
        forall|page:P| ranges_intersect(start,end,wanted_start,wanted_end)
            && #[trigger] read.ensures((reference,),Ok(page))
            ==> validate.requires((&page,reference)),
    ensures
        (out==Ok(None))==!ranges_intersect(start,end,wanted_start,wanted_end),
        out matches Ok(Some(page)) ==> read.ensures((reference,),Ok(page))
            && validate.ensures((&page,reference),Ok(())),
{
    if !page_range_intersects(start,end,wanted_start,wanted_end) {
        return Ok(None);
    }
    let page=checked_traversal_page(reference,read,validate)?;
    Ok(Some(page))
}

/// Offer the exact decoded leaf entry only if it intersects the read range.
pub(super) fn visit_visible_entry<T,E,Visit>(
    entry:T,start:u64,end:u64,wanted_start:u64,wanted_end:u64,visit:Visit,
) -> (out:Result<(),E>)
    where Visit:FnOnce(T)->Result<(),E>,
    requires ranges_intersect(start,end,wanted_start,wanted_end) ==> visit.requires((entry,)),
    ensures
        ranges_intersect(start,end,wanted_start,wanted_end) ==> visit.ensures((entry,),out),
        !ranges_intersect(start,end,wanted_start,wanted_end) ==> out==Ok(()),
{
    if page_range_intersects(start,end,wanted_start,wanted_end) {
        visit(entry)
    } else {
        Ok(())
    }
}

/// A verified child descends exactly one level, stays in its parent's range,
/// and represents fewer extents.
pub(super) fn child_summary_matches(
    parent:(u8,u64,u64,u64),child:(u8,u64,u64,u64),
) -> (valid:bool)
    ensures valid==(
        child.0 as int+1==parent.0 && parent.1<=child.1
            && child.2<=parent.2 && child.3<parent.3
    ),
{
    parent.0.checked_sub(1)==Some(child.0)
        && parent.1<=child.1 && child.2<=parent.2 && child.3<parent.3
}

pub(super) enum CountPage<T> {
    Leaf(u64),
    Branch(Vec<T>),
}

pub(super) enum TreeCountError<E> {
    Read(E),
    Level,
    Overflow,
    Mismatch,
}

pub(super) open spec fn extent_total(counts:Seq<u64>) -> int
    decreases counts.len(),
{
    if counts.len()==0 { 0 } else {
        extent_total(counts.drop_last())+counts.last()
    }
}

pub(super) open spec fn counted_tree_node<T,E,R>(
    read:R,root:T,count:u64,
) -> bool where R:Fn(T)->Result<CountPage<T>,E> {
    ||| read.ensures((root,),Ok(CountPage::Leaf(count)))
    ||| exists|children:Vec<T>,counts:Seq<u64>|
        #![trigger read.ensures((root,),Ok(CountPage::Branch(children))), extent_total(counts)]
        read.ensures((root,),Ok(CountPage::Branch(children)))
        && counts.len()==children@.len() && extent_total(counts)==count
}

/// Require the complete validated walk to agree with the root's extent count.
pub(super) fn verify_counted_tree<T:Copy,E,R,L>(
    read:&R,level:&L,root:T,depth:u8,expected:u64,
) -> (out:Result<(),TreeCountError<E>>)
    where R:Fn(T)->Result<CountPage<T>,E>, L:Fn(T)->u8,
    requires forall|node:T| #[trigger] read.requires((node,)),
        forall|node:T| #[trigger] level.requires((node,)),
    ensures out.is_ok() ==> counted_tree_node(*read,root,expected),
{
    let count=count_validated_tree(read,level,root,depth)?;
    if count!=expected { return Err(TreeCountError::Mismatch); }
    Ok(())
}

/// Count all leaf extents by walking every child of every validated branch.
pub(super) fn count_validated_tree<T:Copy,E,R,L>(
    read:&R,level:&L,root:T,depth:u8,
) -> (out:Result<u64,TreeCountError<E>>)
    where R:Fn(T)->Result<CountPage<T>,E>, L:Fn(T)->u8,
    requires forall|node:T| #[trigger] read.requires((node,)),
        forall|node:T| #[trigger] level.requires((node,)),
    ensures out matches Ok(count) ==> counted_tree_node(*read,root,count),
    decreases depth,
{
    let loaded=read(root);
    let page=match loaded {
        Ok(page)=>page,
        Err(error)=>return Err(TreeCountError::Read(error)),
    };
    match page {
        CountPage::Leaf(count)=>{
            assert(read.ensures((root,),Ok(CountPage::Leaf(count))));
            Ok(count)
        },
        CountPage::Branch(children)=>{
            assert(read.ensures((root,),Ok(CountPage::Branch(children))));
            let ghost counts=Seq::<u64>::empty();
            let ghost depths=Seq::<u8>::empty();
            let mut index=0usize;
            let mut count=0u64;
            while index<children.len()
                invariant
                    index<=children.len(), counts.len()==index, depths.len()==index, extent_total(counts)==count,
                    forall|node:T| #[trigger] read.requires((node,)),
                    forall|node:T| #[trigger] level.requires((node,)),
                    read.ensures((root,),Ok(CountPage::Branch(children))),
                    forall|i:int| 0<=i<index ==>
                        (#[trigger] level.ensures((children@[i],),depths[i])) && depths[i]<depth
                        && counted_tree_node(*read,children@[i],counts[i]),
                decreases children.len()-index,
            {
                let child=children[index];
                let child_depth=level(child);
                if child_depth>=depth { return Err(TreeCountError::Level); }
                let subtotal=count_validated_tree(read,level,child,child_depth)?;
                let Some(total)=count.checked_add(subtotal) else { return Err(TreeCountError::Overflow); };
                proof {
                    let prior=counts;
                    let prior_depths=depths;
                    counts=counts.push(subtotal);
                    depths=depths.push(child_depth);
                    assert(counts.drop_last() =~= prior);
                    assert(counts.last()==subtotal);
                    assert(extent_total(counts)==total);
                    assert forall|i:int| 0<=i<index+1 implies
                        (#[trigger] level.ensures((children@[i],),depths[i])) && depths[i]<depth
                        && counted_tree_node(*read,children@[i],counts[i]) by {
                        if i==index as int {
                            assert(level.ensures((child,),child_depth));
                            assert(counted_tree_node(*read,child,subtotal));
                        } else {
                            assert(counts[i]==prior[i]);
                            assert(depths[i]==prior_depths[i]);
                            assert(level.ensures((children@[i],),prior_depths[i]));
                            assert(counted_tree_node(*read,children@[i],prior[i]));
                        }
                    }
                }
                count=total;
                index=index.saturating_add(1);
            }
            assert(children@.len()==index);
            assert(children@.len()==index);
            assert((*read).ensures((root,),Ok(CountPage::Branch(children))));
            assert(counted_tree_node(*read,root,count));
            Ok(count)
        },
    }
}

/// Decode every entry from its exact consecutive wire slice.
pub(super) fn decode_page_entries<'a,T,E,F>(
    bytes:&'a [u8],width:usize,count:usize,decode:F,
) -> (out:Result<Vec<T>,E>)
    where F:Fn(&'a [u8])->Result<T,E>,
    requires width>0, bytes.len() as int==width as int*count,
        forall|row:&'a [u8]| row.len()==width ==> #[trigger] decode.requires((row,)),
    ensures out matches Ok(entries) ==> entries.len()==count
        && exists|rows:Seq<&'a [u8]>| #[trigger] rows.len()==count
            && forall|i:int| 0<=i<count ==>
                #[trigger] decode.ensures((rows[i],),Ok(entries@[i]))
                && rows[i]@==bytes@.subrange(i*width,(i+1)*width),
{
    let mut entries=Vec::new();
    let ghost rows=Seq::<&'a [u8]>::empty();
    let mut index=0usize;
    let mut cursor=0usize;
    while index<count
        invariant
            index<=count, entries.len()==index,
            width>0, bytes.len() as int==width as int*count,
            cursor as int==index as int*width, cursor<=bytes.len(),
            forall|row:&'a [u8]| row.len()==width ==> #[trigger] decode.requires((row,)),
            rows.len()==index,
            forall|i:int| 0<=i<index ==>
                #[trigger] decode.ensures((rows[i],),Ok(entries@[i]))
                && rows[i]@==bytes@.subrange(i*width,(i+1)*width),
        decreases count-index,
    {
        proof {
            vstd::arithmetic::mul::lemma_mul_is_distributive_add_other_way(width as int,index as int,1);
            vstd::arithmetic::mul::lemma_mul_inequality(index as int+1,count as int,width as int);
        }
        let end=cursor.saturating_add(width);
        assert(end as int==(index as int+1)*width);
        let row=&bytes[cursor..end];
        let entry=decode(row)?;
        let ghost prior=entries@;
        entries.push(entry);
        proof {
            let previous=rows;
            rows=rows.push(row);
            assert forall|i:int| 0<=i<index+1 implies
                #[trigger] decode.ensures((rows[i],),Ok(entries@[i]))
                && rows[i]@==bytes@.subrange(i*width,(i+1)*width)
            by {
                if i==index as int {
                    assert(decode.ensures((row,),Ok(entry)));
                    assert(rows[i]==row && entries@[i]==entry);
                } else {
                    assert(rows[i]==previous[i] && entries@[i]==prior[i]);
                    assert(decode.ensures((previous[i],),Ok(prior[i])));
                }
            }
        }
        cursor=end;
        index=index.saturating_add(1);
    }
    Ok(entries)
}

pub(crate) const PAGE_BYTES:usize=4096;
pub(super) const HEADER_BYTES:usize=16;
pub(super) const EXTENT_BYTES:usize=24;
pub(super) const PAGE_MAGIC:[u8;8]=*b"ASTXPG1\0";

pub(super) enum PageFrameError { Header, Level, Count, Padding }

/// Select the exact declared entries and require zero padding to the page end.
pub(super) fn page_frame(bytes:&[u8])
    -> (out:Result<(u8,usize,usize,&[u8]),PageFrameError>)
    ensures out matches Ok((level,count,width,entries)) ==> {
        &&& bytes.len()==PAGE_BYTES
        &&& bytes@.take(8)==PAGE_MAGIC@
        &&& bytes@.subrange(9,12)==seq![0u8,0u8,0u8]
        &&& bytes@.subrange(14,16)==seq![0u8,0u8]
        &&& level==bytes@[8] && level<64
        &&& count as int==vstd::bytes::spec_u16_from_le_bytes(bytes@.subrange(12,14))
        &&& count>=1 && (level!=0 ==> count>=2)
        &&& width==if level==0 { EXTENT_BYTES } else { PAGE_REFERENCE_BYTES }
        &&& entries@.len()==count as int*width
        &&& storage_fields::at(bytes@,HEADER_BYTES as int,entries@)
        &&& forall|i:int| HEADER_BYTES+entries@.len()<=i<PAGE_BYTES ==> bytes@[i]==0
    },
{
    if bytes.len()!=PAGE_BYTES { return Err(PageFrameError::Header); }
    if !same_slice(&bytes[..8],&PAGE_MAGIC)
        || !same_slice(&bytes[9..12],&[0;3])
        || !same_slice(&bytes[14..16],&[0;2])
    { return Err(PageFrameError::Header); }
    let level=bytes[8];
    if level>=64 { return Err(PageFrameError::Level); }
    let raw=[bytes[12],bytes[13]];
    assert(raw@ =~= bytes@.subrange(12,14));
    let count=usize::from(u16::from_le_bytes(raw));
    let width=if level==0 { EXTENT_BYTES } else { PAGE_REFERENCE_BYTES };
    let capacity=if level==0 {
        (PAGE_BYTES-HEADER_BYTES)/EXTENT_BYTES
    } else {
        (PAGE_BYTES-HEADER_BYTES)/PAGE_REFERENCE_BYTES
    };
    if count==0 || count>capacity || (level!=0 && count<2) {
        return Err(PageFrameError::Count);
    }
    assert(count as int*width<=PAGE_BYTES-HEADER_BYTES) by {
        if level==0 {
            assert(capacity==170 && width==24);
            assert(count as int*24<=4080) by (nonlinear_arith) requires count<=170;
        } else {
            assert(capacity==51 && width==80);
            assert(count as int*80<=4080) by (nonlinear_arith) requires count<=51;
        }
    }
    let end=HEADER_BYTES.saturating_add(count.saturating_mul(width));
    let mut cursor=end;
    while cursor<PAGE_BYTES
        invariant end<=cursor<=PAGE_BYTES, bytes.len()==PAGE_BYTES,
            forall|i:int| end<=i<cursor ==> bytes@[i]==0,
        decreases PAGE_BYTES-cursor,
    {
        if bytes[cursor]!=0 { return Err(PageFrameError::Padding); }
        cursor=cursor.saturating_add(1);
    }
    Ok((level,count,width,&bytes[HEADER_BYTES..end]))
}

fn same_slice(left:&[u8],right:&[u8]) -> (same:bool)
    ensures same==(left@==right@),
{
    if left.len()!=right.len() { return false; }
    let mut i=0usize;
    while i<left.len()
        invariant i<=left.len(), left.len()==right.len(),
            forall|j:int| 0<=j<i ==> left@[j]==right@[j],
        decreases left.len()-i,
    {
        if left[i]!=right[i] { return false; }
        i=i.saturating_add(1);
    }
    assert(left@ =~= right@);
    true
}

/// Interpret one leaf slot in the same order in which the writer emits it.
pub(super) fn read_extent_fields(bytes:&[u8]) -> (out:Option<(u64,u64,u64)>)
    ensures out.is_some()==(bytes.len()==EXTENT_BYTES),
        out matches Some((start,end,physical)) ==> {
            let image=bytes@;
            &&& start==vstd::bytes::spec_u64_from_le_bytes(image.subrange(0,8))
            &&& end==vstd::bytes::spec_u64_from_le_bytes(image.subrange(8,16))
            &&& physical==vstd::bytes::spec_u64_from_le_bytes(image.subrange(16,24))
        },
{
    if bytes.len()!=EXTENT_BYTES { return None; }
    let mut cursor=0usize;
    let Ok(start)=storage_fields::fixed::<8>(bytes,&mut cursor) else { return None; };
    let Ok(end)=storage_fields::fixed::<8>(bytes,&mut cursor) else { return None; };
    let Ok(physical)=storage_fields::fixed::<8>(bytes,&mut cursor) else { return None; };
    Some((u64::from_le_bytes(start),u64::from_le_bytes(end),u64::from_le_bytes(physical)))
}

/// The complete data interval of an extent must fit before the selected page.
pub(super) fn extent_payload_end(start:u64,end:u64,physical:u64) -> (out:Option<u64>)
    requires start<end,
    ensures out.is_some()==(physical as int+(end as int-start)<=u64::MAX),
        out matches Some(limit) ==> limit as int==physical as int+(end as int-start),
{
    physical.checked_add(end.saturating_sub(start))
}

pub(super) enum OrderedSpanError { Empty, Overlap }

/// Return the exact outer span only after checking every range in source order.
pub(super) fn ordered_page_span<T,F>(entries:&[T],range:F)
    -> (out:Result<(u64,u64),OrderedSpanError>)
    where F:Fn(&T)->(u64,u64),
    requires forall|item:&T| #[trigger] range.requires((item,)),
        forall|item:&T,r:(u64,u64)| #[trigger] range.ensures((item,),r) ==> r.0<r.1,
    ensures
        (out matches Err(OrderedSpanError::Empty))==(entries.len()==0),
        out matches Ok((start,end)) ==> {
            &&& entries.len()>0 && start<end
            &&& exists|ranges:Seq<(u64,u64)>| #[trigger] ranges.len()==entries.len()
                && ranges[0].0==start && ranges.last().1==end
                && forall|i:int| 0<=i<entries.len() ==>
                    range.ensures((&entries@[i],),#[trigger] ranges[i])
                    && start<=ranges[i].0<ranges[i].1<=end
                && forall|i:int,j:int| 0<=i<j<entries.len() ==>
                    (#[trigger] ranges[i]).1<=(#[trigger] ranges[j]).0
        },
{
    if entries.is_empty() { return Err(OrderedSpanError::Empty); }
    let first=range(&entries[0]);
    let mut end=first.1;
    let mut index=1usize;
    let ghost ranges=seq![first];
    while index<entries.len()
        invariant
            1<=index<=entries.len(), ranges.len()==index, ranges[0].0==first.0,
            ranges.last().1==end, first.0<end,
            forall|item:&T| #[trigger] range.requires((item,)),
            forall|item:&T,r:(u64,u64)| #[trigger] range.ensures((item,),r) ==> r.0<r.1,
            forall|i:int| 0<=i<index ==> range.ensures((&entries@[i],),#[trigger] ranges[i])
                && first.0<=ranges[i].0<ranges[i].1<=end,
            forall|i:int,j:int| 0<=i<j<index ==>
                (#[trigger] ranges[i]).1<=(#[trigger] ranges[j]).0,
        decreases entries.len()-index,
    {
        let observed=range(&entries[index]);
        if observed.0<end { return Err(OrderedSpanError::Overlap); }
        proof {
            let prior=ranges;
            ranges=ranges.push(observed);
            assert(ranges.last()==observed);
            assert forall|i:int| 0<=i<index+1 implies
                range.ensures((&entries@[i],),#[trigger] ranges[i])
                && first.0<=ranges[i].0<ranges[i].1<=observed.1 by {
                if i==index as int {
                    assert(range.ensures((&entries@[i],),observed));
                } else {
                    assert(ranges[i]==prior[i]);
                    assert(range.ensures((&entries@[i],),prior[i]));
                    assert(first.0<=prior[i].0<prior[i].1<=end);
                }
            }
            assert forall|i:int,j:int| 0<=i<j<index+1 implies
                (#[trigger] ranges[i]).1<=(#[trigger] ranges[j]).0 by {
                if j==index as int { assert(prior[i].1<=end); }
                else { assert(prior[i].1<=prior[j].0); }
            }
        }
        end=observed.1;
        index=index.saturating_add(1);
    }
    Ok((first.0,end))
}

/// Check that every child contributes to the same parent level.
pub(super) fn common_child_level<T,F>(children:&[T],level:F) -> (out:Option<u8>)
    where F:Fn(&T)->u8,
    requires !children.is_empty(),
        forall|child:&T| #[trigger] level.requires((child,)),
    ensures out matches Some(parent) ==> parent<64 && parent>0
        && forall|i:int| 0<=i<children.len() ==>
            #[trigger] level.ensures((&children@[i],),(parent as int-1) as u8),
{
    let child=level(&children[0]);
    let mut index=1usize;
    while index<children.len()
        invariant 1<=index<=children.len(),
            forall|entry:&T| #[trigger] level.requires((entry,)),
            forall|i:int| 0<=i<index ==> #[trigger] level.ensures((&children@[i],),child),
        decreases children.len()-index,
    {
        if level(&children[index])!=child { return None; }
        index=index.saturating_add(1);
    }
    if child>=63 { return None; }
    let parent=child.saturating_add(1);
    assert((parent as int-1) as u8==child);
    Some(parent)
}

/// Sum the extent count reported by each child with checked arithmetic.
pub(super) fn branch_extent_count<T,F>(children:&[T],child_count:F) -> (out:Option<u64>)
    where F:Fn(&T)->u64,
    requires forall|child:&T| #[trigger] child_count.requires((child,)),
    ensures out matches Some(total) ==> exists|counts:Seq<u64>|
        #[trigger] extent_total(counts)==total && counts.len()==children.len()
        && forall|i:int| 0<=i<children.len() ==>
            #[trigger] child_count.ensures((&children@[i],),counts[i]),
{
    let mut count=0u64;
    let mut index=0usize;
    let ghost counts=Seq::<u64>::empty();
    while index<children.len()
        invariant index<=children.len(), counts.len()==index, extent_total(counts)==count,
            forall|child:&T| #[trigger] child_count.requires((child,)),
            forall|i:int| 0<=i<index ==> #[trigger] child_count.ensures((&children@[i],),counts[i]),
        decreases children.len()-index,
    {
        let extents=child_count(&children[index]);
        let total=count.checked_add(extents)?;
        proof {
            let prior=counts;
            counts=counts.push(extents);
            assert(counts.last()==extents && counts.drop_last() =~= prior);
            assert(extent_total(counts)==total);
            assert forall|i:int| 0<=i<index+1 implies
                #[trigger] child_count.ensures((&children@[i],),counts[i]) by {
                if i==index as int {
                    assert(child_count.ensures((&children@[i],),extents));
                } else {
                    assert(counts[i]==prior[i]);
                    assert(child_count.ensures((&children@[i],),prior[i]));
                }
            }
        }
        count=total;
        index=index.saturating_add(1);
    }
    Some(count)
}

/// Use the same admitted header for the payload read and the page decoder.
pub(crate) fn decode_referenced_payload<H,P,E,A,R,D,V>(
    header:&H,admit:A,read:R,decode:D,validate:V,
) -> (out:Result<P,E>)
    where A:FnOnce(&H)->Result<(),E>, R:FnOnce(&H)->Result<Option<Vec<u8>>,E>,
        D:FnOnce(&H,&Option<Vec<u8>>)->Result<P,E>, V:FnOnce(&P)->Result<(),E>,
    requires admit.requires((header,)),
        admit.ensures((header,),Ok(())) ==> read.requires((header,)),
        forall|payload:Option<Vec<u8>>| #[trigger] read.ensures((header,),Ok(payload))
            ==> decode.requires((header,&payload)),
        forall|payload:Option<Vec<u8>>,page:P|
            #[trigger] decode.ensures((header,&payload),Ok(page))
            && read.ensures((header,),Ok(payload)) ==> validate.requires((&page,)),
    ensures out matches Ok(page) ==> admit.ensures((header,),Ok(()))
        && exists|payload:Option<Vec<u8>>|
        #[trigger] read.ensures((header,),Ok(payload))
        && decode.ensures((header,&payload),Ok(page))
        && validate.ensures((&page,),Ok(())),
{
    let admission=admit(header);
    admission?;
    assert(admit.ensures((header,),Ok(())));
    let loaded=read(header);
    let payload=loaded?;
    assert(read.ensures((header,),Ok(payload)));
    let decoded=decode(header,&payload);
    let page=decoded?;
    assert(decode.ensures((header,&payload),Ok(page)));
    let checked=validate(&page);
    checked?;
    assert(validate.ensures((&page,),Ok(())));
    Ok(page)
}



}
