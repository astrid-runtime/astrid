//! Exact wire fields for hosted volume metadata transactions.
use crate::storage_fields::{self, ReadError};
#[cfg(not(verus_keep_ghost))]
use crate::volume::{self as region_key, VolumeMetadataMutation, VolumeRegion};
#[cfg(verus_keep_ghost)]
use crate::{
    hosted_volume_metadata_mutation::VolumeMetadataMutation,
    hosted_volume_region_key::{self as region_key, VolumeRegion},
};
use vstd::prelude::*;

verus! {

/// Live admission and recovery share this maximum transaction count.
pub(super) const MAX_METADATA_MUTATIONS: usize = 1_024;

/// Maximum persisted payload for a non-checkpoint metadata record.
pub(super) const MAX_METADATA_PAYLOAD_BYTES: u64 = 2 * 1024 * 1024;

/// The recovery reader checks the declared payload length before allocation.
pub(super) fn metadata_payload_fits(length:u64) -> (out:bool)
    ensures out==(length<=MAX_METADATA_PAYLOAD_BYTES),
{
    length<=MAX_METADATA_PAYLOAD_BYTES
}

/// The on-disk writer derives every field from the original typed move.
pub(super) fn describe_move(item:&VolumeMetadataMutation) -> (out:MoveBytes<'_>)
    ensures out.kind==item.fields_spec().0,
        out.source@==vstd::utf8::encode_utf8(item.fields_spec().1.name()),
        out.destination@==vstd::utf8::encode_utf8(item.fields_spec().2.name()),
{
    let (kind,source,destination)=item.fields();
    MoveBytes {kind,source:source.journal_bytes(),destination:destination.journal_bytes()}
}

pub(super) enum MetadataFieldError {
    Utf8,
    Name(String),
    Operation,
}

pub(super) fn decode_key(bytes:&[u8]) -> (out:Result<VolumeRegion,MetadataFieldError>)
    ensures out.is_ok()==(region_key::portable_region_bytes(bytes@) && vstd::utf8::valid_utf8(bytes@)),
        out matches Ok(key) ==> vstd::utf8::encode_utf8(key.name())==bytes@,
{
    region_key::decode_region_text(bytes,|| MetadataFieldError::Utf8,
        |name:&str| MetadataFieldError::Name(name.to_owned()))
}

pub(super) fn construct_move(kind:u8,source:VolumeRegion,destination:VolumeRegion)
    -> (out:Result<VolumeMetadataMutation,MetadataFieldError>)
    ensures out.is_ok()==(kind==1 || kind==2),
        out matches Ok(item) ==> item.fields_spec()==(kind,&source,&destination),
{
    match VolumeMetadataMutation::from_fields(kind,source,destination) {
        Some(item)=>Ok(item),
        None=>Err(MetadataFieldError::Operation),
    }
}

pub(super) fn read_metadata(bytes:&[u8],max_count:usize)
    -> (out:Result<Vec<VolumeMetadataMutation>,TransactionReadError<MetadataFieldError>>)
    ensures out matches Ok(items) ==> 0<items.len()<=max_count && bytes.len()>=2
        && items.len()==vstd::bytes::spec_u16_from_le_bytes(bytes@.take(2))
        && exists|ends:Seq<usize>| #[trigger] move_list(bytes@,items@,ends,&decode_key,construct_move)
            && ends.last()==bytes.len(),
{
    read_transaction(bytes,max_count,decode_key,construct_move)
}

pub(super) fn write_metadata(items:&[VolumeMetadataMutation])
    -> (out:Result<(Vec<u8>,Ghost<Seq<int>>),TransactionWriteError>)
    ensures items.len()<=u16::MAX
            && (forall|i:int| 0<=i<items.len() ==> #[trigger] portable_move(items@[i])) ==> out.is_ok(),
        out matches Ok((bytes,ends)) ==> items.len()<=u16::MAX
        && encoding_trace(items@,bytes@,ends@,describe_move)
        && ends@.len()==items.len()+1,
        items.len()<=MAX_METADATA_MUTATIONS
            && (forall|i:int| 0<=i<items.len() ==> #[trigger] portable_move(items@[i]))
            ==> (out matches Ok((bytes,_)) ==> bytes.len()<=MAX_METADATA_PAYLOAD_BYTES),
{
    proof {
        assert forall|i:int,entry:MoveBytes<'_>| 0<=i<items.len() && portable_move(items@[i])
            && #[trigger] describe_move.ensures((&items@[i],),entry) implies
                entry.source.len()<=u16::MAX && entry.destination.len()<=u16::MAX by {
            items@[i].fields_spec().1.portable_wire();
            items@[i].fields_spec().2.portable_wire();
            region_key::portable_wire_bound(entry.source@);
            region_key::portable_wire_bound(entry.destination@);
        }
    }
    let out=write_transaction(items,describe_move);
    proof {
        if let Ok((bytes,ends))=&out {
            if items.len()<=MAX_METADATA_MUTATIONS
                && (forall|i:int| 0<=i<items.len() ==> #[trigger] portable_move(items@[i])) {
                metadata_payload_bound(items@,bytes@,ends@);
            }
        }
    }
    out
}

pub(super) open spec fn move_view(item:VolumeMetadataMutation) -> (u8,Seq<char>,Seq<char>) {
    let (kind,source,destination)=item.fields_spec();
    (kind,source.name(),destination.name())
}

pub(super) open spec fn portable_move(item:VolumeMetadataMutation) -> bool {
    let (_,source,destination)=item.fields_spec();
    source.portable() && destination.portable()
}

/// Each emitted entry contains a tag, two length fields and two bounded names.
proof fn metadata_payload_bound<'a>(items:Seq<VolumeMetadataMutation>,bytes:Seq<u8>,ends:Seq<int>)
    requires encoding_trace(items,bytes,ends,describe_move), ends.len()==items.len()+1,
        items.len()<=MAX_METADATA_MUTATIONS,
        forall|i:int| 0<=i<items.len() ==> #[trigger] portable_move(items[i]),
    ensures bytes.len()<=MAX_METADATA_PAYLOAD_BYTES,
{
    let width=5+2*region_key::MAX_REGION_NAME_BYTES as int;
    assert forall|i:int| 0<=i<items.len() implies #[trigger] ends[i+1]<=ends[i]+width by {
        assert(encoded_entry(&items[i],bytes,ends[i],ends[i+1],describe_move));
        let entry=choose|entry:MoveBytes<'a>| #[trigger] describe_move.ensures((&items[i],),entry)
            && entry.source.len()<=u16::MAX && entry.destination.len()<=u16::MAX
            && ends[i+1]==ends[i]+move_encoding(&entry).len()
            && storage_fields::at(bytes,ends[i],move_encoding(&entry));
        assert(portable_move(items[i]));
        items[i].fields_spec().1.portable_wire();
        items[i].fields_spec().2.portable_wire();
        assert(describe_move.ensures((&items[i],),entry));
        region_key::portable_wire_bound(entry.source@);
        region_key::portable_wire_bound(entry.destination@);
        assert(move_encoding(&entry).len()==5+entry.source.len()+entry.destination.len()) by {
            broadcast use vstd::seq::group_seq_lemmas;
            vstd::bytes::lemma_auto_spec_u16_to_from_le_bytes();
            assert(vstd::bytes::spec_u16_to_le_bytes(entry.source.len() as u16).len()==2);
            assert(vstd::bytes::spec_u16_to_le_bytes(entry.destination.len() as u16).len()==2);
        }
    }
    bounded_frame_prefix(ends,items.len() as int,width);
    assert(2+MAX_METADATA_MUTATIONS*width<=MAX_METADATA_PAYLOAD_BYTES) by(compute);
    assert(items.len()*width<=MAX_METADATA_MUTATIONS*width) by(nonlinear_arith)
        requires items.len()<=MAX_METADATA_MUTATIONS, width>=0,
    { }
    assert(ends.last()==ends[items.len() as int]);
}

proof fn bounded_frame_prefix(ends:Seq<int>,i:int,width:int)
    requires 0<=i<ends.len(), ends[0]==2,
        forall|j:int| 0<=j<i ==> #[trigger] ends[j+1]<=ends[j]+width,
    ensures ends[i]<=2+i*width,
    decreases i,
{
    if i>0 {
        bounded_frame_prefix(ends,i-1,width);
        assert(ends[i]==ends[(i-1)+1]);
        assert(i*width==(i-1)*width+width) by(nonlinear_arith);
    }
}

pub(super) fn read_count(bytes:&[u8],cursor:&mut usize) -> (out:Result<u16,ReadError>)
    ensures out.is_ok()==(*old(cursor) as int+2<=bytes.len()),
        out matches Ok(value) ==> *final(cursor)<=bytes.len()
        && *final(cursor) as int==*old(cursor) as int+2
        && value==vstd::bytes::spec_u16_from_le_bytes(bytes@.subrange(*old(cursor) as int,*final(cursor) as int)),
        out.is_err() ==> *final(cursor)==*old(cursor),
{
    Ok(u16::from_le_bytes(storage_fields::fixed::<2>(bytes,cursor)?))
}

pub(super) enum NameError { Length(ReadError), Bytes(ReadError) }

pub(super) open spec fn name_fits(bytes:Seq<u8>,at:int) -> bool {
    let length=vstd::bytes::spec_u16_from_le_bytes(bytes.subrange(at,at+2));
    &&& 0<=at && at+2<=bytes.len()
    &&& at+2+length<=bytes.len()
}

/// Read the declared name length and the exact following byte interval.
pub(super) fn read_name<'a>(bytes:&'a [u8],cursor:&mut usize) -> (out:Result<&'a [u8],NameError>)
    ensures out.is_ok()==name_fits(bytes@,*old(cursor) as int),
        out matches Ok(name) ==> {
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
            + vstd::bytes::spec_u16_to_le_bytes(name.len() as u16)+name@,
{
    let Ok(length)=u16::try_from(name.len()) else { return None; };
    let encoded=vstd::bytes::u16_to_le_bytes(length);
    output.extend_from_slice(&encoded);
    output.extend_from_slice(name);
    assert(output@ =~= old(output)@+vstd::bytes::spec_u16_to_le_bytes(length)+name@);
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

/// The tag and both length-prefixed names fit in the retained image.
pub(super) open spec fn framed_move(bytes:Seq<u8>,at:int,kind:u8,first:Seq<u8>,second:Seq<u8>) -> bool {
    let destination=at+3+first.len();
    &&& storage_fields::at(bytes,at,seq![kind])
    &&& name_fits(bytes,at+1) && name_fits(bytes,destination)
    &&& first.len()==vstd::bytes::spec_u16_from_le_bytes(bytes.subrange(at+1,at+3))
    &&& second.len()==vstd::bytes::spec_u16_from_le_bytes(bytes.subrange(destination,destination+2))
    &&& storage_fields::at(bytes,at+3,first)
    &&& storage_fields::at(bytes,destination+2,second)
}

pub(super) open spec fn accepts_name<'a,K,E,D:Fn(&'a [u8])->Result<K,E>>(name:Seq<u8>,decode:D) -> bool {
    forall|slice:&'a [u8],out:Result<K,E>| #[trigger] decode.ensures((slice,),out)
        && slice@==name ==> out.is_ok()
}

pub(super) open spec fn decoded_move_at<'a,K,E,D:Fn(&'a [u8])->Result<K,E>>(
    bytes:Seq<u8>,at:int,end:int,entry:&DecodedMove<'a,K>,decode:D,
) -> bool {
    let first=entry.source_bytes@;
    let second=entry.destination_bytes@;
    &&& storage_fields::at(bytes,at,seq![entry.kind])
    &&& decode.ensures((first,),Ok(entry.source))
    &&& decode.ensures((second,),Ok(entry.destination))
    &&& first.len()==vstd::bytes::spec_u16_from_le_bytes(bytes.subrange(at+1,at+3))
    &&& storage_fields::at(bytes,at+3,first@)
    &&& second.len()==vstd::bytes::spec_u16_from_le_bytes(
        bytes.subrange(at+3+first.len(),at+5+first.len()))
    &&& storage_fields::at(bytes,at+5+first.len(),second@)
    &&& end==at+5+first.len()+second.len()
}

/// Read and decode both keys in wire order, keeping the operation tag exact.
pub(super) fn read_move<'a,K,E,D>(bytes:&'a [u8],cursor:&mut usize,decode:D)
    -> (out:Result<DecodedMove<'a,K>,MoveReadError<E>>)
    where D:Fn(&'a [u8])->Result<K,E>,
    requires forall|name:&'a [u8]| #[trigger] decode.requires((name,)),
    ensures out matches Ok(entry) ==> decoded_move_at(bytes@,*old(cursor) as int,*final(cursor) as int,&entry,decode),
        forall|kind:u8,first:Seq<u8>,second:Seq<u8>|
            #[trigger] framed_move(bytes@,*old(cursor) as int,kind,first,second)
            && accepts_name(first,decode) && accepts_name(second,decode) ==>
                (out matches Ok(entry) && entry.kind==kind
                    && (entry.source_bytes@)@==first && (entry.destination_bytes@)@==second
                    && *final(cursor) as int==*old(cursor) as int+5+first.len()+second.len()),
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
    let source_result=decode(first);
    assert(decode.ensures((first,),source_result));
    let source=match source_result {
        Ok(key)=>key, Err(error)=>return Err(MoveReadError::Decode(error)),
    };
    let ghost after_first=*cursor as int;
    let second=match read_name(bytes,cursor) {
        Ok(name)=>name, Err(error)=>return Err(MoveReadError::Name(error)),
    };
    let destination_result=decode(second);
    assert(decode.ensures((second,),destination_result));
    let destination=match destination_result {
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

pub(super) enum TransactionReadError<E> {
    Count(ReadError), CountBound, Move(MoveReadError<E>), Construct(E), Trailing,
}

pub(super) open spec fn move_at<'a,T,K,E,D,C>(
    bytes:Seq<u8>,start:int,end:int,item:T,decode:D,construct:C,
) -> bool
    where D:Fn(&'a [u8])->Result<K,E>, C:Fn(u8,K,K)->Result<T,E>,
{
    &&& start+5<=end
    &&& exists|entry:DecodedMove<'a,K>|
        #[trigger] decoded_move_at(bytes,start,end,&entry,decode)
        && #[trigger] construct.ensures((entry.kind,entry.source,entry.destination),Ok(item))
}

pub(super) open spec fn move_list<'a,T,K,E,D,C>(
    bytes:Seq<u8>,result:Seq<T>,ends:Seq<usize>,decode:D,construct:C,
) -> bool
    where D:Fn(&'a [u8])->Result<K,E>, C:Fn(u8,K,K)->Result<T,E>,
{
    &&& ends.len()==result.len()+1 && ends[0]==2
    &&& forall|i:int| 0<=i<result.len() ==>
        #[trigger] move_at(bytes,ends[i] as int,ends[i+1] as int,result[i],decode,construct)
}

pub(super) open spec fn accepts_kind<T,K,E,C:Fn(u8,K,K)->Result<T,E>>(kind:u8,construct:C) -> bool {
    forall|source:K,destination:K,out:Result<T,E>|
        #[trigger] construct.ensures((kind,source,destination),out) ==> out.is_ok()
}

pub(super) open spec fn readable_move<'a,T,K,E,D,C>(
    bytes:Seq<u8>,start:int,end:int,decode:D,construct:C,
) -> bool
    where D:Fn(&'a [u8])->Result<K,E>, C:Fn(u8,K,K)->Result<T,E>,
{
    exists|kind:u8,first:Seq<u8>,second:Seq<u8>|
        #[trigger] framed_move(bytes,start,kind,first,second)
        && accepts_name(first,decode) && accepts_name(second,decode)
        && accepts_kind(kind,construct) && end==start+5+first.len()+second.len()
}

pub(super) open spec fn readable_transaction<'a,T,K,E,D,C>(
    bytes:Seq<u8>,max_count:usize,ends:Seq<int>,decode:D,construct:C,
) -> bool
    where D:Fn(&'a [u8])->Result<K,E>, C:Fn(u8,K,K)->Result<T,E>,
{
    &&& bytes.len()>=2 && ends[0]==2 && ends.last()==bytes.len()
    &&& 0<ends.len()-1<=max_count
    &&& ends.len()-1==vstd::bytes::spec_u16_from_le_bytes(bytes.take(2))
    &&& forall|i:int| 0<=i<ends.len()-1 ==>
        #[trigger] readable_move(bytes,ends[i],ends[i+1],decode,construct)
}

/// Decode the count and construct exactly that many moves, with no suffix.
pub(super) fn read_transaction<'a,T,K,E,D,C>(
    bytes:&'a [u8],max_count:usize,decode:D,construct:C,
) -> (out:Result<Vec<T>,TransactionReadError<E>>)
    where D:Fn(&'a [u8])->Result<K,E>, C:Fn(u8,K,K)->Result<T,E>,
    requires forall|name:&'a [u8]| #[trigger] decode.requires((name,)),
        forall|kind:u8,source:K,destination:K| #[trigger] construct.requires((kind,source,destination)),
    ensures (exists|ends:Seq<int>| #[trigger] readable_transaction(bytes@,max_count,ends,&decode,construct))
            ==> out.is_ok(),
        out matches Ok(result) ==> {
        &&& bytes.len()>=2
        &&& 0<result.len()<=max_count
        &&& result.len()==vstd::bytes::spec_u16_from_le_bytes(bytes@.take(2))
        &&& exists|ends:Seq<usize>| #[trigger] move_list(bytes@,result@,ends,&decode,construct)
            && ends.last()==bytes.len()
    },
{
    let ghost complete=exists|ends:Seq<int>| #[trigger] readable_transaction(bytes@,max_count,ends,&decode,construct);
    let ghost expected=if complete {
        choose|ends:Seq<int>| #[trigger] readable_transaction(bytes@,max_count,ends,&decode,construct)
    } else { Seq::<int>::empty() };
    let mut cursor=0usize;
    let count=match read_count(bytes,&mut cursor) {
        Ok(count)=>usize::from(count), Err(error)=>return Err(TransactionReadError::Count(error)),
    };
    if count==0 || count>max_count {
        return Err(TransactionReadError::CountBound);
    }
    assert(bytes@.take(2) =~= bytes@.subrange(0,2));
    let mut result=Vec::with_capacity(count);
    let ghost mut ends=seq![2usize];
    let mut parsed=0usize;
    while parsed<count
        invariant 2<=cursor<=bytes.len(), result.len()==parsed, parsed<=count, 0<count<=max_count,
            count==vstd::bytes::spec_u16_from_le_bytes(bytes@.take(2)),
            move_list(bytes@,result@,ends,&decode,construct), ends.last()==cursor,
            complete==(exists|witness:Seq<int>| #[trigger] readable_transaction(bytes@,max_count,witness,&decode,construct)),
            complete ==> readable_transaction(bytes@,max_count,expected,&decode,construct)
                && expected.len()==count+1 && expected[parsed as int]==cursor,
            forall|name:&'a [u8]| #[trigger] decode.requires((name,)),
            forall|kind:u8,source:K,destination:K| #[trigger] construct.requires((kind,source,destination)),
        decreases count-result.len(),
    {
        let ghost start=cursor;
        let ghost next=if complete { expected[parsed as int+1] } else { 0 };
        let ghost (planned_kind,planned_first,planned_second)=if complete {
            assert(readable_move(bytes@,start as int,next,&decode,construct));
            choose|kind:u8,first:Seq<u8>,second:Seq<u8>|
                #[trigger] framed_move(bytes@,start as int,kind,first,second)
                && accepts_name(first,&decode) && accepts_name(second,&decode)
                && accepts_kind(kind,construct) && next==start+5+first.len()+second.len()
        } else { (0u8,Seq::<u8>::empty(),Seq::<u8>::empty()) };
        let read=read_move(bytes,&mut cursor,&decode);
        proof {
            if complete {
                assert(framed_move(bytes@,start as int,planned_kind,planned_first,planned_second));
                assert(read matches Ok(entry) && entry.kind==planned_kind && cursor as int==next);
            }
        }
        let entry=match read {
            Ok(entry)=>entry, Err(error)=>return Err(TransactionReadError::Move(error)),
        };
        let ghost selected=entry;
        let ghost kind=entry.kind;
        let ghost source=entry.source;
        let ghost destination=entry.destination;
        let built=construct(entry.kind,entry.source,entry.destination);
        assert(construct.ensures((kind,source,destination),built));
        proof {
            if complete {
                assert(accepts_kind(kind,construct));
                assert(built.is_ok());
            }
        }
        let item=match built {
            Ok(item)=>item, Err(error)=>return Err(TransactionReadError::Construct(error)),
        };
        assert(construct.ensures((kind,source,destination),Ok(item)));
        let ghost previous=result@;
        result.push(item);
        proof {
            let old_ends=ends;
            ends=ends.push(cursor);
            assert forall|i:int| 0<=i<result@.len() implies
                #[trigger] move_at(bytes@,ends[i] as int,ends[i+1] as int,result@[i],&decode,construct) by {
                if i<previous.len() {
                    assert(ends[i]==old_ends[i] && ends[i+1]==old_ends[i+1]);
                    assert(result@[i]==previous[i]);
                } else {
                    assert(ends[i]==start && ends[i+1]==cursor);
                    assert(result@[i]==item);
                    assert(decoded_move_at(bytes@, start as int, cursor as int, &selected, &decode));
                    assert(construct.ensures((selected.kind,selected.source,selected.destination),Ok(item)));
                }
            }
        }
        parsed=parsed.saturating_add(1);
    }
    if cursor!=bytes.len() {
        return Err(TransactionReadError::Trailing);
    }
    assert(move_list(bytes@,result@,ends,&decode,construct));
    Ok(result)
}

/// Emit precisely a move tag followed by the source and destination names.
pub(super) fn append_move(output:&mut Vec<u8>,entry:&MoveBytes<'_>) -> (out:Option<()>)
    ensures out.is_some()==(entry.source.len()<=u16::MAX && entry.destination.len()<=u16::MAX),
        out.is_some() ==> final(output)@==old(output)@+seq![entry.kind]
            + vstd::bytes::spec_u16_to_le_bytes(entry.source.len() as u16)+entry.source@
            + vstd::bytes::spec_u16_to_le_bytes(entry.destination.len() as u16)+entry.destination@,
{
    output.push(entry.kind);
    append_name(output,entry.source)?;
    append_name(output,entry.destination)?;
    assert(output@ =~= old(output)@+seq![entry.kind]
        + vstd::bytes::spec_u16_to_le_bytes(entry.source.len() as u16)+entry.source@
        + vstd::bytes::spec_u16_to_le_bytes(entry.destination.len() as u16)+entry.destination@);
    Some(())
}

pub(super) enum TransactionWriteError { Count, Name }

pub(super) open spec fn move_encoding(entry:&MoveBytes<'_>) -> Seq<u8> {
    seq![entry.kind]
        + vstd::bytes::spec_u16_to_le_bytes(entry.source.len() as u16)+entry.source@
        + vstd::bytes::spec_u16_to_le_bytes(entry.destination.len() as u16)+entry.destination@
}

/// A successful read at the writer's starting offset consumes exactly the
/// written frame, and hands the key decoder the original two name byte slices.
proof fn move_wire_agrees<'a,K,E,D:Fn(&'a [u8])->Result<K,E>>(
    bytes:Seq<u8>,start:int,end:int,written:&MoveBytes<'_>,read:&DecodedMove<'a,K>,decode:D,
)
    requires written.source.len()<=u16::MAX && written.destination.len()<=u16::MAX,
        storage_fields::at(bytes,start,move_encoding(written)),
        decoded_move_at(bytes,start,end,read,decode),
    ensures read.kind==written.kind,
        (read.source_bytes@)@==written.source@ && (read.destination_bytes@)@==written.destination@,
        end==start+move_encoding(written).len(),
{
    use vstd::bytes::*;
    lemma_auto_spec_u16_to_from_le_bytes();
    let wire=move_encoding(written);
    let first=written.source.len() as int;
    let second=written.destination.len() as int;
    storage_fields::subfield(bytes,start,wire,0,1);
    assert(wire.subrange(0,1) =~= seq![written.kind]);
    assert(seq![read.kind]==seq![written.kind]);
    assert(seq![read.kind][0]==seq![written.kind][0]);
    assert(read.kind==written.kind);
    storage_fields::subfield(bytes,start,wire,1,2);
    assert(wire.subrange(1,3) =~= spec_u16_to_le_bytes(first as u16));
    assert(read.source_bytes@.len()==first);
    storage_fields::subfield(bytes,start,wire,3,first);
    assert(wire.subrange(3,3+first) =~= written.source@);
    storage_fields::subfield(bytes,start,wire,3+first,2);
    assert(wire.subrange(3+first,5+first) =~= spec_u16_to_le_bytes(second as u16));
    assert(read.destination_bytes@.len()==second);
    storage_fields::subfield(bytes,start,wire,5+first,second);
    assert(wire.subrange(5+first,5+first+second) =~= written.destination@);
}

/// Every emitted move frame supplies both exact name fields to a reader.
proof fn emitted_move_is_framed(bytes:Seq<u8>,start:int,entry:&MoveBytes<'_>)
    requires entry.source.len()<=u16::MAX && entry.destination.len()<=u16::MAX,
        storage_fields::at(bytes,start,move_encoding(entry)),
    ensures framed_move(bytes,start,entry.kind,entry.source@,entry.destination@),
{
    use vstd::bytes::*;
    lemma_auto_spec_u16_to_from_le_bytes();
    let wire=move_encoding(entry);
    let first=entry.source.len() as int;
    let second=entry.destination.len() as int;
    storage_fields::subfield(bytes,start,wire,0,1);
    storage_fields::subfield(bytes,start,wire,1,2);
    storage_fields::subfield(bytes,start,wire,3,first);
    storage_fields::subfield(bytes,start,wire,3+first,2);
    storage_fields::subfield(bytes,start,wire,5+first,second);
    assert(wire.subrange(0,1) =~= seq![entry.kind]);
    assert(wire.subrange(1,3) =~= spec_u16_to_le_bytes(first as u16));
    assert(wire.subrange(3,3+first) =~= entry.source@);
    assert(wire.subrange(3+first,5+first) =~= spec_u16_to_le_bytes(second as u16));
    assert(wire.subrange(5+first,5+first+second) =~= entry.destination@);
}

/// An injective key projection and a byte-preserving successful decode
/// suffice to recover the original typed key from its emitted bytes.
proof fn decoded_key_agrees<'a,K,E,D,P>(
    original:&K,recovered:&K,bytes:&'a [u8],decode:D,project:P,
)
    where D:Fn(&'a [u8])->Result<K,E>, P:for<'k> Fn(&'k K)->&'k [u8],
    requires decode.ensures((bytes,),Ok(*recovered)),
        exists|encoded:&[u8]| #[trigger] project.ensures((original,),encoded) && encoded@==bytes@,
        forall|key:&K,name:&'a [u8]| #[trigger] decode.ensures((name,),Ok(*key))
            ==> exists|encoded:&[u8]| #[trigger] project.ensures((key,),encoded) && encoded@==name@,
        forall|left:&K,right:&K,l:&[u8],r:&[u8]|
            #[trigger] project.ensures((left,),l) && #[trigger] project.ensures((right,),r)
            && l@==r@ ==> *left==*right,
    ensures *recovered==*original,
{
    let encoded=choose|encoded:&[u8]| #[trigger] project.ensures((original,),encoded) && encoded@==bytes@;
    assert(decode.ensures((bytes,),Ok(*recovered)));
    let observed=choose|observed:&[u8]| #[trigger] project.ensures((recovered,),observed) && observed@==bytes@;
    assert(project.ensures((original,),encoded) && project.ensures((recovered,),observed));
}

pub(super) open spec fn encoded_entry<'a,T,D:Fn(&'a T)->MoveBytes<'a>>(
    item:&'a T,bytes:Seq<u8>,start:int,end:int,describe:D,
) -> bool {
    exists|entry:MoveBytes<'a>| #[trigger] describe.ensures((item,),entry)
        && entry.source.len()<=u16::MAX && entry.destination.len()<=u16::MAX
        && end==start+move_encoding(&entry).len()
        && storage_fields::at(bytes,start,move_encoding(&entry))
}

pub(super) open spec fn encoding_trace<'a,T:'a,D:Fn(&'a T)->MoveBytes<'a>>(
    entries:Seq<T>,bytes:Seq<u8>,ends:Seq<int>,describe:D,
) -> bool {
    &&& ends.len()>0 && ends[0]==2 && ends.len()<=entries.len()+1
    &&& ends.last()==bytes.len()
    &&& storage_fields::at(bytes,0,vstd::bytes::spec_u16_to_le_bytes(entries.len() as u16))
    &&& forall|i:int| 0<=i<ends.len()-1 ==>
        #[trigger] encoded_entry(&entries[i],bytes,ends[i],ends[i+1],describe)
}

/// A complete writer trace supplies a read plan when the two typed
/// boundaries accept the keys and operation tag of every emitted move.
proof fn emitted_transaction_is_readable<'a,'b,T:'a,K,E,W,D,C>(
    entries:Seq<T>,bytes:Seq<u8>,ends:Seq<int>,max_count:usize,describe:W,decode:D,construct:C,
)
    where W:Fn(&'a T)->MoveBytes<'a>, D:Fn(&'b [u8])->Result<K,E>,
        C:Fn(u8,K,K)->Result<T,E>,
    requires encoding_trace(entries,bytes,ends,describe), ends.len()==entries.len()+1,
        0<entries.len()<=max_count, entries.len()<=u16::MAX,
        forall|item:&'a T,entry:MoveBytes<'a>|
            (exists|i:int| 0<=i<entries.len() && entries[i]==*item)
            && #[trigger] describe.ensures((item,),entry)
            ==> accepts_name(entry.source@,decode) && accepts_name(entry.destination@,decode)
                && accepts_kind(entry.kind,construct),
    ensures readable_transaction(bytes,max_count,ends,decode,construct),
{
    use vstd::bytes::*;
    lemma_auto_spec_u16_to_from_le_bytes();
    assert(bytes.take(2) =~= bytes.subrange(0,2));
    assert forall|i:int| 0<=i<ends.len()-1 implies
        #[trigger] readable_move(bytes,ends[i],ends[i+1],decode,construct) by {
        assert(encoded_entry(&entries[i],bytes,ends[i],ends[i+1],describe));
        let wire=choose|entry:MoveBytes<'a>| #[trigger] describe.ensures((&entries[i],),entry)
            && entry.source.len()<=u16::MAX && entry.destination.len()<=u16::MAX
            && ends[i+1]==ends[i]+move_encoding(&entry).len()
            && storage_fields::at(bytes,ends[i],move_encoding(&entry));
        emitted_move_is_framed(bytes,ends[i],&wire);
        assert(describe.ensures((&entries[i],),wire));
        assert(move_encoding(&wire).len()==5+wire.source.len()+wire.destination.len());
        assert(exists|kind:u8,first:Seq<u8>,second:Seq<u8>|
            #[trigger] framed_move(bytes,ends[i],kind,first,second)
            && accepts_name(first,decode) && accepts_name(second,decode)
            && accepts_kind(kind,construct) && ends[i+1]==ends[i]+5+first.len()+second.len());
    }
}

/// Exercise the production reader against a complete writer trace.
#[cfg(verus_keep_ghost)]
fn read_emitted_transaction<'a,'b,T:'a,K,E,W,D,C,V>(
    bytes:&'b [u8],entries:Ghost<Seq<T>>,ends:Ghost<Seq<int>>,max_count:usize,
    describe:W,decode:D,construct:C,view:Ghost<spec_fn(T)->V>,
) -> (out:Result<Vec<T>,TransactionReadError<E>>)
    where W:Fn(&'a T)->MoveBytes<'a>, D:Fn(&'b [u8])->Result<K,E>,
        C:Fn(u8,K,K)->Result<T,E>,
    requires encoding_trace(entries@,bytes@,ends@,describe), ends@.len()==entries@.len()+1,
        0<entries@.len()<=max_count, entries@.len()<=u16::MAX,
        forall|name:&'b [u8]| #[trigger] decode.requires((name,)),
        forall|kind:u8,source:K,destination:K| #[trigger] construct.requires((kind,source,destination)),
        forall|item:&'a T,entry:MoveBytes<'a>|
            (exists|i:int| 0<=i<entries@.len() && entries@[i]==*item)
            && #[trigger] describe.ensures((item,),entry)
            ==> accepts_name(entry.source@,&decode) && accepts_name(entry.destination@,&decode)
                && accepts_kind(entry.kind,construct),
        forall|item:&'a T,wire:MoveBytes<'a>,entry:DecodedMove<'b,K>,result:T|
            #[trigger] describe.ensures((item,),wire)
            && #[trigger] construct.ensures((entry.kind,entry.source,entry.destination),Ok(result))
            && decode.ensures((entry.source_bytes@,),Ok(entry.source))
            && decode.ensures((entry.destination_bytes@,),Ok(entry.destination))
            && entry.kind==wire.kind && (entry.source_bytes@)@==wire.source@
            && (entry.destination_bytes@)@==wire.destination@ ==> view@(result)==view@(*item),
    ensures out matches Ok(recovered) && recovered@.map_values(view@)==entries@.map_values(view@),
{
    proof {
        emitted_transaction_is_readable(entries@,bytes@,ends@,max_count,describe,&decode,construct);
        assert(exists|e:Seq<int>| #[trigger] readable_transaction(bytes@,max_count,e,&decode,construct));
        vstd::bytes::lemma_auto_spec_u16_to_from_le_bytes();
        assert(bytes@.take(2) =~= bytes@.subrange(0,2));
    }
    let out=read_transaction(bytes,max_count,decode,construct);
    proof {
        assert(out.is_ok());
        if let Ok(recovered)=&out {
            let read=choose|read:Seq<usize>| #[trigger]
                move_list(bytes@,recovered@,read,&decode,construct) && read.last()==bytes.len();
            transaction_round_trip(bytes@,entries@,ends@,recovered@,read,describe,&decode,construct,view@);
        }
    }
    out
}

proof fn preserve_move_view(
    item:&VolumeMetadataMutation,wire:MoveBytes<'_>,entry:DecodedMove<'_,VolumeRegion>,result:VolumeMetadataMutation,
)
    requires
            #[trigger] describe_move.ensures((item,),wire)
            && #[trigger] construct_move.ensures((entry.kind,entry.source,entry.destination),Ok(result))
            && decode_key.ensures((entry.source_bytes@,),Ok(entry.source))
            && decode_key.ensures((entry.destination_bytes@,),Ok(entry.destination))
            && entry.kind==wire.kind && (entry.source_bytes@)@==wire.source@
            && (entry.destination_bytes@)@==wire.destination@,
    ensures move_view(result)==move_view(*item),
{
    let (_,source,destination)=item.fields_spec();
    region_key::journal_name_injective(source,&entry.source);
    region_key::journal_name_injective(destination,&entry.destination);
}

/// Match recovery's existing decode trace to the original writer trace.
#[cfg(verus_keep_ghost)]
pub(super) proof fn recovered_metadata_matches_writer(
    original:Seq<VolumeMetadataMutation>,bytes:Seq<u8>,written:Seq<int>,
    recovered:Seq<VolumeMetadataMutation>,read:Seq<usize>,
)
    requires
        encoding_trace(original,bytes,written,describe_move),
        written.len()==original.len()+1, original.len()<=u16::MAX,
        move_list(bytes,recovered,read,&decode_key,construct_move),
        recovered.len()==vstd::bytes::spec_u16_from_le_bytes(bytes.take(2)),
    ensures recovered.map_values(|item:VolumeMetadataMutation| move_view(item))
        ==original.map_values(|item:VolumeMetadataMutation| move_view(item)),
{
    vstd::bytes::lemma_auto_spec_u16_to_from_le_bytes();
    assert(bytes.take(2) =~= bytes.subrange(0,2));
    assert forall|item:&VolumeMetadataMutation,wire:MoveBytes<'_>,entry:DecodedMove<'_,VolumeRegion>,result:VolumeMetadataMutation|
        #[trigger] describe_move.ensures((item,),wire)
        && #[trigger] construct_move.ensures((entry.kind,entry.source,entry.destination),Ok(result))
        && decode_key.ensures((entry.source_bytes@,),Ok(entry.source))
        && decode_key.ensures((entry.destination_bytes@,),Ok(entry.destination))
        && entry.kind==wire.kind && (entry.source_bytes@)@==wire.source@
        && (entry.destination_bytes@)@==wire.destination@ implies move_view(result)==move_view(*item) by {
        preserve_move_view(item,wire,entry,result);
    }
    transaction_round_trip(
        bytes,original,written,recovered,read,describe_move,&decode_key,construct_move,
        |item:VolumeMetadataMutation| move_view(item),
    );
}

/// Compose the native codec with a trace from the production writer.
#[cfg(verus_keep_ghost)]
fn read_emitted_metadata<'a>(
    bytes:&[u8],entries:Ghost<Seq<VolumeMetadataMutation>>,ends:Ghost<Seq<int>>,max_count:usize,
) -> (out:Result<Vec<VolumeMetadataMutation>,TransactionReadError<MetadataFieldError>>)
    requires encoding_trace(entries@,bytes@,ends@,describe_move), ends@.len()==entries@.len()+1,
        0<entries@.len()<=max_count, entries@.len()<=u16::MAX,
        forall|i:int| 0<=i<entries@.len() ==> #[trigger] portable_move(entries@[i]),
    ensures out matches Ok(recovered)
        && recovered@.map_values(|item:VolumeMetadataMutation| move_view(item))
            ==entries@.map_values(|item:VolumeMetadataMutation| move_view(item)),
{
    proof {
        assert forall|item:&'a VolumeMetadataMutation,entry:MoveBytes<'a>|
            (exists|i:int| 0<=i<entries@.len() && entries@[i]==*item)
            && #[trigger] describe_move.ensures((item,),entry) implies
            accepts_name(entry.source@,decode_key) && accepts_name(entry.destination@,decode_key)
                && accepts_kind(entry.kind,construct_move) by {
            let i=choose|i:int| 0<=i<entries@.len() && entries@[i]==*item;
            assert(portable_move(entries@[i]));
            let (kind,source,destination)=item.fields_spec();
            source.portable_wire();
            destination.portable_wire();
            vstd::utf8::encode_utf8_valid_utf8(source.name());
            vstd::utf8::encode_utf8_valid_utf8(destination.name());
            assert(kind==1 || kind==2);
        }
        assert forall|item:&'a VolumeMetadataMutation,wire:MoveBytes<'a>,entry:DecodedMove<'_,VolumeRegion>,result:VolumeMetadataMutation|
            #[trigger] describe_move.ensures((item,),wire)
            && #[trigger] construct_move.ensures((entry.kind,entry.source,entry.destination),Ok(result))
            && decode_key.ensures((entry.source_bytes@,),Ok(entry.source))
            && decode_key.ensures((entry.destination_bytes@,),Ok(entry.destination))
            && entry.kind==wire.kind && (entry.source_bytes@)@==wire.source@
            && (entry.destination_bytes@)@==wire.destination@ implies move_view(result)==move_view(*item) by {
            preserve_move_view(item,wire,entry,result);
        }
    }
    let ghost view:spec_fn(VolumeMetadataMutation)->(u8,Seq<char>,Seq<char>)=|item| move_view(item);
    let view_arg:Ghost<spec_fn(VolumeMetadataMutation)->(u8,Seq<char>,Seq<char>)>=Ghost(view);
    read_emitted_transaction(bytes,entries,ends,max_count,describe_move,decode_key,construct_move,view_arg)
}

/// Connect the bytes returned by the actual writer to the typed reader.
#[cfg(verus_keep_ghost)]
fn metadata_round_trip(items:&[VolumeMetadataMutation])
    -> (out:Option<Vec<VolumeMetadataMutation>>)
    requires 0<items.len()<=MAX_METADATA_MUTATIONS,
        forall|i:int| 0<=i<items.len() ==> #[trigger] portable_move(items@[i]),
    ensures out matches Some(recovered) &&
        recovered@.map_values(|item:VolumeMetadataMutation| move_view(item))
            ==items@.map_values(|item:VolumeMetadataMutation| move_view(item)),
{
    let Ok((bytes,ends))=write_metadata(items) else { return None; };
    if !metadata_payload_fits(bytes.len() as u64) { return None; }
    match read_emitted_metadata(&bytes,Ghost(items@),ends,MAX_METADATA_MUTATIONS) {
        Ok(recovered)=>Some(recovered),
        Err(_)=>{ assert(false); None },
    }
}

/// Matching successful writer and reader traces recover every original
/// typed entry if decoding the written fields reconstructs that entry.
proof fn transaction_round_trip<'a,'b,T:'a,K,E,W,D,C,V>(
    bytes:Seq<u8>,original:Seq<T>,written:Seq<int>,recovered:Seq<T>,read:Seq<usize>,
    describe:W,decode:D,construct:C,view:spec_fn(T)->V,
)
    where W:Fn(&'a T)->MoveBytes<'a>, D:Fn(&'b [u8])->Result<K,E>,
        C:Fn(u8,K,K)->Result<T,E>,
    requires encoding_trace(original,bytes,written,describe),
        written.len()==original.len()+1,
        move_list(bytes,recovered,read,decode,construct),
        recovered.len()==original.len(),
        forall|item:&'a T,wire:MoveBytes<'a>,entry:DecodedMove<'b,K>,result:T|
            #[trigger] describe.ensures((item,),wire)
            && #[trigger] construct.ensures((entry.kind,entry.source,entry.destination),Ok(result))
            && decode.ensures((entry.source_bytes@,),Ok(entry.source))
            && decode.ensures((entry.destination_bytes@,),Ok(entry.destination))
            && entry.kind==wire.kind && (entry.source_bytes@)@==wire.source@
            && (entry.destination_bytes@)@==wire.destination@
            ==> view(result)==view(*item),
    ensures recovered.map_values(view)==original.map_values(view),
        forall|i:int| 0<=i<written.len() ==> #[trigger] written[i]==read[i] as int,
{
    assert forall|i:int| 0<=i<written.len() implies #[trigger] written[i]==read[i] as int by {
        matching_transaction_entry(bytes,original,written,recovered,read,describe,decode,construct,view,i);
    }
    assert forall|i:int| 0<=i<original.len() implies #[trigger] view(original[i])==view(recovered[i]) by {
        matching_transaction_entry(bytes,original,written,recovered,read,describe,decode,construct,view,i+1);
    }
    assert(recovered.map_values(view) =~= original.map_values(view));
}

proof fn matching_transaction_entry<'a,'b,T:'a,K,E,W,D,C,V>(
    bytes:Seq<u8>,original:Seq<T>,written:Seq<int>,recovered:Seq<T>,read:Seq<usize>,
    describe:W,decode:D,construct:C,view:spec_fn(T)->V,index:int,
)
    where W:Fn(&'a T)->MoveBytes<'a>, D:Fn(&'b [u8])->Result<K,E>,
        C:Fn(u8,K,K)->Result<T,E>,
    requires encoding_trace(original,bytes,written,describe),
        written.len()==original.len()+1,
        move_list(bytes,recovered,read,decode,construct),
        recovered.len()==original.len(),
        0<=index<written.len(),
        forall|item:&'a T,wire:MoveBytes<'a>,entry:DecodedMove<'b,K>,result:T|
            #[trigger] describe.ensures((item,),wire)
            && #[trigger] construct.ensures((entry.kind,entry.source,entry.destination),Ok(result))
            && decode.ensures((entry.source_bytes@,),Ok(entry.source))
            && decode.ensures((entry.destination_bytes@,),Ok(entry.destination))
            && entry.kind==wire.kind && (entry.source_bytes@)@==wire.source@
            && (entry.destination_bytes@)@==wire.destination@
            ==> view(result)==view(*item),
    ensures written[index]==read[index] as int,
        index>0 ==> view(original[index-1])==view(recovered[index-1]),
    decreases index,
{
    if index>0 {
        let i=index-1;
        matching_transaction_entry(bytes,original,written,recovered,read,describe,decode,construct,view,i);
        assert(i+1==index);
        assert(encoded_entry(&original[i],bytes,written[i],written[i+1],describe));
        let wire=choose|wire:MoveBytes<'a>| #[trigger] describe.ensures((&original[i],),wire)
            && wire.source.len()<=u16::MAX && wire.destination.len()<=u16::MAX
            && written[index]==written[i]+move_encoding(&wire).len()
            && storage_fields::at(bytes,written[i],move_encoding(&wire));
        assert(move_at(bytes,read[i] as int,read[i+1] as int,recovered[i],decode,construct));
        let entry=choose|entry:DecodedMove<'b,K>|
            #[trigger] decoded_move_at(bytes,read[i] as int,read[index] as int,&entry,decode)
            && #[trigger] construct.ensures((entry.kind,entry.source,entry.destination),Ok(recovered[i]));
        move_wire_agrees(bytes,written[i],read[index] as int,&wire,&entry,decode);
        assert(describe.ensures((&original[i],),wire));
        assert(construct.ensures((entry.kind,entry.source,entry.destination),Ok(recovered[i])));
        assert(decode.ensures((entry.source_bytes@,),Ok(entry.source)));
        assert(decode.ensures((entry.destination_bytes@,),Ok(entry.destination)));
        assert(view(recovered[i])==view(original[i]));
    }
}

/// Write the count and the complete ordered list of move frames.
pub(super) fn write_transaction<'a,T,D>(entries:&'a [T],describe:D)
    -> (out:Result<(Vec<u8>,Ghost<Seq<int>>),TransactionWriteError>)
    where D:Fn(&'a T)->MoveBytes<'a>,
    requires forall|item:&'a T| #[trigger] describe.requires((item,)),
    ensures entries.len()<=u16::MAX
        && (forall|i:int,entry:MoveBytes<'a>| 0<=i<entries.len()
            && #[trigger] describe.ensures((&entries@[i],),entry) ==>
                entry.source.len()<=u16::MAX && entry.destination.len()<=u16::MAX) ==> out.is_ok(),
        out matches Ok((bytes,ends)) ==> entries.len()<=u16::MAX
        && encoding_trace(entries@,bytes@,ends@,describe)
        && ends@.len()==entries.len()+1,
{
    let Ok(count)=u16::try_from(entries.len()) else { return Err(TransactionWriteError::Count); };
    assert(entries.len()<=u16::MAX && entries.len()==count);
    let encoded=vstd::bytes::u16_to_le_bytes(count);
    let mut bytes=Vec::new();
    bytes.extend_from_slice(&encoded);
    assert(bytes.len()==2);
    assert(bytes@ =~= vstd::bytes::spec_u16_to_le_bytes(entries.len() as u16));
    assert(bytes@.subrange(0,2) =~= bytes@);
    assert(storage_fields::at(bytes@,0,vstd::bytes::spec_u16_to_le_bytes(entries.len() as u16)));
    assert(bytes@.subrange(0,2)==vstd::bytes::spec_u16_to_le_bytes(entries.len() as u16));
    let ghost mut ends=seq![2int];
    assert(encoding_trace(entries@,bytes@,ends,describe));
    let mut index=0usize;
    while index<entries.len()
        invariant index<=entries.len(), entries.len()==count,
            bytes.len()>=2,
            bytes@.subrange(0,2)==vstd::bytes::spec_u16_to_le_bytes(entries.len() as u16),
            ends.len()==index+1, encoding_trace(entries@,bytes@,ends,describe),
            entries.len()<=u16::MAX,
            forall|item:&'a T| #[trigger] describe.requires((item,)),
        decreases entries.len()-index,
    {
        let entry=describe(&entries[index]);
        assert(describe.ensures((&entries@[index as int],),entry));
        let ghost prefix=bytes@;
        if append_move(&mut bytes,&entry).is_none() {
            return Err(TransactionWriteError::Name);
        }
        proof {
            let prior=ends;
            ends=ends.push(bytes.len() as int);
            assert(bytes@==prefix+move_encoding(&entry));
            assert(storage_fields::at(prefix,0,vstd::bytes::spec_u16_to_le_bytes(entries.len() as u16)));
            assert(bytes@.len()>=2);
            assert(prefix.subrange(0,2)==vstd::bytes::spec_u16_to_le_bytes(entries.len() as u16));
            assert(bytes@.subrange(0,2) =~= prefix.subrange(0,2));
            assert(storage_fields::at(bytes@,0,vstd::bytes::spec_u16_to_le_bytes(entries.len() as u16)));
            assert forall|i:int| 0<=i<ends.len()-1 implies
                #[trigger] encoded_entry(&entries@[i],bytes@,ends[i],ends[i+1],describe) by {
                if i<index {
                    assert(ends[i]==prior[i] && ends[i+1]==prior[i+1]);
                    assert(encoded_entry(&entries@[i],prefix,prior[i],prior[i+1],describe));
                    let old_entry=choose|old_entry:MoveBytes<'a>|
                        #[trigger] describe.ensures((&entries@[i],),old_entry)
                        && old_entry.source.len()<=u16::MAX && old_entry.destination.len()<=u16::MAX
                        && prior[i+1]==prior[i]+move_encoding(&old_entry).len()
                        && storage_fields::at(prefix,prior[i],move_encoding(&old_entry));
                    assert(bytes@.subrange(ends[i],ends[i+1]) =~= prefix.subrange(ends[i],ends[i+1]));
                    assert(storage_fields::at(bytes@,ends[i],move_encoding(&old_entry)));
                } else {
                    assert(ends[i]==prefix.len());
                    assert(bytes@.subrange(ends[i],ends[i+1]) =~= move_encoding(&entry));
                    assert(describe.ensures((&entries@[i],),entry));
                    assert(storage_fields::at(bytes@,ends[i],move_encoding(&entry)));
                }
            }
        }
        index=index.saturating_add(1);
    }
    assert(encoding_trace(entries@,bytes@,ends,describe));
    assert(entries.len()<=u16::MAX);
    Ok((bytes,Ghost(ends)))
}

}
