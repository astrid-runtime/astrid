//! Construct the supported System checkpoint row with the native wire writers.
use vstd::prelude::*;
use crate::{ObjectRecord,ObjectFormatVersion};
verus! {
/// This constructor does not accept a desired decoded checkpoint or watermark.
/// The row bytes come from the native watermark codec and leaf field writers.
#[verifier::spinoff_prover]
pub(crate) fn construct(version:ObjectFormatVersion,namespace:u64,sequence:u64)
    -> (out:(ObjectRecord,Vec<crate::checkpoint_entries::Row>))
    requires namespace<(1u64<<58),
    ensures out.1.len()==1,
        out.1@[0].key@==crate::hosted_mount_generation::mount_watermark_address(),
        out.1@[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes)
            && bytes.len()==16 && crate::mount_watermark_codec::decoded_mount_watermark(bytes@)==Some((namespace,sequence)),
        crate::checkpoint_leaf_record::encoded(out.0,version,out.1@),
        out.0.contents().3.len()==0,out.0.contents().2.len()==121,
        ObjectRecord::labels_ordered(out.0.contents().3),
{
    proof {vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();}
    let bytes=crate::mount_watermark_codec::encode_mount_watermark_bytes(namespace,sequence);
    assert(bytes.len()==16);
    let (ns,key)=crate::mount_watermark_codec::mount_watermark_location();
    let address=crate::encoding::composite(ns,key);
    assert(address@==crate::hosted_mount_generation::mount_watermark_address());
    let ghost data=bytes@;
    let mut payload=Vec::new();
    let mut references=Vec::new();
    let header=crate::checkpoint_branch::Header {level:0,count:1,
        totals:crate::checkpoint_totals::NodeTotals {entries:1,logical_bytes:16,quota_bytes:16+address.len() as u64}};
    let wrote=crate::checkpoint_header::append(&mut payload,crate::checkpoint_header::Kind::Leaf,header);
    assert(wrote);
    let wrote=crate::checkpoint_key_field::append(&mut payload,address.as_slice());
    assert(wrote);
    let slot=crate::checkpoint_value::ValueSlot::Inline(bytes);
    let wrote=crate::checkpoint_value::append(&mut payload,&mut references,0,&slot);
    assert(wrote is Ok);
    let rows=vec![crate::checkpoint_entries::Row {key:address,value:slot}];
    let record=match ObjectRecord::from_fields(crate::ObjectKind::KvLeaf,version,payload,references,0,crate::ObjectClass::Metadata) {
        Some(record)=>record,None=>{assert(false);vstd::pervasive::unreached()},
    };
    proof {
        reveal_with_fuel(crate::checkpoint_leaf_record::wire_prefix,2);
        reveal_with_fuel(crate::checkpoint_leaf_record::reference_prefix,2);
        reveal_with_fuel(crate::checkpoint_leaf_summary::usage,2);
        assert(rows@[0].key.len()<=u32::MAX);
        assert(record.contents().3.map(|_,reference:crate::ObjectReference|reference.fields())
            =~= crate::checkpoint_leaf_record::reference_prefix(rows@,1));
        assert(record.contents().0 is KvLeaf && record.contents().1==version.number());
        assert(record.contents().4==0 && record.contents().5 is Metadata);
        assert(record.contents().2==crate::checkpoint_header::wire(crate::checkpoint_header::Kind::Leaf,header)
            +crate::checkpoint_leaf_record::wire_prefix(rows@,1));
        assert(exists|totals:crate::checkpoint_totals::NodeTotals|
            record.contents().2==crate::checkpoint_header::wire(crate::checkpoint_header::Kind::Leaf,
                crate::checkpoint_branch::Header {level:0,count:1,totals})+crate::checkpoint_leaf_record::wire_prefix(rows@,1)
            && crate::checkpoint_leaf_summary::usage(rows@,1)==(totals.logical_bytes as nat,totals.quota_bytes as nat)
            && totals.entries==1) by {assert(header.totals.entries==1);}
    }
    (record,rows)
}
/// Decode the constructed persisted leaf with the native reader. A successful
/// watermark is derived from that reader, rather than supplied as its contract.
#[verifier::spinoff_prover]
#[verifier::rlimit(40)]
pub(crate) fn decode_written(record:ObjectRecord,version:ObjectFormatVersion,
    Ghost(source):Ghost<Seq<crate::checkpoint_entries::Row>>)
    -> (out:Vec<u8>)
    requires crate::checkpoint_leaf_record::encoded(record,version,source),source.len()==1,
        source[0].key@==crate::hosted_mount_generation::mount_watermark_address(),
        source[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes) && bytes.len()==16,
        record.contents().3.len()==0,
    ensures source[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes) && out@==bytes@,
{
    let validate=|_:&[u8]| -> (out:Result<(),()>) ensures out==Ok(()) {Ok(())};
    let bytes=record.canonical_bytes();let refs=record.references();
    let decoded=crate::checkpoint_leaf_record::read(bytes,refs,validate);
    proof {
        use crate::checkpoint_leaf_record as leaf;
        use crate::checkpoint_header as header;
        use crate::checkpoint_entries as entries;
        let totals=choose|totals:crate::checkpoint_totals::NodeTotals|
            record.contents().2==header::wire(header::Kind::Leaf,
                crate::checkpoint_branch::Header {level:0,count:1,totals})+leaf::wire_prefix(source,1)
            && crate::checkpoint_leaf_summary::usage(source,1)==(totals.logical_bytes as nat,totals.quota_bytes as nat)
            && totals.entries==1;
        let written=crate::checkpoint_branch::Header {level:0,count:1,totals};
        let start=header::wire(header::Kind::Leaf,written).len() as int;
        let key=source[0].key@;
        let data=match source[0].value {crate::checkpoint_value::ValueSlot::Inline(data)=>data@,_=>Seq::empty()};
        reveal_with_fuel(leaf::wire_prefix,2);
        reveal_with_fuel(crate::checkpoint_leaf_summary::usage,2);
        assert(data.len()==16);
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(bytes@.take(header::Kind::Leaf.tag().len() as int) =~= header::Kind::Leaf.tag());
        assert(bytes@.take(start) =~= header::wire(header::Kind::Leaf,written));
        if decoded matches Err(leaf::Error::Prefix(_)) {assert(false);}
        let (got,at)=choose|got:crate::checkpoint_branch::Header,at:usize|
            #[trigger] header::present(bytes@,header::Kind::Leaf,got,at)
            && leaf::body(bytes@,refs@,at,got,validate,decoded);
        assert(header::wire(header::Kind::Leaf,got).len()==start);
        crate::hosted_checkpoint_header::unique(header::Kind::Leaf,written,got);
        assert(at==start && got==written);
        assert(bytes@.subrange(start,start+4) =~= crate::storage_words::word32(key.len() as u32));
        crate::checkpoint_key_field::encoded_length(bytes@,start,key.len() as u32);
        let body=start+4+key.len();
        assert(bytes@.subrange(start+4,body) =~= key);
        assert(bytes@.subrange(body,body+8) =~= vstd::bytes::spec_u64_to_le_bytes(16));
        assert(bytes@[body+8]==crate::checkpoint_value::INLINE_VALUE);
        assert(bytes@.subrange(body+9,bytes.len() as int) =~= data);
        if let Err(leaf::Error::Entries(error))=&decoded {
            let e=*error;
            let (rows,path,end)=choose|rows:Seq<entries::Row>,path:Seq<(usize,usize)>,end:(usize,usize)|
                #[trigger] entries::stopped(bytes@,refs@,at,1,validate,rows,path,end,e);
            if rows.len()==1 {
                assert(entries::row_at(bytes@,refs@,0,path[0],path[1],rows[0],validate));
                assert(end==(bytes.len(),0usize));
            } else {
                assert(rows.len()==0 && end==(at,0usize));
                let bad=choose|bad:usize| #[trigger] entries::rejected(bytes@,refs@,0,end,bad,validate,e);
                assert(false);
            }
        }
        if let Err(leaf::Error::Summary(error))=&decoded {
            let e=*error;
            let (rows,path)=choose|rows:Vec<entries::Row>,path:Seq<(usize,usize)>| rows.len()==1
                && #[trigger] entries::layout(bytes@,refs@,at,(bytes.len(),0usize),rows@,path,validate)
                && crate::checkpoint_leaf_summary::outcome(rows,got.totals)==Err(e);
            assert(entries::row_at(bytes@,refs@,0,path[0],path[1],rows@[0],validate));
            assert(rows@[0].key@==key);
            assert(rows@[0].value matches crate::checkpoint_value::ValueSlot::Inline(value) && value@==data);
            assert(crate::checkpoint_leaf_summary::usage(rows@,1)==(totals.logical_bytes as nat,totals.quota_bytes as nat));
            assert(false);
        }
        assert(decoded is Ok);
        crate::hosted_checkpoint_leaf_roundtrip::written_rows(&record,version,source,decoded->Ok_0,validate);
    }
    let decoded=match decoded {Ok(decoded)=>decoded,Err(_)=>{assert(false);vstd::pervasive::unreached()}};
    let (namespace,key)=crate::mount_watermark_codec::mount_watermark_location();
    let address=crate::encoding::composite(namespace,key);
    assert(address@==source[0].key@);
    proof {
        assert(crate::checkpoint_leaf_summary::ordered(decoded.entries@,1));
        assert(decoded.entries@[0].key@==source[0].key@);
    }
    let ghost selected=decoded.entries@[0].value;
    let slot=crate::checkpoint_point::leaf(decoded.entries,address.as_slice());
    assert(slot==Some(selected));
    let data=match slot {Some(crate::checkpoint_value::ValueSlot::Inline(data))=>data,
        _=>{assert(false);vstd::pervasive::unreached()}};
    data
}

/// Read the authenticated arena record before decoding its persisted watermark.
#[verifier::spinoff_prover]
pub(crate) fn read_physical<M,H,I>(media:&M,id:crate::ObjectId,location:crate::ArenaLocation,
    format:crate::indexed_frame::Format,hash:H,identify:I,prepared:crate::indexed_frame::PreparedRead,
    version:ObjectFormatVersion,Ghost(source):Ghost<ObjectRecord>,
    Ghost(rows):Ghost<Seq<crate::checkpoint_entries::Row>>)
    -> (out:Vec<u8>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires super::prepared_read::readable_source(media,id,location,format,hash,identify,source),
        prepared.payload.len()>=location.payload_len,prepared.references.len()>=source.contents().3.len(),
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
        crate::checkpoint_leaf_record::encoded(source,version,rows),rows.len()==1,
        rows[0].key@==crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes) && bytes.len()==16,
        source.contents().3.len()==0,
    ensures rows[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes) && out@==bytes@,
{
    let record=super::prepared_read::point_read_prepared(media,id,location,format,hash,identify,prepared,Ghost(source));
    proof {
        assert(record.contents().0==source.contents().0 && record.contents().1==source.contents().1);
        assert(record.contents().2==source.contents().2 && record.contents().4==source.contents().4 && record.contents().5==source.contents().5);
        assert(record.contents().3.len()==0);
        assert(record.contents().3.map(|_,edge:crate::ObjectReference|edge.fields()) =~=
            source.contents().3.map(|_,edge:crate::ObjectReference|edge.fields()));
        assert(crate::checkpoint_leaf_record::encoded(record,version,rows));
    }
    decode_written(record,version,Ghost(rows))
}

}
