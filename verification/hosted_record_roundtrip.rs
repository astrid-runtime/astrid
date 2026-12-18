//! Composition of the complete production object-frame writer and reader.
use crate::{ObjectId,ObjectRecord,ObjectReference,ReferenceKind,root_wire::Scheme,verified_record as wire};
use vstd::prelude::*;

verus! {

proof fn reference_rows(bytes:Seq<u8>,start:int,rows:Seq<ObjectReference>,n:nat,scheme:Scheme)
    requires 0 <= start,n <= rows.len(),start+wire::reference_prefix(rows,n,scheme).len() <= bytes.len(),
        scheme.algorithm@ != seq![0u8,0u8],scheme.construction@ != seq![0u8,0u8],
        bytes.subrange(start,start+wire::reference_prefix(rows,n,scheme).len()) == wire::reference_prefix(rows,n,scheme),
    ensures wire::position(bytes,start,n) == start+wire::reference_prefix(rows,n,scheme).len(),
        wire::reference_prefix(rows,n,scheme).len() >= 49*n,
        forall|i:nat| i < n ==> wire::complete_reference(bytes,#[trigger] wire::position(bytes,start,i),scheme) &&
            wire::stored_reference(bytes,wire::position(bytes,start,i),rows[i as int]),
    decreases n,
{
    if n > 0 {
        let prev = (n-1) as nat;
        let prefix = wire::reference_prefix(rows,prev,scheme);
        let at = start+prefix.len();
        let r = rows[prev as int];
        let (label,id,kind) = r.fields();
        let code = match kind {ReferenceKind::Owns=>0u8,ReferenceKind::Evidence=>1u8,
            ReferenceKind::Lineage=>2u8,ReferenceKind::Derived=>3u8};
        let whole = wire::reference_prefix(rows,n,scheme);
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        r.label_fits();
        assert(whole == prefix+wire::reference_wire(r,scheme));
        crate::root_wire::subfield(bytes,start,whole,0,prefix.len() as int);
        crate::root_wire::subfield(bytes,start,whole,prefix.len() as int,wire::reference_wire(r,scheme).len() as int);
        assert(bytes.subrange(start,at) =~= prefix);
        reference_rows(bytes,start,rows,prev,scheme);
        assert(bytes.subrange(at,at+49+label.len()) =~= vstd::bytes::spec_u64_to_le_bytes(label.len() as u64)+label+wire::wire(scheme,id.raw())+seq![code]);
        crate::hosted_record_model::written_reference(bytes,at,label,scheme,id.raw(),code);
        assert(wire::stored_reference(bytes,at,r));
        assert forall|i:nat| i < n implies wire::complete_reference(bytes,#[trigger] wire::position(bytes,start,i),scheme) &&
            wire::stored_reference(bytes,wire::position(bytes,start,i),rows[i as int]) by {
            if i >= prev {assert(i == prev);}
        }
    }
}

pub(super) open spec fn same_fields(a:ObjectRecord,b:ObjectRecord) -> bool {
    let x = a.contents();
    let y = b.contents();
    &&& x.0 == y.0 && x.1 == y.1 && x.2 == y.2 && x.4 == y.4 && x.5 == y.5
    &&& x.3.len() == y.3.len()
    &&& forall|i:int| 0 <= i < x.3.len() ==> #[trigger] x.3[i].fields() == y.3[i].fields()
}

pub(super) proof fn unique_record(bytes:Seq<u8>,scheme:Scheme,a:ObjectRecord,b:ObjectRecord)
    requires wire::record_at(bytes,40,scheme,a),wire::record_at(bytes,40,scheme,b),
    ensures same_fields(a,b),
{
    let refs = 69+wire::u64_field(bytes,53);
    assert forall|i:int| 0 <= i < a.contents().3.len() implies
        #[trigger] a.contents().3[i].fields() == b.contents().3[i].fields() by {
        let ra = a.contents().3[i];
        let rb = b.contents().3[i];
        let at = wire::position(bytes,refs,i as nat);
        assert(wire::stored_reference(bytes,at,ra));
        assert(wire::stored_reference(bytes,at,rb));
        ObjectId::same_digest(ra.fields().1,rb.fields().1);
    }
}

proof fn equal_reference_encoding(a:Seq<ObjectReference>,b:Seq<ObjectReference>,n:nat,scheme:Scheme)
    requires n <= a.len(),n <= b.len(),
        forall|i:int| 0 <= i < n ==> #[trigger] a[i].fields() == b[i].fields(),
    ensures wire::reference_prefix(a,n,scheme) == wire::reference_prefix(b,n,scheme),
    decreases n,
{
    if n > 0 {
        equal_reference_encoding(a,b,(n-1) as nat,scheme);
        assert(a[n-1].fields() == b[n-1].fields());
    }
}

/// Canonical encoding depends on logical fields, including each typed reference.
pub(super) proof fn same_canonical_payload(scheme: Scheme, id: ObjectId, a: ObjectRecord, b: ObjectRecord)
    requires a.same_contents(&b),
    ensures crate::recovered_record::encoding(scheme, id, a) == crate::recovered_record::encoding(scheme, id, b),
{
    let left = a.contents().3;
    let right = b.contents().3;
    assert forall|i: int| 0 <= i < left.len() implies #[trigger] left[i].fields() == right[i].fields() by {
        assert(left[i].fields() == right[i].fields());
    }
    equal_reference_encoding(left, right, left.len(), scheme);
}

proof fn decoded_reference_prefix(
    bytes: Seq<u8>, start: int, rows: Seq<ObjectReference>, count: nat, scheme: Scheme,
)
    requires 0 <= start <= bytes.len(), count <= rows.len(),
        forall|i: nat| i < count ==> wire::complete_reference(bytes, #[trigger] wire::position(bytes, start, i), scheme),
        forall|i: nat| i < count ==> #[trigger] wire::stored_reference(bytes, wire::position(bytes, start, i), rows[i as int]),
    ensures start + 49 * count <= wire::position(bytes, start, count) <= bytes.len(),
        bytes.subrange(start, wire::position(bytes, start, count)) == wire::reference_prefix(rows, count, scheme),
    decreases count,
{
    if count > 0 {
        let previous = (count - 1) as nat;
        decoded_reference_prefix(bytes, start, rows, previous, scheme);
        let at = wire::position(bytes, start, previous);
        let target = wire::target_offset(bytes, at);
        let end = wire::position(bytes, start, count);
        let row = rows[previous as int];
        assert(wire::complete_reference(bytes, at, scheme));
        assert(wire::stored_reference(bytes, at, row));
        assert(end == target + 41);
        let (label, id, kind) = row.fields();
        assert(target >= at + 8);
        let code = match kind {
            ReferenceKind::Owns => 0u8, ReferenceKind::Evidence => 1u8,
            ReferenceKind::Lineage => 2u8, ReferenceKind::Derived => 3u8,
        };
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(bytes.subrange(at, at + 8) =~= vstd::bytes::spec_u64_to_le_bytes(label.len() as u64));
        assert(bytes.subrange(target, target + 40) =~= wire::wire(scheme, id.raw()));
        assert(bytes.subrange(at, end) =~= bytes.subrange(at, at + 8) + label
            + wire::wire(scheme, id.raw()) + seq![code]);
        assert(bytes.subrange(at, end) =~= wire::reference_wire(row, scheme));
        assert(bytes.subrange(start, end) =~= bytes.subrange(start, at) + bytes.subrange(at, end));
    } else {
        assert(bytes.subrange(start, start) =~= Seq::<u8>::empty());
    }
}

/// Reconstruct the canonical payload from a successful complete decode.
#[verifier::spinoff_prover]
pub(super) proof fn encoding_from_decode(bytes: Seq<u8>, scheme: Scheme, id: ObjectId, record: ObjectRecord)
    requires wire::tag(bytes, 0, scheme), id.digest() == bytes.subrange(8, 40),
        wire::record_at(bytes, 40, scheme, record), bytes.len() <= usize::MAX,
    ensures bytes == crate::recovered_record::encoding(scheme, id, record),
{
    let fields = record.contents();
    let refs = 69 + fields.2.len() as int;
    decoded_reference_prefix(bytes, refs, fields.3, fields.3.len(), scheme);
    assert(bytes.subrange(0, 40) =~= wire::wire(scheme, id.raw()));
    assert forall|x: u8, y: u8| wire::le16((x as u16) | ((y as u16) << 8)) =~= seq![x, y] by {
        assert((((x as u16) | ((y as u16) << 8)) as u8) == x) by(bit_vector);
        assert((((x as u16) | ((y as u16) << 8)) >> 8) as u8 == y) by(bit_vector);
    }
    assert(wire::le16(fields.0.wire_code()) =~= seq![bytes[40], bytes[41]]);
    assert(wire::le16(fields.1) =~= seq![bytes[42], bytes[43]]);
    assert(fields.5.wire_code() == bytes[44]);
    assert(bytes.subrange(40, 45) =~= seq![bytes[40], bytes[41], bytes[42], bytes[43], bytes[44]]);
    assert(wire::header_wire(fields.0, fields.1, fields.5)
        =~= seq![bytes[40], bytes[41], bytes[42], bytes[43], bytes[44]]);
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert(bytes.subrange(45, 53) =~= vstd::bytes::spec_u64_to_le_bytes(fields.4));
    assert(bytes.subrange(53, 61) =~= vstd::bytes::spec_u64_to_le_bytes(fields.2.len() as u64));
    assert(bytes.subrange(61, 69) =~= vstd::bytes::spec_u64_to_le_bytes(fields.3.len() as u64));
    assert(fields.3.len() <= usize::MAX);
    assert(bytes.subrange(69, refs) == fields.2);
    assert(bytes.subrange(45, refs) =~= bytes.subrange(45, 53) + bytes.subrange(53, 61)
        + bytes.subrange(61, 69) + bytes.subrange(69, refs));
    assert(bytes =~= bytes.subrange(0, 40) + bytes.subrange(40, 45)
        + bytes.subrange(45, refs) + bytes.subrange(refs, bytes.len() as int));
}

/// Replay a complete reference-free record against an arbitrary prior index.
fn replay_placement(map:&mut std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,offset:u64,
    frame:&[u8],source:&ObjectRecord,scheme:Scheme,id:ObjectId,sum:[u8;32])
    -> (out:Result<crate::ArenaLocation,crate::recovered_record::IndexError>)
    requires vstd::std_specs::btree::btree_map_inv(old(map)),vstd::laws_cmp::obeys_cmp::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),source.contents().3.len() == 0,
        frame@ == crate::recovered_record::encoding(scheme,id,*source),wire::tag(frame@,0,scheme),
        id.digest() == frame@.subrange(8,40),wire::leaf_body(frame@,40),wire::record_at(frame@,40,scheme,*source),
    ensures ({
        let loc = crate::ArenaLocation {offset,payload_len:frame.len() as u64,checksum:sum};
        if old(map)@.contains_key(id) {
            &&& final(map)@ == old(map)@
            &&& if old(map)@[id].payload_len == frame.len() && old(map)@[id].checksum == sum {out == Ok(loc)}
                else {out == Err(crate::recovered_record::IndexError::Collision(id))}
        } else {out == Ok(loc) && final(map)@ == old(map)@.insert(id,loc)}
    }),
{
    use crate::recovered_record::{self as scan,IndexError,Error};
    let identify = |_:&ObjectRecord| -> (r:ObjectId) ensures r == id { id };
    let checksum = |_:u64,_:&[u8]| -> (s:[u8;32]) ensures s == sum { sum };
    let out = scan::index(map,offset,frame,scheme,identify,checksum);
    proof {
        match &out {
            Ok(loc) => {
                let key = choose|key:ObjectId| #[trigger] scan::authenticated(frame@,scheme,key,identify) &&
                    if old(map)@.contains_key(key) {scan::agrees(old(map)@[key],*loc) && map@ == old(map)@}
                    else {map@ == old(map)@.insert(key,*loc)};
                ObjectId::same_digest(key,id);
            },
            Err(IndexError::Collision(key)) => {ObjectId::same_digest(*key,id);},
            Err(IndexError::Record(Error::Canonical)) => {
                let (r,key) = choose|r:ObjectRecord,key:ObjectId| wire::record_at(frame@,40,scheme,r) &&
                    key.digest() == frame@.subrange(8,40) && #[trigger] identify.ensures((&r,),key) &&
                    frame@ != scan::encoding(scheme,key,r);
                unique_record(frame@,scheme,r,*source);
                assert(false);
            },
            _ => {},
        }
    }
    out
}

pub(super) fn scan_written<H:Fn(&ObjectRecord)->[u8;32]>(frame:&[u8],Ghost(source):Ghost<&ObjectRecord>,scheme:Scheme,Ghost(id):Ghost<ObjectId>,hash:H)
    -> (out:Result<(ObjectId,ObjectRecord),wire::Error<wire::BodyError>>)
    requires frame@ == crate::recovered_record::encoding(scheme,id,*source),wire::tag(frame@,0,scheme),
        id.digest() == frame@.subrange(8,40),wire::complete_body(frame@,40,scheme),
        source.contents().3.len() == 0 ==> wire::leaf_body(frame@,40),
        wire::record_at(frame@,40,scheme,*source),
        forall|r:&ObjectRecord| #[trigger] hash.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| same_fields(*r,*source) && #[trigger] hash.ensures((r,),d) ==> d@ == id.digest(),
    ensures match out {
        Ok((key,decoded)) => key==id && same_fields(decoded,*source),
        Err(e) => source.contents().3.len() > 0 && e matches wire::Error::Decode(wire::DecodeError::Record(wire::BodyError::Allocation)),
    },
{
    use crate::recovered_record::{self as scan,Error};
    let identify = |r:&ObjectRecord| -> (actual:ObjectId)
        ensures exists|d:[u8;32]| #[trigger] hash.ensures((r,),d) && actual.digest() == d@,
    { ObjectId::new(hash(r)) };
    match scan::recover(frame,scheme,identify) {
        Ok((name,r)) => {
            proof { ObjectId::same_digest(name,id); unique_record(frame@,scheme,r,*source); }
            Ok((name,r))
        },
        Err(Error::Decode(e)) => Err(wire::Error::Decode(e)),
        Err(Error::Identity) => {
            proof {
                let (r,actual) = choose|r:ObjectRecord,actual:ObjectId| wire::record_at(frame@,40,scheme,r) &&
                    #[trigger] identify.ensures((&r,),actual) && actual.digest() != frame@.subrange(8,40);
                unique_record(frame@,scheme,r,*source);
            }
            assert(false); unreachable!()
        },
        Err(Error::Canonical) => {
            proof {
                let (r,name) = choose|r:ObjectRecord,name:ObjectId| wire::record_at(frame@,40,scheme,r) &&
                    name.digest() == frame@.subrange(8,40) && #[trigger] identify.ensures((&r,),name) &&
                    frame@ != scan::encoding(scheme,name,r);
                ObjectId::same_digest(name,id);
                unique_record(frame@,scheme,r,*source);
                equal_reference_encoding(r.contents().3,source.contents().3,r.contents().3.len(),scheme);
            }
            assert(false); unreachable!()
        },
        Err(Error::Overflow) => { assert(false); unreachable!() },
    }
}
/// Consume the authenticated bytes as the native arena index scanner does.
/// The expected record and identity are used only to describe the result.
#[verifier::spinoff_prover]
pub(super) fn index_fresh<H:Fn(&ObjectRecord)->[u8;32],C:FnOnce(u64,&[u8])->[u8;32]>(
    index:&mut std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,offset:u64,frame:&[u8],
    scheme:Scheme,hash:H,checksum:C,Ghost(source):Ghost<ObjectRecord>,Ghost(id):Ghost<ObjectId>)
    -> (out:Result<crate::ArenaLocation,crate::recovered_record::IndexError>)
    requires vstd::std_specs::btree::btree_map_inv(old(index)),vstd::laws_cmp::obeys_cmp::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),!old(index)@.contains_key(id),
        scheme.algorithm@!=seq![0u8,0u8],scheme.construction@!=seq![0u8,0u8],ObjectRecord::labels_ordered(source.contents().3),
        frame@==crate::recovered_record::encoding(scheme,id,source),
        forall|r:&ObjectRecord| #[trigger] hash.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| same_fields(*r,source) && #[trigger] hash.ensures((r,),d) ==> d@==id.digest(),
        checksum.requires((frame.len() as u64,frame)),
    ensures vstd::std_specs::btree::btree_map_inv(final(index)), match out {
        Ok(loc)=>loc.offset==offset && loc.payload_len==frame.len() && checksum.ensures((loc.payload_len,frame),loc.checksum) &&
            final(index)@==old(index)@.insert(id,loc),
        Err(e)=>final(index)@==old(index)@ && source.contents().3.len()>0 &&
            e matches crate::recovered_record::IndexError::Record(crate::recovered_record::Error::Decode(
                wire::DecodeError::Record(wire::BodyError::Allocation))),
    },
{
    use crate::recovered_record::{self as scan,IndexError,Error};
    let _length=frame.len();
    proof {canonical_shape(frame@,source,scheme,id);}
    let identify=|r:&ObjectRecord| -> (key:ObjectId)
        ensures exists|d:[u8;32]| #[trigger] hash.ensures((r,),d) && key.digest()==d@,
    {ObjectId::new(hash(r))};
    let out=scan::index(index,offset,frame,scheme,identify,checksum);
    proof {
        match &out {
            Ok(loc)=>{
                let key=choose|key:ObjectId| #[trigger] scan::authenticated(frame@,scheme,key,identify) &&
                    if old(index)@.contains_key(key) {scan::agrees(old(index)@[key],*loc) && index@==old(index)@}
                    else {index@==old(index)@.insert(key,*loc)};
                ObjectId::same_digest(key,id);
                assert(key==id);
                assert(index@==old(index)@.insert(id,*loc));
            },
            Err(IndexError::Collision(key))=>{ObjectId::same_digest(*key,id);},
            Err(IndexError::Record(Error::Identity))=>{
                let (r,key)=choose|r:ObjectRecord,key:ObjectId| wire::record_at(frame@,40,scheme,r) &&
                    #[trigger] identify.ensures((&r,),key) && key.digest()!=frame@.subrange(8,40);
                unique_record(frame@,scheme,r,source);
                assert(false);
            },
            Err(IndexError::Record(Error::Canonical))=>{
                let (r,key)=choose|r:ObjectRecord,key:ObjectId| wire::record_at(frame@,40,scheme,r) &&
                    key.digest()==frame@.subrange(8,40) && #[trigger] identify.ensures((&r,),key) && frame@!=scan::encoding(scheme,key,r);
                ObjectId::same_digest(key,id);
                unique_record(frame@,scheme,r,source);
                equal_reference_encoding(r.contents().3,source.contents().3,r.contents().3.len(),scheme);
                assert(false);
            },
            _=>{},
        }
    }
    out
}

/// An arbitrary canonical production record, including every labelled edge,
/// recovers its original meaning from the complete encoder output.
#[verifier::rlimit(45)]
fn round_trip<H:Fn(&ObjectRecord)->[u8;32]>(source:&ObjectRecord,scheme:Scheme,id:ObjectId,hash:H,scan:bool)
    -> (out:Result<ObjectRecord,wire::Error<wire::BodyError>>)
    requires scheme.algorithm@ != seq![0u8,0u8],scheme.construction@ != seq![0u8,0u8],
        ObjectRecord::labels_ordered(source.contents().3),
        forall|r:&ObjectRecord| #[trigger] hash.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| same_fields(*r,*source) && #[trigger] hash.ensures((r,),d) ==> d@ == id.digest(),
    ensures match out {
        Ok(decoded) => same_fields(decoded,*source),
        Err(e) => source.contents().3.len() > 0 && e matches wire::Error::Decode(wire::DecodeError::Record(wire::BodyError::Allocation)),
    },
{
    let Ok(frame) = wire::encode(scheme,id,source) else {assert(false);unreachable!()};
    recover_written(&frame,source,scheme,id,hash,scan)
}

/// Derive the decoder shape using only specification data. The frame length
/// bounds both the canonical payload and its complete reference prefix.
#[verifier::rlimit(45)]
pub(super) proof fn canonical_shape(bytes:Seq<u8>,source:ObjectRecord,scheme:Scheme,id:ObjectId)
    requires bytes==crate::recovered_record::encoding(scheme,id,source),bytes.len()<=usize::MAX,
        scheme.algorithm@ != seq![0u8,0u8],scheme.construction@ != seq![0u8,0u8],
        ObjectRecord::labels_ordered(source.contents().3),
    ensures wire::tag(bytes,0,scheme),id.digest()==bytes.subrange(8,40),
        wire::complete_body(bytes,40,scheme),wire::record_at(bytes,40,scheme,source),
        source.contents().3.len()==0 ==> wire::leaf_body(bytes,40),
{
    let f = source.contents();
    let n = f.3.len();
    let refs = wire::reference_prefix(f.3,n,scheme);
    let start = 69+f.2.len() as int;
    let count=n as usize;
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert((f.2.len() as u64) as int == f.2.len());
    assert(bytes.subrange(0,40) =~= wire::wire(scheme,id.raw()));
    wire::tag_written(bytes,0,scheme,id.raw());
    let h = wire::header_wire(f.0,f.1,f.5);
    let payload = wire::payload_wire(f.4,f.2,count);
    assert(bytes.subrange(40,45) =~= h);
    assert(bytes.subrange(45,start) =~= payload);
    crate::root_wire::subfield(bytes,40,h,0,2);
    crate::root_wire::subfield(bytes,40,h,2,2);
    assert(bytes.subrange(40,42) =~= wire::le16(f.0.wire_code()));
    assert(bytes.subrange(42,44) =~= wire::le16(f.1));
    assert forall|v:u16| (v as u8 as u16) | (((v >> 8) as u8 as u16) << 8) == v by {
        assert((v as u8 as u16) | (((v >> 8) as u8 as u16) << 8) == v) by(bit_vector);
    }
    crate::root_wire::subfield(bytes,45,payload,0,8);
    crate::root_wire::subfield(bytes,45,payload,8,8);
    crate::root_wire::subfield(bytes,45,payload,16,8);
    crate::root_wire::subfield(bytes,45,payload,24,f.2.len() as int);
    assert(bytes.subrange(45,53) =~= vstd::bytes::spec_u64_to_le_bytes(f.4));
    assert(bytes.subrange(53,61) =~= vstd::bytes::spec_u64_to_le_bytes(f.2.len() as u64));
    assert(bytes.subrange(61,69) =~= vstd::bytes::spec_u64_to_le_bytes(count as u64));
    assert(bytes.subrange(69,start) =~= f.2);
    assert(bytes.subrange(start,bytes.len() as int) =~= refs);
    reference_rows(bytes,start,f.3,n,scheme);
    assert forall|i:nat| 0 < i < n implies ObjectRecord::label_before(wire::label_at(bytes,start,(i-1) as nat),#[trigger] wire::label_at(bytes,start,i)) by {
        assert(wire::stored_reference(bytes,wire::position(bytes,start,i),f.3[i as int]));
        assert(wire::stored_reference(bytes,wire::position(bytes,start,(i-1) as nat),f.3[i as int-1]));
        assert(ObjectRecord::label_before(f.3[i as int-1].fields().0,f.3[i as int].fields().0));
    }
    source.version_nonzero();
    assert(wire::record_at(bytes,40,scheme,source));
    assert(wire::complete_body(bytes,40,scheme));
    if n == 0 {assert(wire::leaf_body(bytes,40));}
}

/// Authenticate canonical bytes supplied by the storage reader. The source
/// witnesses their meaning and is never used as the decoder input.
#[verifier::rlimit(45)]
fn recover_written<H:Fn(&ObjectRecord)->[u8;32]>(frame:&[u8],source:&ObjectRecord,scheme:Scheme,id:ObjectId,hash:H,scan:bool)
    -> (out:Result<ObjectRecord,wire::Error<wire::BodyError>>)
    requires frame@==crate::recovered_record::encoding(scheme,id,*source),
        scheme.algorithm@ != seq![0u8,0u8],scheme.construction@ != seq![0u8,0u8],
        ObjectRecord::labels_ordered(source.contents().3),
        forall|r:&ObjectRecord| #[trigger] hash.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| same_fields(*r,*source) && #[trigger] hash.ensures((r,),d) ==> d@ == id.digest(),
    ensures match out {
        Ok(decoded) => same_fields(decoded,*source),
        Err(e) => source.contents().3.len() > 0 && e matches wire::Error::Decode(wire::DecodeError::Record(wire::BodyError::Allocation)),
    },
{
    let _length=frame.len();
    proof {canonical_shape(frame@,*source,scheme,id);}
    if scan {
        return match scan_written(frame,Ghost(source),scheme,Ghost(id),hash) {
            Ok((_,record))=>Ok(record),Err(e)=>Err(e),
        };
    }
    let result = wire::confirmed(frame,scheme,id,hash);
    proof {
        if let Err(wire::Error::Identity) = result {
            let (other,digest) = choose|r:ObjectRecord,d:[u8;32]| d@ != id.digest() &&
                wire::record_at(frame@,40,scheme,r) && #[trigger] hash.ensures((&r,),d);
            unique_record(frame@,scheme,other,*source);
            assert(false);
        } else if let Ok(ref r) = result {unique_record(frame@,scheme,*r,*source);}
    }
    result
}


/// Instantiate the conditional identity theorem with an executable name that
/// depends on the actual decoded record. This witnesses satisfiability, while
/// the production digest still needs its own refinement.
fn logical_size_witness(source:&ObjectRecord, scheme:Scheme, empty:[u8;32], nonempty:[u8;32],scan:bool)
    -> (out:Result<ObjectRecord,wire::Error<wire::BodyError>>)
    requires scheme.algorithm@ != seq![0u8,0u8], scheme.construction@ != seq![0u8,0u8],
        ObjectRecord::labels_ordered(source.contents().3),
    ensures match out {
        Ok(decoded) => same_fields(decoded,*source),
        Err(e) => source.contents().3.len() > 0 && e matches wire::Error::Decode(wire::DecodeError::Record(wire::BodyError::Allocation)),
    },
{
    let identify = |r:&ObjectRecord| -> (digest:[u8;32])
        ensures digest == (if r.contents().4 == 0 {empty} else {nonempty}),
    { if r.logical_bytes() == 0 {empty} else {nonempty} };
    let id = ObjectId::new(identify(source));
    round_trip(source,scheme,id,identify,scan)
}

}
