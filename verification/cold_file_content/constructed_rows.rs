//! Construct the supported overwrite graph before any encoding or cold read.
use vstd::prelude::*;
use crate::{ObjectId,ObjectRecord,ObjectFormatVersion};
verus! {
pub(crate) open spec fn overwrite_header(original:Seq<u8>,patch:Seq<u8>,offset:int) -> crate::file_wire::Header {
    crate::file_wire::Header {minimum:crate::file_wire::V1_MINIMUM,average:crate::file_wire::V1_AVERAGE,
        maximum:crate::file_wire::V1_MAXIMUM,seed:crate::file_wire::V1_SEED,
        logical:crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original,patch,offset).len() as u64,chunks:1}
}

/// The native overwrite emitter supplies the chunk bytes. Metadata is built by
/// the shared constructors and copied from the collision-checked staging map.
#[verifier::spinoff_prover]
#[verifier::rlimit(40)]
pub(crate) fn overwrite_rows(
    content_version:ObjectFormatVersion,catalog_version:ObjectFormatVersion,graph_version:ObjectFormatVersion,
    original:&[u8],patch:&[u8],offset:usize,name:&crate::ContentName,ids:[ObjectId;5],
) -> (rows:Vec<(ObjectId,ObjectRecord)>)
    requires offset<original.len(),patch.len()>0,offset as int+patch.len()<=usize::MAX,
        original.len()<=crate::file_wire::V1_MAXIMUM,offset as int+patch.len()<=crate::file_wire::V1_MAXIMUM,
        vstd::utf8::encode_utf8(name.spelling()).len()<=u64::MAX,
        forall|i:int,j:int| 0<=i<j<5 ==> (#[trigger] ids@[i])!=(#[trigger] ids@[j]),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<ObjectRecord>(),
    ensures rows.len()==5,
        forall|j:int| 0<=j<5 ==> (#[trigger] rows@[j]).0==ids@[j],
        rows@.map(|_,row:(ObjectId,ObjectRecord)|row.0).no_duplicates(),
        rows@[0].1.contents().2==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int),
        rows@[0].1.contents().3.len()==0,rows@[4].1.contents().0 is Commit,
        rows@[0].1.contents().0 is Chunk,rows@[1].1.contents().0 is File,
        rows@[2].1.contents().0 is Directory,rows@[3].1.contents().0 is PrincipalState,
        forall|j:int| 1<=j<5 ==> (#[trigger] rows@[j]).1.contents().3.len()==1
            && rows@[j].1.contents().3[0].fields().1==rows@[j-1].0
            && rows@[j].1.contents().3[0].fields().2 is Owns,
        rows@[4].1.contents().3[0].fields().0==b"state"@,
        rows@[3].1.contents().3[0].fields().0==b"content"@,
        crate::catalog_leaf_reference::supported_leaf(rows@[2].1),
        rows@[2].1.contents().2.subrange(17,rows@[2].1.contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()),
        crate::file_wire::supported_descriptor(rows@[1].1,content_version,overwrite_header(original@,patch@,offset as int)),
        crate::chunk_range::valid(rows@[0].1,content_version,overwrite_header(original@,patch@,offset as int).logical,1,0),
        overwrite_header(original@,patch@,offset as int).logical>0,
        rows@[0].1.contents().2.len()<=crate::file_wire::V1_MAXIMUM,
        rows@[1].1.contents().2.len()==40,
        rows@[2].1.contents().2.len()==17+vstd::utf8::encode_utf8(name.spelling()).len(),
        rows@[3].1.contents().2.len()==0,rows@[4].1.contents().2.len()==0,
        forall|j:int| 1<=j<5 ==> (#[trigger] rows@[j]).1.contents().3[0].fields().0.len()<=7,
        forall|j:int| 0<=j<5 ==> crate::ObjectRecord::labels_ordered((#[trigger] rows@[j]).1.contents().3),
{
    let bytes=crate::lease_model::hosted_owner_overwrite::owner_overwrite_stream(original,patch,offset,1);
    proof {reveal(crate::lease_model::hosted_owner_overwrite::overwrite_bytes);}
    let (root,file,records)=super::recovery::single_owner_success(content_version,catalog_version,graph_version,bytes,name,ids);
    let rows=super::encoded_media::selected_rows(&records,ids.as_slice());
    proof {
        assert forall|j:int| 0<=j<5 implies (#[trigger] rows@[j]).0==ids@[j]
            && rows@[j].1.same_contents(&records@[ids@[j]]) by {}
        let names=rows@.map(|_,row:(ObjectId,ObjectRecord)|row.0);
        assert(names =~= ids@);
        assert forall|i:int,j:int| 0<=i<j<5 implies names[i]!=names[j] by {assert(names[i]==ids@[i] && names[j]==ids@[j]);}
        assert(names.no_duplicates());
        assert forall|j:int| 1<=j<5 implies (#[trigger] rows@[j]).1.contents().3.len()==1
            && rows@[j].1.contents().3[0].fields().1==rows@[j-1].0
            && rows@[j].1.contents().3[0].fields().2 is Owns by {
            let outgoing=crate::journal_preload::outgoing(records@,ids@[j]);
            assert(outgoing==Set::empty().insert(ids@[j-1]));
            assert(records@[ids@[j]].contents().3.len()==1);
            assert(records@[ids@[j]].contents().3[0].fields().2 is Owns);
        }
        assert forall|j:int| 0<=j<5 implies crate::ObjectRecord::labels_ordered((#[trigger] rows@[j]).1.contents().3) by {
            assert(rows@[j].1.contents().3.len()<=1);
        }
    }
    rows
}

/// Native frame lengths follow from the constructed payload and reference
/// fields. The format's configured limit is checked against those lengths.
pub(crate) proof fn encoding_bounds(rows:Seq<(ObjectId,ObjectRecord)>,scheme:crate::root_wire::Scheme)
    requires rows.len()==5,
        rows[0].1.contents().2.len()<=crate::file_wire::V1_MAXIMUM,
        rows[1].1.contents().2.len()==40,rows[2].1.contents().2.len()<=isize::MAX/2,
        rows[3].1.contents().2.len()==0,rows[4].1.contents().2.len()==0,
        rows[0].1.contents().3.len()==0,
        forall|j:int| 1<=j<4 ==> (#[trigger] rows[j]).1.contents().3.len()==1
            && rows[j].1.contents().3[0].fields().0.len()<=7,
        rows[4].1.contents().3.len()<=2,
        forall|j:int| 0<=j<rows[4].1.contents().3.len() ==> (#[trigger] rows[4].1.contents().3[j]).fields().0.len()<=7,
    ensures forall|j:int| 0<=j<5 ==> crate::recovered_record::encoding(scheme,(#[trigger] rows[j]).0,rows[j].1).len()
            <=rows[j].1.contents().2.len()+181,
        super::persistence::graph_wire_size(rows,scheme,5)<=isize::MAX,
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert forall|j:int| 0<=j<5 implies crate::recovered_record::encoding(scheme,(#[trigger] rows[j]).0,rows[j].1).len()
            <=rows[j].1.contents().2.len()+181 by {
        let r=rows[j].1;let refs=r.contents().3;
        reveal_with_fuel(crate::verified_record::reference_prefix,3);
        assert(rows[j].0.digest().len()==32);
        if 0<j<4 {assert(refs.len()==1);assert(refs[0].fields().1.digest().len()==32);}
        if j==4 {
            if refs.len()>0 {assert(refs[0].fields().1.digest().len()==32);}
            if refs.len()>1 {assert(refs[1].fields().1.digest().len()==32);}
        }
    }
    reveal_with_fuel(super::persistence::graph_wire_size,6);
}
/// Construct both references of an overwrite commit. The predecessor remains
/// lineage; only its state edge participates in the owning preload closure.
pub(crate) fn lineage_commit(version:ObjectFormatVersion,parent:ObjectId,state:ObjectId) -> (out:ObjectRecord)
    ensures out.contents().0 is Commit,out.contents().1==version.number(),
        out.contents().2.len()==0,out.contents().4==0,out.contents().5 is Metadata,
        out.contents().3.len()==2,
        out.contents().3[0].fields()==(b"parent"@,parent,crate::ReferenceKind::Lineage),
        out.contents().3[1].fields()==(b"state"@,state,crate::ReferenceKind::Owns),
        ObjectRecord::labels_ordered(out.contents().3),
        crate::header_graph::state_edge(out) matches Some(edge)
            && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns),
        crate::closure_walk::children(out.contents().3)==Set::empty().insert(state),
{
    let mut parent_label=Vec::new();parent_label.extend_from_slice(b"parent");
    let mut state_label=Vec::new();state_label.extend_from_slice(b"state");
    let mut refs=Vec::new();
    refs.push(crate::ObjectReference::new(crate::ReferenceLabel::new(parent_label),parent,crate::ReferenceKind::Lineage));
    refs.push(crate::ObjectReference::owns(crate::ReferenceLabel::new(state_label),state));
    proof {
        reveal_byteslit(b"parent");
        reveal_byteslit(b"state");
        assert(b"parent"@[0]<b"state"@[0]);
        assert(b"parent"@.take(0)==b"state"@.take(0));
        assert(exists|i:int| 0<=i<b"parent"@.len() && i<b"state"@.len()
            && b"parent"@.take(i)==b"state"@.take(i) && #[trigger] b"parent"@[i]<#[trigger] b"state"@[i]) by {assert(b"parent"@[0]<b"state"@[0]);}
        assert(ObjectRecord::label_before(b"parent"@,b"state"@));
        assert(refs@[0].fields()==(b"parent"@,parent,crate::ReferenceKind::Lineage));
        assert(refs@[1].fields()==(b"state"@,state,crate::ReferenceKind::Owns));
        assert forall|j:int| 0<j<refs.len() implies #[trigger] ObjectRecord::label_before(
            refs@[j-1].fields().0,refs@[j].fields().0) by {
            assert(j==1);
            assert(refs@[j-1].fields().0==b"parent"@ && refs@[j].fields().0==b"state"@);
        }
        assert(ObjectRecord::labels_ordered(refs@));
    }
    let record=ObjectRecord::from_fields(crate::ObjectKind::Commit,version,Vec::new(),refs,0,crate::ObjectClass::Metadata).unwrap();
    proof {
        crate::reference_lookup::canonical_row(record.contents().3,1,0,2);
        reveal_with_fuel(crate::closure_walk::children,3);
        assert(record.contents().3.skip(1).skip(1) =~= Seq::empty());
    }
    record
}

/// Retain the predecessor lineage edge in the actual encoded overwrite rows.
#[verifier::spinoff_prover]
#[verifier::rlimit(40)]
pub(crate) fn lineage_overwrite_rows(
    content_version:ObjectFormatVersion,catalog_version:ObjectFormatVersion,graph_version:ObjectFormatVersion,
    original:&[u8],patch:&[u8],offset:usize,name:&crate::ContentName,ids:[ObjectId;5],parent:ObjectId,
) -> (rows:Vec<(ObjectId,ObjectRecord)>)
    requires offset<original.len(),patch.len()>0,offset as int+patch.len()<=usize::MAX,
        original.len()<=crate::file_wire::V1_MAXIMUM,offset as int+patch.len()<=crate::file_wire::V1_MAXIMUM,
        vstd::utf8::encode_utf8(name.spelling()).len()<=u64::MAX,
        forall|i:int,j:int| 0<=i<j<5 ==> (#[trigger] ids@[i])!=(#[trigger] ids@[j]),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<ObjectRecord>(),
    ensures rows.len()==5,
        forall|j:int| 0<=j<5 ==> (#[trigger] rows@[j]).0==ids@[j],
        rows@.map(|_,row:(ObjectId,ObjectRecord)|row.0).no_duplicates(),
        rows@[0].1.contents().2==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int),
        rows@[0].1.contents().3.len()==0,rows@[4].1.contents().0 is Commit,
        rows@[0].1.contents().0 is Chunk,rows@[1].1.contents().0 is File,
        rows@[2].1.contents().0 is Directory,rows@[3].1.contents().0 is PrincipalState,
        forall|j:int| 1<=j<4 ==> (#[trigger] rows@[j]).1.contents().3.len()==1
            && rows@[j].1.contents().3[0].fields().1==rows@[j-1].0
            && rows@[j].1.contents().3[0].fields().2 is Owns,
        rows@[4].1.contents().3.len()==2,
        rows@[4].1.contents().3[0].fields()==(b"parent"@,parent,crate::ReferenceKind::Lineage),
        rows@[4].1.contents().3[1].fields()==(b"state"@,ids@[3],crate::ReferenceKind::Owns),
        crate::header_graph::state_edge(rows@[4].1) matches Some(edge)
            && edge.fields()==(b"state"@,ids@[3],crate::ReferenceKind::Owns),
        crate::closure_walk::children(rows@[4].1.contents().3)==Set::empty().insert(ids@[3]),
        rows@[3].1.contents().3[0].fields().0==b"content"@,
        crate::catalog_leaf_reference::supported_leaf(rows@[2].1),
        rows@[2].1.contents().2.subrange(17,rows@[2].1.contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()),
        crate::file_wire::supported_descriptor(rows@[1].1,content_version,overwrite_header(original@,patch@,offset as int)),
        crate::chunk_range::valid(rows@[0].1,content_version,overwrite_header(original@,patch@,offset as int).logical,1,0),
        overwrite_header(original@,patch@,offset as int).logical>0,
        rows@[0].1.contents().2.len()<=crate::file_wire::V1_MAXIMUM,
        rows@[1].1.contents().2.len()==40,
        rows@[2].1.contents().2.len()==17+vstd::utf8::encode_utf8(name.spelling()).len(),
        rows@[3].1.contents().2.len()==0,rows@[4].1.contents().2.len()==0,
        forall|j:int| 1<=j<4 ==> (#[trigger] rows@[j]).1.contents().3[0].fields().0.len()<=7,
        forall|j:int| 0<=j<rows@[4].1.contents().3.len() ==> (#[trigger] rows@[4].1.contents().3[j]).fields().0.len()<=7,
        forall|j:int| 0<=j<5 ==> crate::ObjectRecord::labels_ordered((#[trigger] rows@[j]).1.contents().3),
{
    let mut rows=overwrite_rows(content_version,catalog_version,graph_version,original,patch,offset,name,ids);
    let commit=lineage_commit(graph_version,parent,ids[3]);
    rows.set(4,(ids[4],commit));
    rows
}

}
