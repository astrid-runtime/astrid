//! Construct the native System checkpoint, KV state and commit above its row.
use vstd::prelude::*;
use crate::{ObjectId,ObjectRecord,ObjectFormatVersion};
verus! {
#[verifier::spinoff_prover]
pub(crate) fn construct(version:ObjectFormatVersion,namespace:u64,sequence:u64,ids:[ObjectId;4])
    -> (out:(Vec<(ObjectId,ObjectRecord)>,Vec<crate::checkpoint_entries::Row>))
    requires namespace<(1u64<<58),vstd::laws_cmp::obeys_cmp::<crate::ObjectReference>(),
    ensures out.0.len()==4,
        forall|i:int| 0<=i<4 ==> (#[trigger] out.0@[i]).0==ids@[i],
        crate::checkpoint_leaf_record::encoded(out.0@[0].1,version,out.1@),
        out.1.len()==1,out.1@[0].key@==crate::hosted_mount_generation::mount_watermark_address(),
        out.1@[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes)
            && bytes.len()==16 && crate::mount_watermark_codec::decoded_mount_watermark(bytes@)==Some((namespace,sequence)),
        out.0@[0].1.contents().2.len()==121,
        out.0@[1].1.contents().2.len()==17,
        out.0@[2].1.contents().2.len()==0,out.0@[3].1.contents().2.len()==0,
        out.0@[0].1.contents().3.len()==0,
        crate::projection_record::checkpoint_contents(out.0@[1].1,version,crate::projection_record::ROOT_LABEL@,Some(ids@[0]),
            crate::checkpoint_totals::NodeTotals {entries:1,logical_bytes:16,quota_bytes:(16+out.1@[0].key.len()) as u64}),
        out.0@[1].1.contents().0 is NamespaceMap,
        out.0@[1].1.contents().3.len()==1,
        out.0@[1].1.contents().3[0].fields()==(crate::projection_record::ROOT_LABEL@,ids@[0],crate::ReferenceKind::Owns),
        crate::header_graph::structural(out.0@[2].1,crate::ObjectKind::PrincipalState,version),
        crate::header_graph::kv_edge(out.0@[2].1) matches Some(edge)
            && edge.fields()==(crate::header_graph::KV@,ids@[1],crate::ReferenceKind::Owns),
        crate::header_graph::structural(out.0@[3].1,crate::ObjectKind::Commit,version),
        crate::header_graph::state_edge(out.0@[3].1) matches Some(edge)
            && edge.fields()==(crate::header_graph::STATE@,ids@[2],crate::ReferenceKind::Owns),
        out.0@[2].1.contents().3.len()==1,out.0@[3].1.contents().3.len()==1,
        out.0@[2].1.contents().3[0].fields()==(crate::header_graph::KV@,ids@[1],crate::ReferenceKind::Owns),
        out.0@[3].1.contents().3[0].fields()==(crate::header_graph::STATE@,ids@[2],crate::ReferenceKind::Owns),
        forall|i:int| 0<=i<4 ==> ObjectRecord::labels_ordered((#[trigger] out.0@[i]).1.contents().3),
{
    proof {vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();}
    let (leaf,rows)=super::system_leaf::construct(version,namespace,sequence);
    let length=rows[0].key.len() as u64;
    let totals=crate::checkpoint_totals::NodeTotals {entries:1,logical_bytes:16,quota_bytes:16+length};
    let checkpoint=crate::projection_record::checkpoint(version,crate::projection_record::ROOT_LABEL,Some(ids[0]),totals);
    let mut kv_label=Vec::new();kv_label.extend_from_slice(crate::header_graph::KV);
    let state_refs=vec![crate::ObjectReference::owns(crate::ReferenceLabel::new(kv_label),ids[1])];
    let state=ObjectRecord::from_fields(crate::ObjectKind::PrincipalState,version,Vec::new(),state_refs,0,crate::ObjectClass::Metadata).unwrap();
    let mut state_label=Vec::new();state_label.extend_from_slice(crate::header_graph::STATE);
    let commit_refs=vec![crate::ObjectReference::owns(crate::ReferenceLabel::new(state_label),ids[2])];
    let commit=ObjectRecord::from_fields(crate::ObjectKind::Commit,version,Vec::new(),commit_refs,0,crate::ObjectClass::Metadata).unwrap();
    let records=vec![(ids[0],leaf),(ids[1],checkpoint),(ids[2],state),(ids[3],commit)];
    proof {
        assert(state.contents().3.len()==1 && commit.contents().3.len()==1);
        assert(state.contents().3[0].fields()==(crate::header_graph::KV@,ids@[1],crate::ReferenceKind::Owns));
        assert(commit.contents().3[0].fields()==(crate::header_graph::STATE@,ids@[2],crate::ReferenceKind::Owns));
        crate::reference_lookup::canonical_row(state.contents().3,0,0,1);
        crate::reference_lookup::canonical_row(commit.contents().3,0,0,1);
        assert(crate::reference_lookup::selected(state.contents().3,crate::header_graph::KV@,0,1)==Some(state.contents().3[0]));
        assert(crate::reference_lookup::selected(commit.contents().3,crate::header_graph::STATE@,0,1)==Some(commit.contents().3[0]));
    }
    (records,rows)
}
/// Attach the actual System graph after the selected owner records. The
/// returned watermark certificate names bytes emitted by the native codec.
#[verifier::spinoff_prover]
pub(crate) fn attach(mut owner:Vec<(ObjectId,ObjectRecord)>,version:ObjectFormatVersion,
    namespace:u64,sequence:u64,ids:[ObjectId;4])
    -> (out:(Vec<(ObjectId,ObjectRecord)>,Vec<crate::checkpoint_entries::Row>))
    requires owner.len()==5,namespace<(1u64<<58),vstd::laws_cmp::obeys_cmp::<crate::ObjectReference>(),
        owner@.map(|_,row:(ObjectId,ObjectRecord)|row.0).no_duplicates(),
        ids@.no_duplicates(),
        forall|i:int,j:int| 0<=i<5 && 0<=j<4 ==> (#[trigger] owner@[i]).0!=(#[trigger] ids@[j]),
    ensures out.0.len()==9,out.0@.take(5)==owner@,
        out.0@.map(|_,row:(ObjectId,ObjectRecord)|row.0).no_duplicates(),
        forall|j:int| 5<=j<9 ==> (#[trigger] out.0@[j]).0==ids@[j-5],
        crate::checkpoint_leaf_record::encoded(out.0@[5].1,version,out.1@),
        out.1.len()==1,out.1@[0].key@==crate::hosted_mount_generation::mount_watermark_address(),
        out.1@[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes)
            && bytes.len()==16 && crate::mount_watermark_codec::decoded_mount_watermark(bytes@)==Some((namespace,sequence)),
        out.0@[5].1.contents().0 is KvLeaf,out.0@[6].1.contents().0 is NamespaceMap,
        out.0@[7].1.contents().0 is PrincipalState,
        out.0@[5].1.contents().2.len()==121,out.0@[6].1.contents().2.len()==17,
        out.0@[7].1.contents().2.len()==0,out.0@[8].1.contents().2.len()==0,
        out.0@[6].1.contents().3[0].fields().0==crate::projection_record::ROOT_LABEL@,
        out.0@[5].1.contents().3.len()==0,
        crate::projection_record::checkpoint_contents(out.0@[6].1,version,crate::projection_record::ROOT_LABEL@,Some(ids@[0]),
            crate::checkpoint_totals::NodeTotals {entries:1,logical_bytes:16,quota_bytes:(16+out.1@[0].key.len()) as u64}),
        forall|j:int| 6<=j<9 ==> (#[trigger] out.0@[j]).1.contents().3.len()==1
            && out.0@[j].1.contents().3[0].fields().1==out.0@[j-1].0
            && out.0@[j].1.contents().3[0].fields().2 is Owns,
        out.0@[7].1.contents().3[0].fields().0==crate::header_graph::KV@,
        out.0@[8].1.contents().3[0].fields().0==crate::header_graph::STATE@,
        out.0@[8].1.contents().0 is Commit,
        forall|j:int| 5<=j<9 ==> ObjectRecord::labels_ordered((#[trigger] out.0@[j]).1.contents().3),
{
    let (mut system,rows)=construct(version,namespace,sequence,ids);
    let ghost original=owner@;
    let ghost built=system@;
    let mut i=0usize;
    while i<4
        invariant i<=4,original.len()==5,built.len()==4,owner.len()==5+i,system.len()==4-i,
            owner@==original+built.take(i as int),system@==built.skip(i as int),
        decreases 4-i,
    {
        let ghost prior=i;
        let row=system.remove(0);
        proof {
            assert(row==built[prior as int]);
            assert(system@ =~= built.skip(prior as int+1));
            assert(built.take(prior as int).push(row) =~= built.take(prior as int+1));
        }
        owner.push(row);
        i=i.saturating_add(1);
        proof {
            assert(owner@ =~= original+built.take(i as int));
            assert(system@ =~= built.skip(i as int));
        }
    }
    proof {
        let before=original.map(|_,row:(ObjectId,ObjectRecord)|row.0);
        assert(before.no_duplicates());
        assert forall|i:int,j:int| 0<=i<5 && 0<=j<4 implies original[i].0!=ids@[j] by {}
        let keys=owner@.map(|_,row:(ObjectId,ObjectRecord)|row.0);
        assert(owner@.take(5) =~= original);
        assert forall|i:int,j:int| 0<=i<j<9 implies keys[i]!=keys[j] by {
            if j<5 {
                assert(keys[i]==original[i].0 && keys[j]==original[j].0);
                assert(before[i]==original[i].0 && before[j]==original[j].0);
                assert(before[i]!=before[j]);
            }
            else if i<5 {
                assert(keys[i]==original[i].0 && keys[j]==ids@[j-5]);
                assert(original[i].0!=ids@[j-5]);
            }
            else {
                assert(keys[i]==ids@[i-5] && keys[j]==ids@[j-5]);
                assert(ids@[i-5]!=ids@[j-5]);
            }
        }
        assert(keys.no_duplicates());
    }
    (owner,rows)
}

}
