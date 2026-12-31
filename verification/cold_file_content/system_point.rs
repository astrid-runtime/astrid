//! Follow the recovered System root through physical commit, state and KV reads.
use vstd::prelude::*;
use crate::{ObjectId,ObjectRecord,ObjectFormatVersion};
use std::collections::BTreeMap;
verus! {
/// Native closure membership is derived from the retained root and staged
/// owning edges; callers do not supply a desired recovered System table.
#[verifier::spinoff_prover]
pub(crate) proof fn retain_chain(loaded:&crate::hosted_recovered_roots::Loaded<u64>,system:u64,
    image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:crate::root_wire::Scheme,
    staged:Map<ObjectId,ObjectRecord>,records:Seq<(ObjectId,ObjectRecord)>)
    requires crate::hosted_recovered_roots::retained(loaded,image,index,scheme),records.len()==4,
        loaded.roots@.contains_key(system),loaded.roots@[system].commit==records[3].0,
        forall|j:int| 0<=j<4 ==> staged.contains_key((#[trigger] records[j]).0) && staged[records[j].0]==records[j].1,
        forall|id:ObjectId| staged.contains_key(id) && loaded.records@.contains_key(id)
            ==> (#[trigger] staged[id]).same_contents(&loaded.records@[id]),
        forall|j:int| 1<=j<4 ==> (#[trigger] records[j]).1.contents().3.len()==1
            && records[j].1.contents().3[0].fields().1==records[j-1].0
            && records[j].1.contents().3[0].fields().2 is Owns,
    ensures forall|j:int| 0<=j<4 ==> loaded.records@.contains_key((#[trigger] records[j]).0),
{
    let scope=choose|scope:Set<ObjectId>| crate::journal_closure::admitted(&loaded.records,records[3].0,scope)
        && scope.subset_of(loaded.known@);
    assert(loaded.records@.contains_key(records[3].0));
    super::recovery::retained_owned_child(staged,loaded.records@,records[3].0,0);
    super::recovery::retained_owned_child(staged,loaded.records@,records[2].0,0);
    super::recovery::retained_owned_child(staged,loaded.records@,records[1].0,0);
    assert forall|j:int| 0<=j<4 implies loaded.records@.contains_key((#[trigger] records[j]).0) by {
        if j==0 {} else if j==1 {} else if j==2 {} else {assert(j==3);}
    }
}
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) fn read<M,H,I>(loaded:&crate::hosted_recovered_roots::Loaded<u64>,system:&u64,
    reader:&crate::read_admission::Reader<M>,index:&BTreeMap<ObjectId,crate::ArenaLocation>,
    version:ObjectFormatVersion,format:crate::indexed_frame::Format,hash:H,identify:I,
    resources:&mut crate::indexed_frame::PreparedReads,
    Ghost(records):Ghost<Seq<(ObjectId,ObjectRecord)>>,Ghost(rows):Ghost<Seq<crate::checkpoint_entries::Row>>,
    Ghost(totals):Ghost<crate::checkpoint_totals::NodeTotals>)
    -> (out:(crate::RootState,Vec<u8>))
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(loaded,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(&loaded.roots),vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        records.len()==4,loaded.roots@.contains_key(*system),loaded.roots@[*system].commit==records[3].0,
        forall|j:int| 0<=j<4 ==> index@.contains_key((#[trigger] records[j]).0)
            && loaded.records@.contains_key(records[j].0)
            && super::prepared_read::readable_source(&reader.file,records[j].0,index@[records[j].0],format,hash,identify,records[j].1)
            && records[j].1.contents().3.len()<=1,
        forall|j:int| 1<=j<4 ==> (#[trigger] records[j]).1.contents().3.len()==1
            && records[j].1.contents().3[0].fields().1==records[j-1].0
            && records[j].1.contents().3[0].fields().2 is Owns,
        records[3].1.contents().3[0].fields().0==crate::header_graph::STATE@,
        records[2].1.contents().3[0].fields().0==crate::header_graph::KV@,
        crate::projection_record::checkpoint_contents(records[1].1,version,crate::projection_record::ROOT_LABEL@,Some(records[0].0),totals),
        crate::checkpoint_leaf_record::encoded(records[0].1,version,rows),records[0].1.contents().3.len()==0,
        rows.len()==1,rows[0].key@==crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes) && bytes.len()==16,
        old(resources).sizes().len()>=4,super::prepared_preload::sized(*old(resources),format.limit as nat,1),
        forall|at:u64,e:M::Error| at<reader.file.image().len() ==> !#[trigger] reader.file.io_error(at,e),
    ensures loaded.roots@.get(*system)==Some(out.0),
        rows[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes) && out.1@==bytes@,
        final(resources).sizes()==old(resources).sizes().take(old(resources).sizes().len() as int-4),
{
    let root=*loaded.roots.get(system).unwrap();
    let commit=super::prepared_read::read_retained_prepared(loaded,reader,index,root.commit,format,hash,identify,resources,Ghost(records[3].1));
    assert(commit.contents().3.len()==1 && commit.contents().3[0].fields()==records[3].1.contents().3[0].fields());
    let state_id=super::prepared_read::single_owning_target(&commit,crate::header_graph::STATE);
    let state=super::prepared_read::read_retained_prepared(loaded,reader,index,state_id,format,hash,identify,resources,Ghost(records[2].1));
    assert(state.contents().3.len()==1 && state.contents().3[0].fields()==records[2].1.contents().3[0].fields());
    let head_id=super::prepared_read::single_owning_target(&state,crate::header_graph::KV);
    let head=super::prepared_read::read_retained_prepared(loaded,reader,index,head_id,format,hash,identify,resources,Ghost(records[1].1));
    proof {
        assert(head.contents().3.len()==1);
        assert(head.contents().3[0].fields()==records[1].1.contents().3[0].fields());
        assert(crate::projection_record::checkpoint_contents(head,version,crate::projection_record::ROOT_LABEL@,Some(records[0].0),totals));
        assert(head.contents().2==crate::projection_record::checkpoint_bytes(totals));
    }
    let check=|_:&[u8]| -> (out:Option<()>) ensures out==Some(()) {Some(())};
    let decoded=crate::projection_record::decode(&head,version,crate::projection_record::ROOT_LABEL,check);
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(head.contents().2.len()==17 && head.contents().2[0]==crate::projection_record::CHECKPOINT);
        assert(decoded matches Ok(crate::delta_chain::Head::Checkpoint {tree:Some(id),..}) && id==records[0].0);
    }
    let tree=match decoded {Ok(crate::delta_chain::Head::Checkpoint {tree:Some(id),..})=>id,
        _=>{assert(false);vstd::pervasive::unreached()}};
    let leaf=super::prepared_read::read_retained_prepared(loaded,reader,index,tree,format,hash,identify,resources,Ghost(records[0].1));
    proof {
        assert(leaf.contents().3.len()==0);
        assert(leaf.contents().3.map(|_,edge:crate::ObjectReference|edge.fields()) =~=
            records[0].1.contents().3.map(|_,edge:crate::ObjectReference|edge.fields()));
        assert(crate::checkpoint_leaf_record::encoded(leaf,version,rows));
    }
    let bytes=super::system_leaf::decode_written(leaf,version,Ghost(rows));
    (root,bytes)
}
/// Transfer staged physical evidence through the recovered owning closure before
/// executing the point read. This keeps the reader independent of publication.
#[verifier::spinoff_prover]
#[verifier::rlimit(50)]
pub(crate) fn read_staged<M,H,I>(loaded:&crate::hosted_recovered_roots::Loaded<u64>,system:&u64,
    reader:&crate::read_admission::Reader<M>,index:&BTreeMap<ObjectId,crate::ArenaLocation>,
    version:ObjectFormatVersion,format:crate::indexed_frame::Format,hash:H,identify:I,
    resources:&mut crate::indexed_frame::PreparedReads,
    Ghost(staged):Ghost<Map<ObjectId,ObjectRecord>>,Ghost(records):Ghost<Seq<(ObjectId,ObjectRecord)>>,
    Ghost(rows):Ghost<Seq<crate::checkpoint_entries::Row>>,Ghost(totals):Ghost<crate::checkpoint_totals::NodeTotals>)
    -> (out:(crate::RootState,Vec<u8>))
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(loaded,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        records.len()==4,loaded.roots@.contains_key(*system),loaded.roots@[*system].commit==records[3].0,
        staged.dom().subset_of(index@.dom()),
        forall|id:ObjectId| staged.contains_key(id) ==> super::prepared_read::readable_source(&reader.file,id,#[trigger] index@[id],format,hash,identify,staged[id]),
        forall|j:int| 0<=j<4 ==> staged.contains_key((#[trigger] records[j]).0) && staged[records[j].0]==records[j].1,
        forall|j:int| 1<=j<4 ==> (#[trigger] records[j]).1.contents().3.len()==1
            && records[j].1.contents().3[0].fields().1==records[j-1].0
            && records[j].1.contents().3[0].fields().2 is Owns,
        records[3].1.contents().3[0].fields().0==crate::header_graph::STATE@,
        records[2].1.contents().3[0].fields().0==crate::header_graph::KV@,
        crate::projection_record::checkpoint_contents(records[1].1,version,crate::projection_record::ROOT_LABEL@,Some(records[0].0),totals),
        crate::checkpoint_leaf_record::encoded(records[0].1,version,rows),records[0].1.contents().3.len()==0,
        rows.len()==1,rows[0].key@==crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes) && bytes.len()==16,
        old(resources).sizes().len()>=4,super::prepared_preload::sized(*old(resources),format.limit as nat,1),
        forall|at:u64,e:M::Error| at<reader.file.image().len() ==> !#[trigger] reader.file.io_error(at,e),
    ensures loaded.roots@.get(*system)==Some(out.0),
        rows[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes) && out.1@==bytes@,
        final(resources).sizes()==old(resources).sizes().take(old(resources).sizes().len() as int-4),
{
    hide(vstd::std_specs::btree::btree_map_inv);
    hide(vstd::laws_cmp::obeys_cmp_concrete_eq);
    proof {
        assert forall|id:ObjectId| staged.contains_key(id) && loaded.records@.contains_key(id)
            implies (#[trigger] staged[id]).same_contents(&loaded.records@[id]) by {
            super::prepared_read::readable_media_record(&reader.file,id,index@[id],format,hash,identify,staged[id]);
            crate::hosted_recovered_roots::reread_retained_record(loaded,reader.file.image(),index@,format.scheme,id,&staged[id]);
        }
        retain_chain(loaded,*system,reader.file.image(),index@,format.scheme,staged,records);
        assert forall|j:int| 0<=j<4 implies index@.contains_key((#[trigger] records[j]).0)
            && loaded.records@.contains_key(records[j].0)
            && super::prepared_read::readable_source(&reader.file,records[j].0,index@[records[j].0],format,hash,identify,records[j].1)
            && records[j].1.contents().3.len()<=1 by {assert(staged[records[j].0]==records[j].1);}
    }
    read(loaded,system,reader,index,version,format,hash,identify,resources,Ghost(records),Ghost(rows),Ghost(totals))
}

}
