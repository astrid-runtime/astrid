//! Compose the supported owner graph's physical reads into named-file recovery.
use vstd::prelude::*;
use super::prepared_read::*;
use crate::{ObjectId,ObjectRecord,ObjectFormatVersion,ArenaLocation};
use std::collections::BTreeMap;
verus! {
/// Read a commit with its real lineage references, retaining physical decoding
/// and the owning state selection rather than requiring a singleton commit.
#[verifier::spinoff_prover]
#[verifier::rlimit(80)]
pub(crate) fn read_named_with_lineage<M,H,I,D>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,reader:&crate::read_admission::Reader<M>,
    index:&BTreeMap<ObjectId,ArenaLocation>,owner:&u64,name:&crate::ContentName,
    version:ObjectFormatVersion,format:crate::indexed_frame::Format,hash:H,identify:I,decode:D,
    resources:&mut crate::indexed_frame::PreparedReads,
    Ghost(rows):Ghost<Seq<(ObjectId,ObjectRecord)>>,Ghost(header):Ghost<crate::file_wire::Header>,
) -> (out:(ObjectId,Vec<u8>))
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,D:FnOnce(&[u8])->Option<crate::ContentName>,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        rows.len()==5,recovered.history@.contains_key(*owner),recovered.history@[*owner].0.commit==rows[4].0,
        forall|j:int| 0<=j<5 ==> recovered.records@.contains_key((#[trigger] rows[j]).0)
            && index@.contains_key(rows[j].0)
            && readable_source(&reader.file,rows[j].0,index@[rows[j].0],format,hash,identify,rows[j].1),
        crate::header_graph::state_edge(rows[4].1) matches Some(edge)
            && edge.fields()==(b"state"@,rows[3].0,crate::ReferenceKind::Owns),
        rows[3].1.contents().3.len()==1,rows[3].1.contents().3[0].fields()==(b"content"@,rows[2].0,crate::ReferenceKind::Owns),
        crate::catalog_leaf_reference::supported_leaf(rows[2].1),rows[2].1.contents().3[0].fields().1==rows[1].0,
        rows[2].1.contents().2.subrange(17,rows[2].1.contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()),
        crate::file_wire::supported_descriptor(rows[1].1,version,header),
        rows[1].1.contents().3[0].fields().1==rows[0].0,
        header.logical>0,header.chunks==1,
        crate::file_wire::kv_profile_fields(header.minimum,header.average,header.maximum,header.seed),
        crate::chunk_range::valid(rows[0].1,version,header.logical,1,0),
        old(resources).sizes().len()>=5,
        forall|j:int| 0<=j<old(resources).sizes().len() ==> (#[trigger] old(resources).sizes()[j]).0>=format.limit
            && old(resources).sizes()[j].1>=1
            && old(resources).sizes()[j].1>=rows[4].1.contents().3.len(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],value:Option<crate::ContentName>| b@==vstd::utf8::encode_utf8(name.spelling())
            && #[trigger] decode.ensures((b,),value) ==> (value matches Some(key) && key.spelling()==name.spelling()),
        forall|at:u64,e:M::Error| at<reader.file.image().len() ==> !#[trigger] reader.file.io_error(at,e),
    ensures out.0==rows[1].0,out.1@==rows[0].1.contents().2,
        super::owner_file(recovered.records@,recovered.history@[*owner].0,name,out.0),
        final(resources).sizes()==old(resources).sizes().subrange(0,old(resources).sizes().len() as int-5),
{
    let ghost before=resources.sizes();
    let catalog=read_selected_catalog(recovered,reader,index,owner,format,hash,identify,resources,Ghost(rows[4].1),Ghost(rows[3].1),Ghost(rows[3].0));
    let file=read_supported_leaf(recovered,reader,index,catalog,name,format,hash,identify,decode,resources,Ghost(rows[2].1));
    let bytes=read_supported_file(recovered,reader,index,file,version,format,hash,identify,resources,Ghost(rows[1].1),Ghost(rows[0].1),Ghost(header));
    proof {
        reveal(super::catalog_path);
        assert(super::catalog_path(recovered.records@,name,catalog,catalog,Seq::empty()));
        super::constructed_owner_file(recovered.records@,recovered.history@[*owner].0,name,catalog,catalog,file,Seq::empty());
        let after=resources.sizes();
        assert(after =~= before.subrange(0,before.len() as int-5));
    }
    (file,bytes)
}

/// The root and native owning-closure invariant retain every row in the
/// constructed chain. Unrelated staged rows need not survive preload.
#[verifier::spinoff_prover]
pub(crate) proof fn retained_chain(staged:Map<ObjectId,ObjectRecord>,retained:Map<ObjectId,ObjectRecord>,ids:Seq<ObjectId>)
    requires ids.len()==5,retained.contains_key(ids[4]),
        crate::journal_preload::closed_on(retained,retained.dom()),
        forall|j:int| 0<=j<5 ==> staged.contains_key(#[trigger] ids[j]),
        forall|id:ObjectId| staged.contains_key(id) && retained.contains_key(id)
            ==> (#[trigger] staged[id]).same_contents(&retained[id]),
        forall|j:int| 1<=j<5 ==> exists|at:int| 0<=at<staged[#[trigger] ids[j]].contents().3.len()
            && staged[ids[j]].contents().3[at].fields().2 is Owns
            && staged[ids[j]].contents().3[at].fields().1==ids[j-1],
    ensures forall|j:int| 0<=j<5 ==> retained.contains_key(#[trigger] ids[j]),
{
    let slots=Seq::new(5,|j:int| if 1<=j<5 {choose|slot:int|
        0<=slot<staged[ids[j]].contents().3.len()
        && staged[ids[j]].contents().3[slot].fields().2 is Owns
        && staged[ids[j]].contents().3[slot].fields().1==ids[j-1]} else {0});
    assert forall|j:int| 1<=j<5 implies 0<=slots[j]<staged[#[trigger] ids[j]].contents().3.len()
        && staged[ids[j]].contents().3[slots[j]].fields().2 is Owns
        && staged[ids[j]].contents().3[slots[j]].fields().1==ids[j-1] by {}
    chain_prefix(staged,retained,ids,slots,4);
}

proof fn chain_prefix(staged:Map<ObjectId,ObjectRecord>,retained:Map<ObjectId,ObjectRecord>,ids:Seq<ObjectId>,slots:Seq<int>,at:int)
    requires ids.len()==5,slots.len()==5,0<=at<5,retained.contains_key(ids[at]),
        crate::journal_preload::closed_on(retained,retained.dom()),
        forall|j:int| 0<=j<5 ==> staged.contains_key(#[trigger] ids[j]),
        forall|id:ObjectId| staged.contains_key(id) && retained.contains_key(id)
            ==> (#[trigger] staged[id]).same_contents(&retained[id]),
        forall|j:int| 1<=j<5 ==> 0<=slots[j]<staged[#[trigger] ids[j]].contents().3.len()
            && staged[ids[j]].contents().3[slots[j]].fields().2 is Owns
            && staged[ids[j]].contents().3[slots[j]].fields().1==ids[j-1],
    ensures forall|j:int| 0<=j<=at ==> retained.contains_key(#[trigger] ids[j]),
    decreases at,
{
    if at>0 {
        assert(staged[ids[at]].same_contents(&retained[ids[at]]));
        let position=slots[at];
        super::recovery::retained_owned_child(staged,retained,ids[at],position);
        assert(retained.contains_key(ids[at-1]));
        chain_prefix(staged,retained,ids,slots,at-1);
    }
}

/// Derive the named chain's retained members from shared physical records and
/// the preload closure. This separates graph correspondence from read resources.
#[verifier::spinoff_prover]
#[verifier::rlimit(40)]
proof fn retained_read_rows<M,H,I>(
    loaded:&crate::hosted_recovered_roots::Loaded<u64>,media:&M,
    index:Map<ObjectId,ArenaLocation>,format:crate::indexed_frame::Format,hash:H,identify:I,
    staged:Map<ObjectId,ObjectRecord>,rows:Seq<(ObjectId,ObjectRecord)>,
)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32],I:Fn(&ObjectRecord)->[u8;32],
    requires crate::hosted_recovered_roots::retained(loaded,media.image(),index,format.scheme),
        rows.len()==5,loaded.records@.contains_key(rows[4].0),
        forall|j:int| 0<=j<5 ==> staged.contains_key((#[trigger] rows[j]).0) && staged[rows[j].0]==rows[j].1,
        forall|id:ObjectId| staged.contains_key(id) ==> index.contains_key(id)
            && #[trigger] readable_source(media,id,index[id],format,hash,identify,staged[id]),
        forall|j:int| 1<=j<5 ==> exists|at:int| 0<=at<(#[trigger] rows[j]).1.contents().3.len()
            && rows[j].1.contents().3[at].fields().2 is Owns
            && rows[j].1.contents().3[at].fields().1==rows[j-1].0,
    ensures forall|j:int| 0<=j<5 ==> loaded.records@.contains_key((#[trigger] rows[j]).0)
        && index.contains_key(rows[j].0)
        && readable_source(media,rows[j].0,index[rows[j].0],format,hash,identify,rows[j].1),
{
    let ids=rows.map(|_,row:(ObjectId,ObjectRecord)|row.0);
    assert(ids.len()==5);
    assert forall|j:int| 1<=j<5 implies exists|at:int| 0<=at<staged[#[trigger] ids[j]].contents().3.len()
        && staged[ids[j]].contents().3[at].fields().2 is Owns
        && staged[ids[j]].contents().3[at].fields().1==ids[j-1] by {
        assert(staged[ids[j]]==rows[j].1);
        let at=choose|at:int| 0<=at<rows[j].1.contents().3.len()
            && rows[j].1.contents().3[at].fields().2 is Owns
            && rows[j].1.contents().3[at].fields().1==rows[j-1].0;
        assert(staged[ids[j]].contents().3[at].fields().1==ids[j-1]);
    }
    assert forall|id:ObjectId| staged.contains_key(id) && loaded.records@.contains_key(id)
        implies (#[trigger] staged[id]).same_contents(&loaded.records@[id]) by {
        readable_media_record(media,id,index[id],format,hash,identify,staged[id]);
        crate::hosted_recovered_roots::reread_retained_record(loaded,media.image(),index,format.scheme,id,&staged[id]);
    }
    retained_chain(staged,loaded.records@,ids);
    assert forall|j:int| 0<=j<5 implies loaded.records@.contains_key((#[trigger] rows[j]).0)
        && index.contains_key(rows[j].0)
        && readable_source(media,rows[j].0,index[rows[j].0],format,hash,identify,rows[j].1) by {assert(ids[j]==rows[j].0);}
}

/// Extract actual owning slots, including the state selected among lineage.
#[verifier::spinoff_prover]
proof fn selected_chain(rows:Seq<(ObjectId,ObjectRecord)>)
    requires rows.len()==5,
        crate::header_graph::state_edge(rows[4].1) matches Some(edge)
            && edge.fields()==(b"state"@,rows[3].0,crate::ReferenceKind::Owns),
        forall|j:int| 1<=j<4 ==> (#[trigger] rows[j]).1.contents().3.len()==1
            && rows[j].1.contents().3[0].fields().2 is Owns
            && rows[j].1.contents().3[0].fields().1==rows[j-1].0,
    ensures forall|j:int| 1<=j<5 ==> exists|slot:int| 0<=slot<(#[trigger] rows[j]).1.contents().3.len()
        && rows[j].1.contents().3[slot].fields().2 is Owns
        && rows[j].1.contents().3[slot].fields().1==rows[j-1].0,
{
        super::prepared_read::selected_member(rows[4].1.contents().3,b"state"@,0,rows[4].1.contents().3.len() as int);
        assert forall|j:int| 1<=j<5 implies exists|slot:int| 0<=slot<(#[trigger] rows[j]).1.contents().3.len()
            && rows[j].1.contents().3[slot].fields().2 is Owns
            && rows[j].1.contents().3[slot].fields().1==rows[j-1].0 by {
            if j==4 {
                let edge=crate::header_graph::state_edge(rows[4].1).unwrap();
                assert(rows[4].1.contents().3.contains(edge));
                let slot=rows[4].1.contents().3.index_of(edge);
                assert(rows[4].1.contents().3[slot].fields()==(b"state"@,rows[3].0,crate::ReferenceKind::Owns));
            } else {assert(rows[j].1.contents().3[0].fields().1==rows[j-1].0);}
        }
}

/// Compose startup preload with the following physical named-file read while
/// accounting for the same finite resource pool across both phases.
#[verifier::spinoff_prover]
#[verifier::rlimit(80)]
pub(crate) fn load_and_read<M,H,I,D>(
    resources:crate::indexed_frame::PreparedReads,index:&BTreeMap<ObjectId,ArenaLocation>,
    history:BTreeMap<u64,(crate::RootState,u64)>,end:u64,
    reader:&crate::read_admission::Reader<M>,owner:&u64,name:&crate::ContentName,
    version:ObjectFormatVersion,format:crate::indexed_frame::Format,hash:H,identify:I,decode:D,
    Ghost(staged):Ghost<Map<ObjectId,ObjectRecord>>,Ghost(rows):Ghost<Seq<(ObjectId,ObjectRecord)>>,
    Ghost(header):Ghost<crate::file_wire::Header>,Ghost(rank):Ghost<Map<ObjectId,nat>>,Ghost(refs):Ghost<nat>,
) -> (out:(crate::hosted_recovered_roots::Loaded<u64>,ObjectId,Vec<u8>))
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,D:FnOnce(&[u8])->Option<crate::ContentName>,
    requires vstd::std_specs::btree::btree_map_inv(index),vstd::std_specs::btree::btree_map_inv(&history),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        rows.len()==5,history@.contains_key(*owner),history@[*owner].0.commit==rows[4].0,
        staged.dom()==index@.dom(),rank.dom()==staged.dom(),
        crate::journal_preload::closed_on(staged,staged.dom()),
        crate::closure_walk::ranked(staged.map_values(|r:ObjectRecord|crate::closure_walk::children(r.contents().3)),Set::empty(),rank),
        forall|p:u64| history@.contains_key(p) ==> staged.contains_key(#[trigger] history@[p].0.commit)
            && staged[history@[p].0.commit].contents().0 is Commit,
        forall|id:ObjectId| staged.contains_key(id) ==> readable_source(&reader.file,id,#[trigger] index@[id],format,hash,identify,staged[id])
            && staged[id].contents().3.len()<=refs,
        forall|j:int| 0<=j<5 ==> staged.contains_key((#[trigger] rows[j]).0) && staged[rows[j].0]==rows[j].1,
        refs>=1,rows[4].1.contents().3.len()<=refs,
        crate::header_graph::state_edge(rows[4].1) matches Some(edge)
            && edge.fields()==(b"state"@,rows[3].0,crate::ReferenceKind::Owns),
        rows[3].1.contents().3.len()==1,rows[3].1.contents().3[0].fields()==(b"content"@,rows[2].0,crate::ReferenceKind::Owns),
        crate::catalog_leaf_reference::supported_leaf(rows[2].1),rows[2].1.contents().3[0].fields().1==rows[1].0,
        rows[2].1.contents().2.subrange(17,rows[2].1.contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()),
        crate::file_wire::supported_descriptor(rows[1].1,version,header),
        rows[1].1.contents().3[0].fields().1==rows[0].0,
        header.logical>0,header.chunks==1,
        crate::file_wire::kv_profile_fields(header.minimum,header.average,header.maximum,header.seed),
        crate::chunk_range::valid(rows[0].1,version,header.logical,1,0),
        resources.sizes().len()>=staged.dom().len()+5,
        super::prepared_preload::sized(resources,format.limit as nat,refs),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],value:Option<crate::ContentName>| b@==vstd::utf8::encode_utf8(name.spelling())
            && #[trigger] decode.ensures((b,),value) ==> (value matches Some(key) && key.spelling()==name.spelling()),
        forall|at:u64,e:M::Error| at<reader.file.image().len() ==> !#[trigger] reader.file.io_error(at,e),
    ensures out.0.history@==history@,out.0.end==end,
        crate::hosted_recovered_roots::retained(&out.0,reader.file.image(),index@,format.scheme),
        out.1==rows[1].0,out.2@==rows[0].1.contents().2,
        super::owner_file(out.0.records@,history@[*owner].0,name,out.1),
{
    hide(vstd::std_specs::btree::btree_map_inv);
    hide(vstd::laws_cmp::obeys_cmp_concrete_eq);
    let ghost available=resources.sizes().len();
    proof {
        assert forall|id:ObjectId| staged.contains_key(id) implies {
            let loc=#[trigger] index@[id];
            &&& super::preload_success::framed_record(reader.file.image(),id,loc,format.magic,format.version,format.scheme,staged[id])
            &&& loc.payload_len<=format.limit && loc.payload_len<=format.limit as nat
            &&& staged[id].contents().3.len()<=refs
            &&& super::preload_success::stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,staged[id]),loc.payload_len,loc.checksum)
            &&& super::preload_success::pins_record(identify,id,staged[id])
        } by {assert(readable_source(&reader.file,id,index@[id],format,hash,identify,staged[id]));}
    }
    let (remaining,loaded)=super::prepared_preload::load_prepared(resources,index,history,end,
        &reader.file,format,hash,identify,Ghost(staged),Ghost((format.limit as nat,refs)),Ghost(rank));
    proof {
        vstd::set_lib::lemma_len_subset(loaded.records@.dom(),staged.dom());
        assert(remaining.sizes().len()>=5);
        assert forall|id:ObjectId| staged.contains_key(id) implies readable_source(&reader.file,id,#[trigger] index@[id],format,hash,identify,staged[id])
            && staged[id].contents().3.len()<=refs by {
            assert(super::preload_success::framed_record(reader.file.image(),id,index@[id],format.magic,format.version,format.scheme,staged[id]));
            assert(super::preload_success::stable_checksum(hash,format.magic,
                crate::recovered_record::encoding(format.scheme,id,staged[id]),index@[id].payload_len,index@[id].checksum));
            assert(super::preload_success::pins_record(identify,id,staged[id]));
        }
    }
    read_loaded(remaining,index,loaded,reader,owner,name,version,format,hash,identify,decode,
        Ghost(staged),Ghost(rows),Ghost(header),Ghost(refs))
}

/// Isolate the named read after startup has established physical retention.
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) fn read_loaded<M,H,I,D>(
    mut resources:crate::indexed_frame::PreparedReads,index:&BTreeMap<ObjectId,ArenaLocation>,
    loaded:crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,owner:&u64,name:&crate::ContentName,
    version:ObjectFormatVersion,format:crate::indexed_frame::Format,hash:H,identify:I,decode:D,
    Ghost(staged):Ghost<Map<ObjectId,ObjectRecord>>,Ghost(rows):Ghost<Seq<(ObjectId,ObjectRecord)>>,
    Ghost(header):Ghost<crate::file_wire::Header>,Ghost(refs):Ghost<nat>,
) -> (out:(crate::hosted_recovered_roots::Loaded<u64>,ObjectId,Vec<u8>))
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,D:FnOnce(&[u8])->Option<crate::ContentName>,
    requires vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        crate::hosted_recovered_roots::retained(&loaded,reader.file.image(),index@,format.scheme),
        rows.len()==5,loaded.history@.contains_key(*owner),loaded.history@[*owner].0.commit==rows[4].0,
        staged.dom().subset_of(index@.dom()),
        forall|id:ObjectId| staged.contains_key(id) ==> readable_source(&reader.file,id,#[trigger] index@[id],format,hash,identify,staged[id])
            && staged[id].contents().3.len()<=refs,
        forall|j:int| 0<=j<5 ==> staged.contains_key((#[trigger] rows[j]).0) && staged[rows[j].0]==rows[j].1,
        refs>=1,rows[4].1.contents().3.len()<=refs,
        crate::header_graph::state_edge(rows[4].1) matches Some(edge)
            && edge.fields()==(b"state"@,rows[3].0,crate::ReferenceKind::Owns),
        rows[3].1.contents().3.len()==1,rows[3].1.contents().3[0].fields()==(b"content"@,rows[2].0,crate::ReferenceKind::Owns),
        crate::catalog_leaf_reference::supported_leaf(rows[2].1),rows[2].1.contents().3[0].fields().1==rows[1].0,
        rows[2].1.contents().2.subrange(17,rows[2].1.contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()),
        crate::file_wire::supported_descriptor(rows[1].1,version,header),
        rows[1].1.contents().3[0].fields().1==rows[0].0,
        header.logical>0,header.chunks==1,
        crate::file_wire::kv_profile_fields(header.minimum,header.average,header.maximum,header.seed),
        crate::chunk_range::valid(rows[0].1,version,header.logical,1,0),
        resources.sizes().len()>=5,
        super::prepared_preload::sized(resources,format.limit as nat,refs),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],value:Option<crate::ContentName>| b@==vstd::utf8::encode_utf8(name.spelling())
            && #[trigger] decode.ensures((b,),value) ==> (value matches Some(key) && key.spelling()==name.spelling()),
        forall|at:u64,e:M::Error| at<reader.file.image().len() ==> !#[trigger] reader.file.io_error(at,e),
    ensures out.0.history@==loaded.history@,out.0.end==loaded.end,
        crate::hosted_recovered_roots::retained(&out.0,reader.file.image(),index@,format.scheme),
        out.1==rows[1].0,out.2@==rows[0].1.contents().2,
        super::owner_file(out.0.records@,loaded.history@[*owner].0,name,out.1),
{
    proof {
        selected_chain(rows);
        assert forall|id:ObjectId| staged.contains_key(id) implies index@.contains_key(id)
            && #[trigger] readable_source(&reader.file,id,index@[id],format,hash,identify,staged[id]) by {
            assert(staged.dom().subset_of(index@.dom()));
        }
        retained_read_rows(&loaded,&reader.file,index@,format,hash,identify,staged,rows);
    }
    let (file,bytes)=read_named_with_lineage(&loaded,reader,index,owner,name,version,format,hash,identify,decode,
        &mut resources,Ghost(rows),Ghost(header));
    (loaded,file,bytes)
}

/// Compose the native publisher and live journal scan with prepared startup and
/// named reads. The returned history originates in the publication bytes.
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) fn publish_load_and_read<HS,M,H,I,D,JD,JC>(
    resources:crate::indexed_frame::PreparedReads,index:&BTreeMap<ObjectId,ArenaLocation>,
    commit:ObjectId,file_id:ObjectId,journal_identity:u64,predecessor:crate::RootState,journal_name:&[u8],journal_limit:u64,
    journal_decode:JD,journal_recode:JC,
    reader:&crate::read_admission::Reader<M>,owner:&u64,name:&crate::ContentName,
    version:ObjectFormatVersion,format:crate::indexed_frame::Format,hash:H,identify:I,decode:D,
    Ghost(staged):Ghost<Map<ObjectId,ObjectRecord>>,Ghost(rows):Ghost<Seq<(ObjectId,ObjectRecord)>>,
    Ghost(header):Ghost<crate::file_wire::Header>,Ghost(rank):Ghost<Map<ObjectId,nat>>,Ghost(refs):Ghost<nat>,
) -> (out:(crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal,
    crate::hosted_recovered_roots::Loaded<u64>,ObjectId,Vec<u8>))
    where HS:crate::frame_probe::HashState,M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,D:FnOnce(&[u8])->Option<crate::ContentName>,
        JD:Fn(&[u8])->Option<u64>+Copy,JC:Fn(&u64)->Vec<u8>+Copy,
    requires vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        rows.len()==5,commit==rows[4].0,file_id==rows[1].0,staged.contains_key(rows[4].0),staged[rows[4].0].contents().0 is Commit,
        staged.dom()==index@.dom(),rank.dom()==staged.dom(),
        crate::journal_preload::closed_on(staged,staged.dom()),
        crate::closure_walk::ranked(staged.map_values(|r:ObjectRecord|crate::closure_walk::children(r.contents().3)),Set::empty(),rank),
        forall|id:ObjectId| staged.contains_key(id) ==> readable_source(&reader.file,id,#[trigger] index@[id],format,hash,identify,staged[id])
            && staged[id].contents().3.len()<=refs,
        forall|j:int| 0<=j<5 ==> staged.contains_key((#[trigger] rows[j]).0) && staged[rows[j].0]==rows[j].1,
        refs>=1,rows[4].1.contents().3.len()<=refs,
        crate::header_graph::state_edge(rows[4].1) matches Some(edge)
            && edge.fields()==(b"state"@,rows[3].0,crate::ReferenceKind::Owns),
        rows[3].1.contents().3.len()==1,rows[3].1.contents().3[0].fields()==(b"content"@,rows[2].0,crate::ReferenceKind::Owns),
        crate::catalog_leaf_reference::supported_leaf(rows[2].1),rows[2].1.contents().3[0].fields().1==rows[1].0,
        rows[2].1.contents().2.subrange(17,rows[2].1.contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()),
        crate::file_wire::supported_descriptor(rows[1].1,version,header),
        rows[1].1.contents().3[0].fields().1==rows[0].0,
        header.logical>0,header.chunks==1,
        crate::file_wire::kv_profile_fields(header.minimum,header.average,header.maximum,header.seed),
        crate::chunk_range::valid(rows[0].1,version,header.logical,1,0),
        resources.sizes().len()>=staged.dom().len()+5,
        super::prepared_preload::sized(resources,format.limit as nat,refs),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],value:Option<crate::ContentName>| b@==vstd::utf8::encode_utf8(name.spelling())
            && #[trigger] decode.ensures((b,),value) ==> (value matches Some(key) && key.spelling()==name.spelling()),
        forall|at:u64,e:M::Error| at<reader.file.image().len() ==> !#[trigger] reader.file.io_error(at,e),
        predecessor.generation.value()==0,journal_name.len()<u64::MAX,
        journal_name.len() as int+105<=journal_limit,52+journal_limit as int<=isize::MAX,
        2*(52+journal_limit as int)<=u64::MAX,
        vstd::pervasive::obeys_clone_eq::<u64>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((crate::arena_frame::ROOT_MAGIC,n,a),d)
            && #[trigger] hash.ensures((crate::arena_frame::ROOT_MAGIC,n,b),e) ==> d==e,
        forall|b:&[u8]| #[trigger] journal_decode.requires((b,)),
        forall|b:&[u8],p:Option<u64>| b@==journal_name@ && #[trigger] journal_decode.ensures((b,),p) ==> p==Some(*owner),
        forall|p:&u64| #[trigger] journal_recode.requires((p,)),
        forall|v:Vec<u8>| #[trigger] journal_recode.ensures((owner,),v) ==> v@==journal_name@,
    ensures out.0.file==rows[1].0,out.0.commit.outcome.binding().0.commit==rows[4].0,
        out.1.history@.get(*owner)==Some((out.0.commit.outcome.binding().0,out.0.commit.offset)),
        out.1.end==out.0.durable@.len(),
        out.1.journal@==Some((out.0.commit.target@,out.0.durable@)),
        crate::hosted_recovered_roots::retained(&out.1,reader.file.image(),index@,format.scheme),
        out.2==rows[1].0,out.3@==rows[0].1.contents().2,
        super::owner_file(out.1.records@,out.0.commit.outcome.binding().0,name,out.2),
{
    let (history,published)=super::journal::initial_owner_publication_restart::<HS,H,JD,JC>(
        journal_identity,*owner,predecessor,commit,file_id,journal_name,format.scheme,journal_limit,
        hash,journal_decode,journal_recode);
    let body=match crate::journal_transition::encode(journal_name,format.scheme,Some(predecessor),published.commit.outcome.root()) {
        Some(body)=>body,None=>{assert(false);vstd::pervasive::unreached()},
    };
    proof {
        assert(body@==published.commit.payload@);
        assert(published.durable@.len()==published.commit.offset as int+52+body.len());
        assert(published.durable@.len()<=u64::MAX);
    }
    let end=published.commit.offset.saturating_add(52).saturating_add(body.len() as u64);
    assert(end==published.durable@.len());
    let (mut loaded,file,bytes)=load_and_read(resources,index,history,end,reader,owner,name,version,format,
        hash,identify,decode,Ghost(staged),Ghost(rows),Ghost(header),Ghost(rank),Ghost(refs));
    loaded.journal=Ghost(Some((published.commit.target@,published.durable@)));
    (published,loaded,file,bytes)
}
}
