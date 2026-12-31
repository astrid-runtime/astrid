//! Encode owner and System records into the same physical startup arena.
use vstd::prelude::*;
use crate::{ObjectId,ObjectRecord,ObjectFormatVersion,indexed_frame::Format};
use crate::positional_read::Media;
verus! {
pub(crate) proof fn ordered_rank(table:Map<ObjectId,ObjectRecord>,rows:Seq<(ObjectId,ObjectRecord)>) -> (rank:Map<ObjectId,nat>)
    requires rows.map(|_,row:(ObjectId,ObjectRecord)|row.0).no_duplicates(),
        table.dom()==rows.map(|_,row:(ObjectId,ObjectRecord)|row.0).to_set(),
        forall|j:int| 0<=j<rows.len() ==> table[(#[trigger] rows[j]).0]==rows[j].1,
        forall|j:int,k:ObjectId| 0<=j<rows.len() && #[trigger] crate::closure_walk::children(rows[j].1.contents().3).contains(k)
            ==> exists|i:int| 0<=i<j && rows[i].0==k,
    ensures rank.dom()==table.dom(),
        forall|id:ObjectId| rank.contains_key(id) ==> #[trigger] rank[id]<rows.len(),
        crate::closure_walk::ranked(table.map_values(|r:ObjectRecord|crate::closure_walk::children(r.contents().3)),Set::empty(),rank),
{
    let ids=rows.map(|_,row:(ObjectId,ObjectRecord)|row.0);
    let rank=Map::new(table.dom(),|id:ObjectId|ids.index_of(id) as nat);
    ids.to_set_ensures();
    assert forall|p:ObjectId,k:ObjectId| rank.contains_key(p)
        && table.map_values(|r:ObjectRecord|crate::closure_walk::children(r.contents().3))[p].contains(k)
        implies rank.contains_key(k) && rank[k]<rank[p] by {
        let j=ids.index_of(p);assert(ids[j]==p && rows[j].0==p);
        let i=choose|i:int| 0<=i<j && rows[i].0==k;
        assert(ids[i]==k);
        assert(ids.index_of(k)==i);
    }
    rank
}
/// Derive owning closure from construction order independently of publication.
#[verifier::spinoff_prover]
pub(crate) proof fn constructed_closed(table:Map<ObjectId,ObjectRecord>,rows:Seq<(ObjectId,ObjectRecord)>)
    requires rows.map(|_,row:(ObjectId,ObjectRecord)|row.0).no_duplicates(),
        table.dom()==rows.map(|_,row:(ObjectId,ObjectRecord)|row.0).to_set(),
        forall|j:int| 0<=j<rows.len() ==> table[(#[trigger] rows[j]).0]==rows[j].1,
        forall|j:int,k:ObjectId| 0<=j<rows.len() && #[trigger] crate::closure_walk::children(rows[j].1.contents().3).contains(k)
            ==> exists|i:int| 0<=i<j && rows[i].0==k,
    ensures crate::journal_preload::closed_on(table,table.dom()),
{
    let ids=rows.map(|_,row:(ObjectId,ObjectRecord)|row.0);
    ids.to_set_ensures();
    assert forall|id:ObjectId,k:ObjectId| table.contains_key(id) && crate::journal_preload::outgoing(table,id).contains(k)
        implies table.contains_key(k) by {
        let j=ids.index_of(id);
        assert(ids[j]==id && table[id]==rows[j].1);
        let i=choose|i:int| 0<=i<j && rows[i].0==k;
        assert(ids[i]==k);
    }
}

/// Resource sizing follows from the largest actual staged reference vector.
#[verifier::spinoff_prover]
proof fn prepared_sizes(resources:crate::indexed_frame::PreparedReads,rows:Seq<(ObjectId,ObjectRecord)>,
    payload_size:nat,reference_bound:nat)
    requires reference_bound>=1,
        exists|j:int| 0<=j<rows.len() && (#[trigger] rows[j]).1.contents().3.len()==reference_bound,
        forall|i:int,j:int| #![trigger resources.sizes()[i],rows[j]]
            0<=i<resources.sizes().len() && 0<=j<rows.len() ==>
                resources.sizes()[i].0==payload_size && resources.sizes()[i].1>=rows[j].1.contents().3.len(),
    ensures forall|i:int| 0<=i<resources.sizes().len() ==> (#[trigger] resources.sizes()[i]).0>=payload_size
        && resources.sizes()[i].1>=1 && resources.sizes()[i].1>=reference_bound,
{
    let j=choose|j:int| 0<=j<rows.len() && (#[trigger] rows[j]).1.contents().3.len()==reference_bound;
    assert forall|i:int| 0<=i<resources.sizes().len() implies (#[trigger] resources.sizes()[i]).0>=payload_size
        && resources.sizes()[i].1>=1 && resources.sizes()[i].1>=reference_bound by {
        assert(resources.sizes()[i].1>=rows[j].1.contents().3.len());
    }
}

/// Project readable physical rows onto the actual staged map by their identifiers.
#[verifier::spinoff_prover]
proof fn staged_readable<M,H,I>(media:&M,index:Map<ObjectId,crate::ArenaLocation>,format:Format,hash:H,identify:I,
    rows:Seq<(ObjectId,ObjectRecord)>,table:Map<ObjectId,ObjectRecord>,reference_bound:nat)
    where M:Media,H:Fn([u8;8],u64,&[u8])->[u8;32],I:Fn(&ObjectRecord)->[u8;32],
    requires table.dom()==rows.map(|_,row:(ObjectId,ObjectRecord)|row.0).to_set(),
        forall|j:int| 0<=j<rows.len() ==> table[(#[trigger] rows[j]).0]==rows[j].1,
        forall|j:int| 0<=j<rows.len() ==> super::prepared_read::readable_source(
            media,(#[trigger] rows[j]).0,index[rows[j].0],format,hash,identify,rows[j].1)
            && rows[j].1.contents().3.len()<=reference_bound,
    ensures forall|id:ObjectId| table.contains_key(id) ==> super::prepared_read::readable_source(
        media,id,#[trigger] index[id],format,hash,identify,table[id]) && table[id].contents().3.len()<=reference_bound,
{
    let ids=rows.map(|_,row:(ObjectId,ObjectRecord)|row.0);ids.to_set_ensures();
    assert forall|id:ObjectId| table.contains_key(id) implies super::prepared_read::readable_source(
        media,id,#[trigger] index[id],format,hash,identify,table[id]) && table[id].contents().3.len()<=reference_bound by {
        let j=choose|j:int| 0<=j<ids.len() && ids[j]==id;
        assert(rows[j].0==id && table[id]==rows[j].1);
    }
}

/// Prepare the actual physical arena and owned read buffers before publication.
#[verifier::spinoff_prover]
fn prepare_startup<H,I>(rows:Vec<(ObjectId,ObjectRecord)>,identity:u64,format:Format,hash:H,identify:I,
    count:usize,Ghost(reference_bound):Ghost<nat>)
    -> (out:(super::media::StableBytes,std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
        std::collections::BTreeMap<ObjectId,ObjectRecord>,crate::indexed_frame::PreparedReads))
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires rows.len()>0,format.limit<=usize::MAX,reference_bound>=1,
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        format.scheme.algorithm@!=seq![0u8,0u8],format.scheme.construction@!=seq![0u8,0u8],
        rows@.map(|_,row:(ObjectId,ObjectRecord)|row.0).no_duplicates(),
        super::persistence::graph_wire_size(rows@,format.scheme,rows.len() as nat)<=isize::MAX,
        forall|j:int| 0<=j<rows.len() ==> {
            let row=#[trigger] rows@[j];
            &&& ObjectRecord::labels_ordered(row.1.contents().3)
            &&& crate::recovered_record::encoding(format.scheme,row.0,row.1).len()<=format.limit
            &&& super::preload_success::pins_record(identify,row.0,row.1)
            &&& row.1.contents().3.len()<=reference_bound
        },
        exists|j:int| 0<=j<rows.len() && (#[trigger] rows@[j]).1.contents().3.len()==reference_bound,
        forall|j:int,k:ObjectId| 0<=j<rows.len() && #[trigger] crate::closure_walk::children(rows@[j].1.contents().3).contains(k)
            ==> exists|i:int| 0<=i<j && rows@[i].0==k,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((format.magic,n,a),d) && #[trigger] hash.ensures((format.magic,n,b),e) ==> d==e,
    ensures vstd::std_specs::btree::btree_map_inv(&out.1),vstd::std_specs::btree::btree_map_inv(&out.2),
        out.1@.dom()==out.2@.dom(),out.2@.dom()==rows@.map(|_,row:(ObjectId,ObjectRecord)|row.0).to_set(),
        out.2@.dom().len()==rows.len(),
        forall|j:int| 0<=j<rows.len() ==> out.2@.contains_key((#[trigger] rows@[j]).0)
            && out.2@[rows@[j].0]==rows@[j].1,
        out.3.sizes().len()==count,
        forall|i:int| 0<=i<out.3.sizes().len() ==> (#[trigger] out.3.sizes()[i]).0>=format.limit
            && out.3.sizes()[i].1>=1 && out.3.sizes()[i].1>=reference_bound,
        forall|id:ObjectId| out.2@.contains_key(id) ==> super::prepared_read::readable_source(
            &out.0,id,#[trigger] out.1@[id],format,hash,identify,out.2@[id])
            && out.2@[id].contents().3.len()<=reference_bound,
        crate::journal_preload::closed_on(out.2@,out.2@.dom()),
        forall|at:u64,e:()| !#[trigger] out.0.io_error(at,e),
{
    let ghost all_rows=rows@;
    let (media,index)=super::encoded_media::encode_readable(rows.as_slice(),identity,format,hash,identify);
    let resources=super::encoded_media::prepare_graph_reads(rows.as_slice(),format.limit as usize,count);
    let staged=super::encoded_media::into_table(rows);
    proof {
        let ids=all_rows.map(|_,row:(ObjectId,ObjectRecord)|row.0);
        ids.to_set_ensures();ids.unique_seq_to_set();
        staged_readable(&media,index@,format,hash,identify,all_rows,staged@,reference_bound);
        constructed_closed(staged@,all_rows);
        prepared_sizes(resources,all_rows,format.limit as nat,reference_bound);
    }
    (media,index,staged,resources)
}

/// Reserve the four System reads from the actual staged reference vectors.
#[verifier::spinoff_prover]
fn prepare_system_reads(rows:&[(ObjectId,ObjectRecord)],payload_size:usize)
    -> (out:crate::indexed_frame::PreparedReads)
    requires rows.len()>1,rows@[1].1.contents().3.len()==1,
    ensures out.sizes().len()==4,super::prepared_preload::sized(out,payload_size as nat,1),
{
    let resources=super::encoded_media::prepare_graph_reads(rows,payload_size,4);
    proof {
        assert forall|i:int| 0<=i<4 implies (#[trigger] resources.sizes()[i]).0>=payload_size
            && resources.sizes()[i].1>=1 by {
            assert(resources.sizes()[i].1>=rows@[1].1.contents().3.len());
        }
    }
    resources
}

/// Project the constructed System suffix before its actual retained point reads.
#[verifier::spinoff_prover]
fn read_system_suffix<M,H,I>(loaded:&crate::hosted_recovered_roots::Loaded<u64>,system:&u64,
    reader:&crate::read_admission::Reader<M>,index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    version:ObjectFormatVersion,format:Format,hash:H,identify:I,resources:&mut crate::indexed_frame::PreparedReads,
    Ghost(staged):Ghost<Map<ObjectId,ObjectRecord>>,Ghost(all_rows):Ghost<Seq<(ObjectId,ObjectRecord)>>,
    Ghost(system_rows):Ghost<Seq<crate::checkpoint_entries::Row>>,Ghost(totals):Ghost<crate::checkpoint_totals::NodeTotals>)
    -> (out:(crate::RootState,Vec<u8>))
    where M:Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(loaded,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        all_rows.len()>=4,loaded.roots@.contains_key(*system),
        loaded.roots@[*system].commit==all_rows.last().0,staged.dom().subset_of(index@.dom()),
        forall|j:int| 0<=j<all_rows.len() ==> staged.contains_key((#[trigger] all_rows[j]).0)
            && staged[all_rows[j].0]==all_rows[j].1,
        forall|id:ObjectId| staged.contains_key(id) ==> super::prepared_read::readable_source(
            &reader.file,id,#[trigger] index@[id],format,hash,identify,staged[id]),
        forall|j:int| all_rows.len() as int-3<=j<all_rows.len() ==> (#[trigger] all_rows[j]).1.contents().3.len()==1
            && all_rows[j].1.contents().3[0].fields().1==all_rows[j-1].0
            && all_rows[j].1.contents().3[0].fields().2 is Owns,
        all_rows[all_rows.len() as int-1].1.contents().3[0].fields().0==crate::header_graph::STATE@,
        all_rows[all_rows.len() as int-2].1.contents().3[0].fields().0==crate::header_graph::KV@,
        crate::projection_record::checkpoint_contents(all_rows[all_rows.len() as int-3].1,version,
            crate::projection_record::ROOT_LABEL@,Some(all_rows[all_rows.len() as int-4].0),totals),
        crate::checkpoint_leaf_record::encoded(all_rows[all_rows.len() as int-4].1,version,system_rows),
        all_rows[all_rows.len() as int-4].1.contents().3.len()==0,
        system_rows.len()==1,system_rows[0].key@==crate::hosted_mount_generation::mount_watermark_address(),
        system_rows[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes) && bytes.len()==16,
        old(resources).sizes().len()>=4,super::prepared_preload::sized(*old(resources),format.limit as nat,1),
        forall|at:u64,e:M::Error| at<reader.file.image().len() ==> !#[trigger] reader.file.io_error(at,e),
    ensures loaded.roots@.get(*system)==Some(out.0),
        system_rows[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes) && out.1@==bytes@,
{
    let ghost records=all_rows.subrange(all_rows.len() as int-4,all_rows.len() as int);
    proof {
        assert forall|j:int| 0<=j<4 implies staged.contains_key((#[trigger] records[j]).0)
            && staged[records[j].0]==records[j].1 by {assert(records[j]==all_rows[all_rows.len() as int-4+j]);}
    }
    super::system_point::read_staged(loaded,system,reader,index,version,format,hash,identify,
        resources,Ghost(staged),Ghost(records),Ghost(system_rows),Ghost(totals))
}

#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) fn encode_system_publish_read<HS,H,I,D,JD,JC>(
    rows:Vec<(ObjectId,ObjectRecord)>,arena_identity:u64,journal_identity:u64,
    predecessor:crate::RootState,journal_name:&[u8],journal_limit:u64,
    system:u64,system_root:crate::RootState,system_name:&[u8],journal_decode:JD,journal_recode:JC,owner:&u64,name:&crate::ContentName,
    version:ObjectFormatVersion,format:Format,hash:H,identify:I,decode:D,
    Ghost(header):Ghost<crate::file_wire::Header>,Ghost(reference_bound):Ghost<nat>,
    Ghost(system_rows):Ghost<Seq<crate::checkpoint_entries::Row>>,
    Ghost(system_totals):Ghost<crate::checkpoint_totals::NodeTotals>,
) -> (out:(crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal,
    crate::hosted_recovered_roots::Loaded<u64>,ObjectId,Vec<u8>,Vec<u8>))
    where HS:crate::frame_probe::HashState,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,D:FnOnce(&[u8])->Option<crate::ContentName>,
        JD:Fn(&[u8])->Option<u64>+Copy,JC:Fn(&u64)->Vec<u8>+Copy,
    requires system!=*owner,system_root.generation.value()==0,system_name.len()<u64::MAX,
        crate::journal_transition::wire(system_name@,format.scheme,None,system_root).len()<=journal_limit,
        2*(52+journal_limit as int)<=isize::MAX,3*(52+journal_limit as int)<=u64::MAX,
        rows@.map(|_,row:(ObjectId,ObjectRecord)|row.0).contains(system_root.commit),
        forall|j:int| 0<=j<rows.len() && (#[trigger] rows@[j]).0==system_root.commit ==> rows@[j].1.contents().0 is Commit,
        forall|b:&[u8],p:Option<u64>| b@==system_name@ && #[trigger] journal_decode.ensures((b,),p) ==> p==Some(system),
        forall|v:Vec<u8>| #[trigger] journal_recode.ensures((&system,),v) ==> v@==system_name@,
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        9<=rows.len()<=usize::MAX-5,
        system_root.commit==rows@[rows.len() as int-1].0,
        forall|j:int| rows.len() as int-3<=j<rows.len() ==> (#[trigger] rows@[j]).1.contents().3.len()==1
            && rows@[j].1.contents().3[0].fields().1==rows@[j-1].0
            && rows@[j].1.contents().3[0].fields().2 is Owns,
        rows@[rows.len() as int-1].1.contents().3[0].fields().0==crate::header_graph::STATE@,
        rows@[rows.len() as int-2].1.contents().3[0].fields().0==crate::header_graph::KV@,
        crate::projection_record::checkpoint_contents(rows@[rows.len() as int-3].1,version,
            crate::projection_record::ROOT_LABEL@,Some(rows@[rows.len() as int-4].0),system_totals),
        crate::checkpoint_leaf_record::encoded(rows@[rows.len() as int-4].1,version,system_rows),
        rows@[rows.len() as int-4].1.contents().3.len()==0,
        system_rows.len()==1,system_rows[0].key@==crate::hosted_mount_generation::mount_watermark_address(),
        system_rows[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes) && bytes.len()==16,
        rows@.map(|_,row:(ObjectId,ObjectRecord)|row.0).no_duplicates(),
        format.scheme.algorithm@!=seq![0u8,0u8],format.scheme.construction@!=seq![0u8,0u8],
        format.limit<=usize::MAX,
        super::persistence::graph_wire_size(rows@,format.scheme,rows.len() as nat)<=isize::MAX,
        forall|j:int| 0<=j<rows.len() ==> {
            let row=#[trigger] rows@[j];
            &&& crate::ObjectRecord::labels_ordered(row.1.contents().3)
            &&& crate::recovered_record::encoding(format.scheme,row.0,row.1).len()<=format.limit
            &&& super::preload_success::pins_record(identify,row.0,row.1)
        },
        rows@[0].1.contents().3.len()==0,rows@[4].1.contents().0 is Commit,
        reference_bound>=1,
        forall|j:int| 0<=j<rows.len() ==> (#[trigger] rows@[j]).1.contents().3.len()<=reference_bound,
        exists|j:int| 0<=j<rows.len() && (#[trigger] rows@[j]).1.contents().3.len()==reference_bound,
        forall|j:int,k:ObjectId| 0<=j<rows.len() && #[trigger] crate::closure_walk::children(rows@[j].1.contents().3).contains(k)
            ==> exists|i:int| 0<=i<j && rows@[i].0==k,
        forall|j:int| 1<=j<4 ==> (#[trigger] rows@[j]).1.contents().3.len()==1
            && rows@[j].1.contents().3[0].fields().1==rows@[j-1].0
            && rows@[j].1.contents().3[0].fields().2 is Owns,
        crate::header_graph::state_edge(rows@[4].1) matches Some(edge)
            && edge.fields()==(b"state"@,rows@[3].0,crate::ReferenceKind::Owns),
        crate::closure_walk::children(rows@[4].1.contents().3)==Set::empty().insert(rows@[3].0),
        rows@[3].1.contents().3[0].fields().0==b"content"@,
        crate::catalog_leaf_reference::supported_leaf(rows@[2].1),
        rows@[2].1.contents().2.subrange(17,rows@[2].1.contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()),
        crate::file_wire::supported_descriptor(rows@[1].1,version,header),
        header.logical>0,header.chunks==1,
        crate::file_wire::kv_profile_fields(header.minimum,header.average,header.maximum,header.seed),
        crate::chunk_range::valid(rows@[0].1,version,header.logical,1,0),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],value:Option<crate::ContentName>| b@==vstd::utf8::encode_utf8(name.spelling())
            && #[trigger] decode.ensures((b,),value) ==> (value matches Some(key) && key.spelling()==name.spelling()),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((format.magic,n,a),d)
            && #[trigger] hash.ensures((format.magic,n,b),e) ==> d==e,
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
    ensures out.1.history@.get(system)==Some((system_root,0u64)),
        out.1.roots@.get(system)==Some(system_root),
        out.0.file==rows@[1].0,out.0.commit.outcome.binding().0.commit==rows@[4].0,
        out.1.history@.get(*owner)==Some((out.0.commit.outcome.binding().0,out.0.commit.offset)),
        out.1.end==out.0.durable@.len(),
        out.1.journal@==Some((out.0.commit.target@,out.0.durable@)),
        out.2==rows@[1].0,out.3@==rows@[0].1.contents().2,
        super::owner_file(out.1.records@,out.0.commit.outcome.binding().0,name,out.2),
        system_rows[0].value matches crate::checkpoint_value::ValueSlot::Inline(bytes) && out.4@==bytes@,
{
    hide(vstd::std_specs::btree::btree_map_inv);
    hide(vstd::laws_cmp::obeys_cmp_concrete_eq);
    let commit=rows[4].0;let file=rows[1].0;
    let count=rows.len()+5;
    let ghost all_rows=rows@;
    let ghost encoded_rows=rows@.take(5);
    let mut system_resources=prepare_system_reads(rows.as_slice(),format.limit as usize);
    let (media,index,staged,resources)=prepare_startup(rows,arena_identity,format,hash,identify,count,Ghost(reference_bound));
    let reader=crate::read_admission::Reader::recovered(media,0);
    let ghost rank=ordered_rank(staged@,all_rows);
    proof {
        assert(encoded_rows.len()==5);
        assert forall|j:int| 0<=j<5 implies staged@.contains_key((#[trigger] encoded_rows[j]).0)
            && staged@[encoded_rows[j].0]==encoded_rows[j].1 by {
            assert(encoded_rows[j]==all_rows[j]);
        }
        assert(staged@.contains_key(commit) && staged@[commit].contents().0 is Commit);
        assert(staged@.contains_key(system_root.commit) && staged@[system_root.commit].contents().0 is Commit);
        assert(resources.sizes().len()>=staged@.dom().len()+5);
        assert(super::prepared_preload::sized(resources,format.limit as nat,reference_bound));
        assert(encoded_rows[4]==all_rows[4] && encoded_rows[3]==all_rows[3]);
        assert(encoded_rows[2]==all_rows[2] && encoded_rows[1]==all_rows[1] && encoded_rows[0]==all_rows[0]);
    }
    let (published,loaded,file,bytes)=super::system_recovery::publish_system_load_and_read::<HS,_,_,_,_,_,_>(resources,&index,commit,file,
        journal_identity,predecessor,journal_name,journal_limit,system,system_root,system_name,journal_decode,journal_recode,
        &reader,owner,name,version,format,hash,identify,decode,Ghost(staged@),Ghost(encoded_rows),Ghost(header),Ghost(rank),Ghost(reference_bound));
    let (selected,watermark)=read_system_suffix(&loaded,&system,&reader,&index,version,format,hash,identify,
        &mut system_resources,Ghost(staged@),Ghost(all_rows),Ghost(system_rows),Ghost(system_totals));
    assert(selected==system_root);
    (published,loaded,file,bytes,watermark)
}
}
