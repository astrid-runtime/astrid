//! Encode actual staged rows before publication, cold preload and named reads.
use vstd::prelude::*;
use crate::{ObjectId,ObjectRecord,ObjectFormatVersion,indexed_frame::Format};
use crate::positional_read::Media;
verus! {
/// No physical arena, recovered table or read resources are supplied. Each is
/// constructed from the actual rows before the native publisher and startup run.
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) fn encode_publish_read<HS,H,I,D,JD,JC>(
    rows:Vec<(ObjectId,ObjectRecord)>,arena_identity:u64,journal_identity:u64,
    predecessor:crate::RootState,journal_name:&[u8],journal_limit:u64,
    journal_decode:JD,journal_recode:JC,owner:&u64,name:&crate::ContentName,
    version:ObjectFormatVersion,format:Format,hash:H,identify:I,decode:D,
    Ghost(header):Ghost<crate::file_wire::Header>,Ghost(reference_bound):Ghost<nat>,
) -> (out:(crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal,
    crate::hosted_recovered_roots::Loaded<u64>,ObjectId,Vec<u8>))
    where HS:crate::frame_probe::HashState,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,D:FnOnce(&[u8])->Option<crate::ContentName>,
        JD:Fn(&[u8])->Option<u64>+Copy,JC:Fn(&u64)->Vec<u8>+Copy,
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        rows.len()==5,rows@.map(|_,row:(ObjectId,ObjectRecord)|row.0).no_duplicates(),
        format.scheme.algorithm@!=seq![0u8,0u8],format.scheme.construction@!=seq![0u8,0u8],
        format.limit<=usize::MAX,
        super::persistence::graph_wire_size(rows@,format.scheme,5)<=isize::MAX,
        forall|j:int| 0<=j<5 ==> {
            let row=#[trigger] rows@[j];
            &&& crate::ObjectRecord::labels_ordered(row.1.contents().3)
            &&& crate::recovered_record::encoding(format.scheme,row.0,row.1).len()<=format.limit
            &&& super::preload_success::pins_record(identify,row.0,row.1)
        },
        rows@[0].1.contents().3.len()==0,rows@[4].1.contents().0 is Commit,
        reference_bound==if rows@[4].1.contents().3.len()>1 {rows@[4].1.contents().3.len()} else {1nat},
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
    ensures out.0.file==rows@[1].0,out.0.commit.outcome.binding().0.commit==rows@[4].0,
        out.1.history@.get(*owner)==Some((out.0.commit.outcome.binding().0,out.0.commit.offset)),
        out.1.end==out.0.durable@.len(),
        out.1.journal@==Some((out.0.commit.target@,out.0.durable@)),
        out.2==rows@[1].0,out.3@==rows@[0].1.contents().2,
        super::owner_file(out.1.records@,out.0.commit.outcome.binding().0,name,out.2),
{
    let commit=rows[4].0;let file=rows[1].0;
    let ghost encoded_rows=rows@;
    let (media,index)=super::encoded_media::encode_readable(rows.as_slice(),arena_identity,format,hash,identify);
    let resources=super::encoded_media::prepare_graph_reads(rows.as_slice(),format.limit as usize,10);
    let staged=super::encoded_media::into_table(rows);
    let reader=crate::read_admission::Reader::recovered(media,0);
    proof {
        let ids=encoded_rows.map(|_,row:(ObjectId,ObjectRecord)|row.0);
        ids.to_set_ensures();
        ids.unique_seq_to_set();
        assert(ids.to_set().len()==5);
        assert(staged@.dom().len()==5);
        assert(resources.sizes().len()==10);
        assert forall|id:ObjectId| staged@.contains_key(id) implies
            super::prepared_read::readable_source(&reader.file,id,#[trigger] index@[id],format,hash,identify,staged@[id])
            && staged@[id].contents().3.len()<=reference_bound by {
            let j=choose|j:int| 0<=j<ids.len() && ids[j]==id;
            assert(encoded_rows[j].0==id && staged@[id]==encoded_rows[j].1);
        }
        assert forall|j:int| 0<=j<5 implies crate::journal_preload::outgoing(staged@,#[trigger] ids[j])==
            if j==0 {Set::empty()} else {Set::empty().insert(ids[j-1])} by {
            let refs=staged@[ids[j]].contents().3;
            reveal_with_fuel(crate::closure_walk::children,2);
            if j==0 {assert(refs =~= Seq::empty());}
            else if j<4 {assert(refs.len()==1);assert(refs.skip(1) =~= Seq::empty());}
            else {assert(crate::closure_walk::children(refs)==Set::empty().insert(ids[3]));}
        }
        assert(crate::journal_preload::closed_on(staged@,staged@.dom()));
        assert forall|i:int| 0<=i<resources.sizes().len() implies (#[trigger] resources.sizes()[i]).0>=format.limit
            && resources.sizes()[i].1>=1
            && resources.sizes()[i].1>=reference_bound by {assert(encoded_rows[1].1.contents().3.len()==1);}
    }
    let ghost rank=super::prepared_preload::single_owner_rank(staged@,encoded_rows.map(|_,row:(ObjectId,ObjectRecord)|row.0));
    super::supported_named::publish_load_and_read::<HS,_,_,_,_,_,_>(resources,&index,commit,file,
        journal_identity,predecessor,journal_name,journal_limit,journal_decode,journal_recode,
        &reader,owner,name,version,format,hash,identify,decode,Ghost(staged@),Ghost(encoded_rows),Ghost(header),Ghost(rank),Ghost(reference_bound))
}
}
