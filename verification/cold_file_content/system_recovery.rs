//! Load the actual System and owner history after native owner publication.
use vstd::prelude::*;
use super::prepared_read::readable_source;
use crate::{ObjectId,ObjectRecord,ObjectFormatVersion,ArenaLocation};
use std::collections::BTreeMap;
verus! {
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) fn publish_system_load_and_read<HS,M,H,I,D,JD,JC>(
    resources:crate::indexed_frame::PreparedReads,index:&BTreeMap<ObjectId,ArenaLocation>,
    commit:ObjectId,file_id:ObjectId,journal_identity:u64,predecessor:crate::RootState,journal_name:&[u8],journal_limit:u64,
    system:u64,system_root:crate::RootState,system_name:&[u8],journal_decode:JD,journal_recode:JC,
    reader:&crate::read_admission::Reader<M>,owner:&u64,name:&crate::ContentName,
    version:ObjectFormatVersion,format:crate::indexed_frame::Format,hash:H,identify:I,decode:D,
    Ghost(staged):Ghost<Map<ObjectId,ObjectRecord>>,Ghost(rows):Ghost<Seq<(ObjectId,ObjectRecord)>>,
    Ghost(header):Ghost<crate::file_wire::Header>,Ghost(rank):Ghost<Map<ObjectId,nat>>,Ghost(refs):Ghost<nat>,
) -> (out:(crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal,
    crate::hosted_recovered_roots::Loaded<u64>,ObjectId,Vec<u8>))
    where HS:crate::frame_probe::HashState,M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,D:FnOnce(&[u8])->Option<crate::ContentName>,
        JD:Fn(&[u8])->Option<u64>+Copy,JC:Fn(&u64)->Vec<u8>+Copy,
    requires system!=*owner,system_root.generation.value()==0,
        system_name.len()<u64::MAX,
        crate::journal_transition::wire(system_name@,format.scheme,None,system_root).len()<=journal_limit,
        2*(52+journal_limit as int)<=isize::MAX,3*(52+journal_limit as int)<=u64::MAX,
        staged.contains_key(system_root.commit),staged[system_root.commit].contents().0 is Commit,
        forall|b:&[u8],p:Option<u64>| b@==system_name@ && #[trigger] journal_decode.ensures((b,),p) ==> p==Some(system),
        forall|v:Vec<u8>| #[trigger] journal_recode.ensures((&system,),v) ==> v@==system_name@,
        vstd::std_specs::btree::btree_map_inv(index),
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
    ensures out.1.history@.get(system)==Some((system_root,0u64)),
        out.1.roots@.get(system)==Some(system_root),
        out.0.file==rows[1].0,out.0.commit.outcome.binding().0.commit==rows[4].0,
        out.1.history@.get(*owner)==Some((out.0.commit.outcome.binding().0,out.0.commit.offset)),
        out.1.end==out.0.durable@.len(),
        out.1.journal@==Some((out.0.commit.target@,out.0.durable@)),
        crate::hosted_recovered_roots::retained(&out.1,reader.file.image(),index@,format.scheme),
        out.2==rows[1].0,out.3@==rows[0].1.contents().2,
        super::owner_file(out.1.records@,out.0.commit.outcome.binding().0,name,out.2),
{
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(format.scheme.algorithm@.len()==2 && format.scheme.construction@.len()==2);
        assert(predecessor.commit.digest().len()==32);
        assert(crate::journal_transition::wire(journal_name@,format.scheme,None,predecessor).len()==journal_name.len()+57);
    }
    let (history,published)=super::system_journal::two_owner_publication_restart::<HS,H,JD,JC>(
        (system_name,journal_name),(system,*owner),(system_root,predecessor),commit,file_id,journal_identity,
        format.scheme,journal_limit,hash,journal_decode,journal_recode);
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
    proof {
        assert forall|p:u64| history@.contains_key(p) implies staged.contains_key(#[trigger] history@[p].0.commit)
            && staged[history@[p].0.commit].contents().0 is Commit by {
            assert(p==system || p==*owner);
        }
    }
    let (mut loaded,file,bytes)=super::supported_named::load_and_read(resources,index,history,end,reader,owner,name,version,format,
        hash,identify,decode,Ghost(staged),Ghost(rows),Ghost(header),Ghost(rank),Ghost(refs));
    loaded.journal=Ghost(Some((published.commit.target@,published.durable@)));
    (published,loaded,file,bytes)
}
}
