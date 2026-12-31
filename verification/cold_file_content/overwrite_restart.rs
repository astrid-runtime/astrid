//! Supported overwrite construction joined to actual publication and cold reads.
//! Identity remains an explicit codec boundary for this five-kind witness;
//! these conditional functions do not establish a concrete whole restart call.
use vstd::prelude::*;
use crate::{ObjectId,ObjectRecord,ObjectFormatVersion,indexed_frame::Format};
verus! {
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) fn overwrite_publish_read<HS,H,I,D,JD,JC>(
    original:&[u8],patch:&[u8],offset:usize,ids:[ObjectId;5],
    catalog_version:ObjectFormatVersion,graph_version:ObjectFormatVersion,arena_identity:u64,journal_identity:u64,
    predecessor:crate::RootState,journal_name:&[u8],journal_limit:u64,
    journal_decode:JD,journal_recode:JC,owner:&u64,name:&crate::ContentName,
    version:ObjectFormatVersion,format:Format,hash:H,identify:I,decode:D,
) -> (out:(crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal,
    crate::hosted_recovered_roots::Loaded<u64>,ObjectId,Vec<u8>))
    where HS:crate::frame_probe::HashState,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,D:FnOnce(&[u8])->Option<crate::ContentName>,
        JD:Fn(&[u8])->Option<u64>+Copy,JC:Fn(&u64)->Vec<u8>+Copy,
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        offset<original.len(),patch.len()>0,offset as int+patch.len()<=usize::MAX,
        original.len()<=crate::file_wire::V1_MAXIMUM,offset as int+patch.len()<=crate::file_wire::V1_MAXIMUM,
        vstd::utf8::encode_utf8(name.spelling()).len()+198<=format.limit,
        vstd::utf8::encode_utf8(name.spelling()).len()+17<=isize::MAX/2,
        crate::file_wire::V1_MAXIMUM as int+181<=format.limit<=usize::MAX,
        forall|i:int,j:int| 0<=i<j<5 ==> (#[trigger] ids@[i])!=(#[trigger] ids@[j]),
        vstd::laws_eq::obeys_concrete_eq::<ObjectRecord>(),
        format.scheme.algorithm@!=seq![0u8,0u8],format.scheme.construction@!=seq![0u8,0u8],
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> {
            let k=r.contents().0;
            &&& (k is Chunk ==> d@==ids@[0].digest())
            &&& (k is File ==> d@==ids@[1].digest())
            &&& (k is Directory ==> d@==ids@[2].digest())
            &&& (k is PrincipalState ==> d@==ids@[3].digest())
            &&& (k is Commit ==> d@==ids@[4].digest())
        },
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
    ensures out.0.file==ids@[1],out.0.commit.outcome.binding().0.commit==ids@[4],
        out.1.history@.get(*owner)==Some((out.0.commit.outcome.binding().0,out.0.commit.offset)),
        out.1.end==out.0.durable@.len(),out.1.journal@==Some((out.0.commit.target@,out.0.durable@)),
        out.2==ids@[1],out.3@==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int),
        super::owner_file(out.1.records@,out.0.commit.outcome.binding().0,name,out.2),
{
    let rows=super::constructed_rows::lineage_overwrite_rows(version,catalog_version,graph_version,original,patch,offset,name,ids,predecessor.commit);
    let ghost header=super::constructed_rows::overwrite_header(original@,patch@,offset as int);
    proof {
        super::constructed_rows::encoding_bounds(rows@,format.scheme);
        assert forall|j:int| 0<=j<5 implies {
            let row=#[trigger] rows@[j];
            &&& ObjectRecord::labels_ordered(row.1.contents().3)
            &&& crate::recovered_record::encoding(format.scheme,row.0,row.1).len()<=format.limit
            &&& super::preload_success::pins_record(identify,row.0,row.1)
        } by {
            let source=rows@[j].1;
            assert forall|r:&ObjectRecord,d:[u8;32]| crate::hosted_record_roundtrip::same_fields(*r,source)
                && #[trigger] identify.ensures((r,),d) implies d@==rows@[j].0.digest() by {
                assert(r.contents().0==source.contents().0);
                assert(rows@[j].0==ids@[j]);
                if j==0 {} else if j==1 {} else if j==2 {} else if j==3 {} else {assert(j==4);}
            }
        }
    }
    super::encoded_restart::encode_publish_read::<HS,_,_,_,_,_>(rows,arena_identity,journal_identity,
        predecessor,journal_name,journal_limit,journal_decode,journal_recode,owner,name,version,format,
        hash,identify,decode,Ghost(header),Ghost(2nat))
}
}
