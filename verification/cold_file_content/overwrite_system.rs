//! Construct owner overwrite and System watermark before actual shared recovery.
use vstd::prelude::*;
use crate::{ObjectId,ObjectRecord,ObjectFormatVersion,indexed_frame::Format};
verus! {
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) fn overwrite_system_publish_read<HS,H,I,D,JD,JC>(
    original:&[u8],patch:&[u8],offset:usize,ids:[ObjectId;9],namespace:u64,sequence:u64,system:u64,system_name:&[u8],
    catalog_version:ObjectFormatVersion,graph_version:ObjectFormatVersion,arena_identity:u64,journal_identity:u64,
    predecessor:crate::RootState,journal_name:&[u8],journal_limit:u64,
    journal_decode:JD,journal_recode:JC,owner:&u64,name:&crate::ContentName,
    version:ObjectFormatVersion,format:Format,hash:H,identify:I,decode:D,
) -> (out:(crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal,
    crate::hosted_recovered_roots::Loaded<u64>,ObjectId,Vec<u8>,Vec<u8>))
    where HS:crate::frame_probe::HashState,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,D:FnOnce(&[u8])->Option<crate::ContentName>,
        JD:Fn(&[u8])->Option<u64>+Copy,JC:Fn(&u64)->Vec<u8>+Copy,
    requires namespace<(1u64<<58),system!=*owner,system_name.len() as int+57<=journal_limit,
        2*(52+journal_limit as int)<=isize::MAX,3*(52+journal_limit as int)<=u64::MAX,
        vstd::laws_cmp::obeys_cmp::<crate::ObjectReference>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        offset<original.len(),patch.len()>0,offset as int+patch.len()<=usize::MAX,
        original.len()<=crate::file_wire::V1_MAXIMUM,offset as int+patch.len()<=crate::file_wire::V1_MAXIMUM,
        vstd::utf8::encode_utf8(name.spelling()).len()+198<=format.limit,
        vstd::utf8::encode_utf8(name.spelling()).len()+17<=isize::MAX/2,
        crate::file_wire::V1_MAXIMUM as int+181<=format.limit<=usize::MAX,
        forall|i:int,j:int| 0<=i<j<9 ==> (#[trigger] ids@[i])!=(#[trigger] ids@[j]),
        vstd::laws_eq::obeys_concrete_eq::<ObjectRecord>(),
        format.scheme.algorithm@!=seq![0u8,0u8],format.scheme.construction@!=seq![0u8,0u8],
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> {
            let k=r.contents().0;
            &&& (k is Chunk ==> d@==ids@[0].digest())
            &&& (k is File ==> d@==ids@[1].digest())
            &&& (k is Directory ==> d@==ids@[2].digest())
            &&& (k is KvLeaf ==> d@==ids@[5].digest())
            &&& (k is NamespaceMap ==> d@==ids@[6].digest())
            &&& (k is PrincipalState ==> d@==(if r.contents().3.len()==1 && r.contents().3[0].fields().0==b"content"@ {ids@[3].digest()} else {ids@[7].digest()}))
            &&& (k is Commit ==> d@==(if r.contents().3.len()==2 {ids@[4].digest()} else {ids@[8].digest()}))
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
        forall|b:&[u8],p:Option<u64>| b@==system_name@ && #[trigger] journal_decode.ensures((b,),p) ==> p==Some(system),
        forall|v:Vec<u8>| #[trigger] journal_recode.ensures((&system,),v) ==> v@==system_name@,
        forall|b:&[u8]| #[trigger] journal_decode.requires((b,)),
        forall|b:&[u8],p:Option<u64>| b@==journal_name@ && #[trigger] journal_decode.ensures((b,),p) ==> p==Some(*owner),
        forall|p:&u64| #[trigger] journal_recode.requires((p,)),
        forall|v:Vec<u8>| #[trigger] journal_recode.ensures((owner,),v) ==> v@==journal_name@,
    ensures out.0.file==ids@[1],out.0.commit.outcome.binding().0.commit==ids@[4],
        out.1.history@.get(*owner)==Some((out.0.commit.outcome.binding().0,out.0.commit.offset)),
        out.1.end==out.0.durable@.len(),out.1.journal@==Some((out.0.commit.target@,out.0.durable@)),
        out.2==ids@[1],out.3@==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int),
        super::owner_file(out.1.records@,out.0.commit.outcome.binding().0,name,out.2),
        out.1.roots@.get(system) matches Some(root) && root.commit==ids@[8] && root.generation.value()==0,
        crate::mount_watermark_codec::decoded_mount_watermark(out.4@)==Some((namespace,sequence)),
{
    let owner_ids=[ids[0],ids[1],ids[2],ids[3],ids[4]];
    let system_ids=[ids[5],ids[6],ids[7],ids[8]];
    let derive=|record:&ObjectRecord| -> (id:ObjectId)
        ensures exists|digest:[u8;32]| identify.ensures((record,),digest) && id.digest()==digest@,
    { ObjectId::new(identify(record)) };
    proof {
        assert forall|r:&ObjectRecord,id:ObjectId| #[trigger] derive.ensures((r,),id) implies {
            &&& (r.contents().0 is Chunk ==> id==owner_ids@[0])
            &&& (r.contents().0 is File ==> id==owner_ids@[1])
            &&& (r.contents().0 is Directory ==> id==owner_ids@[2])
            &&& (r.contents().0 is PrincipalState && r.contents().3.len()==1 && r.contents().3[0].fields().0==b"content"@ ==> id==owner_ids@[3])
            &&& (r.contents().0 is Commit && r.contents().3.len()==2 ==> id==owner_ids@[4])
        } by {
            let digest=choose|digest:[u8;32]| identify.ensures((r,),digest) && id.digest()==digest@;
            if r.contents().0 is Chunk {ObjectId::same_digest(id,owner_ids[0]);}
            if r.contents().0 is File {ObjectId::same_digest(id,owner_ids[1]);}
            if r.contents().0 is Directory {ObjectId::same_digest(id,owner_ids[2]);}
            if r.contents().0 is PrincipalState && r.contents().3.len()==1 && r.contents().3[0].fields().0==b"content"@ {ObjectId::same_digest(id,owner_ids[3]);}
            if r.contents().0 is Commit && r.contents().3.len()==2 {ObjectId::same_digest(id,owner_ids[4]);}
        }
    }
    let (_,_,staged)=super::native_overwrite::stage_owner(version,catalog_version,graph_version,
        original,patch,offset,name,predecessor.commit,owner_ids,derive);
    let owner_rows=super::encoded_media::selected_rows(&staged,owner_ids.as_slice());
    proof {
        let h=super::constructed_rows::overwrite_header(original@,patch@,offset as int);
        reveal(crate::lease_model::hosted_owner_overwrite::overwrite_bytes);
        assert(h.logical>0 && h.logical<=crate::file_wire::V1_MAXIMUM);
        assert forall|j:int| 0<=j<5 implies (#[trigger] owner_rows@[j]).0==owner_ids@[j]
            && owner_rows@[j].1.same_contents(&staged@[owner_ids@[j]]) by {}
        assert(owner_rows@.map(|_,row:(ObjectId,ObjectRecord)|row.0) =~= owner_ids@);
        assert(owner_ids@.no_duplicates());
        assert forall|j:int| 0<=j<5 implies ObjectRecord::labels_ordered((#[trigger] owner_rows@[j]).1.contents().3) by {
            if j==4 {
                reveal_byteslit(b"parent"); reveal_byteslit(b"state");
                assert(b"parent"@[0]<b"state"@[0]);
                assert(b"parent"@.take(0)==b"state"@.take(0));
                assert(exists|i:int| 0<=i<b"parent"@.len() && i<b"state"@.len()
                    && b"parent"@.take(i)==b"state"@.take(i) && #[trigger] b"parent"@[i]<#[trigger] b"state"@[i]) by {assert(b"parent"@[0]<b"state"@[0]);}
                assert(ObjectRecord::label_before(b"parent"@,b"state"@));
            }
        }
        assert forall|j:int| 1<=j<4 implies (#[trigger] owner_rows@[j]).1.contents().3.len()==1
            && owner_rows@[j].1.contents().3[0].fields().1==owner_ids@[j-1]
            && owner_rows@[j].1.contents().3[0].fields().2 is Owns by {}
        assert(crate::file_wire::TAG@.len()==4);
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(owner_rows@[1].1.contents().2.len()==40);
        assert(owner_rows@[2].1.contents().2.len()==17+vstd::utf8::encode_utf8(name.spelling()).len());
        crate::reference_lookup::canonical_row(owner_rows@[4].1.contents().3,1,0,2);
        reveal_with_fuel(crate::closure_walk::children,3);
        assert(owner_rows@[4].1.contents().3.skip(1).skip(1) =~= Seq::empty());
    }
    let ghost header=super::constructed_rows::overwrite_header(original@,patch@,offset as int);
    let ghost original_rows=owner_rows@;
    let (rows,system_rows)=super::system_graph::attach(owner_rows,version,namespace,sequence,system_ids);
    let system_root=crate::RootState {generation:crate::RootGeneration::new(0),commit:ids[8]};
    let ghost totals=crate::checkpoint_totals::NodeTotals {entries:1,logical_bytes:16,quota_bytes:(16+system_rows@[0].key.len()) as u64};
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(format.scheme.algorithm@.len()==2 && format.scheme.construction@.len()==2);
        assert(system_root.commit.digest().len()==32);
        assert(crate::journal_transition::wire(system_name@,format.scheme,None,system_root).len()==system_name.len()+57);
        assert forall|j:int| 0<=j<9 implies (#[trigger] rows@[j]).0==ids@[j] by {
            if j<5 {assert(rows@[j]==original_rows[j]);assert(owner_ids@[j]==ids@[j]);}
            else {
                let k=j-5;assert(0<=k<4 && 5+k==j);
                assert(rows@[j].0==system_ids@[j-5]);
                assert(system_ids@[k]==ids@[j]);
            }
        }
        let all_ids=rows@.map(|_,row:(ObjectId,ObjectRecord)|row.0);
        assert(all_ids[8]==system_root.commit);
        assert(all_ids.contains(system_root.commit));
        super::constructed_rows::encoding_bounds(rows@.take(5),format.scheme);
        assert forall|j:int| 0<=j<9 implies {
            let row=#[trigger] rows@[j];
            &&& ObjectRecord::labels_ordered(row.1.contents().3)
            &&& crate::recovered_record::encoding(format.scheme,row.0,row.1).len()<=format.limit
            &&& super::preload_success::pins_record(identify,row.0,row.1)
        } by {
            let row=rows@[j];
            let source=row.1;
            if j>=5 {
                vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
                reveal_with_fuel(crate::verified_record::reference_prefix,2);
                assert(row.0.digest().len()==32);
                if j>=6 {assert(row.1.contents().3[0].fields().1.digest().len()==32);}
                assert(crate::recovered_record::encoding(format.scheme,row.0,row.1).len()<=400);
            }
            assert forall|r:&ObjectRecord,d:[u8;32]| crate::hosted_record_roundtrip::same_fields(*r,source)
                && #[trigger] identify.ensures((r,),d) implies d@==rows@[j].0.digest() by {
                assert(r.contents().0==source.contents().0);
                assert(rows@[j].0==ids@[j]);
                if j==0 {} else if j==1 {} else if j==2 {} else if j==3 {
                    assert(r.contents().3.len()==1 && r.contents().3[0].fields().0==b"content"@);
                } else if j==4 {assert(r.contents().3.len()==2);}
                else if j==5 {} else if j==6 {} else if j==7 {
                    assert(r.contents().3.len()==1 && r.contents().3[0].fields().0==crate::header_graph::KV@);
                } else {assert(j==8 && r.contents().3.len()==1);}
            }
        }
        assert forall|j:int| 0<=j<5 implies crate::recovered_record::encoding(format.scheme,(#[trigger] rows@[j]).0,rows@[j].1).len()
            <=rows@[j].1.contents().2.len()+181 by {assert(rows@.take(5)[j]==rows@[j]);}
        assert forall|j:int| 5<=j<9 implies crate::recovered_record::encoding(format.scheme,(#[trigger] rows@[j]).0,rows@[j].1).len()<=400 by {
            vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
            reveal_with_fuel(crate::verified_record::reference_prefix,2);
            assert(rows@[j].0.digest().len()==32);
            if j>=6 {assert(rows@[j].1.contents().3[0].fields().1.digest().len()==32);}
        }
        reveal_with_fuel(super::persistence::graph_wire_size,10);
        assert(super::persistence::graph_wire_size(rows@,format.scheme,9)<=isize::MAX);
        assert forall|j:int,k:ObjectId| 0<=j<9 && #[trigger] crate::closure_walk::children(rows@[j].1.contents().3).contains(k)
            implies exists|i:int| 0<=i<j && rows@[i].0==k by {
            if j==0 || j==5 {reveal_with_fuel(crate::closure_walk::children,1);}
            else if j==4 {assert(k==rows@[3].0);assert(rows@[3].0==k);}
            else {
                reveal_with_fuel(crate::closure_walk::children,2);
                assert(k==rows@[j-1].0);
                assert(0<=j-1<j);
            }
        }
    }
    super::system_encoding::encode_system_publish_read::<HS,_,_,_,_,_>(rows,arena_identity,journal_identity,
        predecessor,journal_name,journal_limit,system,system_root,system_name,journal_decode,journal_recode,owner,name,version,format,
        hash,identify,decode,Ghost(header),Ghost(2nat),Ghost(system_rows@),Ghost(totals))
}
}
