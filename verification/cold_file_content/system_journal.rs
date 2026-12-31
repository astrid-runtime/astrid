//! Preserve System history through an actual owner publication and live restart.
use super::journal::{StableJournal,ByteContainer,append_transition};
use crate::{arena_frame,group_frontier as frontier};
use vstd::prelude::*;
verus! {
#[verifier::spinoff_prover]
pub(crate) fn two_owner_publication_restart<HS,H,D,C>(
    names:(&[u8],&[u8]),owners:(u64,u64),roots:(crate::RootState,crate::RootState),
    commit:crate::ObjectId,file:crate::ObjectId,identity:u64,scheme:crate::root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,
) -> (out:(std::collections::BTreeMap<u64,(crate::RootState,u64)>,
    crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal))
    where HS:crate::frame_probe::HashState,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,
    requires vstd::pervasive::obeys_clone_eq::<u64>(),
        names.1.len() as int+105<=limit,52+limit as int<=isize::MAX,
        3*(52+limit as int)<=u64::MAX,
        owners.0!=owners.1,names.0.len()<u64::MAX,names.1.len()<u64::MAX,
        roots.0.generation.value()==0,roots.1.generation.value()==0,
        crate::journal_transition::wire(names.0@,scheme,None,roots.0).len()<=limit,
        crate::journal_transition::wire(names.1@,scheme,None,roots.1).len()<=limit,
        crate::journal_transition::wire(names.0@,scheme,None,roots.0).len()
            +crate::journal_transition::wire(names.1@,scheme,None,roots.1).len()+104<=isize::MAX,
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,n,a),d)
            && #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,n,b),e) ==> d==e,
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],p:Option<u64>| b@==names.0@ && #[trigger] decode.ensures((b,),p) ==> p==Some(owners.0),
        forall|b:&[u8],p:Option<u64>| b@==names.1@ && #[trigger] decode.ensures((b,),p) ==> p==Some(owners.1),
        forall|p:&u64| #[trigger] recode.requires((p,)),
        forall|v:Vec<u8>| #[trigger] recode.ensures((&owners.0,),v) ==> v@==names.0@,
        forall|v:Vec<u8>| #[trigger] recode.ensures((&owners.1,),v) ==> v@==names.1@,
    ensures vstd::std_specs::btree::btree_map_inv(&out.0),
        out.0@.dom()==Set::empty().insert(owners.0).insert(owners.1),
        out.0@.get(owners.0)==Some((roots.0,0u64)),
        out.0@.get(owners.1)==Some((out.1.commit.outcome.binding().0,out.1.commit.offset)),
        out.1.file==file,out.1.commit.outcome.binding().0.commit==commit,
        out.1.commit.outcome.binding().0.generation.value()==1,
        out.1.commit.payload@==crate::journal_transition::wire(names.1@,scheme,Some(roots.1),out.1.commit.outcome.binding().0),
        out.1.commit.target@==(identity as int,Seq::<u8>::empty()),
        out.1.durable@.len()==out.1.commit.offset as int+52+out.1.commit.payload@.len(),
        out.1.durable@.len()<=u64::MAX,

{
    use frontier::JournalSink;
    use crate::hosted_cold_journal as cold;
    let mut sink=StableJournal::<ByteContainer>::open(&[],identity);
    let first=append_transition(&mut sink,names.0,scheme,None,roots.0,hash);
    let ghost first_image=sink.durable();
    let first_body=match crate::journal_transition::encode(names.0,scheme,None,roots.0) {
        Some(body)=>body,None=>{assert(false);unreached()},
    };
    cold::attest_append(Ghost(Seq::empty()),Ghost(first_image),scheme,hash,owners.0,
        names.0,None,roots.0,first_body.as_slice(),Ghost(first.checksum));
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
            first.payload_len,first.checksum).len()==52);
        assert(first_image.len()==52+first_body.len());
        cold::empty_readable::<u64,H,D,C>(scheme,limit,hash,decode,recode);
        cold::extend_readable(Seq::empty(),Seq::empty(),first_image,scheme,limit,hash,
            decode,recode,owners.0,names.0@,None,roots.0);
    }
    let ghost first_rows=choose|rows:Seq<cold::Row<u64>>| #[trigger] cold::readable(rows,first_image,
        first_image.len() as u64,scheme,limit,hash,decode,recode)
        && cold::consecutive(rows,rows.len())
        && cold::prefix(rows,rows.len())==Map::<u64,(crate::RootState,u64)>::empty().insert(owners.0,(roots.0,0u64));
    let second=append_transition(&mut sink,names.1,scheme,None,roots.1,hash);
    let second_body=match crate::journal_transition::encode(names.1,scheme,None,roots.1) {
        Some(body)=>body,None=>{assert(false);unreached()},
    };
    cold::attest_append(Ghost(first_image),Ghost(sink.durable()),scheme,hash,owners.1,
        names.1,None,roots.1,second_body.as_slice(),Ghost(second.checksum));
    proof {
        assert(arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
            second.payload_len,second.checksum).len()==52);
        assert(sink.durable().len()==first_image.len()+52+second_body.len());
        cold::extend_readable(first_rows,first_image,sink.durable(),scheme,limit,hash,
            decode,recode,owners.1,names.1@,None,roots.1);
    }
    let ghost expected=Map::<u64,(crate::RootState,u64)>::empty().insert(owners.0,(roots.0,0u64))
        .insert(owners.1,(roots.1,first_image.len() as u64));
    let ghost rows=choose|rows:Seq<cold::Row<u64>>| #[trigger] cold::readable(rows,sink.durable(),
        sink.durable().len() as u64,scheme,limit,hash,decode,recode)
        && cold::consecutive(rows,rows.len()) && cold::prefix(rows,rows.len())==expected;
    super::journal::publish_and_recover_owner::<HS,H,D,C>(sink.stable.as_slice(),identity,owners.1,roots.1,
        commit,file,names.1,scheme,limit,hash,decode,recode,Ghost(rows))
}

}
