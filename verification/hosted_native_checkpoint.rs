//! Relate the native root-history visitor's successful calls to certified checkpoint frames.
use super::*;
use crate::{frame_scan,journal_apply,journal_payload};
use vstd::prelude::*;

verus! {

/// Two valid frames at the same byte offset must have the same size and body.
proof fn frame_fields(image:Seq<u8>,at:u64,body:Seq<u8>,sum:[u8;32])
    requires body.len()<=u64::MAX,at as int+52+body.len()<=image.len(),
        image.subrange(at as int,at as int+52+body.len())==
            frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,body.len() as u64,sum)+body,
    ensures vstd::bytes::spec_u64_from_le_bytes(image.subrange(at as int+12,at as int+20))==body.len(),
        image.subrange(at as int+52,at as int+52+body.len())==body,
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    let hdr=frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,body.len() as u64,sum);
    let full=image.subrange(at as int,at as int+52+body.len());
    assert(hdr.len()==52);
    assert(hdr.subrange(12,20) =~= vstd::bytes::spec_u64_to_le_bytes(body.len() as u64));
    assert(full.subrange(12,20) =~= hdr.subrange(12,20));
    assert(image.subrange(at as int+12,at as int+20) =~= full.subrange(12,20));
    assert(full.skip(52) =~= body);
    assert(image.subrange(at as int+52,at as int+52+body.len()) =~= full.skip(52));
}

proof fn frame_matches<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(row:Row<P>,image:Seq<u8>,body:Seq<u8>,scheme:root_wire::Scheme,limit:u64,hash:H)
    requires row.frames(image,scheme,limit,hash),
        frame_scan::authentic(image,row.loc.offset,body,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
    ensures body==row.payload(scheme),
{
    let (b,sum)=choose|b:&[u8],sum:[u8;32]| b@==body && #[trigger] hash.ensures((frame::ROOT_MAGIC,body.len() as u64,b),sum) &&
        image.subrange(row.loc.offset as int,row.loc.offset as int+52+body.len())==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,body.len() as u64,sum)+body;
    frame_fields(image,row.loc.offset,body,sum);
    frame_fields(image,row.loc.offset,row.payload(scheme),row.loc.checksum);
}

spec fn prior_wire(prior:Option<RootState>) -> Option<root_wire::Root> {
    match prior {Some(r)=>Some(wire_root(r)),None=>None}
}

proof fn transition_fields(name:Seq<u8>,prior:Option<RootState>,next:RootState,scheme:root_wire::Scheme)
    requires name.len()<u64::MAX,
    ensures ({
        let bytes=journal::wire(name,scheme,prior,next);
        let at=8+name.len() as int;
        &&& journal_payload::tag(bytes)==name.len()
        &&& bytes.subrange(8,at)==name
        &&& root_wire::tail(bytes,at,scheme,prior_wire(prior),wire_root(next))
    }),
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    let data=journal::wire(name,scheme,prior,next);
    represents_wire_root(next);
    if let Some(p)=prior {represents_wire_root(p);}
    assert(data.take(8) =~= vstd::bytes::spec_u64_to_le_bytes(name.len() as u64));
    assert(data.subrange(8,8+name.len() as int) =~= name);
    let tail=root_wire::prior(prior_wire(prior),scheme)+wire_root(next).wire(scheme);
    assert(data.skip(8+name.len() as int) =~= tail);
}

/// A successful production visitor step changes exactly this row's owner and offset.
proof fn transition_step<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>>(row:Row<P>,before:Map<P,(RootState,u64)>,
    after:Map<P,(RootState,u64)>,scheme:root_wire::Scheme,decode:D,recode:C)
    requires row.name.len()<u64::MAX,
        journal_apply::step(row.payload(scheme),row.loc.offset,scheme,before,after,decode,recode),
        forall|b:&[u8],p:Option<P>| b@==row.name && #[trigger] decode.ensures((b,),p) ==> p==Some(row.key),
    ensures row.admitted(before),after==before.insert(row.key,(row.root,row.loc.offset)),
{
    let data=row.payload(scheme);
    transition_fields(row.name,row.prior,row.root,scheme);
    let r=choose|r:journal_payload::Record| #[trigger] journal_apply::accepted(r,data,row.loc.offset,scheme,before,after,decode,recode) &&
        match r {
            journal_payload::Record::Transition(t)=>data.len()>=8 && journal_payload::tag(data)==t.principal.len() && t.principal.len()<crate::journal_snapshot::SENTINEL,
            journal_payload::Record::Snapshot(rows)=>journal_payload::snapshot_header(data,rows.len()),
        };
    match r {
        journal_payload::Record::Snapshot(rows)=>{
            vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
            assert(data.take(8) =~= crate::journal_snapshot::header(rows.len() as u64).take(8));
            assert(data.take(8) =~= vstd::bytes::spec_u64_to_le_bytes(crate::journal_snapshot::SENTINEL));
            assert(false);
        },
        journal_payload::Record::Transition(t)=>{
            transition_fields(t.principal@,t.expected,t.replacement,scheme);
            let at=8+row.name.len() as int;
            assert(t.principal@==row.name);
            let e=prior_wire(row.prior);
            let other=prior_wire(t.expected);
            root_wire::unique_tail(data,at,scheme,e,wire_root(row.root),other,wire_root(t.replacement));
            represents_wire_root(row.root);represents_wire_root(t.replacement);
            history::unique(wire_root(row.root),row.root,t.replacement);
            if let Some(p)=row.prior {
                represents_wire_root(p);represents_wire_root(t.expected.unwrap());
                history::unique(wire_root(p),p,t.expected.unwrap());
            }
            let (name,key)=choose|name:&[u8],key:P| name@==t.principal@ && #[trigger] journal::named(name,key,decode,recode) && {
                let actual=if before.contains_key(key) {Some(before[key].0)} else {None};
                &&& actual==t.expected && t.replacement.generation.value()==match actual {None=>0int,Some(root)=>root.generation.value() as int+1}
                &&& after==before.insert(key,(t.replacement,row.loc.offset))
            };
            assert(decode.ensures((name,),Some(key)));
        },
    }
}


proof fn extend_prefix<P>(rows:Seq<Row<P>>,i:nat,before:Map<P,(RootState,u64)>,after:Map<P,(RootState,u64)>)
    requires i<rows.len(),before==prefix(rows,i),consecutive(rows,i),rows[i as int].admitted(before),
        after==before.insert(rows[i as int].key,(rows[i as int].root,rows[i as int].loc.offset)),
    ensures after==prefix(rows,i+1),consecutive(rows,i+1),
{
    reveal_with_fuel(applied,1);
    assert forall|j:int| 0<=j<i+1 implies (#[trigger] rows[j]).admitted(applied(Map::empty(),rows,j as nat)) by {
        if j<i {assert(rows[j].admitted(applied(Map::empty(),rows,j as nat)));}
    }
}

#[verifier::spinoff_prover]
#[verifier::rlimit(15)]
proof fn align_prefix<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    calls:Seq<frame_scan::Call>,states:Seq<Map<P,(RootState,u64)>>,table:Map<P,(RootState,u64)>,rows:Seq<Row<P>>,
    image:Seq<u8>,end:u64,scheme:root_wire::Scheme,limit:u64,decode:D,recode:C,hash:H,n:nat)
    requires crate::hosted_journal_scan::reconstructs(calls,states,table,image,end,limit,scheme,decode,recode,hash),
        describes(rows,image,scheme,limit,hash),n<=calls.len(),n<=rows.len(),
        forall|i:int,b:&[u8],p:Option<P>| 0<=i<rows.len() && b@==(#[trigger] rows[i]).name &&
            #[trigger] decode.ensures((b,),p) ==> p==Some(rows[i].key),
    ensures states[n as int]==prefix(rows,n),consecutive(rows,n),
        frame_scan::boundary(calls,n,0)==boundary(0,rows,n),
    decreases n,
{
    if n==0 {reveal_with_fuel(applied,1);}
    else {
        let i=(n-1) as nat;
        align_prefix(calls,states,table,rows,image,end,scheme,limit,decode,recode,hash,i);
        let row=rows[i as int];let call=calls[i as int];
        assert(call.0==frame_scan::boundary(calls,i,0));
        assert(row.loc.offset==boundary(0,rows,i));
        assert(row.frames(image,scheme,limit,hash) && call.0==row.loc.offset);
        assert(frame_scan::authentic(image,call.0,call.1,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash));
        frame_matches(row,image,call.1,scheme,limit,hash);
        assert(journal_apply::step(calls[i as int].1,calls[i as int].0,scheme,states[i as int],states[i as int+1],decode,recode));
        assert forall|b:&[u8],p:Option<P>| b@==row.name && #[trigger] decode.ensures((b,),p)
            implies p==Some(row.key) by { assert(rows[i as int].name==b@); }
        transition_step(row,states[i as int],states[n as int],scheme,decode,recode);
        assert(call.1.len()==row.loc.payload_len);
        assert(frame_scan::boundary(calls,n,0)==boundary(0,rows,n));
        extend_prefix(rows,i,states[i as int],states[n as int]);
    }
}

/// Every success of the actual frame scanner and RootHistory visitor on this
/// certified transition journal must reconstruct the same table.
pub(super) proof fn success<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    table:Map<P,(RootState,u64)>,rows:Seq<Row<P>>,image:Seq<u8>,end:u64,scheme:root_wire::Scheme,
    limit:u64,decode:D,recode:C,hash:H)
    requires crate::hosted_journal_scan::recovered(table,image,end,limit,scheme,decode,recode,hash),
        describes(rows,image,scheme,limit,hash),end==image.len(),
        forall|i:int,b:&[u8],p:Option<P>| 0<=i<rows.len() && b@==(#[trigger] rows[i]).name &&
            #[trigger] decode.ensures((b,),p) ==> p==Some(rows[i].key),
    ensures table==prefix(rows,rows.len()),consecutive(rows,rows.len()),
{
    let (calls,states)=crate::hosted_journal_scan::successful_trace(table,image,end,limit,scheme,decode,recode,hash);
    let n=if calls.len()<rows.len() {calls.len()} else {rows.len()};
    align_prefix(calls,states,table,rows,image,end,scheme,limit,decode,recode,hash,n);
    if n<rows.len() {
        let row=rows[n as int];assert(row.frames(image,scheme,limit,hash));
        assert(row.loc.offset==end);
    }
    if n<calls.len() {
        let call=calls[n as int];assert(call.0==end);
        assert(frame_scan::authentic(image,call.0,call.1,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash));
    }
    assert(n==calls.len()==rows.len());
}
/// Run the shared scanner with the byte certificate produced by a transition-only checkpoint.
pub(crate) fn recover_transitions<R:scan::FrameReader,P:Ord,D,C,H>(reader:&mut R,end:u64,limit:u64,
    scheme:root_wire::Scheme,decode:D,recode:C,hash:H,Ghost(rows):Ghost<Seq<Row<P>>>,Ghost(names):Ghost<spec_fn(P)->Seq<u8>>)
    -> (out:Result<BTreeMap<P,(RootState,u64)>,crate::hosted_journal_scan::ScanError<P,R::Error>>)
    where D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires old(reader).position()==0,end==old(reader).image().len(),
        certified(None,rows,old(reader).image(),names,scheme,limit,hash),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
        forall|p:P,b:&[u8],v:Option<P>| b@==#[trigger] names(p) && #[trigger] decode.ensures((b,),v) ==> v==Some(p),
    ensures final(reader).image()==old(reader).image(),final(reader).target()==old(reader).target(),
        out matches Ok(t) ==> final(reader).position()==end && btree_map_inv(&t) &&
            t@==prefix(rows,rows.len()) && consecutive(rows,rows.len()),
        out matches Err(crate::hosted_journal_scan::ScanError::Frame(at,e,t)) ==> btree_map_inv(&t) &&
            crate::hosted_journal_scan::stopped(final(reader),at,end,e,limit,scheme,decode,recode,hash) &&
            crate::hosted_journal_scan::recovered(t@,old(reader).image(),at,limit,scheme,decode,recode,hash),
        out matches Err(crate::hosted_journal_scan::ScanError::Visitor(e)) ==> exists|calls,states,table|
            #[trigger] crate::hosted_journal_scan::refused(calls,states,table,old(reader).image(),end,limit,scheme,decode,recode,hash,e),
{
    let result=crate::hosted_journal_scan::recover(reader,end,limit,scheme,decode,recode,hash);
    proof {
        if let Ok(t)=&result {
            assert forall|i:int,b:&[u8],v:Option<P>| 0<=i<rows.len() && b@==(#[trigger] rows[i]).name &&
                #[trigger] decode.ensures((b,),v) implies v==Some(rows[i].key) by {assert(names(rows[i].key)==b@);}
            success(t@,rows,reader.image(),end,scheme,limit,decode,recode,hash);
        }
    }
    result
}

}
