//! Relate the native root-history visitor's successful calls to certified checkpoint frames.
use super::*;
use crate::{frame_scan,journal_apply,journal_payload};
use vstd::prelude::*;

#[path = "native_checkpoint/intact.rs"]
pub(crate) mod intact;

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
        journal_apply::dispatched(r,data,scheme);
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


proof fn extend_prefix<P>(base:Map<P,(RootState,u64)>,rows:Seq<Row<P>>,i:nat,before:Map<P,(RootState,u64)>,after:Map<P,(RootState,u64)>)
    requires i<rows.len(),before==applied(base,rows,i),accepted(base,rows,i),rows[i as int].admitted(before),
        after==before.insert(rows[i as int].key,(rows[i as int].root,rows[i as int].loc.offset)),
    ensures after==applied(base,rows,i+1),accepted(base,rows,i+1),
{
    reveal_with_fuel(applied,1);
    assert forall|j:int| 0<=j<i+1 implies (#[trigger] rows[j]).admitted(applied(base,rows,j as nat)) by {
        if j<i {assert(rows[j].admitted(applied(base,rows,j as nat)));}
    }
}

#[verifier::spinoff_prover]
#[verifier::rlimit(15)]
proof fn align_prefix<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    calls:Seq<frame_scan::Call>,states:Seq<Map<P,(RootState,u64)>>,table:Map<P,(RootState,u64)>,rows:Seq<Row<P>>,
    image:Seq<u8>,end:u64,scheme:root_wire::Scheme,limit:u64,decode:D,recode:C,hash:H,skip:nat,origin:u64,n:nat)
    requires crate::hosted_journal_scan::reconstructs(calls,states,table,image,end,limit,scheme,decode,recode,hash),
        describes_suffix(origin,rows,image,scheme,limit,hash),skip+n<=calls.len(),n<=rows.len(),
        frame_scan::boundary(calls,skip,0)==origin,
        forall|i:int,b:&[u8],p:Option<P>| 0<=i<rows.len() && b@==(#[trigger] rows[i]).name &&
            #[trigger] decode.ensures((b,),p) ==> p==Some(rows[i].key),
    ensures states[skip+n as int]==applied(states[skip as int],rows,n),accepted(states[skip as int],rows,n),
        frame_scan::boundary(calls,skip+n,0)==boundary(origin,rows,n),
    decreases n,
{
    if n==0 {reveal_with_fuel(applied,1);}
    else {
        let i=(n-1) as nat;
        align_prefix(calls,states,table,rows,image,end,scheme,limit,decode,recode,hash,skip,origin,i);
        let row=rows[i as int];let call=calls[skip+i as int];
        assert(call.0==frame_scan::boundary(calls,skip+i,0));
        assert(row.loc.offset==boundary(origin,rows,i));
        assert(row.frames(image,scheme,limit,hash) && call.0==row.loc.offset);
        assert(frame_scan::authentic(image,call.0,call.1,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash));
        frame_matches(row,image,call.1,scheme,limit,hash);
        assert(journal_apply::step(calls[skip+i as int].1,calls[skip+i as int].0,scheme,states[skip+i as int],states[skip+i as int+1],decode,recode));
        assert forall|b:&[u8],p:Option<P>| b@==row.name && #[trigger] decode.ensures((b,),p)
            implies p==Some(row.key) by { assert(rows[i as int].name==b@); }
        transition_step(row,states[skip+i as int],states[skip+n as int],scheme,decode,recode);
        assert(call.1.len()==row.loc.payload_len);
        assert(frame_scan::boundary(calls,skip+n,0)==boundary(origin,rows,n));
        extend_prefix(states[skip as int],rows,i,states[skip+i as int],states[skip+n as int]);
    }
}

/// Align the shared visitor with the optional snapshot and every subsequent transition through EOF.
#[verifier::rlimit(60)]
proof fn success<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    table:Map<P,(RootState,u64)>,first:InitialSnapshot<P>,rows:Seq<Row<P>>,image:Seq<u8>,end:u64,scheme:root_wire::Scheme,
    limit:u64,decode:D,recode:C,hash:H,names:spec_fn(P)->Seq<u8>)
    requires crate::hosted_journal_scan::recovered(table,image,end,limit,scheme,decode,recode,hash),
        certified(first,rows,image,names,scheme,limit,hash),end==image.len(),
        forall|p:P,b:&[u8],v:Option<P>| b@==#[trigger] names(p) && #[trigger] decode.ensures((b,),v) ==> v==Some(p),
    ensures match first {None=>table==prefix(rows,rows.len()) && consecutive(rows,rows.len()),
        Some(img)=>snapshot::matches_history(img@,rows,table)},
{
    let (calls,states)=crate::hosted_journal_scan::successful_trace(table,image,end,limit,scheme,decode,recode,hash);
    let skip=if first.is_some() {1nat} else {0nat};
    let origin=first_transition(first);
    if let Some(img)=first {
        snapshot::snapshot_tag(img@,image,scheme,limit,hash,names);
        if calls.len()==0 {assert(frame_scan::boundary(calls,0,0)==end);}
        let call=calls[0];
        assert(call.0==0 && frame_scan::authentic(image,0,call.1,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash));
        let (b,sum)=choose|b:&[u8],sum:[u8;32]| b@==call.1 && #[trigger] hash.ensures((frame::ROOT_MAGIC,call.1.len() as u64,b),sum) &&
            image.subrange(0,52+call.1.len() as int)==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,call.1.len() as u64,sum)+call.1;
        frame_fields(image,0,call.1,sum);
        assert(image.subrange(0,52+img@.bytes.len() as int) =~= image.take(52+img@.bytes.len() as int));
        frame_fields(image,0,img@.bytes,img@.loc.checksum);
        assert(journal_apply::step(call.1,call.0,scheme,states[0],states[1],decode,recode));
        snapshot::native_step(img@,image,scheme,limit,hash,names,states[1],decode,recode);
    }
    assert forall|i:int,b:&[u8],v:Option<P>| 0<=i<rows.len() && b@==(#[trigger] rows[i]).name &&
        #[trigger] decode.ensures((b,),v) implies v==Some(rows[i].key) by {assert(names(rows[i].key)==b@);}
    let remaining=(calls.len()-skip) as nat;
    let n=if remaining<rows.len() {remaining} else {rows.len()};
    align_prefix(calls,states,table,rows,image,end,scheme,limit,decode,recode,hash,skip,origin,n);
    if n<rows.len() {
        let row=rows[n as int];assert(row.frames(image,scheme,limit,hash));
        assert(row.loc.offset==end);
    }
    if n<remaining {
        let call=calls[skip+n as int];assert(call.0==end);
        assert(frame_scan::authentic(image,call.0,call.1,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash));
    }
    assert(n==remaining==rows.len());
    if let Some(img)=first {
        assert(img@.restored(states[1]));
        snapshot::from_restored(img@,states[1],rows,table);
    }
}
/// An actual live visitor result on readable transition rows is exactly the
/// certified prefix fold. Reuse native checkpoint alignment, without requiring
/// a globally supplied principal-name function or running a second scanner.
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) proof fn readable_history_matches<P:Ord,D,C,H>(
    table:Map<P,(RootState,u64)>,rows:Seq<Row<P>>,image:Seq<u8>,end:u64,
    scheme:root_wire::Scheme,limit:u64,decode:D,recode:C,hash:H,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires crate::hosted_journal_scan::recovered(table,image,end,limit,scheme,decode,recode,hash),
        readable(rows,image,end,scheme,limit,hash,decode,recode),
    ensures table==prefix(rows,rows.len()),consecutive(rows,rows.len()),
{
    let (calls,states)=crate::hosted_journal_scan::successful_trace(table,image,end,limit,scheme,decode,recode,hash);
    let n=if calls.len()<rows.len() {calls.len()} else {rows.len()};
    align_prefix(calls,states,table,rows,image,end,scheme,limit,decode,recode,hash,0,0,n);
    if n<rows.len() {
        let row=rows[n as int];
        assert(row.frames(image,scheme,limit,hash));
        assert(row.loc.offset==end);
        assert(row.loc.offset as int+52+row.loc.payload_len<=end);
        assert(false);
    }
    if n<calls.len() {
        let call=calls[n as int];
        assert(call.0==end);
        assert(frame_scan::authentic(image,call.0,call.1,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash));
        assert(false);
    }
    assert(n==calls.len()==rows.len());
    assert(states[0]==Map::<P,(RootState,u64)>::empty());
}

/// A complete scan starts at the same offset and must consume the same
/// frames as a certified retained prefix, in the same order.
proof fn same_frame_body<H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    image:Seq<u8>,offset:u64,body:Seq<u8>,other:Seq<u8>,limit:u64,hash:H,
)
    requires
        frame_scan::authentic(image,offset,body,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        frame_scan::authentic(image,offset,other,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
    ensures body==other,
{
    let (a,sa)=choose|b:&[u8],sum:[u8;32]| b@==body
        && #[trigger] hash.ensures((frame::ROOT_MAGIC,body.len() as u64,b),sum)
        && image.subrange(offset as int,offset as int+52+body.len())
            ==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,body.len() as u64,sum)+body;
    let (b,sb)=choose|b:&[u8],sum:[u8;32]| b@==other
        && #[trigger] hash.ensures((frame::ROOT_MAGIC,other.len() as u64,b),sum)
        && image.subrange(offset as int,offset as int+52+other.len())
            ==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,other.len() as u64,sum)+other;
    frame_fields(image,offset,body,sa);
    frame_fields(image,offset,other,sb);
}

#[verifier::spinoff_prover]
proof fn cold_scan_contains_prefix(
    calls:Seq<frame_scan::Call>,prefix:Seq<frame_scan::Call>,n:nat,end:int,retained_end:int,
)
    requires
        n<=prefix.len(),retained_end<=end,
        frame_scan::boundary(calls,calls.len(),0)==end,
        frame_scan::boundary(prefix,prefix.len(),0)==retained_end,
        forall|i:int| 0<=i<calls.len() ==> (#[trigger] calls[i]).0==frame_scan::boundary(calls,i as nat,0),
        forall|i:int| 0<=i<prefix.len() ==> (#[trigger] prefix[i]).0==frame_scan::boundary(prefix,i as nat,0),
        forall|i:int| 0<=i && i<calls.len() && i<prefix.len() && (#[trigger] calls[i]).0==prefix[i].0
            ==> calls[i]==prefix[i],
    ensures n<=calls.len(),forall|j:int| 0<=j<n ==> #[trigger] calls[j]==prefix[j],
    decreases n,
{
    if n>0 {
        let i=(n-1) as nat;
        cold_scan_contains_prefix(calls,prefix,i,end,retained_end);
        let (offset,body)=prefix[i as int];
        if i>0 {
            assert(calls[i-1]==prefix[i-1]);
        }
        assert(prefix[i as int].0==frame_scan::boundary(prefix,i,0));
        assert(frame_scan::boundary(calls,i,0)==frame_scan::boundary(prefix,i,0));
        assert(frame_scan::boundary(calls,i,0)==offset);
        crate::hosted_journal_scan::within(prefix,n,prefix.len());
        assert(offset as int+52+body.len()<=retained_end);
        if i==calls.len() {
            assert(frame_scan::boundary(calls,i,0)==end);
            assert(offset as int==end);
            assert(false);
        }
        assert(i<calls.len());
        assert(calls[i as int].0==frame_scan::boundary(calls,i,0));
        assert(calls[i as int].0==offset);
        assert(calls[i as int]==prefix[i as int]);
        assert forall|j:int| 0<=j<n implies #[trigger] calls[j]==prefix[j] by {
            if j<i {assert(calls[j]==prefix[j]);}
        }
    }
}

/// At a complete checkpoint publication frame, the native scan updates
/// exactly the owner named by the prepared journal transition.
pub(crate) proof fn accepted_checkpoint_publication<P,D,C,H>(
    calls:Seq<frame_scan::Call>,states:Seq<Map<P,(RootState,u64)>>,table:Map<P,(RootState,u64)>,
    image:Seq<u8>,end:u64,scheme:root_wire::Scheme,limit:u64,decode:D,recode:C,hash:H,
    row:Row<P>,index:int,owner:P,prior:RootState,replacement:RootState,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        crate::hosted_journal_scan::reconstructs(calls,states,table,image,end,limit,scheme,decode,recode,hash),
        row.frames(image,scheme,limit,hash),row.binding()==(owner,Some(prior),replacement),
        0<=index<calls.len(),frame_scan::boundary(calls,index as nat,0)==row.publication_address().1,
        forall|b:&[u8],p:Option<P>| b@==row.publication_address().0 && #[trigger] decode.ensures((b,),p) ==> p==Some(owner),
    ensures states[index].contains_key(owner),states[index][owner].0==prior,
        states[index+1]==states[index].insert(owner,(replacement,calls[index].0)),
{
    let call=calls[index];
    assert(call.0==row.loc.offset);
    assert(frame_scan::authentic(image,call.0,call.1,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash));
    frame_matches(row,image,call.1,scheme,limit,hash);
    assert(journal_apply::step(call.1,call.0,scheme,states[index],states[index+1],decode,recode));
    transition_step(row,states[index],states[index+1],scheme,decode,recode);
}

/// Two scans of the same retained bytes agree through the shorter
/// authenticated prefix. In particular, no later frame spans its end.
pub(crate) proof fn scan_preserves_checkpoint_prefix<H>(
    calls:Seq<frame_scan::Call>,prefix:Seq<frame_scan::Call>,image:Seq<u8>,end:u64,protected:u64,
    limit:u64,hash:H,
)
    where H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires protected<=end,
        frame_scan::traversed(calls,0,end as int,image,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        frame_scan::traversed(prefix,0,protected as int,image,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
    ensures prefix.len()<=calls.len(),
        forall|i:int| 0<=i<prefix.len() ==> #[trigger] calls[i]==prefix[i],
        frame_scan::boundary(calls,prefix.len(),0)==protected,
        forall|i:int| 0<=i<calls.len() && (#[trigger] calls[i]).0<protected
            ==> frame_scan::boundary(calls,(i+1) as nat,0)<=protected,
{
    assert forall|i:int| 0<=i && i<calls.len() && i<prefix.len() && (#[trigger] calls[i]).0==prefix[i].0
        implies calls[i]==prefix[i] by {
        same_frame_body(image,calls[i].0,calls[i].1,prefix[i].1,limit,hash);
    }
    cold_scan_contains_prefix(calls,prefix,prefix.len(),end as int,protected as int);
    if prefix.len()>0 {
        assert(calls[prefix.len()-1]==prefix.last());
    }
    let boundary=prefix.len();
    assert(frame_scan::boundary(calls,boundary,0)==protected);
    assert forall|i:int| 0<=i<calls.len() && (#[trigger] calls[i]).0<protected
        implies frame_scan::boundary(calls,(i+1) as nat,0)<=protected by {
        if boundary<=i {
            crate::hosted_journal_scan::within(calls,boundary,i as nat);
            assert(false);
        }
        crate::hosted_journal_scan::within(calls,(i+1) as nat,boundary);
    }
}

/// A partial extension of a complete protected prefix cannot add a
/// callback when the retained header still declares the full frame extent.
#[verifier::spinoff_prover]
pub(crate) proof fn checkpoint_partial_frame_cannot_advance<P,H>(
    calls:Seq<frame_scan::Call>,prefix:Seq<frame_scan::Call>,
    image:Seq<u8>,written:Seq<u8>,end:u64,limit:u64,scheme:root_wire::Scheme,hash:H,row:Row<P>,
)
    where H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires row.frames(written,scheme,limit,hash),
        image==written.take(image.len() as int),
        row.publication_address().1<=end<=image.len()<row.publication_end(),
        frame_scan::traversed(calls,0,end as int,image,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        frame_scan::traversed(prefix,0,row.publication_address().1 as int,image,
            frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
    ensures end==row.publication_address().1,calls.len()==prefix.len(),
{
    let start=row.loc.offset;
    scan_preserves_checkpoint_prefix(calls,prefix,image,end,start,limit,hash);
    if prefix.len()<calls.len() {
        let call=calls[prefix.len() as int];
        assert(call.0==start);
        assert(frame_scan::authentic(image,start,call.1,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash));
        let (bytes,sum)=choose|bytes:&[u8],sum:[u8;32]| bytes@==call.1
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,call.1.len() as u64,bytes),sum)
            && image.subrange(start as int,start as int+52+call.1.len())
                ==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,call.1.len() as u64,sum)+call.1;
        let candidate_end=start as int+52+call.1.len();
        assert(candidate_end<=image.len());
        assert(image.subrange(start as int,candidate_end)==written.subrange(start as int,candidate_end));
        assert(frame_scan::authentic(written,start,call.1,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash));
        assert(frame_scan::authentic(written,start,row.payload(scheme),frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash));
        same_frame_body(written,start,call.1,row.payload(scheme),limit,hash);
        assert(candidate_end==row.publication_end());
    }
}

/// A scanner callback that ends at the accepted boundary is the final callback.
#[verifier::spinoff_prover]
proof fn callback_ending_at_boundary<H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    calls:Seq<frame_scan::Call>,image:Seq<u8>,end:u64,limit:u64,hash:H,index:nat)
    requires frame_scan::traversed(calls,0,end as int,image,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        index<calls.len(),frame_scan::boundary(calls,index+1,0)==end,
    ensures index+1==calls.len(),
{
    if index+1<calls.len() {
        let next=calls[(index+1) as int];
        assert(next.0==end);
        crate::hosted_journal_scan::within(calls,index+2,calls.len());
        assert(false);
    }
}

/// A fully retained checkpoint frame ending at the accepted byte boundary
/// is the final scanner callback, at the prepared publication offset.
#[verifier::spinoff_prover]
pub(crate) proof fn final_checkpoint_publication<P,H>(
    calls:Seq<frame_scan::Call>,image:Seq<u8>,end:u64,scheme:root_wire::Scheme,
    limit:u64,hash:H,row:Row<P>,
)
    where H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires frame_scan::traversed(calls,0,end as int,image,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        row.frames(image,scheme,limit,hash),row.publication_end()==end,
        forall|i:int| 0<=i<calls.len() && (#[trigger] calls[i]).0<row.publication_address().1
            ==> frame_scan::boundary(calls,(i+1) as nat,0)<=row.publication_address().1,
    ensures calls.len()>0,
        frame_scan::boundary(calls,(calls.len()-1) as nat,0)==row.publication_address().1,
{
    let start=row.loc.offset;
    let body=row.payload(scheme);
    assert(end as int==start as int+52+body.len());
    assert(frame_scan::authentic(image,start,body,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash));
    let at=checkpoint_frame_boundary(calls,image,end,scheme,limit,hash,start,body,calls.len());
    assert(frame_scan::boundary(calls,at+1,0)==end);
    callback_ending_at_boundary(calls,image,end,limit,hash,at);
}

proof fn checkpoint_frame_boundary<H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    calls:Seq<frame_scan::Call>,image:Seq<u8>,end:u64,scheme:root_wire::Scheme,limit:u64,hash:H,
    start:u64,body:Seq<u8>,n:nat,
) -> (index:nat)
    requires frame_scan::traversed(calls,0,end as int,image,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        n<=calls.len(),start<frame_scan::boundary(calls,n,0),
        frame_scan::authentic(image,start,body,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        // The writer supplies the previous checkpoint boundary. No accepted
        // callback spans across it.
        forall|i:int| 0<=i<calls.len() && (#[trigger] calls[i]).0<start
            ==> frame_scan::boundary(calls,(i+1) as nat,0)<=start,
    ensures index<n,frame_scan::boundary(calls,index,0)==start,calls[index as int].1==body,
    decreases n,
{
    assert(n>0);
    let i=(n-1) as nat;
    let call=calls[i as int];
    assert(call.0==frame_scan::boundary(calls,i,0));
    if start<call.0 {
        checkpoint_frame_boundary(calls,image,end,scheme,limit,hash,start,body,i)
    } else {
        assert(call.0==start);
        same_frame_body(image,start,call.1,body,limit,hash);
        i
    }
}

/// Bind the retained publication to the exact callback in the cold scan.
#[verifier::spinoff_prover]
proof fn find_acknowledged_transition<P,D,C,H,W>(
    calls:Seq<frame_scan::Call>,states:Seq<Map<P,(RootState,u64)>>,table:Map<P,(RootState,u64)>,
    image:Seq<u8>,end:u64,scheme:root_wire::Scheme,limit:u64,decode:D,recode:C,hash:H,row:Row<P>,
    ack:crate::commit_outcome::Acknowledged<crate::group_receipt::Publication<crate::ArenaLocation,W>>,
    index:int,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        crate::hosted_journal_scan::reconstructs(calls,states,table,image,end,limit,scheme,decode,recode,hash),
        row.frames(image,scheme,limit,hash),
        ack.binding().0.binding().0==row.root,
        ack.binding().1==Some(crate::group_receipt::Publication::Journal(row.loc)),
        0<=index<calls.len(),
        frame_scan::boundary(calls,index as nat,0)==row.loc.offset,
        forall|b:&[u8],p:Option<P>| b@==row.name && #[trigger] decode.ensures((b,),p) ==> p==Some(row.key),
    ensures
        calls[index]==(row.loc.offset,row.payload(scheme)),
        calls[index].1.len()==row.loc.payload_len,
        states[index+1].contains_key(row.key),
        states[index+1][row.key]==(ack.binding().0.binding().0,row.loc.offset),
{
    let call=calls[index];
    assert(call.0==row.loc.offset);
    assert(frame_scan::authentic(image,call.0,call.1,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash));
    frame_matches(row,image,call.1,scheme,limit,hash);
    assert(journal_apply::step(call.1,call.0,scheme,states[index],states[index+1],decode,recode));
    transition_step(row,states[index],states[index+1],scheme,decode,recode);
}

#[verifier::spinoff_prover]
pub(crate) proof fn certify_retained_scan_prefix<H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    prefix:Seq<frame_scan::Call>,published:Seq<u8>,image:Seq<u8>,retained_end:u64,limit:u64,hash:H,
)
    requires retained_end as int==published.len(),retained_end<=image.len(),
        image.take(retained_end as int)==published,
        frame_scan::traversed(prefix,0,retained_end as int,published,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
    ensures frame_scan::traversed(prefix,0,retained_end as int,image,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
{
    assert forall|i:int| 0<=i<prefix.len() implies
        (#[trigger] prefix[i]).0==frame_scan::boundary(prefix,i as nat,0)
        && frame_scan::authentic(image,prefix[i].0,prefix[i].1,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash) by {
        let (at,body)=prefix[i];
        crate::hosted_journal_scan::within(prefix,(i+1) as nat,prefix.len());
        let next=at as int+52+body.len();
        assert(next<=retained_end);
        assert(image.subrange(at as int,next) =~= published.subrange(at as int,next));
        let (b,sum)=choose|b:&[u8],sum:[u8;32]| b@==body
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,body.len() as u64,b),sum)
            && published.subrange(at as int,next)
                ==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,body.len() as u64,sum)+body;
        assert(image.subrange(at as int,next)
            ==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,body.len() as u64,sum)+body);
    }
}

proof fn retained_transition_bytes(image:Seq<u8>,flushed:Seq<u8>,offset:u64,end:u64)
    requires offset<=end<=image.len(),end<=flushed.len(),image.take(end as int)==flushed.take(end as int),
    ensures image.subrange(offset as int,end as int)==flushed.subrange(offset as int,end as int),
{
    assert forall|j:int| offset<=j<end implies #[trigger] image[j]==flushed[j] by {
        vstd::seq_lib::lemma_seq_take_index(image,end as int,j);
        vstd::seq_lib::lemma_seq_take_index(flushed,end as int,j);
    }
    assert(image.subrange(offset as int,end as int) =~= flushed.subrange(offset as int,end as int));
}

spec fn retained_acknowledgement(
    opened_target:(int,Seq<u8>),opened_bytes:Seq<u8>,flushed_target:(int,Seq<u8>),flushed:Seq<u8>,end:u64,
) -> bool {
    opened_target==flushed_target && end<=opened_bytes.len() && end<=flushed.len()
        && opened_bytes.take(end as int)==flushed.take(end as int)
}

proof fn certify_reopened_acknowledgement<Reader:scan::FrameReader>(
    reader:&Reader,flushed_target:(int,Seq<u8>),flushed:Seq<u8>,end:u64,
)
    requires reader.target()==flushed_target,
        end<=reader.image().len(),end<=flushed.len(),
        reader.image().take(end as int)==flushed.take(end as int),
    ensures retained_acknowledgement(reader.target(),reader.image(),flushed_target,flushed,end),
{
}

/// Reclaim can change the backing identity while preserving the exact
/// named journal. Pair the selected new identity with the original prefix.
#[verifier::spinoff_prover]
fn select_reclaimed_acknowledged_journal<R:scan::FrameReader,E,Open>(
    active:bool,previous:bool,staging:bool,open:Open,
    Ghost(cut):Ghost<crate::hosted_reclaim_crash::Cut>,
    Ghost(trace):Ghost<Seq<crate::hosted_reclaim_crash::Names>>,
    Ghost(stable):Ghost<crate::hosted_reclaim_crash::StableReclaim>,
    Ghost(active_image):Ghost<crate::hosted_reclaim_crash::VolumeImage>,
    Ghost(previous_image):Ghost<crate::hosted_reclaim_crash::VolumeImage>,
    Ghost(decode):Ghost<spec_fn(Seq<u8>)->Map<Seq<u8>,Seq<u8>>>,
    Ghost(flush_target):Ghost<(int,Seq<u8>)>,Ghost(flushed):Ghost<Seq<u8>>,
    end:u64,
) -> (out:Result<(crate::hosted_volume_reclaim_region::RecoveryArtifact,R),E>)
    where Open:FnOnce(&crate::hosted_volume_reclaim_region::RecoveryArtifact)->Result<R,E>,
    requires
        forall|chosen:&crate::hosted_volume_reclaim_region::RecoveryArtifact|
            (*chosen is Active || *chosen is Previous) ==> #[trigger] open.requires((chosen,)),
        forall|chosen:&crate::hosted_volume_reclaim_region::RecoveryArtifact,r:R|
            #[trigger] open.ensures((chosen,),Ok(r)) && (*chosen is Active || *chosen is Previous) ==> {
                let opened=if *chosen is Active {active_image} else {previous_image};
                &&& r.target()==(opened.identity,flush_target.1)
                &&& r.image()==decode(opened.bytes)[flush_target.1]
                &&& r.position()==0
            },
        0<trace.len(),
        crate::hosted_reclaim_crash::recovered_names(cut,trace[0]),
        forall|i:int| 0<i<trace.len() ==> #[trigger] crate::hosted_reclaim_crash::recovery_restart(trace[i-1],trace[i]),
        active == !(trace.last().active is Missing),
        previous == (!active && !(trace.last().previous is Missing)),
        active ==> crate::hosted_reclaim_crash::reopened_selected(
            trace.last(),crate::hosted_volume_reclaim_region::RecoveryArtifact::Active,stable,active_image),
        previous ==> crate::hosted_reclaim_crash::reopened_selected(
            trace.last(),crate::hosted_volume_reclaim_region::RecoveryArtifact::Previous,stable,previous_image),
        decode(stable.rebuilt.bytes).dom() =~= decode(stable.original.bytes).dom(),
        forall|name:Seq<u8>| decode(stable.original.bytes).contains_key(name) ==>
            #[trigger] decode(stable.rebuilt.bytes)[name] =~= #[trigger] decode(stable.original.bytes)[name],
        flush_target.0==stable.original.identity,
        decode(stable.original.bytes).contains_key(flush_target.1),
        end<=flushed.len(),
        end<=decode(stable.original.bytes)[flush_target.1].len(),
        decode(stable.original.bytes)[flush_target.1].take(end as int)==flushed.take(end as int),
    ensures out matches Ok((selected,reader)) ==> {
        &&& selected is Active || selected is Previous
        &&& reader.position()==0
        &&& retained_acknowledgement(reader.target(),reader.image(),reader.target(),flushed,end)
        &&& reader.target().1==flush_target.1
        &&& selected is Active ==> reader.target().0==active_image.identity
            && reader.image()==decode(active_image.bytes)[flush_target.1]
        &&& selected is Previous ==> reader.target().0==previous_image.identity
            && reader.image()==decode(previous_image.bytes)[flush_target.1]
        &&& open.ensures((&selected,),Ok(reader))
    },
{
    use crate::hosted_reclaim_crash as reclaim;
    let ghost recovers=|regions:Map<Seq<u8>,Seq<u8>>,_:Map<(),()>,_:()|
        regions.contains_key(flush_target.1) && end<=regions[flush_target.1].len()
            && regions[flush_target.1].take(end as int)==flushed.take(end as int);
    let selected=reclaim::select_certified_regions_after_restarts::<Seq<u8>,(),(),()>(
        Ghost(cut),Ghost(trace),Ghost(stable),Ghost(active_image),Ghost(previous_image),Ghost(decode),
        Ghost(Map::<(),()>::empty()),Ghost(()),Ghost(recovers),active,previous,staging,
    );
    let ghost opened=if selected is Active {active_image} else {previous_image};
    let reader=open(&selected)?;
    assert(recovers(decode(opened.bytes),Map::<(),()>::empty(),()));
    Ok((selected,reader))
}

/// A tail failure cannot describe a complete authenticated frame under
/// the same checksum function used by the production scanner.
#[verifier::spinoff_prover]
proof fn authenticated_frame_is_not_tail<R:scan::FrameReader,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    reader:&R,at:u64,end:u64,body:Seq<u8>,limit:u64,hash:H,error:scan::TailError,
)
    requires
        at as int+52+body.len()<=end,
        frame_scan::authentic(reader.image(),at,body,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        frame_scan::frame_failure(reader,at,end,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash,
            scan::FrameError::Tail(error)),
        forall|n:u64,a:&[u8],b:&[u8],x:[u8;32],y:[u8;32]| a@==b@
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,a),x)
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,b),y) ==> x==y,
    ensures false,
{
    let prior=choose|prior:R| prior.target()==reader.target() && prior.image()==reader.image()
        && prior.position()==at && #[trigger] scan::classified(&prior,reader,at,end,
            frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash,Err(scan::FrameError::Tail(error)));
    let image=reader.image();
    let (bytes,sum)=choose|b:&[u8],sum:[u8;32]| b@==body
        && #[trigger] hash.ensures((frame::ROOT_MAGIC,body.len() as u64,b),sum)
        && image.subrange(at as int,at as int+52+body.len())
            ==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,body.len() as u64,sum)+body;
    frame_fields(image,at,body,sum);
    let header=scan::header_at(image,at);
    let expected=frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,body.len() as u64,sum);
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert(header =~= expected);
    assert(header.take(8) =~= frame::ROOT_MAGIC@);
    assert(header.subrange(20,52) =~= sum@);
    assert(image.subrange(at as int+12,at as int+20) =~= header.subrange(12,20));
    assert(vstd::bytes::spec_u64_from_le_bytes(header.subrange(12,20))==body.len());
    assert(image.subrange(at as int+52,at as int+52+body.len())==body);
    assert(scan::classified(&prior,reader,at,end,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash,
        Err(scan::FrameError::Tail(error))));
    match error {
        scan::TailError::Checksum=>{
            let (other,digest)=choose|b:&[u8],digest:[u8;32]|
                b@==image.subrange(at as int+52,at as int+52+body.len())
                && digest@!=header.subrange(20,52)
                && #[trigger] hash.ensures((frame::ROOT_MAGIC,body.len() as u64,b),digest);
            assert(other@==bytes@);
            assert(hash.ensures((frame::ROOT_MAGIC,body.len() as u64,other),digest));
            assert(hash.ensures((frame::ROOT_MAGIC,body.len() as u64,bytes),sum));
            assert(digest==sum);
        },
        scan::TailError::Oversize{size,..}=>assert(size==body.len() && size<=limit),
        scan::TailError::HeaderShort | scan::TailError::Magic | scan::TailError::PayloadShort=>{},
    }
    assert(false);
}

/// Locate the next certified frame if an ordinary scan stopped too early.
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
proof fn tail_stop_follows_certified_prefix<R:scan::FrameReader,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    reader:&R,at:u64,end:u64,protected:u64,limit:u64,hash:H,error:scan::TailError,
    calls:Seq<frame_scan::Call>,prefix:Seq<frame_scan::Call>,
)
    requires
        protected<=end,
        frame_scan::traversed(calls,0,at as int,reader.image(),frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        frame_scan::traversed(prefix,0,protected as int,reader.image(),frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        frame_scan::frame_failure(reader,at,end,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash,
            scan::FrameError::Tail(error)),
        forall|n:u64,a:&[u8],b:&[u8],x:[u8;32],y:[u8;32]| a@==b@
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,a),x)
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,b),y) ==> x==y,
    ensures protected<=at,
{
    if at<protected {
        assert forall|i:int| 0<=i && i<prefix.len() && i<calls.len()
            && (#[trigger] prefix[i]).0==calls[i].0 implies prefix[i]==calls[i] by {
            same_frame_body(reader.image(),prefix[i].0,prefix[i].1,calls[i].1,limit,hash);
        }
        cold_scan_contains_prefix(prefix,calls,calls.len(),protected as int,at as int);
        let i=calls.len();
        if i==prefix.len() {
            assert(frame_scan::boundary(prefix,i,0)==frame_scan::boundary(calls,i,0));
            assert(false);
        }
        let (offset,body)=prefix[i as int];
        assert(frame_scan::boundary(prefix,i,0)==frame_scan::boundary(calls,i,0));
        assert(offset==at);
        crate::hosted_journal_scan::within(prefix,i+1,prefix.len());
        assert(at as int+52+body.len()<=end);
        authenticated_frame_is_not_tail(reader,at,end,body,limit,hash,error);
    }
}

/// Prove the ordinary zero-cutoff volume recovery preserves the authenticated
/// prefix, including a torn tail repaired through the container fence.
#[verifier::spinoff_prover]
fn reopen_acknowledged_volume_journal<
    R:scan::FrameReader,M:scan::Medium,V:crate::frontier::JournalContainer,
    P:Ord,D,C,H,Capture,
>(
    reader:&mut R,media:&mut M,end:u64,ack_end:u64,limit:u64,scheme:root_wire::Scheme,
    decode:D,recode:C,hash:H,capture:Capture,
    Ghost(flush_target):Ghost<(int,Seq<u8>)>,Ghost(flushed):Ghost<Seq<u8>>,
    Ghost(prefix):Ghost<Seq<frame_scan::Call>>,
) -> (out:Option<(BTreeMap<P,(RootState,u64)>,Ghost<(u64,Seq<u8>)>)>)
    where D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,Capture:FnOnce(&M)->V,
    requires
        !old(media).syncs_file(),old(reader).target()==old(media).target(),
        old(reader).image()==old(media).bytes(),old(reader).position()==0,
        ack_end<=end==old(reader).image().len(),
        retained_acknowledgement(old(reader).target(),old(reader).image(),flush_target,flushed,ack_end),
        frame_scan::traversed(prefix,0,ack_end as int,old(reader).image(),frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        forall|n:u64,a:&[u8],b:&[u8],x:[u8;32],y:[u8;32]| a@==b@
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,a),x)
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,b),y) ==> x==y,
        obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
        forall|m:&M| m.target()==old(media).target() && !m.syncs_file() ==> #[trigger] capture.requires((m,)),
        forall|m:&M,v:V| #[trigger] capture.ensures((m,),v) ==>
            (v.container_id(),v.region_id())==m.target() && v.journal_image()==m.bytes(),
    ensures out matches Some((history,witness)) ==> {
        let (recovered_end,image)=witness@;
        &&& ack_end<=recovered_end<=end && recovered_end==image.len()
        &&& image==final(media).bytes()
        &&& retained_acknowledgement(final(media).target(),image,flush_target,flushed,ack_end)
        &&& crate::hosted_journal_scan::recovered(history@,image,recovered_end,limit,scheme,decode,recode,hash)
    },
{
    use crate::hosted_journal_scan::{self,VolumeRecovery};
    let ghost opened=reader.image();
    let outcome=hosted_journal_scan::recover_volume(
        reader,media,end,0,limit,scheme,decode,recode,hash,capture,
    );
    let (history,recovered_end)=match outcome {
        VolumeRecovery::Unmodified(history)=>(history,end),
        VolumeRecovery::Persisted(at,history,_)=>{
            proof {
                let tail=choose|e:scan::TailError| #[trigger] hosted_journal_scan::stopped(
                    reader,at,end,scan::FrameError::Tail(e),limit,scheme,decode,recode,hash);
                let calls=hosted_journal_scan::stopped_at_recovered_boundary(
                    reader,at,end,scan::FrameError::Tail(tail),limit,scheme,decode,recode,hash,
                );
                tail_stop_follows_certified_prefix(reader,at,end,ack_end,limit,hash,tail,calls,prefix);
            }
            (history,at)
        },
        _=>return None,
    };
    let ghost image=media.bytes();
    proof {
        assert(image =~= opened.take(recovered_end as int));
        assert(image.take(ack_end as int) =~= opened.take(ack_end as int));
    }
    Some((history,Ghost((recovered_end,image))))
}

/// Carry the acknowledged frame through the actual scan suffix even when
/// its owner has a later root at startup.
#[verifier::spinoff_prover]
proof fn recover_watermark_after_acknowledged_transition<P,D,C,H,W,Reader:scan::FrameReader>(
    calls:Seq<frame_scan::Call>,states:Seq<Map<P,(RootState,u64)>>,table:Map<P,(RootState,u64)>,
    reader:&Reader,end:u64,scheme:root_wire::Scheme,limit:u64,decode:D,recode:C,hash:H,row:Row<P>,
    ack:crate::commit_outcome::Acknowledged<crate::group_receipt::Publication<crate::ArenaLocation,W>>,
    before:Map<P,(RootState,u64)>,prior:Seq<u8>,flushed:Seq<u8>,retained_end:u64,namespace:u64,minimum:u64,
    values:Map<RootState,Seq<u8>>,
    flushed_target:(int,Seq<u8>),
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        crate::hosted_journal_scan::reconstructs(calls,states,table,reader.image(),end,limit,scheme,decode,recode,hash),
        row.name.len()<u64::MAX,
        row.prior_wire==prior_wire(row.prior),
        row.root_wire==wire_root(row.root),
        ack.binding().0.binding().0==row.root,
        ack.binding().1==Some(crate::group_receipt::Publication::Journal(row.loc)),
        retained_end as int==row.loc.offset as int+52+row.loc.payload_len,
        row.loc.offset as int==prior.len(), retained_end<=end<=reader.image().len(),
        reader.target()==flushed_target,
        reader.image().take(retained_end as int)==flushed.take(retained_end as int),
        flushed.take(row.loc.offset as int)==prior,
        crate::hosted_journal_scan::recovered(before,prior,row.loc.offset,limit,scheme,decode,recode,hash),
        frame_scan::authentic(flushed,row.loc.offset,row.payload(scheme),frame::ROOT_MAGIC,
            frame::FRAME_VERSION,limit,hash),
        row.loc.payload_len==row.payload(scheme).len(),retained_end<=flushed.len(),
        flushed.subrange(row.loc.offset as int,retained_end as int)
            ==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,row.loc.payload_len,row.loc.checksum)
                +row.payload(scheme),
        forall|b:&[u8],p:Option<P>| b@==row.name && #[trigger] decode.ensures((b,),p) ==> p==Some(row.key),
        values.contains_key(row.root),
        crate::mount_watermark_codec::decoded_mount_watermark(values[row.root])==Some((namespace,minimum)),
        forall|i:int| 0<i<calls.len() && calls[i-1].0>=row.loc.offset ==>
            #[trigger] crate::hosted_journal_scan::watermark_preserved(
                values,states[i][row.key].0,states[i+1][row.key].0,namespace),
    ensures
        table.contains_key(row.key),
        retained_acknowledgement(reader.target(),reader.image(),flushed_target,flushed,retained_end),
        frame_scan::authentic(reader.image(),row.loc.offset,row.payload(scheme),frame::ROOT_MAGIC,
            frame::FRAME_VERSION,limit,hash),
        values.contains_key(table[row.key].0),
        exists|sequence:u64| #[trigger] crate::mount_watermark_codec::decoded_mount_watermark(
            values[table[row.key].0])==Some((namespace,sequence)) && minimum<=sequence,
{
    certify_reopened_acknowledgement(reader,flushed_target,flushed,retained_end);
    let image=reader.image();
    assert(frame::hashed(hash,frame::ROOT_MAGIC,row.payload(scheme),row.loc.checksum)) by {
        let (bytes,sum)=choose|bytes:&[u8],sum:[u8;32]| bytes@==row.payload(scheme)
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,row.loc.payload_len,bytes),sum)
            && flushed.subrange(row.loc.offset as int,retained_end as int)
                ==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,row.loc.payload_len,sum)+bytes@;
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        let actual=frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,row.loc.payload_len,sum);
        let expected=frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,row.loc.payload_len,row.loc.checksum);
        let full=flushed.subrange(row.loc.offset as int,retained_end as int);
        assert(actual.len()==52 && expected.len()==52);
        assert(full.take(52) =~= actual);
        assert(full.take(52) =~= expected);
        assert(actual.subrange(20,52) =~= sum@);
        assert(expected.subrange(20,52) =~= row.loc.checksum@);
        assert(sum==row.loc.checksum);
    }
    certify_packed_transition(row,flushed,scheme,limit,hash);
    retained_transition_bytes(image,flushed,row.loc.offset,retained_end);
    certify_packed_transition(row,image,scheme,limit,hash);
    let published=flushed.take(retained_end as int);
    let prefix=crate::hosted_journal_scan::acknowledged_flush_prefix(
        before,prior,flushed,row.loc.offset,retained_end,row.payload(scheme),limit,scheme,
        decode,recode,hash,ack,row.loc,
    );
    certify_retained_scan_prefix(prefix,published,image,retained_end,limit,hash);
    assert forall|i:int| 0<=i && i<calls.len() && i<prefix.len()
        && (#[trigger] calls[i]).0==prefix[i].0 implies calls[i]==prefix[i] by {
        same_frame_body(image,calls[i].0,calls[i].1,prefix[i].1,limit,hash);
    }
    cold_scan_contains_prefix(calls,prefix,prefix.len(),end as int,retained_end as int);
    let index=prefix.len()-1;
    assert(calls[index]==prefix.last());
    find_acknowledged_transition(calls,states,table,image,end,scheme,limit,decode,recode,hash,row,ack,index);
    assert forall|i:int| index+1<=i<calls.len() implies
        #[trigger] crate::hosted_journal_scan::watermark_preserved(
            values,states[i][row.key].0,states[i+1][row.key].0,namespace) by {
        crate::hosted_journal_scan::within(calls,index as nat,(i-1) as nat);
        assert(calls[index].0==row.loc.offset);
        assert(calls[i-1].0>=row.loc.offset);
    }
    crate::hosted_journal_scan::recover_after_owner_acknowledgement(
        calls,states,table,image,end,limit,scheme,decode,recode,hash,row.key,index,ack,
        row.loc,namespace,minimum,values,
    );
}

/// Run the shared scanner with the byte certificate produced by a completed checkpoint.
pub(crate) fn recover_checkpoint<R:scan::FrameReader,P:Ord,D,C,H>(reader:&mut R,end:u64,limit:u64,
    scheme:root_wire::Scheme,decode:D,recode:C,hash:H,first:InitialSnapshot<P>,Ghost(rows):Ghost<Seq<Row<P>>>,Ghost(names):Ghost<spec_fn(P)->Seq<u8>>)
    -> (out:Result<BTreeMap<P,(RootState,u64)>,crate::hosted_journal_scan::ScanError<P,R::Error>>)
    where D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires old(reader).position()==0,end==old(reader).image().len(),
        certified(first,rows,old(reader).image(),names,scheme,limit,hash),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
        forall|p:P,b:&[u8],v:Option<P>| b@==#[trigger] names(p) && #[trigger] decode.ensures((b,),v) ==> v==Some(p),
    ensures final(reader).image()==old(reader).image(),final(reader).target()==old(reader).target(),
        out matches Ok(t) ==> final(reader).position()==end && btree_map_inv(&t)
            && crate::hosted_journal_scan::recovered(t@,old(reader).image(),end,limit,scheme,decode,recode,hash)
            && match first {None=>t@==prefix(rows,rows.len()) && consecutive(rows,rows.len()),
                Some(img)=>snapshot::matches_history(img@,rows,t@)},
        out matches Err(crate::hosted_journal_scan::ScanError::Frame(at,e,t)) ==> btree_map_inv(&t) &&
            crate::hosted_journal_scan::stopped(final(reader),at,end,e,limit,scheme,decode,recode,hash) &&
            crate::hosted_journal_scan::recovered(t@,old(reader).image(),at,limit,scheme,decode,recode,hash),
        out matches Err(crate::hosted_journal_scan::ScanError::Visitor(e)) ==> exists|calls,states,table|
            #[trigger] crate::hosted_journal_scan::refused(calls,states,table,old(reader).image(),end,limit,scheme,decode,recode,hash,e),
{
    let result=crate::hosted_journal_scan::recover(reader,end,limit,scheme,decode,recode,hash);
    proof {
        if let Ok(t)=&result {
            success(t@,first,rows,reader.image(),end,scheme,limit,decode,recode,hash,names);
        }
    }
    result
}

/// A successful certified replacement scan carries the old logical mount watermark.
pub(crate) proof fn replacement_recovery_watermark<P,D,C,H>(
    table:Map<P,(RootState,u64)>,image:snapshot::Image<P>,rows:Seq<Row<P>>,
    bytes:Seq<u8>,end:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H,
    names:spec_fn(P)->Seq<u8>,prior:Map<P,(RootState,u64)>,owner:P,
    namespace:u64,minimum:u64,values:Map<RootState,Seq<u8>>,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        crate::hosted_journal_scan::recovered(table,bytes,end,limit,scheme,decode,recode,hash),
        certified(Some(Ghost(image)),rows,bytes,names,scheme,limit,hash),end==bytes.len(),
        forall|p:P,b:&[u8],v:Option<P>| b@==#[trigger] names(p) && #[trigger] decode.ensures((b,),v)
            ==> v==Some(p),
        snapshot::captures_roots(image,prior),prior.contains_key(owner),
        values.contains_key(prior[owner].0),
        crate::mount_watermark_codec::decoded_mount_watermark(values[prior[owner].0])
            ==Some((namespace,minimum)),
        forall|i:int| 0<=i<rows.len() && (#[trigger] rows[i].binding()).0==owner
            && rows[i].binding().1.is_some()
            ==> crate::hosted_journal_scan::watermark_preserved(
                values,rows[i].binding().1.unwrap(),rows[i].binding().2,namespace),
    ensures
        snapshot::matches_history(image,rows,table),
        table.contains_key(owner),
        prior[owner].0.generation.value()<=table[owner].0.generation.value(),
        (!exists|i:int| 0<=i<rows.len() && (#[trigger] rows[i].binding()).0==owner)
            ==> table[owner].0 == prior[owner].0
                && values[table[owner].0] == values[prior[owner].0],
        values.contains_key(table[owner].0),
        exists|next:u64|
            #[trigger] crate::mount_watermark_codec::decoded_mount_watermark(values[table[owner].0])
                ==Some((namespace,next)) && minimum<=next,
{
    success(table,Some(Ghost(image)),rows,bytes,end,scheme,limit,decode,recode,hash,names);
    snapshot::watermark_after_snapshot_replacement(
        image,prior,rows,table,owner,namespace,minimum,values,
    );
}

}
