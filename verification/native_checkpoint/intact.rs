//! Success conditions for the actual live startup scanner on intact media.
use super::*;
use crate::hosted_journal_scan;

verus! {
#[verifier::spinoff_prover]
proof fn intact_prefix_not_tail<R:scan::FrameReader,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    reader:&R,at:u64,end:u64,limit:u64,hash:H,error:scan::TailError,
    calls:Seq<frame_scan::Call>,prefix:Seq<frame_scan::Call>,
)
    requires at<end,
        frame_scan::traversed(calls,0,at as int,reader.image(),frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        frame_scan::traversed(prefix,0,end as int,reader.image(),frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        frame_scan::frame_failure(reader,at,end,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash,
            scan::FrameError::Tail(error)),
        forall|n:u64,a:&[u8],b:&[u8],x:[u8;32],y:[u8;32]| a@==b@
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,a),x)
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,b),y) ==> x==y,
    ensures false,
{
    tail_stop_follows_certified_prefix(reader,at,end,end,limit,hash,error,calls,prefix);
}

/// Compose the row and stopped-scan APIs without unfolding their histories.
#[verifier::spinoff_prover]
pub(crate) proof fn readable_not_tail<R:scan::FrameReader,P:Ord,D,C,H>(
    reader:&R,at:u64,end:u64,scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,
    rows:Seq<Row<P>>,error:scan::TailError,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires readable(rows,reader.image(),end,scheme,limit,hash,decode,recode),
        crate::hosted_journal_scan::stopped(reader,at,end,scan::FrameError::Tail(error),limit,scheme,decode,recode,hash),
    ensures false,
{
    hide(readable);hide(readable_suffix);hide(describes_suffix);
    let prefix=readable_scan_trace(rows,reader.image(),end,scheme,limit,hash,decode,recode);
    let calls=crate::hosted_journal_scan::stopped_at_recovered_boundary(
        reader,at,end,scan::FrameError::Tail(error),limit,scheme,decode,recode,hash);
    intact_prefix_not_tail(reader,at,end,limit,hash,error,calls,prefix);
}


/// An early stop after authenticated calls is at the next intact frame,
/// never in the middle of one of its headers or payloads.
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
proof fn next_intact_frame<H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    image:Seq<u8>,at:u64,end:u64,limit:u64,hash:H,
    calls:Seq<frame_scan::Call>,prefix:Seq<frame_scan::Call>,
) -> (body:Seq<u8>)
    requires at<end,
        frame_scan::traversed(calls,0,at as int,image,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        frame_scan::traversed(prefix,0,end as int,image,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
    ensures at as int+52+body.len()<=end,
        frame_scan::authentic(image,at,body,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
{
    assert forall|i:int| 0<=i && i<prefix.len() && i<calls.len()
        && (#[trigger] prefix[i]).0==calls[i].0 implies prefix[i]==calls[i] by {
        frame_scan::authentic_body_unique(image,prefix[i].0,prefix[i].1,calls[i].1,
            frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash);
    }
    cold_scan_contains_prefix(prefix,calls,calls.len(),end as int,at as int);
    let i=calls.len();
    if i==prefix.len() {
        assert(frame_scan::boundary(prefix,i,0)==frame_scan::boundary(calls,i,0));
        assert(false);
    }
    let (offset,body)=prefix[i as int];
    assert(frame_scan::boundary(prefix,i,0)==frame_scan::boundary(calls,i,0));
    assert(offset==at);
    crate::hosted_journal_scan::within(prefix,i+1,prefix.len());
    body
}

/// Intact current-version framing cannot produce a version, reserved-bit,
/// or offset-overflow error. I/O remains an explicit separate boundary.
#[verifier::spinoff_prover]
proof fn authenticated_not_invalid<R:scan::FrameReader,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    reader:&R,at:u64,end:u64,body:Seq<u8>,limit:u64,hash:H,error:scan::FrameError<R::Error>,
)
    requires at as int+52+body.len()<=end,
        frame_scan::authentic(reader.image(),at,body,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        frame_scan::frame_failure(reader,at,end,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash,error),
        error is Header || error is Overflow,
    ensures false,
{
    let prior=choose|prior:R| prior.target()==reader.target() && prior.image()==reader.image()
        && prior.position()==at && #[trigger] scan::classified(&prior,reader,at,end,
            frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash,Err(error));
    let image=reader.image();
    let (bytes,sum)=choose|b:&[u8],sum:[u8;32]| b@==body
        && #[trigger] hash.ensures((frame::ROOT_MAGIC,body.len() as u64,b),sum)
        && image.subrange(at as int,at as int+52+body.len())
            ==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,body.len() as u64,sum)+body;
    frame_fields(image,at,body,sum);
    let header=scan::header_at(image,at);
    let expected=frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,body.len() as u64,sum);
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert(expected.len()==52);
    root_wire::subfield(image,at as int,expected+body,0,52);
    assert((expected+body).take(52) =~= expected);
    assert(header =~= expected);
    assert(header[8]==frame::FRAME_VERSION as u8);
    assert(header[9]==(frame::FRAME_VERSION >> 8) as u8);
    assert(header[10]==0 && header[11]==0);
    assert(image.subrange(at as int+12,at as int+20) =~= header.subrange(12,20));
    assert(vstd::bytes::spec_u64_from_le_bytes(header.subrange(12,20))==body.len());
    match error {
        scan::FrameError::Header(frame::HeaderError::Version)=>{},
        scan::FrameError::Header(frame::HeaderError::Reserved)=>{},
        scan::FrameError::Overflow=>{},
        _=>{},
    }
}

#[verifier::spinoff_prover]
pub(crate) proof fn readable_not_invalid<R:scan::FrameReader,P:Ord,D,C,H>(
    reader:&R,at:u64,end:u64,scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,
    rows:Seq<Row<P>>,error:scan::FrameError<R::Error>,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires readable(rows,reader.image(),end,scheme,limit,hash,decode,recode),
        crate::hosted_journal_scan::stopped(reader,at,end,error,limit,scheme,decode,recode,hash),
        error is Header || error is Overflow,
    ensures false,
{
    hide(readable);hide(readable_suffix);hide(describes_suffix);
    let prefix=readable_scan_trace(rows,reader.image(),end,scheme,limit,hash,decode,recode);
    let calls=crate::hosted_journal_scan::stopped_at_recovered_boundary(
        reader,at,end,error,limit,scheme,decode,recode,hash);
    let body=next_intact_frame(reader.image(),at,end,limit,hash,calls,prefix);
    authenticated_not_invalid(reader,at,end,body,limit,hash,error);
}

/// In-range reads on the selected stable image cannot fail under the same
/// explicit media-success boundary used by the cold journal reader.
#[verifier::spinoff_prover]
proof fn authenticated_not_io<R:scan::FrameReader,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    reader:&R,at:u64,end:u64,body:Seq<u8>,limit:u64,hash:H,error:R::Error,
)
    requires at as int+52+body.len()<=end,
        frame_scan::authentic(reader.image(),at,body,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        frame_scan::frame_failure(reader,at,end,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash,
            scan::FrameError::Io(error)),
        forall|r:R,pos:int,size:u64,e:R::Error| r.image()==reader.image()
            && 0<=pos<=pos+size<=end ==> !#[trigger] r.failed(pos,size,e),
    ensures false,
{
    let prior=choose|prior:R| prior.target()==reader.target() && prior.image()==reader.image()
        && prior.position()==at && #[trigger] scan::classified(&prior,reader,at,end,
            frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash,Err(scan::FrameError::Io(error)));
    let image=reader.image();
    let (bytes,sum)=choose|b:&[u8],sum:[u8;32]| b@==body
        && #[trigger] hash.ensures((frame::ROOT_MAGIC,body.len() as u64,b),sum)
        && image.subrange(at as int,at as int+52+body.len())
            ==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,body.len() as u64,sum)+body;
    frame_fields(image,at,body,sum);
    let header=scan::header_at(image,at);
    assert(image.subrange(at as int+12,at as int+20) =~= header.subrange(12,20));
    assert(vstd::bytes::spec_u64_from_le_bytes(header.subrange(12,20))==body.len());
    if prior.failed(at as int,52,error) {
        assert(!prior.failed(at as int,52,error));
    } else {
        let r=choose|r:R| r.image()==image && r.target()==prior.target()
            && r.position()==at as int+52 && #[trigger] r.failed(at as int+52,body.len() as u64,error);
        assert(!r.failed(at as int+52,body.len() as u64,error));
    }
}

#[verifier::spinoff_prover]
pub(crate) proof fn readable_not_io<R:scan::FrameReader,P:Ord,D,C,H>(
    reader:&R,at:u64,end:u64,scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,
    rows:Seq<Row<P>>,error:R::Error,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires readable(rows,reader.image(),end,scheme,limit,hash,decode,recode),
        crate::hosted_journal_scan::stopped(reader,at,end,scan::FrameError::Io(error),limit,scheme,decode,recode,hash),
        forall|r:R,pos:int,size:u64,e:R::Error| r.image()==reader.image()
            && 0<=pos<=pos+size<=end ==> !#[trigger] r.failed(pos,size,e),
    ensures false,
{
    hide(readable);hide(readable_suffix);hide(describes_suffix);
    let prefix=readable_scan_trace(rows,reader.image(),end,scheme,limit,hash,decode,recode);
    let calls=crate::hosted_journal_scan::stopped_at_recovered_boundary(
        reader,at,end,scan::FrameError::Io(error),limit,scheme,decode,recode,hash);
    let body=next_intact_frame(reader.image(),at,end,limit,hash,calls,prefix);
    authenticated_not_io(reader,at,end,body,limit,hash,error);
}

/// The canonical transition wire emitted for a row has a complete root tail
/// and a non-snapshot tag, so the real payload decoder cannot reject it.
#[verifier::spinoff_prover]
proof fn canonical_transition_not_decode<P>(
    row:Row<P>,scheme:root_wire::Scheme,cursor:usize,error:journal_payload::Error,
)
    requires row.name.len()<u64::MAX,row.name.len()<=usize::MAX,
        journal_payload::decode_failure(row.payload(scheme),cursor,scheme,error),
    ensures false,
{
    let data=row.payload(scheme);
    transition_fields(row.name,row.prior,row.root,scheme);
    let start=8+row.name.len() as int;
    assert(data.len()>=8);
    assert(journal_payload::tag(data)==row.name.len());
    assert(root_wire::tail(data,start,scheme,prior_wire(row.prior),wire_root(row.root)));
    match error {
        journal_payload::Error::Header(_)=>{},
        journal_payload::Error::Transition(_)=>{
            assert(row.name.len()<=usize::MAX);
            assert(root_wire::tail(data,8+journal_payload::tag(data) as int,scheme,
                prior_wire(row.prior),wire_root(row.root)));
        },
        journal_payload::Error::Snapshot(_)=>{
            let n=choose|n:usize| #[trigger] journal_payload::snapshot_header(data,n);
            vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
            assert(data.take(8) =~= crate::journal_snapshot::header(n as u64).take(8));
            assert(data.take(8) =~= vstd::bytes::spec_u64_to_le_bytes(crate::journal_snapshot::SENTINEL));
        },
    }
}

/// Canonical transition decoding fixes both roots and the owner bytes.
#[verifier::spinoff_prover]
proof fn decoded_transition_matches<P>(
    row:Row<P>,scheme:root_wire::Scheme,record:journal_payload::Record,
)
    requires row.name.len()<u64::MAX,
        journal_payload::decoded(record,row.payload(scheme),scheme),
    ensures record matches journal_payload::Record::Transition(t) && t.principal@==row.name
        && t.expected==row.prior && t.replacement==row.root,
{
    let data=row.payload(scheme);
    transition_fields(row.name,row.prior,row.root,scheme);
    match record {
        journal_payload::Record::Snapshot(rows)=>{
            vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
            assert(data.take(8) =~= crate::journal_snapshot::header(rows.len() as u64).take(8));
            assert(data.take(8) =~= vstd::bytes::spec_u64_to_le_bytes(crate::journal_snapshot::SENTINEL));
            assert(false);
        },
        journal_payload::Record::Transition(t)=>{
            let start=8+row.name.len() as int;
            assert(t.principal@==row.name);
            let (prior,next)=choose|prior:Option<root_wire::Root>,next:root_wire::Root|
                #[trigger] root_wire::tail(data,start,scheme,prior,next)
                && history::represents(next,t.replacement)
                && match (prior,t.expected) {(None,None)=>true,(Some(a),Some(b))=>history::represents(a,b),_=>false};
            root_wire::unique_tail(data,start,scheme,prior_wire(row.prior),wire_root(row.root),prior,next);
            represents_wire_root(row.root);
            assert(history::represents(wire_root(row.root),t.replacement));
            history::unique(wire_root(row.root),row.root,t.replacement);
            if let Some(p)=row.prior {
                represents_wire_root(p);
                assert(t.expected.is_some());
                assert(history::represents(wire_root(p),t.expected.unwrap()));
                history::unique(wire_root(p),p,t.expected.unwrap());
            }
        },
    }
}

/// Once the actual prefix is reconstructed, a canonical consecutive row
/// cannot be refused by the production history visitor.
#[verifier::spinoff_prover]
proof fn admitted_not_refused<P:Ord,D,C>(
    row:Row<P>,before:Map<P,(RootState,u64)>,scheme:root_wire::Scheme,decode:D,recode:C,
    error:journal_apply::VisitError,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,
    requires row.name.len()<u64::MAX,row.name.len()<=usize::MAX,row.admitted(before),
        journal_apply::refusal(row.payload(scheme),row.loc.offset,scheme,before,decode,recode,error),
        forall|b:&[u8],p:Option<P>| b@==row.name && #[trigger] decode.ensures((b,),p) ==> p==Some(row.key),
        forall|v:Vec<u8>| #[trigger] recode.ensures((&row.key,),v) ==> v@==row.name,
    ensures false,
{
    let data=row.payload(scheme);
    match error {
        journal_apply::VisitError::Decode(cursor,e)=>canonical_transition_not_decode(row,scheme,cursor,e),
        journal_apply::VisitError::Apply(e)=>{
            let record=choose|r:journal_payload::Record| #[trigger] journal_payload::decoded(r,data,scheme)
                && journal_apply::rejected(r,data,row.loc.offset,scheme,before,decode,recode,e);
            decoded_transition_matches(row,scheme,record);
            if let journal_payload::Record::Transition(t)=record {
                if let journal_apply::Error::Transition(_,reason)=e {
                    match reason {
                        journal::Error::Length=>{},
                        journal::Error::Noncanonical=>{},
                        journal::Error::Principal=>{
                            let name=choose|name:&[u8]| name@==row.name
                                && #[trigger] journal::rejected_name(name,decode,recode);
                            if !decode.ensures((name,),None) {
                                let (key,bytes)=choose|key:P,bytes:Vec<u8>| #[trigger] decode.ensures((name,),Some(key))
                                    && #[trigger] recode.ensures((&key,),bytes) && bytes@!=row.name;
                                assert(key==row.key);
                            }
                        },
                        journal::Error::History(h)=>{
                            let (name,key)=choose|name:&[u8],key:P| name@==row.name
                                && #[trigger] journal::named(name,key,decode,recode)
                                && journal::history_reason(if before.contains_key(key) {Some(before[key].0)} else {None},
                                    row.prior,row.root,h);
                            assert(key==row.key);
                            match h {
                                history::Rejection::Conflict(_)=>{},
                                history::Rejection::Overflow=>{},
                                history::Rejection::Generation=>{},
                            }
                        },
                    }
                }
            }
        },
    }
}

/// Align the accepted prefix of a visitor refusal with the actual rows,
/// then discharge the refusal against the next consecutive transition.
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) proof fn readable_not_refused<P:Ord,D,C,H>(
    calls:Seq<frame_scan::Call>,states:Seq<Map<P,(RootState,u64)>>,table:Map<P,(RootState,u64)>,
    rows:Seq<Row<P>>,image:Seq<u8>,end:u64,scheme:root_wire::Scheme,limit:u64,decode:D,recode:C,hash:H,
    error:journal_apply::VisitError,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires end<=usize::MAX,readable(rows,image,end,scheme,limit,hash,decode,recode),consecutive(rows,rows.len()),
        crate::hosted_journal_scan::refused(calls,states,table,image,end,limit,scheme,decode,recode,hash,error),
    ensures false,
{
    crate::hosted_journal_scan::refusal_trace(calls,states,table,image,end,limit,scheme,decode,recode,hash,error);
    let physical=readable_scan_trace(rows,image,end,scheme,limit,hash,decode,recode);
    let cursor=frame_scan::boundary(calls,calls.len(),0);
    assert forall|i:int| 0<=i && i<physical.len() && i<calls.len()
        && (#[trigger] physical[i]).0==calls[i].0 implies physical[i]==calls[i] by {
        frame_scan::authentic_body_unique(image,physical[i].0,physical[i].1,calls[i].1,
            frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash);
    }
    cold_scan_contains_prefix(physical,calls,calls.len(),end as int,cursor);
    assert(calls.len()<=rows.len());
    let n=(calls.len()-1) as nat;
    let at=calls.last().0;
    let accepted_calls=calls.take(n as int);
    assert(accepted_calls.len()==n);
    assert(frame_scan::boundary(accepted_calls,n,0)==at);
    assert forall|i:int| 0<=i<n implies (#[trigger] accepted_calls[i]).0==frame_scan::boundary(accepted_calls,i as nat,0)
        && frame_scan::authentic(image,accepted_calls[i].0,accepted_calls[i].1,
            frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash) by {
        assert(accepted_calls[i]==calls[i]);
        if i>0 {assert(accepted_calls[i-1]==calls[i-1]);}
    }
    assert(crate::hosted_journal_scan::reconstructs(accepted_calls,states,table,image,at,limit,scheme,decode,recode,hash));
    align_prefix(accepted_calls,states,table,rows,image,at,scheme,limit,decode,recode,hash,0,0,n);
    let row=rows[n as int];
    assert(calls.last()==physical[n as int]);
    assert(table==prefix(rows,n));
    assert(row.admitted(table));
    assert(row.frames(image,scheme,limit,hash));
    transition_fields(row.name,row.prior,row.root,scheme);
    assert(row.payload(scheme).len()>=8+row.name.len());
    assert(row.name.len()<=usize::MAX);
    admitted_not_refused(row,table,scheme,decode,recode,error);
}

/// Execute the very same live startup continuation used by owner recovery.
/// Rule out the actual live scanner's non-complete outcomes on intact media.
#[verifier::spinoff_prover]
pub(crate) proof fn intact_live_result<R:scan::FrameReader,M:scan::Medium,P:Ord,D,C,H>(
    reader:&R,media:&M,end:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H,
    rows:Seq<Row<P>>,out:hosted_journal_scan::Live<P,R::Error,M::Error>,
)
    where D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires end==reader.image().len(),end<=usize::MAX,
        readable(rows,reader.image(),end,scheme,limit,hash,decode,recode),consecutive(rows,rows.len()),
        forall|r:R,pos:int,size:u64,e:R::Error| r.image()==reader.image()
            && 0<=pos<=pos+size<=end ==> !#[trigger] r.failed(pos,size,e),
        match out {
            hosted_journal_scan::Live::Complete(t)=>hosted_journal_scan::recovered(t@,reader.image(),end,limit,scheme,decode,recode,hash),
            hosted_journal_scan::Live::Frame(at,e)=>hosted_journal_scan::stopped(reader,at,end,e,limit,scheme,decode,recode,hash),
            hosted_journal_scan::Live::Repaired(at,e,_) | hosted_journal_scan::Live::Media(at,e,_)=>
                hosted_journal_scan::stopped(reader,at,end,scan::FrameError::Tail(e),limit,scheme,decode,recode,hash),
            hosted_journal_scan::Live::Visitor(e)=>exists|calls,states,table|
                #[trigger] hosted_journal_scan::refused(calls,states,table,reader.image(),end,limit,scheme,decode,recode,hash,e),
        },
    ensures out matches hosted_journal_scan::Live::Complete(t) && t@==prefix(rows,rows.len()),
{
    use crate::hosted_journal_scan::Live;
    match out {
        Live::Complete(table)=>{readable_history_matches(table@,rows,reader.image(),end,scheme,limit,decode,recode,hash);},
        Live::Frame(at,error)=>{
            match &error {
                scan::FrameError::Tail(e)=>readable_not_tail(reader,at,end,scheme,limit,hash,decode,recode,rows,*e),
                scan::FrameError::Io(e)=>readable_not_io(reader,at,end,scheme,limit,hash,decode,recode,rows,*e),
                _=>readable_not_invalid(reader,at,end,scheme,limit,hash,decode,recode,rows,error),
            }
        },
        Live::Repaired(at,error,_) | Live::Media(at,error,_)=>{
            readable_not_tail(reader,at,end,scheme,limit,hash,decode,recode,rows,error);
        },
        Live::Visitor(error)=>{
            let (calls,states,table)=choose|calls,states,table|
                #[trigger] hosted_journal_scan::refused(calls,states,table,reader.image(),end,limit,scheme,decode,recode,hash,error);
            readable_not_refused(calls,states,table,rows,reader.image(),end,scheme,limit,decode,recode,hash,error);
        },
    }
}

/// Success follows from intact canonical journal bytes and in-range media
/// reads; no adapter supplies a Complete result or a recovered owner table.
#[verifier::spinoff_prover]
pub(crate) fn recover_live_intact<R:scan::FrameReader,M:scan::Medium,P:Ord,D,C,H>(
    reader:&mut R,media:&mut M,end:u64,protected:u64,limit:u64,scheme:root_wire::Scheme,
    decode:D,recode:C,hash:H,Ghost(rows):Ghost<Seq<Row<P>>>,
) -> (table:BTreeMap<P,(RootState,u64)>)
    where D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires old(reader).target()==old(media).target(),old(reader).image()==old(media).bytes(),
        old(reader).position()==0,protected<=end==old(reader).image().len(),end<=usize::MAX,
        readable(rows,old(reader).image(),end,scheme,limit,hash,decode,recode),consecutive(rows,rows.len()),
        forall|r:R,pos:int,size:u64,e:R::Error| r.image()==old(reader).image()
            && 0<=pos<=pos+size<=end ==> !#[trigger] r.failed(pos,size,e),
    ensures btree_map_inv(&table),table@==prefix(rows,rows.len()),
        *final(media)==*old(media),final(reader).image()==old(reader).image(),
{
    use crate::hosted_journal_scan::{self,Live};
    let out=hosted_journal_scan::recover_live(reader,media,end,protected,limit,scheme,decode,recode,hash);
    match out {
        Live::Complete(table)=>{
            proof {readable_history_matches(table@,rows,reader.image(),end,scheme,limit,decode,recode,hash);}
            table
        },
        Live::Frame(at,error)=>{
            proof {
                match &error {
                    scan::FrameError::Tail(e)=>readable_not_tail(reader,at,end,scheme,limit,hash,decode,recode,rows,*e),
                    scan::FrameError::Io(e)=>readable_not_io(reader,at,end,scheme,limit,hash,decode,recode,rows,*e),
                    _=>readable_not_invalid(reader,at,end,scheme,limit,hash,decode,recode,rows,error),
                }
            }
            unreached()
        },
        Live::Repaired(at,error,_) | Live::Media(at,error,_)=>{
            proof {readable_not_tail(reader,at,end,scheme,limit,hash,decode,recode,rows,error);}
            unreached()
        },
        Live::Visitor(error)=>{
            proof {
                let (calls,states,table)=choose|calls,states,table|
                    #[trigger] hosted_journal_scan::refused(calls,states,table,old(reader).image(),end,limit,scheme,decode,recode,hash,error);
                readable_not_refused(calls,states,table,rows,reader.image(),end,scheme,limit,decode,recode,hash,error);
            }
            unreached()
        },
    }
}

}
